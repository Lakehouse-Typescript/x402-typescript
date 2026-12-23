import { proto } from "@hiero-ledger/proto";
import { AccountId, KeyList, PrivateKey, PublicKey, TokenId } from "@hiero-ledger/sdk";
import type { Key } from "@hiero-ledger/sdk";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export function fail(code: string): never { throw new PaymentError(code); }
export const chainIds: Readonly<Record<string, number>> = {
  "hedera:mainnet": 295, "hedera:testnet": 296, "hedera:previewnet": 297,
};
export const hbar = "0.0.0";
export function entity(value: unknown): string {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})\.(0|[1-9][0-9]{0,17})$/.test(value)) return fail("invalid_payload");
  try {
    if (AccountId.fromString(value).toString() !== value) return fail("invalid_payload");
    return value;
  } catch { return fail("invalid_payload"); }
}
function accountId(value: proto.IAccountID | null | undefined): string {
  if (!value || value.accountNum == null || value.alias?.length) return fail("invalid_payload");
  return entity([value.shardNum ?? 0, value.realmNum ?? 0, value.accountNum].map(String).join("."));
}
function tokenId(value: proto.ITokenID | null | undefined): string {
  if (!value || value.tokenNum == null) return fail("invalid_payload");
  return entity([value.shardNum ?? 0, value.realmNum ?? 0, value.tokenNum].map(String).join("."));
}
export function amount(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 19 || BigInt(value) < 1n || BigInt(value) > (1n << 63n) - 1n) return fail("invalid_payment_requirements");
  return BigInt(value);
}
export function terms(req: PaymentRequirements, network: Network) {
  const method = req.extra?.assetTransferMethod ?? "cryptoTransfer";
  if (!chainIds[network] || req.network !== network || req.scheme !== "exact" ||
      !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 15 ||
      (req.extra?.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization") ||
      (Array.isArray(req.extra?.splits) && req.extra.splits.length)) return fail("invalid_payment_requirements");
  if (method !== "cryptoTransfer" && method !== "transferExecutor") return fail("invalid_exact_hedera_asset_transfer_method");
  const asset = entity(req.asset), recipient = entity(req.payTo), value = amount(req.amount);
  if (method === "cryptoTransfer") {
    const feePayer = entity(req.extra?.feePayer);
    return { method, asset, recipient, value, feePayer, executors: [] as string[] };
  }
  const list = req.extra?.executors;
  if (!Array.isArray(list) || !list.length || list.length > 128) return fail("invalid_payment_requirements");
  const executors = list.map((x: unknown) => x === "*" ? x : entity(x));
  return { method, asset, recipient, value, feePayer: undefined, executors };
}
export function decodeBase64(value: unknown): Buffer {
  if (typeof value !== "string" || value.length > 180_000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("invalid_payload");
  const bytes = Buffer.from(value, "base64");
  if (!bytes.length || bytes.toString("base64") !== value) return fail("invalid_payload");
  return bytes;
}
function canonicalBytes(bytes: Uint8Array, encoded: { finish(): Uint8Array }) {
  if (!Buffer.from(bytes).equals(Buffer.from(encoded.finish()))) return fail("invalid_payload");
}
export interface HederaChange { asset: string; account: string; amount: string; approved?: boolean }
export interface HederaBody {
  id: string; feePayer: string; node: string; start: bigint; duration: number; maxFee: bigint;
  changes: HederaChange[]; signedBytes: Uint8Array; signatures: proto.ISignaturePair[]; decimals?: number;
}
function change(a: proto.IAccountAmount, asset: string): HederaChange {
  if (!a.accountID || a.amount == null || Object.keys(a).some((k) => !["accountID", "amount", "isApproval"].includes(k))) return fail("invalid_payload");
  return { asset, account: accountId(a.accountID), amount: String(a.amount), approved: a.isApproval === true };
}
export function parseTransaction(encoded: unknown): { bytes: Buffer; bodies: HederaBody[] } {
  try {
    const bytes = decodeBase64(encoded), list = proto.TransactionList.decode(bytes);
    canonicalBytes(bytes, proto.TransactionList.encode(list));
    if (!list.transactionList?.length || list.transactionList.length > 64) return fail("invalid_payload");
    const bodies: HederaBody[] = [];
    let common: Buffer | undefined;
    for (const outer of list.transactionList) {
      if (!outer.signedTransactionBytes?.length || Object.keys(outer).some((k) => k !== "signedTransactionBytes")) return fail("invalid_payload");
      const signed = proto.SignedTransaction.decode(outer.signedTransactionBytes);
      canonicalBytes(outer.signedTransactionBytes, proto.SignedTransaction.encode(signed));
      if (!signed.bodyBytes?.length || !signed.sigMap?.sigPair?.length || signed.sigMap.sigPair.length > 64 ||
          Object.keys(signed).some((k) => !["bodyBytes", "sigMap"].includes(k))) return fail("invalid_payload");
      const body = proto.TransactionBody.decode(signed.bodyBytes);
      canonicalBytes(signed.bodyBytes, proto.TransactionBody.encode(body));
      const allowed = new Set(["transactionID", "nodeAccountID", "transactionFee", "transactionValidDuration", "memo", "cryptoTransfer", "maxCustomFees"]);
      if (Object.keys(body).some((k) => !allowed.has(k)) || body.maxCustomFees?.length || !body.cryptoTransfer ||
          !body.transactionID?.transactionValidStart || !body.transactionID.accountID ||
          body.transactionID.scheduled || (body.transactionID.nonce ?? 0) !== 0 || !body.nodeAccountID ||
          body.transactionFee == null || body.transactionValidDuration?.seconds == null) return fail("invalid_payload");
      const id = body.transactionID, start = id.transactionValidStart!;
      const seconds = BigInt(String(start.seconds ?? 0)), nanos = Number(start.nanos ?? 0);
      const duration = Number(String(body.transactionValidDuration.seconds));
      if (!Number.isSafeInteger(duration) || duration < 1 || !Number.isSafeInteger(nanos) || nanos < 0 || nanos >= 1e9 || seconds < 1n) return fail("invalid_payload");
      const normalized = Buffer.from(proto.TransactionBody.encode({ ...body, nodeAccountID: null }).finish());
      if (common && !common.equals(normalized)) return fail("invalid_payload");
      common = normalized;
      const transfer = body.cryptoTransfer, h = transfer.transfers?.accountAmounts ?? [], tokens = transfer.tokenTransfers ?? [];
      if (Object.keys(transfer).some((k) => !["transfers", "tokenTransfers"].includes(k)) || tokens.length > 1 || h.length > 32 ||
          tokens.some((t) => Object.keys(t).some((k) => !["token", "transfers", "nftTransfers", "expectedDecimals"].includes(k)) ||
            (t.nftTransfers?.length ?? 0) > 0 || (t.transfers?.length ?? 0) > 32)) return fail("invalid_payload");
      const changes = h.map((a) => change(a, hbar));
      let decimals: number | undefined;
      for (const token of tokens) {
        const asset = tokenId(token.token);
        changes.push(...(token.transfers ?? []).map((a) => change(a, asset)));
        if (token.expectedDecimals != null) decimals = token.expectedDecimals.value ?? 0;
      }
      if (!changes.length || changes.some((x) => x.approved)) return fail("invalid_payload");
      const signatures = signed.sigMap.sigPair;
      if (signatures.some((p) => !p.pubKeyPrefix?.length || p.pubKeyPrefix.length > 33 ||
          ((p.ed25519?.length === 64) === (p.ECDSASecp256k1?.length === 64)) || Object.keys(p).length !== 2)) return fail("invalid_payload");
      bodies.push({ id: accountId(id.accountID) + "@" + seconds.toString() + "." + nanos.toString().padStart(9, "0"),
        feePayer: accountId(id.accountID), node: accountId(body.nodeAccountID), start: seconds * 1_000_000_000n + BigInt(nanos),
        duration, maxFee: BigInt(String(body.transactionFee)), changes, signedBytes: signed.bodyBytes, signatures,
        ...(decimals === undefined ? {} : { decimals }) });
    }
    if (new Set(bodies.map((b) => b.node)).size !== bodies.length) return fail("invalid_payload");
    return { bytes, bodies };
  } catch (error) { if (error instanceof PaymentError) throw error; return fail("invalid_payload"); }
}
export function transferIntent(b: HederaBody, t: ReturnType<typeof terms>): string[] {
  const seen = new Set<string>(), senders: string[] = [];
  let debit = 0n, credit = 0n;
  for (const c of b.changes) {
    const value = BigInt(c.amount), key = c.asset + ":" + c.account;
    if (seen.has(key) || c.approved || !value) return fail("invalid_payload");
    seen.add(key);
    if (c.asset !== t.asset) return fail("invalid_payload");
    if (value < 0n) {
      if (c.account === b.feePayer || c.account === t.recipient) return fail("invalid_payload");
      debit -= value; senders.push(c.account);
    } else {
      if (c.account !== t.recipient) return fail("invalid_payload");
      credit += value;
    }
  }
  if (!senders.length || debit !== t.value || credit !== t.value) return fail("invalid_exact_hedera_amount_mismatch");
  return senders;
}
function publicKeys(key: Key, depth = 0): PublicKey[] {
  if (depth > 16) return fail("invalid_payload");
  if (key instanceof PublicKey) return [key];
  if (key instanceof KeyList) {
    const children = key.toArray();
    if (!children.length || children.length > 64) return fail("invalid_payload");
    return children.flatMap((k) => publicKeys(k, depth + 1));
  }
  return [];
}
function satisfied(key: Key, verified: Set<string>, depth = 0): boolean {
  if (depth > 16) return false;
  if (key instanceof PublicKey) return verified.has(key.toString());
  if (!(key instanceof KeyList)) return false;
  const children = key.toArray(), threshold = key.threshold ?? children.length;
  return threshold > 0 && threshold <= children.length && children.filter((k) => satisfied(k, verified, depth + 1)).length >= threshold;
}
export function verifySignatures(body: HederaBody, keys: Key[]): void {
  const candidates = [...new Map(keys.flatMap((k) => publicKeys(k)).map((k) => [k.toString(), k])).values()];
  const verified = new Set<string>();
  for (const pair of body.signatures) {
    const prefix = Buffer.from(pair.pubKeyPrefix!), matches = candidates.filter((k) => Buffer.from(k.toBytesRaw()).subarray(0, prefix.length).equals(prefix));
    if (matches.length !== 1) return fail("invalid_exact_hedera_payload_signature_invalid");
    const key = matches[0]!, raw = key.toBytesRaw(), sig = raw.length === 32 ? pair.ed25519 : raw.length === 33 ? pair.ECDSASecp256k1 : undefined;
    if (!sig || verified.has(key.toString()) || !key.verify(body.signedBytes, sig)) return fail("invalid_exact_hedera_payload_signature_invalid");
    verified.add(key.toString());
  }
  if (!keys.every((key) => satisfied(key, verified))) return fail("invalid_exact_hedera_payload_signature_invalid");
}
export interface HederaSigner {
  account: string;
  signTransaction(transaction: import("@hiero-ledger/sdk").TransferTransaction): Promise<void>;
}
export function hederaKeySigner(account: string, keys: PrivateKey | readonly PrivateKey[]): HederaSigner {
  const id = entity(account), list = Array.isArray(keys) ? keys : [keys as PrivateKey];
  if (!list.length) return fail("invalid_payment_requirements");
  return { account: id, async signTransaction(tx) { for (const key of list) await tx.sign(key); } };
}
export function tokenEntity(value: string) { return TokenId.fromString(entity(value)); }
