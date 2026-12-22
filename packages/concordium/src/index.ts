import { createHash } from "node:crypto";
import {
  AccountAddress, AccountTransactionType, CborAccountAddress, CcdAmount, createTokenUpdatePayload,
  decodeTokenOperations, SequenceNumber, TokenAmount, TokenHolder, TokenId, Transaction, TransactionExpiry,
  TransactionHash, TransactionKindString, TransactionStatusEnum, TransactionSummaryType,
} from "@concordium/web-sdk";
import type { AccountInfo, AccountSigner, AccountTransactionSignature, ConcordiumGRPCClient } from "@concordium/web-sdk";
import { canonical, isObject, MemorySettlementStore, PaymentError } from "@x402-typescript/core";
import type { JsonObject, Mechanism, PaymentRequirements, SettlementStore, VerifyContext } from "@x402-typescript/core";

export type ConcordiumClient = Pick<ConcordiumGRPCClient,
  "getConsensusStatus" | "getAccountInfo" | "getNextAccountNonce" | "getTokenInfo" | "sendTransaction" | "getBlockItemStatus">;

export interface ConcordiumOptions {
  network: `ccd:${string}`;
  client: ConcordiumClient;
  sender?: { address: string; signer: AccountSigner; numSignatures?: number };
  sponsor?: { address: string; signer: AccountSigner; numSignatures?: number };
  allowedAssets?: readonly string[];
  maxEnergy?: bigint;
  minSponsorBalance?: bigint;
  submissionsPerMinute?: number;
  store?: SettlementStore;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}

function fail(reason: string): never { throw new PaymentError("invalid_exact_concordium_" + reason); }
function address(value: unknown): AccountAddress.Type {
  if (typeof value !== "string" || value.length !== 50) return fail("address");
  try { return AccountAddress.fromBase58(value); } catch { return fail("address"); }
}
function atomic(value: unknown): bigint {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,19}$/.test(value)) return fail("amount");
  const n = BigInt(value);
  if (n >= 1n << 64n) return fail("amount");
  return n;
}
function count(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1 || value > 32) return fail("signatures");
  return value;
}
function signatureCount(value: unknown): number {
  if (!isObject(value)) return fail("signatures");
  let total = 0;
  for (const [credential, keys] of Object.entries(value)) {
    if (!/^(0|[1-9][0-9]{0,2})$/.test(credential) || Number(credential) > 255 || !isObject(keys) || !Object.keys(keys).length) return fail("signatures");
    for (const [key, signature] of Object.entries(keys)) {
      if (!/^(0|[1-9][0-9]{0,2})$/.test(key) || Number(key) > 255 ||
          typeof signature !== "string" || !/^[0-9a-f]{128}$/.test(signature)) return fail("signatures");
      if (++total > 32) return fail("signatures");
    }
  }
  return total;
}
type Signed = Extract<Transaction.Signable, { version: 1 }>;

function wire(tx: Transaction.Signable): JsonObject {
  const value = Transaction.toJSON(tx);
  return JSON.parse(JSON.stringify(value, (_key, item: unknown) =>
    typeof item === "bigint" ? item <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(item) : String(item) : item)) as JsonObject;
}
function decode(value: unknown): Signed {
  if (!isObject(value) || value.version !== 1 || !isObject(value.header) ||
      !isObject(value.header.sponsor) || !isObject(value.signatures) || !isObject(value.payload)) return fail("transaction");
  const normalized = structuredClone(value);
  const h = normalized.header as JsonObject, s = h.sponsor as JsonObject;
  if (s.address !== undefined && s.account === undefined) { s.account = s.address; delete s.address; }
  if (typeof h.nonce === "string" && /^(0|[1-9][0-9]{0,19})$/.test(h.nonce)) {
    const n = BigInt(h.nonce);
    if (n <= BigInt(Number.MAX_SAFE_INTEGER)) h.nonce = Number(n);
  }
  const sigs = normalized.signatures as JsonObject;
  if (sigs.sponsor === undefined) sigs.sponsor = {};
  if (!isObject(sigs.sponsor) || Object.keys(sigs.sponsor).length ||
      signatureCount(sigs.sender) !== count(h.numSignatures)) return fail("signatures");
  count(s.numSignatures);
  try {
    const tx = Transaction.signableFromJSON(normalized);
    if (tx.version !== 1 || canonical(normalized) !== canonical(wire(tx))) return fail("transaction");
    return tx;
  } catch (error) {
    if (error instanceof PaymentError) throw error;
    return fail("transaction");
  }
}
function terms(req: PaymentRequirements, network: string) {
  if (req.scheme !== "exact" || req.network !== network || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > 86_400 || typeof req.asset !== "string") return fail("requirements");
  const asset = req.asset;
  if (asset !== "CCD") {
    try { if (TokenId.fromString(asset).value !== asset) return fail("asset"); } catch { return fail("asset"); }
  }
  const sponsor = address(req.extra?.feePayer), recipient = address(req.payTo);
  if (AccountAddress.isAlias(sponsor, recipient)) return fail("sponsor");
  return { asset, amount: atomic(req.amount), sponsor, recipient };
}
function commitment(tx: Signed): string {
  const json = wire(tx);
  return createHash("sha256").update(canonical({ version: json.version, header: json.header, payload: json.payload })).digest("hex");
}
function replayKey(network: string, sender: AccountAddress.Type, nonce: bigint): string {
  return ["concordium", network, Buffer.from(sender.decodedAddress.slice(0, 29)).toString("hex"), String(nonce)].join(":");
}

export function concordiumExact(options: ConcordiumOptions): Mechanism {
  if (!/^ccd:[0-9a-f]{32}$/.test(options.network)) return fail("network");
  const maxEnergy = options.maxEnergy ?? 10_000n, minBalance = options.minSponsorBalance ?? 1_000_000n;
  const rate = options.submissionsPerMinute ?? 30, timeout = options.confirmationTimeoutMs ?? 30_000;
  const interval = options.pollIntervalMs ?? 1000;
  if (maxEnergy < 1n || maxEnergy > 1_000_000n || minBalance < 0n || !Number.isSafeInteger(rate) || rate < 1 ||
      !Number.isSafeInteger(timeout) || timeout < 1 || !Number.isSafeInteger(interval) || interval < 1) return fail("configuration");
  const sponsor = options.sponsor, sponsorAddress = sponsor ? address(sponsor.address) : undefined;
  const sponsorCount = count(sponsor?.numSignatures ?? 1);
  const allowed = new Set(options.allowedAssets ?? ["CCD"]);
  const store = options.store ?? new MemorySettlementStore(), submitted: number[] = [];
  const now = () => Math.floor(Date.now() / 1000);

  async function snapshot() {
    const status = await options.client.getConsensusStatus();
    if ("ccd:" + status.genesisBlock.toString().slice(0, 32).toLowerCase() !== options.network) return fail("network");
    return status.lastFinalizedBlock;
  }

  function inspect(context: VerifyContext) {
    const t = terms(context.requirements, options.network);
    if (sponsorAddress && !AccountAddress.equals(t.sponsor, sponsorAddress) || sponsor && !allowed.has(t.asset)) return fail("sponsor");
    const tx = decode(context.payment.payload.signedTransaction), h = tx.header, p = tx.payload;
    if (!h.sponsor || !AccountAddress.equals(h.sponsor.account, t.sponsor) || h.sponsor.numSignatures !== BigInt(sponsorCount) ||
        AccountAddress.isAlias(h.sender, t.sponsor) || AccountAddress.isAlias(t.recipient, t.sponsor)) return fail("sponsor");
    const expiry = h.expiry.expiryEpochSeconds;
    if (p.type === AccountTransactionType.Transfer || p.type === AccountTransactionType.TransferWithMemo) {
      if (t.asset !== "CCD" || !AccountAddress.equals(p.toAddress, t.recipient) || p.amount.microCcdAmount !== t.amount) return fail("transfer");
    } else if (p.type === AccountTransactionType.TokenUpdate) {
      if (t.asset === "CCD" || p.tokenId.value !== t.asset) return fail("asset");
      let operations: ReturnType<typeof decodeTokenOperations>;
      try { operations = decodeTokenOperations(p.operations); } catch { return fail("operations"); }
      const op = operations[0];
      if (operations.length !== 1 || !op || !("transfer" in op) ||
          !AccountAddress.equals(op.transfer.recipient.address, t.recipient) || op.transfer.amount.value !== t.amount) return fail("operations");
    } else return fail("transfer");
    const builder = p.type === AccountTransactionType.Transfer ? Transaction.transfer(p)
      : p.type === AccountTransactionType.TransferWithMemo ? Transaction.transfer(p)
      : p.type === AccountTransactionType.TokenUpdate ? Transaction.tokenUpdate(p) : undefined;
    if (!builder || builder.header.executionEnergyAmount.value !== h.executionEnergyAmount.value ||
        Transaction.getEnergyCost(tx).value > maxEnergy) return fail("energy");
    const payer = h.sender.toString(), key = replayKey(options.network, h.sender, h.nonce.value);
    return { tx, t, payer, key, expiry, commitment: commitment(tx) };
  }

  async function preflight(checked: ReturnType<typeof inspect>, req: PaymentRequirements) {
    const { tx, t, expiry } = checked, h = tx.header;
    const current = BigInt(now());
    if (expiry <= current || expiry > current + BigInt(req.maxTimeoutSeconds)) return fail("expiry");
    const block = await snapshot();
    const [sender, nonce] = await Promise.all([
      options.client.getAccountInfo(h.sender, block), options.client.getNextAccountNonce(h.sender),
    ]);
    if (!nonce.allFinal || nonce.nonce.value !== h.nonce.value || sender.accountNonce.value !== h.nonce.value) return fail("nonce");
    if (!AccountAddress.isAlias(sender.accountAddress, h.sender) ||
        !await Transaction.verifySignature(tx, tx.signatures.sender, sender)) return fail("signature");
    if (t.asset === "CCD") {
      if (sender.accountAvailableBalance.microCcdAmount < t.amount) return fail("balance");
    } else {
      const token = await options.client.getTokenInfo(TokenId.fromString(t.asset), block);
      const balance = sender.accountTokens.find((item) => item.id.value === t.asset)?.state.balance;
      const op = tx.payload.type === AccountTransactionType.TokenUpdate ? decodeTokenOperations(tx.payload.operations)[0] : undefined;
      if (!balance || balance.value < t.amount || !op || !("transfer" in op) ||
          op.transfer.amount.decimals !== token.state.decimals || balance.decimals !== token.state.decimals) return fail("balance");
    }
    if (sponsorAddress) {
      const info = await options.client.getAccountInfo(sponsorAddress, block);
      if (!AccountAddress.isAlias(info.accountAddress, sponsorAddress) || info.accountAvailableBalance.microCcdAmount < minBalance) return fail("sponsor_balance");
      return info;
    }
    return undefined;
  }

  function reference(value: string | undefined, checked: ReturnType<typeof inspect>): string {
    try {
      const ref = JSON.parse(value ?? "") as { hash?: unknown; commitment?: unknown };
      if (typeof ref.hash !== "string" || !/^[0-9a-f]{64}$/.test(ref.hash) || ref.commitment !== checked.commitment) return fail("duplicate");
      return ref.hash;
    } catch (error) { if (error instanceof PaymentError) throw error; return fail("duplicate"); }
  }

  async function confirm(hash: string, checked: ReturnType<typeof inspect>, token: string, resumed: boolean) {
    const deadline = Date.now() + timeout;
    let status: "success" | "failed" | "pending" = "pending";
    for (;;) {
      try {
        await snapshot();
        const response = await options.client.getBlockItemStatus(TransactionHash.fromJSON(hash));
        if (response.status === TransactionStatusEnum.Finalized) {
          const summary = response.outcome.summary;
          if (!summary || summary.type !== TransactionSummaryType.AccountTransaction || summary.hash.toString() !== hash ||
              !AccountAddress.isAlias(summary.sender, checked.tx.header.sender) || !summary.sponsor ||
              !AccountAddress.isAlias(summary.sponsor.sponsor, checked.t.sponsor)) status = "failed";
          else if (checked.t.asset === "CCD") {
            const expected = checked.tx.payload.type === AccountTransactionType.Transfer ? TransactionKindString.Transfer : TransactionKindString.TransferWithMemo;
            status = summary.transactionType === expected && "transfer" in summary &&
              AccountAddress.equals(summary.transfer.to, checked.t.recipient) && summary.transfer.amount.microCcdAmount === checked.t.amount ? "success" : "failed";
          } else if (summary.transactionType === TransactionKindString.TokenUpdate) {
            const events = summary.events.filter((event) => event?.tag === "tokenTransfer");
            const event = events[0];
            status = events.length === 1 && event?.tag === "tokenTransfer" && event.tokenId.value === checked.t.asset &&
              event.amount.value === checked.t.amount && TokenHolder.instanceOf(event.from) && TokenHolder.instanceOf(event.to) &&
              AccountAddress.isAlias(event.from.address, checked.tx.header.sender) && AccountAddress.equals(event.to.address, checked.t.recipient) ? "success" : "failed";
          } else status = "failed";
          break;
        }
      } catch { /* The node may still be indexing the transaction. */ }
      if (Date.now() >= deadline) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
    if (status === "pending") await store.markPending(checked.key, token, JSON.stringify({ hash, commitment: checked.commitment }));
    else if (!resumed && !await store.resume(checked.key, now())) throw new PaymentError("duplicate_settlement");
    return status === "success" ? { success: true, transaction: hash, network: options.network, payer: checked.payer }
      : { success: false, transaction: status === "pending" ? hash : "", network: options.network,
        errorReason: status === "pending" ? "settlement_pending" : "invalid_exact_concordium_execution" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    async create(context) {
      if (context.version !== 2 || !options.sender) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network), sender = address(options.sender.address);
      if (AccountAddress.isAlias(sender, t.sponsor)) return fail("sponsor");
      const block = await snapshot(), nonce = await options.client.getNextAccountNonce(sender);
      if (!nonce.allFinal) return fail("nonce");
      let builder;
      if (t.asset === "CCD") builder = Transaction.transfer({ toAddress: t.recipient, amount: CcdAmount.fromMicroCcd(t.amount) });
      else {
        const token = await options.client.getTokenInfo(TokenId.fromString(t.asset), block);
        builder = Transaction.tokenUpdate(createTokenUpdatePayload(token.id, { transfer: {
          amount: TokenAmount.create(t.amount, token.state.decimals), recipient: CborAccountAddress.fromAccountAddress(t.recipient),
        } }));
      }
      const unsigned = builder.addMetadata({ sender, nonce: nonce.nonce,
        expiry: TransactionExpiry.fromEpochSeconds(now() + Math.min(context.requirements.maxTimeoutSeconds, 120)) })
        .addMultiSig(count(options.sender.numSignatures ?? 1)).addSponsor(t.sponsor, sponsorCount).build();
      if (unsigned.version !== 1) return fail("transaction");
      const signed = await Transaction.sign(unsigned, options.sender.signer);
      if (signatureCount(signed.version === 1 ? signed.signatures.sender : undefined) !== count(options.sender.numSignatures ?? 1)) return fail("signatures");
      return { payload: { signedTransaction: wire(signed) } };
    },
    async verify(context) {
      const checked = inspect(context), existing = await store.reference(checked.key);
      if (existing !== undefined) {
        reference(existing, checked);
        if (!await store.isPending(checked.key, now())) throw new PaymentError("duplicate_settlement");
      } else await preflight(checked, context.requirements);
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      if (!sponsor || !sponsorAddress) return fail("sponsor_unavailable");
      const checked = inspect(context), existing = await store.reference(checked.key);
      if (existing !== undefined) {
        const hash = reference(existing, checked), token = await store.resume(checked.key, now());
        if (!token) throw new PaymentError("duplicate_settlement");
        return confirm(hash, checked, token, true);
      }
      const token = await store.claim(checked.key, now(), now() + context.requirements.maxTimeoutSeconds + 86_400);
      if (!token) throw new PaymentError("duplicate_settlement");
      try {
        const sponsorInfo: AccountInfo | undefined = await preflight(checked, context.requirements);
        if (!sponsorInfo) return fail("sponsor");
        const time = Date.now();
        while (submitted.length && submitted[0]! <= time - 60_000) submitted.shift();
        if (submitted.length >= rate) throw new PaymentError("concordium_sponsor_rate_limit");
        const signed = await Transaction.sponsor(checked.tx, sponsor.signer);
        if (signed.version !== 1 || signatureCount(signed.signatures.sponsor) !== sponsorCount ||
            !await Transaction.verifySignature(signed, signed.signatures.sponsor as AccountTransactionSignature, sponsorInfo)) return fail("sponsor_signature");
        const finalized = Transaction.finalize(signed), hash = Buffer.from(Transaction.getAccountTransactionHash(finalized)).toString("hex");
        await store.markPending(checked.key, token, JSON.stringify({ hash, commitment: checked.commitment }));
        submitted.push(time);
        try {
          const actual = await options.client.sendTransaction(finalized);
          if (actual.toString() !== hash) throw new PaymentError("concordium_transaction_hash_mismatch");
        } catch { /* The node may have accepted the transaction. */ }
        return await confirm(hash, checked, token, false);
      } catch (error) {
        if (await store.reference(checked.key) === undefined) await store.release(checked.key, token);
        throw error;
      }
    },
  };
}
