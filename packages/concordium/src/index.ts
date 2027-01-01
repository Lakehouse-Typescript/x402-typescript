import { createHash } from "node:crypto";
import {
  AccountAddress, AccountTransactionType, CborAccountAddress, CcdAmount, createTokenUpdatePayload,
  decodeTokenOperations, SequenceNumber, TokenAmount, TokenHolder, TokenId, Transaction, TransactionExpiry,
  TransactionEventTag, TransactionHash, TransactionKindString, TransactionStatusEnum, TransactionSummaryType,
} from "@concordium/web-sdk";
import type { AccountInfo, AccountSigner, AccountTransactionSignature, ConcordiumGRPCClient, TokenTransfer } from "@concordium/web-sdk";
import { canonical, isObject, MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { JsonObject, Mechanism, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";

export type ConcordiumClient = Pick<ConcordiumGRPCClient,
  "getConsensusStatus" | "getAccountInfo" | "getNextAccountNonce" | "getTokenInfo" | "sendTransaction" | "getBlockItemStatus"> &
  Partial<Pick<ConcordiumGRPCClient, "getBlockInfo">>;

export interface ConcordiumOptions {
  network: `ccd:${string}`;
  client: ConcordiumClient;
  sender?: { address: string; signer: AccountSigner; numSignatures?: number };
  sponsor?: { address: string; signer: AccountSigner; numSignatures?: number };
  sponsorSignatures?: number;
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

function tokenTransfer(operations: Parameters<typeof decodeTokenOperations>[0]) {
  const decoded = decodeTokenOperations(operations), op = decoded[0];
  if (decoded.length !== 1 || !op || Object.keys(op).length !== 1 || !("transfer" in op) ||
      !isObject(op.transfer) || !TokenAmount.instanceOf(op.transfer.amount) ||
      !CborAccountAddress.instanceOf(op.transfer.recipient)) return fail("operations");
  if (Object.keys(op.transfer).some((key) => !["amount", "recipient", "memo"].includes(key))) return fail("operations");
  const transfer = op.transfer as TokenTransfer;
  try {
    const encoded = createTokenUpdatePayload(TokenId.fromString("X"), { transfer }).operations;
    if (encoded.toString() !== operations.toString()) return fail("operations");
  } catch { return fail("operations"); }
  return transfer;
}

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
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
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
  const sponsorCount = count(sponsor?.numSignatures ?? options.sponsorSignatures ?? 1);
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
      const op = tokenTransfer(p.operations);
      if (!AccountAddress.equals(op.recipient.address, t.recipient) || op.amount.value !== t.amount) return fail("operations");
    } else return fail("transfer");
    const builder = p.type === AccountTransactionType.Transfer ? Transaction.transfer(p)
      : p.type === AccountTransactionType.TransferWithMemo ? Transaction.transfer(p)
      : p.type === AccountTransactionType.TokenUpdate ? Transaction.tokenUpdate(p) : undefined;
    if (!builder || builder.header.executionEnergyAmount.value !== h.executionEnergyAmount.value ||
        Transaction.getEnergyCost(tx).value > maxEnergy) return fail("energy");
    const payer = h.sender.toString(), key = replayKey(options.network, h.sender, h.nonce.value);
    return { tx, t, payer, key, expiry, commitment: commitment(tx) };
  }

  async function authenticate({ tx }: ReturnType<typeof inspect>, block: Awaited<ReturnType<typeof snapshot>>): Promise<AccountInfo> {
    const info = await options.client.getAccountInfo(tx.header.sender, block);
    if (!AccountAddress.isAlias(info.accountAddress, tx.header.sender) ||
        !await Transaction.verifySignature(tx, tx.signatures.sender, info)) return fail("signature");
    return info;
  }

  async function preflight(checked: ReturnType<typeof inspect>, req: PaymentRequirements) {
    const { tx, t, expiry } = checked, h = tx.header;
    const current = BigInt(now());
    if (expiry <= current || expiry > current + BigInt(req.maxTimeoutSeconds)) return fail("expiry");
    const block = await snapshot();
    const [sender, nonce] = await Promise.all([
      authenticate(checked, block), options.client.getNextAccountNonce(h.sender),
    ]);
    if (!nonce.allFinal || nonce.nonce.value !== h.nonce.value || sender.accountNonce.value !== h.nonce.value) return fail("nonce");
    if (t.asset === "CCD") {
      if (sender.accountAvailableBalance.microCcdAmount < t.amount) return fail("balance");
    } else {
      const token = await options.client.getTokenInfo(TokenId.fromString(t.asset), block);
      const balance = sender.accountTokens.find((item) => item.id.value === t.asset)?.state.balance;
      const op = tx.payload.type === AccountTransactionType.TokenUpdate ? tokenTransfer(tx.payload.operations) : undefined;
      if (!balance || balance.value < t.amount || !op ||
          op.amount.decimals !== token.state.decimals || balance.decimals !== token.state.decimals) return fail("balance");
    }
    if (sponsorAddress) {
      const info = await options.client.getAccountInfo(sponsorAddress, block);
      if (!AccountAddress.isAlias(info.accountAddress, sponsorAddress) || info.accountAvailableBalance.microCcdAmount < minBalance) return fail("sponsor_balance");
      return info;
    }
    return undefined;
  }

  // A finalized block later than the expiry that still shows the nonce unused proves the transaction can never land.
  async function neverLanded(checked: ReturnType<typeof inspect>, expiry: number): Promise<boolean> {
    if (now() <= expiry || !options.client.getBlockInfo) return false;
    const block = await snapshot(), info = await options.client.getBlockInfo(block);
    if (Math.floor(info.blockSlotTime.getTime() / 1000) <= expiry) return false;
    const h = checked.tx.header;
    return (await options.client.getAccountInfo(h.sender, block)).accountNonce.value === h.nonce.value;
  }

  // The hash of this payment's own submission, or undefined when the nonce is free for it.
  async function reference(value: string | undefined, checked: ReturnType<typeof inspect>): Promise<string | undefined> {
    if (value === undefined) return undefined;
    let ref: { hash?: unknown; commitment?: unknown; expiry?: unknown };
    try { ref = JSON.parse(value) as typeof ref; } catch { return fail("duplicate"); }
    if (!isObject(ref) || typeof ref.hash !== "string" || !/^[0-9a-f]{64}$/.test(ref.hash)) return fail("duplicate");
    if (ref.commitment === checked.commitment) return ref.hash;
    if (!Number.isSafeInteger(ref.expiry) || !await neverLanded(checked, ref.expiry as number)) return fail("duplicate");
    return undefined;
  }

  async function confirm(hash: string, checked: ReturnType<typeof inspect>) {
    const deadline = Date.now() + timeout;
    let status: "success" | "failed" | "pending" | "expired" = "pending";
    for (;;) {
      try {
        await snapshot();
        const response = await options.client.getBlockItemStatus(TransactionHash.fromJSON(hash)).catch(() => undefined);
        if (!response && await neverLanded(checked, Number(checked.expiry))) { status = "expired"; break; }
        if (response?.status === TransactionStatusEnum.Finalized) {
          const summary = response.outcome.summary;
          if (!summary || summary.type !== TransactionSummaryType.AccountTransaction || summary.hash.toString() !== hash ||
              !AccountAddress.isAlias(summary.sender, checked.tx.header.sender) || !summary.sponsor ||
              !AccountAddress.isAlias(summary.sponsor.sponsor, checked.t.sponsor)) status = "failed";
          else if (checked.t.asset === "CCD") {
            const expected = checked.tx.payload.type === AccountTransactionType.Transfer ? TransactionKindString.Transfer : TransactionKindString.TransferWithMemo;
            status = summary.transactionType === expected && "transfer" in summary &&
              AccountAddress.isAlias(summary.transfer.to, checked.t.recipient) && summary.transfer.amount.microCcdAmount === checked.t.amount ? "success" : "failed";
          } else if (summary.transactionType === TransactionKindString.TokenUpdate) {
            const events = summary.events.filter((event) => event?.tag === TransactionEventTag.TokenTransfer);
            const event = events[0];
            status = events.length === 1 && event?.tag === TransactionEventTag.TokenTransfer && event.tokenId.value === checked.t.asset &&
              event.amount.value === checked.t.amount && TokenHolder.instanceOf(event.from) && TokenHolder.instanceOf(event.to) &&
              AccountAddress.isAlias(event.from.address, checked.tx.header.sender) && AccountAddress.isAlias(event.to.address, checked.t.recipient) ? "success" : "failed";
          } else status = "failed";
          break;
        }
      } catch { /* The node may still be indexing the transaction. */ }
      if (Date.now() >= deadline) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
    if (status !== "pending") {
      const token = await store.resume(checked.key, now());
      if (!token) throw new PaymentError("duplicate_settlement");
      if (status === "expired") await store.release(checked.key, token);
    }
    return status === "success" ? { success: true, transaction: hash, network: options.network, payer: checked.payer }
      : { success: false, transaction: status === "pending" ? hash : "", network: options.network,
        errorReason: status === "pending" ? "settlement_pending" : "invalid_exact_concordium_" + (status === "expired" ? "expiry" : "execution") };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(sponsorAddress ? { signerAddresses: [sponsorAddress.toString()], supportedExtra: { default: { feePayer: sponsorAddress.toString() } } } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.sender) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network), sender = address(options.sender.address);
      if (AccountAddress.isAlias(sender, t.sponsor)) return fail("sponsor");
      const block = await snapshot(), nonce = await options.client.getNextAccountNonce(sender);
      if (!nonce.allFinal) return fail("nonce");
      const lifetime = Math.min(context.requirements.maxTimeoutSeconds, 120);
      const metadata = { sender, nonce: nonce.nonce,
        expiry: TransactionExpiry.fromEpochSeconds(now() + lifetime - Math.min(5, Math.floor(lifetime / 10))) };
      const signatures = count(options.sender.numSignatures ?? 1);
      let unsigned: Transaction.Signable;
      if (t.asset === "CCD") {
        unsigned = Transaction.transfer({ toAddress: t.recipient, amount: CcdAmount.fromMicroCcd(t.amount) })
          .addMetadata(metadata).addMultiSig(signatures).addSponsor(t.sponsor, sponsorCount).build();
      } else {
        const token = await options.client.getTokenInfo(TokenId.fromString(t.asset), block);
        const payload = createTokenUpdatePayload(token.id, { transfer: {
          amount: TokenAmount.create(t.amount, token.state.decimals), recipient: CborAccountAddress.fromAccountAddress(t.recipient),
        } });
        unsigned = Transaction.tokenUpdate(payload).addMetadata(metadata).addMultiSig(signatures).addSponsor(t.sponsor, sponsorCount).build();
      }
      if (unsigned.version !== 1) return fail("transaction");
      const signed = await Transaction.sign(unsigned, options.sender.signer);
      if (signatureCount(signed.version === 1 ? signed.signatures.sender : undefined) !== count(options.sender.numSignatures ?? 1)) return fail("signatures");
      return { payload: { signedTransaction: wire(signed) } };
    },
    async verify(context) {
      const checked = inspect(context), hash = await reference(await store.reference(checked.key), checked);
      if (hash !== undefined) {
        if (!await store.isPending(checked.key, now())) throw new PaymentError("duplicate_settlement");
      } else await preflight(checked, context.requirements);
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      if (!sponsor || !sponsorAddress) return fail("sponsor_unavailable");
      const checked = inspect(context), existing = await store.reference(checked.key);
      const previous = await reference(existing, checked);
      if (previous !== undefined) {
        if (!await store.isPending(checked.key, now())) throw new PaymentError("duplicate_settlement");
        return confirm(previous, checked);
      }
      // Anyone can name an account and its nonce, so only a payment signed by that account may claim them.
      await authenticate(checked, await snapshot());
      const dead = existing === undefined ? undefined : await store.resume(checked.key, now());
      if (dead && await store.reference(checked.key) !== existing) {
        await store.markPending(checked.key, dead);
        throw new PaymentError("duplicate_settlement");
      }
      if (dead) await store.release(checked.key, dead);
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
        await store.markPending(checked.key, token, JSON.stringify({ hash, commitment: checked.commitment, expiry: Number(checked.expiry) }));
        submitted.push(time);
        try {
          const actual = await options.client.sendTransaction(finalized);
          if (actual.toString() !== hash) throw new PaymentError("concordium_transaction_hash_mismatch");
        } catch { /* The node may have accepted the transaction. */ }
        return await confirm(hash, checked);
      } catch (error) {
        if (await store.reference(checked.key) === undefined) await store.release(checked.key, token);
        throw error;
      }
    },
  };
}
