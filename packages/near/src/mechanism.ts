import { KeyPair, PublicKey } from "@near-js/crypto";
import { actionCreators, createTransaction, DelegateAction, encodeDelegateAction, encodeSignedDelegate,
  encodeTransaction, Signature, SignedDelegate, SignedTransaction } from "@near-js/transactions";
import { baseDecode, baseEncode } from "@near-js/utils";
import { MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, Network, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";
import { accountId, base64, decodeDelegate, digest, fail, transferArgs, unbase64, unsigned, verifyDelegate } from "./codec.js";
import { NearRpcError } from "./transport.js";
import type { NearTransport } from "./transport.js";

export interface NearSigner {
  accountId: string;
  publicKey: string;
  sign(digest: Uint8Array): Promise<Uint8Array>;
}
export function nearKeyPairSigner(account: string, key: KeyPair): NearSigner {
  return { accountId: accountId(account), publicKey: key.getPublicKey().toString(),
    async sign(hash) { return key.sign(hash).signature; } };
}
export interface NearOptions {
  network: "near:mainnet" | "near:testnet";
  transport: NearTransport;
  signer?: NearSigner;
  relayer?: NearSigner;
  allowedAssets?: readonly string[];
  maxGas?: bigint;
  submissionsPerMinute?: number;
  store?: SettlementStore;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}

type Relayed = { hash: string; sender: string; asset: string; nonce: string; transaction: string };

function terms(req: PaymentRequirements, network: Network) {
  if (req.scheme !== "exact" || req.network !== network || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > 86_400) return fail("requirements");
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
  const amount = unsigned(req.amount, 128);
  if (amount === 0n) return fail("amount");
  return { asset: accountId(req.asset), receiver: accountId(req.payTo), amount };
}

export function nearExact(options: NearOptions): Mechanism {
  if (options.network !== "near:mainnet" && options.network !== "near:testnet") return fail("network");
  const gas = options.maxGas ?? 100_000_000_000_000n;
  const rate = options.submissionsPerMinute ?? 30;
  const timeout = options.confirmationTimeoutMs ?? 30_000, interval = options.pollIntervalMs ?? 1000;
  if (gas < 1n || gas > 300_000_000_000_000n || !Number.isSafeInteger(rate) || rate < 1 ||
      !Number.isSafeInteger(timeout) || timeout < 1 || !Number.isSafeInteger(interval) || interval < 1) return fail("configuration");
  const allowed = new Set((options.allowedAssets ?? []).map(accountId));
  const relayer = options.relayer;
  if (relayer && !allowed.size) return fail("configuration");
  const relayAccount = relayer ? accountId(relayer.accountId) : undefined;
  const relayKey = relayer ? PublicKey.fromString(relayer.publicKey) : undefined;
  const store = options.store ?? new MemorySettlementStore();
  const submitted: number[] = [];
  const now = () => Math.floor(Date.now() / 1000);
  const relayLock = relayAccount && relayKey ? ["near-relayer", options.network, relayAccount, relayKey.toString()].join(":") : undefined;

  async function sign(signer: NearSigner, hash: Uint8Array): Promise<Signature> {
    const key = PublicKey.fromString(signer.publicKey);
    const original = Uint8Array.from(hash), signature = await signer.sign(Uint8Array.from(original));
    const size = key.keyType === 0 ? 64 : 65;
    if (signature.length !== size || (size === 65 && signature[64]! > 3) || !key.verify(original, signature)) return fail("signature");
    return new Signature({ keyType: key.keyType, data: signature });
  }

  async function inspect(context: VerifyContext) {
    const req = context.requirements, t = terms(req, options.network);
    const decoded = decodeDelegate(context.payment.payload.signedDelegateAction);
    const { action, method, args, deposit } = decoded;
    const transfer = transferArgs(args);
    if (method !== "ft_transfer" || action.receiverId !== t.asset || transfer.receiver !== t.receiver ||
        transfer.amount !== t.amount || deposit !== 1n || decoded.gas < 1n || decoded.gas > gas ||
        action.senderId === relayAccount || !allowed.has(t.asset) && relayer) return fail("transfer");
    await verifyDelegate(decoded);
    const key = "near:" + options.network + ":" + base64(await digest(encodeSignedDelegate(decoded.signed)));
    return { decoded, terms: t, key };
  }

  async function preflight(checked: Awaited<ReturnType<typeof inspect>>, req: PaymentRequirements) {
    const { action } = checked.decoded, block = await options.transport.snapshot();
    const remaining = action.maxBlockHeight - block.height;
    if (remaining <= 0n || remaining > BigInt(req.maxTimeoutSeconds)) return fail("expiry");
    const access = await options.transport.accessKey(action.senderId, action.publicKey.toString(), block);
    if (!access.fullAccess || action.nonce <= access.nonce || action.nonce >= block.height * 1_000_000n) return fail("nonce");
    if (!await options.transport.hasCode(checked.terms.asset, block)) return fail("asset");
    const balance = await options.transport.view(checked.terms.asset, "ft_balance_of", { account_id: action.senderId }, block);
    if (typeof balance !== "string") return fail("balance");
    if (unsigned(balance, 128) < checked.terms.amount) throw new PaymentError("insufficient_funds");
    try {
      const storage = await options.transport.view(checked.terms.asset, "storage_balance_of", { account_id: checked.terms.receiver }, block);
      if (!storage || typeof storage !== "object" || Array.isArray(storage)) return fail("storage");
      const record = storage as Record<string, unknown>;
      unsigned(record.total, 128); unsigned(record.available, 128);
    } catch (error) {
      if (!(error instanceof NearRpcError) || !error.isMethodMissing()) throw error;
    }
  }

  async function relayClaim() {
    if (!relayLock || !relayAccount) return fail("relayer_unavailable");
    let token = await store.claim(relayLock, now(), now() + 86_400);
    if (token) return token;
    const reference = await store.reference(relayLock), resumed = await store.resume(relayLock, now());
    if (!resumed) throw new PaymentError("near_relayer_busy");
    let free = false;
    try {
      const previous = JSON.parse(reference ?? "") as Relayed;
      free = await options.transport.outcome(previous.hash, relayAccount, previous.sender, previous.asset) !== "pending" ||
        (await options.transport.accessKey(relayAccount, relayKey!.toString(), await options.transport.snapshot())).nonce >= BigInt(previous.nonce);
      if (!free) {
        await rebroadcast(previous.hash);
        free = await confirm(previous.hash, previous.sender, previous.asset) !== "pending";
      }
    } finally {
      if (!free) await store.markPending(relayLock, resumed, reference);
    }
    if (!free) throw new PaymentError("near_relayer_busy");
    await store.release(relayLock, resumed);
    token = await store.claim(relayLock, now(), now() + 86_400);
    if (!token) throw new PaymentError("near_relayer_busy");
    return token;
  }

  async function rebroadcast(hash: string) {
    try {
      const relayed = JSON.parse(await store.reference(relayLock!) ?? "") as Relayed;
      if (relayed.hash === hash) await options.transport.broadcast(unbase64(relayed.transaction, 65_536));
    } catch { /* The transaction may already be included. */ }
  }

  async function releaseRelay(hash: string) {
    if (!relayLock) return;
    const ref = await store.reference(relayLock);
    try { if (!ref || (JSON.parse(ref) as { hash?: string }).hash !== hash) return; } catch { return; }
    const token = await store.resume(relayLock, now());
    if (token) await store.release(relayLock, token);
  }

  async function confirm(hash: string, sender: string, asset: string) {
    const deadline = Date.now() + timeout;
    for (;;) {
      try {
        const result = await options.transport.outcome(hash, relayAccount!, sender, asset);
        if (result !== "pending") return result;
      } catch { /* The RPC may still be indexing the receipt. */ }
      if (Date.now() >= deadline) return "pending" as const;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
  }

  async function result(hash: string, checked: Awaited<ReturnType<typeof inspect>>, token: string, resumed = false) {
    const status = await confirm(hash, checked.decoded.action.senderId, checked.terms.asset);
    if (status === "pending") await store.markPending(checked.key, token, hash);
    else {
      if (!resumed && !await store.resume(checked.key, now())) throw new PaymentError("duplicate_settlement");
      await releaseRelay(hash);
    }
    return status === "success" ? { success: true, transaction: hash, network: options.network, payer: checked.decoded.action.senderId }
      : { success: false, transaction: status === "pending" ? hash : "", network: options.network,
        errorReason: status === "pending" ? "settlement_pending" : "invalid_exact_near_execution" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(relayAccount ? { signerAddresses: [relayAccount] } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network), signer = options.signer;
      const sender = accountId(signer.accountId), key = PublicKey.fromString(signer.publicKey);
      const block = await options.transport.snapshot(), access = await options.transport.accessKey(sender, key.toString(), block);
      const nonce = access.nonce + 1n;
      if (!access.fullAccess || nonce >= block.height * 1_000_000n || sender === relayAccount) return fail("nonce");
      const action = new DelegateAction({ senderId: sender, receiverId: t.asset, publicKey: key, nonce,
        maxBlockHeight: block.height + BigInt(context.requirements.maxTimeoutSeconds),
        actions: [actionCreators.functionCall("ft_transfer", { receiver_id: t.receiver, amount: String(t.amount) }, gas, 1n)] });
      const signed = new SignedDelegate({ delegateAction: action, signature: await sign(signer, await digest(encodeDelegateAction(action))) });
      return { payload: { signedDelegateAction: base64(encodeSignedDelegate(signed)) } };
    },
    async verify(context) {
      const checked = await inspect(context);
      if (await store.reference(checked.key)) {
        if (await store.isPending(checked.key, now())) return { isValid: true, payer: checked.decoded.action.senderId };
        throw new PaymentError("duplicate_settlement");
      }
      await preflight(checked, context.requirements);
      return { isValid: true, payer: checked.decoded.action.senderId };
    },
    async settle(context) {
      if (!relayer || !relayAccount || !relayKey || !relayLock) return fail("relayer_unavailable");
      const checked = await inspect(context), existing = await store.reference(checked.key);
      if (existing) {
        const token = await store.resume(checked.key, now());
        if (!token) throw new PaymentError("duplicate_settlement");
        const status = await options.transport.outcome(existing, relayAccount, checked.decoded.action.senderId, checked.terms.asset)
          .catch(() => "pending");
        if (status === "pending") await rebroadcast(existing);
        return result(existing, checked, token, true);
      }
      const token = await store.claim(checked.key, now(), now() + context.requirements.maxTimeoutSeconds + 86_400);
      if (!token) throw new PaymentError("duplicate_settlement");
      let relayToken: string | undefined;
      try {
        await preflight(checked, context.requirements);
        relayToken = await relayClaim();
        const time = Date.now();
        while (submitted.length && submitted[0]! <= time - 60_000) submitted.shift();
        if (submitted.length >= rate) throw new PaymentError("near_relayer_rate_limit");
        const block = await options.transport.snapshot();
        const access = await options.transport.accessKey(relayAccount, relayKey.toString(), block);
        if (!access.fullAccess) return fail("relayer_key");
        const hashBytes = baseDecode(block.hash);
        if (hashBytes.length !== 32) return fail("block");
        const tx = createTransaction(relayAccount, relayKey, checked.decoded.action.senderId, access.nonce + 1n,
          [actionCreators.signedDelegate({ delegateAction: checked.decoded.action, signature: checked.decoded.signed.signature })], hashBytes);
        const bytes = encodeTransaction(tx), hash = baseEncode(await digest(bytes));
        const signature = await sign(relayer, await digest(bytes));
        const signed = new SignedTransaction({ transaction: tx, signature });
        const encoded = encodeTransaction(signed);
        const reference = JSON.stringify({ hash, sender: checked.decoded.action.senderId, asset: checked.terms.asset,
          nonce: String(access.nonce + 1n), transaction: base64(encoded) } satisfies Relayed);
        await store.markPending(relayLock, relayToken, reference);
        await store.markPending(checked.key, token, hash);
        submitted.push(time);
        try { await options.transport.broadcast(encoded); }
        catch { /* The node may have accepted the transaction. */ }
        return await result(hash, checked, token);
      } catch (error) {
        if (await store.reference(checked.key) === undefined) {
          await store.release(checked.key, token);
          if (relayToken) await store.release(relayLock, relayToken);
        }
        throw error;
      }
    },
  };
}
