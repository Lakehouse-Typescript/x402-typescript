import { MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";
import {
  ATTO_MAX, attoBlockHash, attoPublicKey, attoValidWork, decimal, fail, generateAttoWork, inspectAttoTransaction, nativeNetwork,
  type AttoBlock, type AttoNetwork, type AttoSigner, type AttoTransaction, type NativeNetwork,
} from "./codec.js";
import type { AttoAccount, AttoTransport } from "./node.js";

export interface AttoOptions {
  network: AttoNetwork;
  node: AttoTransport;
  signer?: AttoSigner;
  work?: (network: NativeNetwork, timestamp: bigint, previous: string) => Promise<string>;
  store?: SettlementStore;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}

function requirements(req: PaymentRequirements, network: AttoNetwork) {
  if (req.scheme !== "exact" || req.network !== network || req.asset !== "ATTO" ||
      !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 1 ||
      req.extra?.assetTransferMethod !== undefined && req.extra.assetTransferMethod !== "native" ||
      req.extra?.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization" ||
      Array.isArray(req.extra?.splits) && req.extra.splits.length) return fail("requirements");
  try {
    attoPublicKey(req.payTo);
    return decimal(req.amount, 1n, ATTO_MAX);
  } catch { return fail("requirements"); }
}

export function attoExact(options: AttoOptions): Mechanism {
  const network = nativeNetwork(options.network);
  const timeout = options.confirmationTimeoutMs ?? 10_000, interval = options.pollIntervalMs ?? 1000;
  if (!Number.isSafeInteger(timeout) || timeout < 1 || !Number.isSafeInteger(interval) || interval < 1) return fail("configuration");
  const store = options.store;
  function inspect(context: VerifyContext) {
    if (context.payment.x402Version !== 2) throw new PaymentError("invalid_x402_version");
    const req = context.requirements, amount = requirements(req, options.network);
    const checked = inspectAttoTransaction(context.payment.payload.transaction, options.network);
    const block = checked.transaction.block;
    if (block.receiverAddress !== req.payTo) return fail("recipient_mismatch");
    if (BigInt(block.amount) !== amount) return fail("amount_mismatch");
    return { ...checked, key: "atto:" + options.network + ":" + checked.hash, payer: block.address };
  }
  async function account(address: string): Promise<AttoAccount> {
    const key = Buffer.from(attoPublicKey(address)).toString("hex").toUpperCase();
    let state: AttoAccount | undefined;
    try {
      state = await options.node.account(key);
      if (state) {
        if (state.network !== network || state.publicKey.toUpperCase() !== key || state.algorithm !== "V1" ||
            !/^[0-9a-fA-F]{64}$/.test(state.lastTransactionHash)) return fail("node_response");
        decimal(state.height, 1n, (1n << 64n) - 1n);
        decimal(state.balance, 0n, ATTO_MAX);
        decimal(state.lastTransactionTimestamp, -(1n << 63n), (1n << 63n) - 1n, true);
      }
    } catch (cause) { throw new Error("Atto account state is unavailable", { cause }); }
    if (!state || state.version !== 0) return fail("chain_state");
    return state;
  }
  async function preflight(tx: AttoTransaction, req: PaymentRequirements) {
    const block = tx.block, state = await account(block.address), time = BigInt(Date.now()), timestamp = BigInt(block.timestamp);
    if (BigInt(state.height) + 1n !== BigInt(block.height) || state.lastTransactionHash.toUpperCase() !== block.previous.toUpperCase() ||
        state.version > block.version) return fail("chain_state");
    if (BigInt(state.balance) < BigInt(block.amount)) throw new PaymentError("insufficient_funds");
    if (BigInt(state.balance) !== BigInt(block.balance) + BigInt(block.amount)) return fail("chain_state");
    if (timestamp <= BigInt(state.lastTransactionTimestamp) || timestamp > time + 60_000n ||
        time > timestamp + BigInt(req.maxTimeoutSeconds) * 1000n) return fail("timestamp");
  }
  async function confirmed(hash: string): Promise<boolean> {
    const result = await options.node.transaction(hash);
    if (!result) return false;
    return inspectAttoTransaction(result, options.network).hash === hash;
  }
  async function observe(checked: ReturnType<typeof inspect>, token: string, resumed: boolean) {
    const deadline = Date.now() + timeout;
    for (;;) {
      let found = false;
      try { found = await confirmed(checked.hash); } catch { /* The node may still be indexing. */ }
      if (found) {
        if (!resumed && !await store!.resume(checked.key, Math.floor(Date.now() / 1000))) throw new PaymentError("duplicate_settlement");
        return { success: true, transaction: checked.hash, network: options.network, payer: checked.payer };
      }
      if (Date.now() >= deadline) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
    await store!.markPending(checked.key, token, checked.hash);
    return { success: false, errorReason: "settlement_pending", transaction: checked.hash, network: options.network, payer: checked.payer };
  }
  return {
    scheme: "exact", network: options.network, defaultMethod: "native",
    methods: { native: { defaultFlow: "authorization", flows: ["authorization"] } },
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const amount = requirements(context.requirements, options.network), signer = options.signer;
      const state = await account(signer.address), balance = BigInt(state.balance);
      if (balance < amount || signer.address === context.requirements.payTo) throw new PaymentError("insufficient_funds");
      const timestamp = BigInt(Date.now()) > BigInt(state.lastTransactionTimestamp) ? BigInt(Date.now()) : BigInt(state.lastTransactionTimestamp) + 1n;
      const block: AttoBlock = { type: "SEND", network, version: 0, algorithm: "V1", address: signer.address,
        height: String(BigInt(state.height) + 1n), balance: String(balance - amount), timestamp: String(timestamp),
        previous: state.lastTransactionHash.toUpperCase(), receiverAddress: context.requirements.payTo, amount: String(amount) };
      const hash = attoBlockHash(block);
      const signature = Buffer.from(await signer.sign(Buffer.from(hash, "hex"))).toString("hex").toUpperCase();
      const work = await (options.work ?? generateAttoWork)(network, timestamp, block.previous);
      const transaction = { block, signature, work };
      inspectAttoTransaction(transaction, options.network);
      return { payload: { transaction } };
    },
    async verify(context) {
      if (!store) return fail("store_required");
      const checked = inspect(context);
      if (await store.reference(checked.key) !== undefined) {
        if (!await confirmed(checked.hash).catch(() => false)) throw new PaymentError("unexpected_verify_error");
        return fail("chain_state");
      }
      await preflight(checked.transaction, context.requirements);
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      if (!store) return fail("store_required");
      const checked = inspect(context), now = Math.floor(Date.now() / 1000);
      const existing = await store.reference(checked.key);
      if (existing !== undefined) {
        if (existing !== checked.hash) throw new PaymentError("duplicate_settlement");
        const token = await store.resume(checked.key, now);
        if (!token) throw new PaymentError("duplicate_settlement");
        return observe(checked, token, true);
      }
      const token = await store.claim(checked.key, now, Number.MAX_SAFE_INTEGER);
      if (!token) throw new PaymentError("duplicate_settlement");
      try {
        await preflight(checked.transaction, context.requirements);
        await store.markPending(checked.key, token, checked.hash);
        try { await options.node.submit(checked.transaction); }
        catch { /* A lost response can follow a successful publication. */ }
        return await observe(checked, token, false);
      } catch (error) {
        if (await store.reference(checked.key) === undefined) await store.release(checked.key, token);
        throw error;
      }
    },
  };
}
