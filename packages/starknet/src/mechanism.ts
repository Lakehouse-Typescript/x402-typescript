import { MemorySettlementStore, PaymentError, isObject, randomHex, sha256 } from "x402-typescript-core";
import type { Mechanism, Network, SettlementStore, VerifyContext } from "x402-typescript-core";
import {
  address, anyCaller, chains, execution, fail, felt, messageHash, parseOutside, signature, terms, transferEvent, typed, validSignature,
} from "./codec.js";
import type { StarknetSigner } from "./codec.js";
import { StarknetRpcError } from "./transport.js";
import type { StarknetExecutor, StarknetReceipt, StarknetSubmission, StarknetTransport } from "./transport.js";

export interface StarknetOptions {
  network: Network;
  signer?: StarknetSigner;
  executor?: StarknetExecutor;
  transport?: StarknetTransport;
  store?: SettlementStore;
  skewSeconds?: number;
  minSettleMarginSeconds?: number;
  confirmation?: "l1" | "l2";
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
  now?: () => number;
}
type Event = { from?: unknown; keys?: unknown; data?: unknown };
function transfers(events: readonly Event[], asset: string, payer: string, recipient: string, value: bigint): boolean {
  let count = 0;
  try {
    for (const event of events) {
      if (typeof event.from !== "string" || felt(event.from) !== felt(asset)) continue;
      if (!Array.isArray(event.keys) || !event.keys.length || felt(event.keys[0]) !== transferEvent) continue;
      if (!Array.isArray(event.data)) return false;
      let from: bigint, to: bigint, low: bigint, high: bigint;
      if (event.keys.length === 3 && event.data.length === 2) {
        from = felt(event.keys[1]); to = felt(event.keys[2]);
        low = felt(event.data[0], 1n << 128n); high = felt(event.data[1], 1n << 128n);
      } else if (event.keys.length === 1 && event.data.length === 4) {
        from = felt(event.data[0]); to = felt(event.data[1]);
        low = felt(event.data[2], 1n << 128n); high = felt(event.data[3], 1n << 128n);
      } else return false;
      if (from !== felt(payer)) continue;
      if (to !== felt(recipient) || low + (high << 128n) !== value) return false;
      count++;
    }
  } catch { return false; }
  return count === 1;
}
const rejectedBroadcast = [53, 54, 55, 58, 61, 64, 65];
function traceEvents(trace: unknown): Event[] | undefined {
  if (!isObject(trace) || !isObject(trace.execute_invocation)) return undefined;
  if ("revert_reason" in trace.execute_invocation) return [];
  const events: Event[] = [];
  const visit = (frame: unknown, depth: number): boolean => {
    if (depth > 64 || !isObject(frame) || typeof frame.contract_address !== "string" ||
        !Array.isArray(frame.events) || !Array.isArray(frame.calls)) return false;
    if (frame.is_reverted === true) return true;
    for (const event of frame.events) {
      if (!isObject(event)) return false;
      events.push({ from: frame.contract_address, keys: event.keys, data: event.data });
    }
    return frame.calls.every((child: unknown) => visit(child, depth + 1));
  };
  return visit(trace.execute_invocation, 0) ? events : undefined;
}
export function starknetExact(options: StarknetOptions): Mechanism {
  const chain = chains[options.network], skew = options.skewSeconds ?? 30, margin = options.minSettleMarginSeconds ?? 30;
  const wait = options.confirmationTimeoutMs ?? 30_000, interval = options.pollIntervalMs ?? 1000;
  if (!chain || ![skew, margin, wait, interval].every((n) => Number.isSafeInteger(n) && n >= 0) ||
      margin < 1 || skew > 60 || wait < 1 || interval < 1) return fail("invalid_payment_requirements");
  const executorAddress = options.executor ? address(options.executor.address) : undefined;
  if (executorAddress && BigInt(executorAddress) === anyCaller) return fail("invalid_payment_requirements");
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const clock = () => { const t = now(); if (!Number.isSafeInteger(t) || t < 1) return fail("invalid_payment_requirements"); return BigInt(t); };
  const store = options.store ?? new MemorySettlementStore();
  const rpc = () => options.transport ?? fail("unexpected_verify_error");
  const executor = () => options.executor ?? fail("facilitator_unavailable");
  const executorKey = "starknet:executor:" + options.network + ":" + (executorAddress ?? "");
  function checked(context: VerifyContext) {
    const req = context.requirements, t = terms(req, options.network, margin), payload = context.payment.payload;
    if (context.payment.x402Version !== 2 || !isObject(payload.outsideExecution)) return fail("invalid_payload");
    const payer = address(payload.from);
    if (payer === t.feePayer) return fail("invalid_payment_requirements");
    const outside = parseOutside(payload.outsideExecution.typedData, t.chain), sig = signature(payload.outsideExecution.signature);
    if (outside.caller !== t.feePayer) return fail("invalid_exact_starknet_payload_caller");
    if (outside.asset !== t.asset) return fail("invalid_exact_starknet_payload_asset_mismatch");
    if (outside.recipient !== t.recipient) return fail("invalid_exact_starknet_payload_recipient_mismatch");
    if (outside.quantity !== t.value) return fail("invalid_exact_starknet_payload_amount_mismatch");
    if (executorAddress && t.feePayer !== executorAddress) return fail("invalid_payment_requirements");
    const key = "starknet:" + options.network + ":" + payer + ":" + outside.nonce.toString(16);
    return { ...t, payer, outside, sig, key, req };
  }
  type Checked = ReturnType<typeof checked>;
  /** Identifies the signed payload. Only the account contract can check a signature, so a retry has to repeat it exactly. */
  const signedId = (c: Checked) => sha256(new TextEncoder().encode([messageHash(c.outside.data, c.payer), ...c.sig].map((v) => felt(v)).join()));
  /** The stored transaction id, provided that transaction carries this very payment. */
  async function sentFor(c: Checked, reference: string): Promise<string> {
    const [id = "", signed] = reference.split(";");
    if (signed !== undefined && signed !== await signedId(c)) throw new PaymentError("duplicate_settlement");
    return id;
  }
  async function preflight(c: Checked, fresh: boolean): Promise<StarknetSubmission> {
    const r = rpc(), e = executor(), t = clock(), after = c.outside.after, before = c.outside.before;
    if (address(e.address) !== c.feePayer || address(e.address) === c.payer) return fail("invalid_payment_requirements");
    if (after >= t - BigInt(skew)) return fail("invalid_payload");
    if (before <= t + BigInt(margin)) return fail("outside_execution_expired");
    if (before > t + BigInt(c.req.maxTimeoutSeconds + skew)) return fail("outside_execution_window_exceeds_max_timeout");
    if (fresh && before < t + BigInt(c.req.maxTimeoutSeconds - skew)) return fail("outside_execution_expired");
    if (felt(await r.chainId()) !== felt(c.chain)) return fail("invalid_network");
    try { await r.classHash(c.payer); } catch (error) {
      if (error instanceof StarknetRpcError && error.rpcCode === 20) return fail("account_not_deployed");
      throw error;
    }
    let valid: string[];
    try { valid = await r.call(c.payer, "is_valid_signature", [messageHash(c.outside.data, c.payer), String(c.sig.length), ...c.sig]); }
    catch (error) {
      if (error instanceof StarknetRpcError && [21, 40].includes(error.rpcCode)) return fail("invalid_exact_starknet_payload_signature");
      throw error;
    }
    if (valid.length !== 1 || felt(valid[0]) !== validSignature) return fail("invalid_exact_starknet_payload_signature");
    let unused: string[];
    try { unused = await r.call(c.payer, "is_valid_outside_execution_nonce", ["0x" + c.outside.nonce.toString(16)]); }
    catch (error) {
      if (error instanceof StarknetRpcError && [21, 40].includes(error.rpcCode)) return fail("nonce_already_used");
      throw error;
    }
    if (unused.length !== 1 || felt(unused[0]) !== 1n) return fail("nonce_already_used");
    let balance: string[];
    try { balance = await r.call(c.asset, "balance_of", [c.payer]); }
    catch (error) {
      if (!(error instanceof StarknetRpcError) || ![21, 40].includes(error.rpcCode)) throw error;
      try { balance = await r.call(c.asset, "balanceOf", [c.payer]); }
      catch (second) {
        if (second instanceof StarknetRpcError && [21, 40].includes(second.rpcCode)) return fail("invalid_payment_requirements");
        throw second;
      }
    }
    if (balance.length !== 2) return fail("invalid_payment_requirements");
    if (felt(balance[0], 1n << 128n) + (felt(balance[1], 1n << 128n) << 128n) < c.value) return fail("insufficient_funds");
    const tx = await e.build(execution(c.payer, c.outside, c.sig));
    if (!/^0x[0-9a-fA-F]{1,64}$/.test(tx.id)) return fail("facilitator_unavailable");
    const simulated = await r.simulate(tx);
    if (!Array.isArray(simulated) || simulated.length !== 1 || !isObject(simulated[0]) || !isObject(simulated[0].transaction_trace)) {
      return fail("unexpected_verify_error");
    }
    const events = traceEvents(simulated[0].transaction_trace);
    if (!events) return fail("unexpected_verify_error");
    if (!transfers(events, c.asset, c.payer, c.recipient, c.value)) return fail("simulation_failed");
    return tx;
  }
  async function freeExecutor(id: string) {
    if (await store.reference(executorKey) !== id) return;
    const token = await store.resume(executorKey, Number(clock()));
    if (token) await store.release(executorKey, token);
  }
  async function observe(c: Checked, id: string, token: string, resumed: boolean) {
    const end = Date.now() + wait;
    for (;;) {
      let receipt: StarknetReceipt | undefined;
      try { receipt = await rpc().receipt(id); } catch { /* The node may still be indexing. */ }
      if (receipt?.transaction_hash && felt(receipt.transaction_hash) === felt(id) && Number.isSafeInteger(receipt.block_number) &&
          (receipt.finality_status === "ACCEPTED_ON_L1" || (options.confirmation !== "l1" && receipt.finality_status === "ACCEPTED_ON_L2")) &&
          (receipt.execution_status === "REVERTED" || (receipt.execution_status === "SUCCEEDED" && Array.isArray(receipt.events)))) {
        const success = receipt.execution_status === "SUCCEEDED" && transfers((receipt.events ?? []).map((e) =>
          ({ from: e.from_address, keys: e.keys, data: e.data })), c.asset, c.payer, c.recipient, c.value);
        const duplicate = success && !resumed && !await store.resume(c.key, Number(clock()));
        if (!success) await store.release(c.key, token);
        await freeExecutor(id);
        if (duplicate) throw new PaymentError("duplicate_settlement");
        return success ? { success: true, transaction: id, network: options.network, payer: c.payer }
          : { success: false, transaction: id, network: options.network, errorReason: "invalid_transaction_state" };
      }
      if (Date.now() >= end) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, end - Date.now())));
    }
    await store.markPending(c.key, token);
    return { success: false, transaction: id, network: options.network, errorReason: "settlement_pending" };
  }
  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization"] } },
    ...(executorAddress ? { signerAddresses: [executorAddress], supportedExtra: { default: { feePayer: executorAddress } } } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network, margin), payer = address(options.signer.address);
      if (payer === t.feePayer) return fail("invalid_payment_requirements");
      const nonce = BigInt("0x" + randomHex()) & ((1n << 250n) - 1n);
      const data = typed(t.chain, t.feePayer, nonce, 1n, clock() + BigInt(context.requirements.maxTimeoutSeconds), t.asset, t.recipient, t.value);
      const sig = signature(await options.signer.sign(data));
      return { payload: { from: payer, outsideExecution: { typedData: data, signature: sig } } };
    },
    async verify(context) {
      const c = checked(context);
      const existing = await store.reference(c.key);
      if (existing === undefined) await preflight(c, true);
      else if (!await store.isPending(c.key, Number(clock())) || !await sentFor(c, existing)) throw new PaymentError("duplicate_settlement");
      return { isValid: true, payer: c.payer };
    },
    async settle(context) {
      const c = checked(context), t = Number(clock()), existing = await store.reference(c.key);
      if (existing !== undefined) {
        const id = await sentFor(c, existing), token = await store.resume(c.key, t);
        if (!token) throw new PaymentError("duplicate_settlement");
        return observe(c, id, token, true);
      }
      const claim = await store.claim(c.key, t, Number.MAX_SAFE_INTEGER);
      if (!claim) throw new PaymentError("duplicate_settlement");
      const lock = await store.claim(executorKey, t, t + c.req.maxTimeoutSeconds + 2 * skew + 120);
      if (!lock) { await store.release(c.key, claim); return fail("facilitator_unavailable"); }
      let tx: StarknetSubmission;
      try {
        tx = await preflight(c, false);
        await store.markPending(executorKey, lock, tx.id);
        await store.markPending(c.key, claim, tx.id + ";" + await signedId(c));
        try { await rpc().broadcast(tx); }
        catch (error) {
          if (error instanceof StarknetRpcError && rejectedBroadcast.includes(error.rpcCode)) {
            await freeExecutor(tx.id);
            const token = await store.resume(c.key, t);
            if (token) await store.release(c.key, token);
            return fail("unexpected_settle_error");
          }
        }
      } catch (error) {
        if (await store.reference(c.key) === undefined) {
          await store.release(c.key, claim);
          await store.release(executorKey, lock);
        }
        throw error;
      }
      return observe(c, tx.id, claim, false);
    },
  };
}
