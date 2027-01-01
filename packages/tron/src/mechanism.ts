import { MemorySettlementStore, PaymentError, randomHex } from "x402-typescript-core";
import type { Mechanism, Network, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";
import type { Hex } from "viem";
import {
  abi, authorization, authorizationData, call, deployments, evmHex, fail, hex, nonce, permit, permitData,
  recover, signature, terms, tronAddress, tronHex, uint,
} from "./codec.js";
import type { TronCall } from "./codec.js";
import type { TronReceipt, TronSigner, TronTransport } from "./transport.js";

export interface TronOptions {
  network: Network;
  signer?: TronSigner;
  transport?: TronTransport;
  assets?: readonly string[];
  store?: SettlementStore;
  clockUncertaintySeconds?: number;
  inclusionMarginSeconds?: number;
  resourceProcessingSeconds?: number;
  maxBlockAgeSeconds?: number;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
  now?: () => number;
}
const transferTopic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
function word(value: unknown, size: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const clean = value.replace(/^0x/i, "").toLowerCase();
  return new RegExp("^[0-9a-f]{" + size * 2 + "}$").test(clean) ? clean : undefined;
}
export function tronTransferEvidence(receipt: TronReceipt, asset: string, payer: string, payTo: string, amount: bigint, submitter?: string): boolean {
  const token = tronHex(asset).slice(2), from = evmHex(payer).slice(2), to = tronHex(payTo).slice(2);
  const sponsor = submitter ? tronHex(submitter).slice(2) : undefined;
  let count = 0;
  for (const item of receipt.log ?? []) {
    if (word(item.address, 20) !== token) continue;
    const topics = item.topics;
    if (!Array.isArray(topics) || word(topics[0], 32) !== transferTopic) continue;
    if (topics.length !== 3) return false;
    const source = word(topics[1], 32), destination = word(topics[2], 32), value = word(item.data, 32);
    if (!source || !destination || !value || !source.startsWith("0".repeat(24)) || !destination.startsWith("0".repeat(24))) return false;
    const sender = source.slice(24);
    if (sponsor && sponsor !== from && sender === sponsor) return false;
    if (sender !== from) continue;
    if (destination.slice(24) !== to || BigInt("0x" + value) !== amount) return false;
    count++;
  }
  return count === 1;
}

export function tronExact(options: TronOptions): Mechanism {
  if (!deployments[options.network]) return fail("invalid_network");
  const skew = options.clockUncertaintySeconds ?? 2, margin = options.inclusionMarginSeconds ?? 6;
  const budget = options.resourceProcessingSeconds ?? 0, age = options.maxBlockAgeSeconds ?? 30;
  const wait = options.confirmationTimeoutMs ?? 90_000, interval = options.pollIntervalMs ?? 1000;
  if (![skew, margin, budget, age, wait, interval].every((v) => Number.isSafeInteger(v) && v >= 0) ||
      margin < 6 || age < 1 || wait < 1 || interval < 1) return fail("invalid_payment_requirements");
  const allowed = new Set((options.assets ?? []).map(tronHex));
  const store = options.store ?? new MemorySettlementStore(), now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const rpc = () => options.transport ?? fail("chain_read_failed");
  const time = () => { const t = now(); if (!Number.isSafeInteger(t) || t < 1) return fail("chain_time_unavailable"); return t; };
  async function scalar(c: TronCall): Promise<bigint> {
    const value = await rpc().read(c);
    if (!/^0x[0-9a-fA-F]{64}$/.test(value)) return fail("chain_read_failed");
    return BigInt(value);
  }
  async function inspect(context: VerifyContext) {
    const req = context.requirements, t = terms(req, options.network), p = context.payment.payload;
    if (context.payment.x402Version !== 2) return fail("invalid_x402_version");
    const sig = signature(p.signature);
    let payer: string, expiry: bigint, validAfter: bigint, key: string, settlement: TronCall;
    if (t.method === "tip3009") {
      const a = authorization(p.authorization);
      payer = a.from; expiry = uint(a.validBefore); validAfter = uint(a.validAfter);
      if (a.to !== t.recipient) return fail("invalid_exact_tron_payload_recipient_mismatch");
      if (uint(a.value) !== t.amount) return fail("invalid_exact_tron_payload_authorization_value_mismatch");
      if (await recover(authorizationData(req, a), sig.bytes) !== payer) return fail("invalid_exact_tron_payload_signature");
      key = "tron:" + options.network + ":" + t.asset + ":" + payer + ":" + a.nonce;
      settlement = call(req.asset, "transferWithAuthorization", [payer, a.to, t.amount, validAfter, expiry, a.nonce, sig.v, sig.r, sig.s]);
    } else {
      const a = permit(p.permit2Authorization);
      payer = a.from; expiry = uint(a.deadline); validAfter = uint(a.witness.validAfter);
      if (a.permitted.token !== t.asset) return fail("permit2_token_mismatch");
      if (uint(a.permitted.amount) !== t.amount) return fail("permit2_amount_mismatch");
      if (a.spender !== tronHex(t.deployment.proxy)) return fail("invalid_permit2_spender");
      if (a.witness.to !== t.recipient) return fail("invalid_exact_tron_payload_recipient_mismatch");
      if (await recover(permitData(req, a), sig.bytes) !== payer) return fail("invalid_exact_tron_payload_signature");
      const n = nonce(a.nonce);
      key = "tron:" + options.network + ":" + tronHex(t.deployment.permit2) + ":" + payer + ":" + n.toString(16);
      settlement = call(t.deployment.proxy, "settle", [{ permitted: { token: t.asset, amount: t.amount }, nonce: n, deadline: expiry },
        payer, { to: t.recipient, validAfter }, sig.bytes]);
    }
    return { ...t, payer, expiry, validAfter, key, settlement, req, payload: p };
  }
  type Checked = Awaited<ReturnType<typeof inspect>>;
  /** The stored transaction id, provided that transaction pays what this payment owes. A payer can sign one nonce twice. */
  function sentFor(c: Checked, reference: string): string {
    const [id = "", terms] = reference.split(";");
    if (terms !== undefined && terms !== owed(c)) throw new PaymentError("duplicate_settlement");
    return id;
  }
  const owed = (c: Checked) => c.asset + ":" + c.recipient + ":" + c.amount;

  async function preflight(c: Checked, processing: number) {
    const r = rpc();
    if (await r.chainId() !== c.chainId) return fail("chain_read_failed");
    if (!allowed.has(c.asset)) return fail("invalid_payment_requirements");
    const t = time(), block = await r.blockTime();
    if (!Number.isSafeInteger(block) || block > t + skew || t - block > age) return fail("chain_time_unavailable");
    if (c.validAfter > BigInt(t - skew) || (c.method === "tip3009" && c.validAfter === BigInt(t - skew))) {
      return fail(c.method === "tip3009" ? "invalid_exact_tron_payload_authorization_valid_after" : "permit2_not_yet_valid");
    }
    if (c.method === "tip3009" ? c.expiry <= BigInt(t) : c.expiry < BigInt(t)) {
      return fail(c.method === "tip3009" ? "invalid_exact_tron_payload_authorization_valid_before" : "permit2_deadline_expired");
    }
    if (c.expiry <= BigInt(t + skew + margin + processing)) return fail("authorization_window_insufficient");
    const balance = await scalar(call(c.req.asset, "balanceOf", [c.payer]));
    if (balance < c.amount) return fail("insufficient_funds");
    if (c.method === "tip3009") {
      const a = authorization(c.payload.authorization);
      const used = await scalar(call(c.req.asset, "authorizationState", [c.payer, a.nonce]));
      if (used > 1n) return fail("chain_read_failed");
      if (used) return fail("invalid_transaction_state");
    } else {
      const a = permit(c.payload.permit2Authorization), n = nonce(a.nonce);
      const [allowance, bitmap] = await Promise.all([
        scalar(call(c.req.asset, "allowance", [c.payer, tronHex(c.deployment.permit2)])),
        scalar(call(c.deployment.permit2, "nonceBitmap", [c.payer, n >> 8n])),
      ]);
      if (allowance < c.amount) return fail("permit2_allowance_required");
      if (bitmap & (1n << (n & 255n))) return fail("invalid_transaction_state");
    }
    const sim = await r.simulate(c.settlement);
    if (!await r.ready(sim.energy)) return fail("facilitator_unavailable");
  }

  async function observe(c: Checked, id: string, claim: string, resumed: boolean) {
    const end = Date.now() + wait;
    for (;;) {
      let receipt: TronReceipt | undefined;
      try { receipt = await rpc().receipt(id); } catch { /* The node may still be indexing. */ }
      if (receipt && receipt.id?.toLowerCase().replace(/^0x/, "") === id && Number.isSafeInteger(receipt.blockNumber) &&
          receipt.blockNumber! >= 0 && typeof receipt.receipt?.result === "string" && receipt.receipt.result !== "DEFAULT") {
        if (!resumed && !await store.resume(c.key, time())) throw new PaymentError("duplicate_settlement");
        const success = receipt.receipt.result === "SUCCESS" && tronTransferEvidence(receipt, c.req.asset, c.payer, c.req.payTo,
          c.amount, options.signer?.address);
        return success ? { success: true, transaction: id, network: options.network, payer: tronAddress(c.payer) }
          : { success: false, transaction: id, network: options.network, errorReason: "transaction_failed" };
      }
      if (Date.now() >= end) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, end - Date.now())));
    }
    await store.markPending(c.key, claim);
    return { success: false, transaction: id, network: options.network, errorReason: "settlement_pending" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "tip3009",
    errorCodes: { method: "invalid_exact_tron_asset_transfer_method" },
    methods: { tip3009: { defaultFlow: "authorization", flows: ["authorization"] }, permit2: { defaultFlow: "authorization", flows: ["authorization"] } },
    ...(options.signer ? { signerAddresses: [options.signer.address] } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const req = context.requirements, t = terms(req, options.network), signer = options.signer, from = tronHex(signer.address);
      const deadline = String(time() + req.maxTimeoutSeconds);
      if (t.method === "tip3009") {
        const auth = { from, to: t.recipient, value: req.amount, validAfter: "0", validBefore: deadline, nonce: ("0x" + randomHex()) as Hex };
        const sig = signature(await signer.signTypedData(authorizationData(req, auth)));
        if (await recover(authorizationData(req, auth), sig.bytes) !== from) return fail("invalid_exact_tron_payload_signature");
        return { payload: { signature: sig.bytes, authorization: auth } };
      }
      const auth = { from, permitted: { token: t.asset, amount: req.amount }, spender: tronHex(t.deployment.proxy),
        nonce: BigInt("0x" + randomHex()).toString(), deadline, witness: { to: t.recipient, validAfter: "0" } };
      const sig = signature(await signer.signTypedData(permitData(req, auth)));
      if (await recover(permitData(req, auth), sig.bytes) !== from) return fail("invalid_exact_tron_payload_signature");
      return { payload: { signature: sig.bytes, permit2Authorization: auth } };
    },
    async verify(context) {
      const c = await inspect(context);
      const existing = await store.reference(c.key);
      if (existing === undefined) await preflight(c, budget);
      else if (!await store.isPending(c.key, time()) || !sentFor(c, existing)) throw new PaymentError("duplicate_settlement");
      return { isValid: true, payer: tronAddress(c.payer) };
    },
    async settle(context) {
      const c = await inspect(context), t = time();
      const existing = await store.reference(c.key);
      if (existing !== undefined) {
        const id = sentFor(c, existing), resumed = await store.resume(c.key, t);
        if (!resumed) throw new PaymentError("duplicate_settlement");
        return observe(c, id, resumed, true);
      }
      const claim = await store.claim(c.key, t, Number.MAX_SAFE_INTEGER);
      if (!claim) throw new PaymentError("duplicate_settlement");
      let id: string;
      try {
        await preflight(c, 0);
        const prepared = await rpc().prepare(c.settlement);
        if (!/^[0-9a-f]{64}$/.test(prepared.id)) return fail("facilitator_unavailable");
        id = prepared.id;
        await store.markPending(c.key, claim, id + ";" + owed(c));
        try { await rpc().broadcast(prepared); }
        catch (error) {
          if (error instanceof PaymentError) { await store.release(c.key, claim); throw error; }
          /* The node may have accepted the transaction. */
        }
      } catch (error) {
        if (await store.reference(c.key) === undefined) await store.release(c.key, claim);
        throw error;
      }
      return observe(c, id, claim, false);
    },
  };
}
