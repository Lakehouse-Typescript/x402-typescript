import { type Address, type Hex, zeroAddress } from "viem";
import { canonical, isObject, PaymentError } from "x402-typescript-core";
import type { CreateContext, Mechanism, Network, PaymentPayload, PaymentRequirements, Settlement, SettleContext, VerifyContext } from "x402-typescript-core";
import type { EvmSigner } from "x402-typescript-evm";
import {
  type Credit, type Deployment, type Entry, type PayRequest, type State, addr, be, creditsRoot, decodeEntryReceipt,
  deployment, emptyRoot, equal, fields, h32, invalid, merkleRoot, nextState, payRequest, requestDigest,
  sameState, sig65, state, typedState, u64, verifyReceipt, verifyState,
} from "./codec.js";
import { type ClearingStore, claimClearing, finishClearing } from "./store.js";

export interface ClearingOptions {
  network: Network;
  deployment?: unknown;
  operatorUrl?: string;
  fetch?: typeof globalThis.fetch;
  signer?: EvmSigner;
  store?: ClearingStore;
  maxFee?: string;
  maxSpend?: string;
  timeoutMs?: number;
}
export interface ClearingMechanism extends Mechanism {
  readonly deployment: Deployment;
  reconcile(): Promise<"settled" | "not-settled" | "unresolved" | "idle">;
}

export function operatorBase(network: Network, override?: string): string {
  const canonicalUrl = network === "eip155:84532" ? "https://sepolia.micropayments.base.org" : undefined;
  const value = override ?? canonicalUrl;
  if (!value) return invalid("clearing_operator_error");
  let url: URL;
  try { url = new URL(value); } catch { return invalid("clearing_operator_error"); }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if ((url.protocol !== "https:" && !(local && url.protocol === "http:")) || url.username || url.password ||
      url.search || url.hash || url.pathname !== "/") return invalid("clearing_operator_error");
  return url.origin;
}

async function readResponse(response: Response): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) return invalid("clearing_operator_error");
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 262144) { void reader.cancel(); return invalid("clearing_operator_error"); }
      chunks.push(value);
    }
  } finally { reader.releaseLock(); }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown; }
  catch { return invalid("clearing_operator_error"); }
}

function validateTyped(d: Deployment, value: unknown): State {
  if (!isObject(value) || !isObject(value.domain) || !isObject(value.types) || value.primaryType !== "State") return invalid();
  const dom = value.domain;
  if (dom.name !== "Base Micropayments" || dom.version !== "1" || String(dom.chainId) !== d.chainId ||
      !equal(addr(dom.verifyingContract), d.settlement) || !equal(h32(dom.salt), d.salt) ||
      Object.keys(dom).some((k) => !["name", "version", "chainId", "verifyingContract", "salt"].includes(k))) return invalid();
  const s = state(value.message);
  const expected = typedState(d, s).types.State;
  if (canonical(value.types.State) !== canonical(expected) ||
      Object.keys(value.types).some((k) => k !== "State" && k !== "EIP712Domain")) return invalid();
  if (value.types.EIP712Domain !== undefined && canonical(value.types.EIP712Domain) !== canonical([
    { name: "name", type: "string" }, { name: "version", type: "string" }, { name: "chainId", type: "uint256" },
    { name: "verifyingContract", type: "address" }, { name: "salt", type: "bytes32" },
  ])) return invalid();
  return s;
}

function entries(value: unknown): Entry[] {
  if (!Array.isArray(value) || value.length > 64) return invalid();
  const result = value.map((item: unknown) => {
    const e = fields(item, ["recipient", "cumulative"]); u64(e.cumulative);
    return { recipient: addr(e.recipient), cumulative: e.cumulative as string };
  });
  merkleRoot(result);
  return result;
}
function dominates(a: readonly Entry[], b: readonly Entry[]): boolean {
  return b.every((e) => {
    const found = a.find((x) => equal(x.recipient, e.recipient));
    return !!found && u64(found.cumulative) >= u64(e.cumulative);
  });
}
function addCredits(previous: Entry[], credits: Credit[]): Entry[] {
  const map = new Map(previous.map((e) => [e.recipient.toLowerCase(), { ...e }]));
  for (const c of credits) {
    const old = map.get(c.recipient.toLowerCase());
    const cumulative = (u64(old?.cumulative ?? "0") + u64(c.amount)).toString(); u64(cumulative);
    map.set(c.recipient.toLowerCase(), { recipient: c.recipient, cumulative });
  }
  const result = [...map.values()].sort((a, b) => a.recipient.toLowerCase().localeCompare(b.recipient.toLowerCase(), "en"));
  merkleRoot(result);
  return result;
}
interface Prepared { state: State; latest: Hex; credits: Credit[]; entries: Entry[]; previousEntries: Entry[] }

export async function clearingMechanism(options: ClearingOptions): Promise<ClearingMechanism> {
  if (!["eip155:8453", "eip155:84532"].includes(options.network)) return invalid("clearing_operator_error");
  const fetcher = options.fetch ?? globalThis.fetch;
  const timeout = options.timeoutMs ?? 10000;
  if (!Number.isSafeInteger(timeout) || timeout < 100 || timeout > 120000) return invalid("clearing_operator_error");
  const maxFee = u64(options.maxFee ?? "0"), maxSpend = options.maxSpend === undefined ? undefined : u64(options.maxSpend);
  if (options.signer && maxSpend === undefined) return invalid("clearing_invalid_payload");
  let base: string | undefined;
  function url() { return base ??= operatorBase(options.network, options.operatorUrl); }
  async function fetchOperator(path: string, init: RequestInit = {}): Promise<Response> {
    return fetcher(url() + path, { ...init, redirect: "error", signal: AbortSignal.timeout(timeout) });
  }
  let rawDeployment = options.deployment;
  if (rawDeployment === undefined) {
    try {
      const response = await fetchOperator("/v1/deployment");
      if (!response.ok) return invalid("clearing_operator_error");
      rawDeployment = await readResponse(response);
    } catch { return invalid("clearing_operator_error"); }
  }
  const d = deployment(rawDeployment, options.network);
  function terms(req: PaymentRequirements): { amount: bigint; recipient: Address } {
    const extra = req.extra;
    const amount = u64(req.amount), recipient = addr(req.payTo);
    if (req.scheme !== "clearing" || req.network !== d.network || !equal(addr(req.asset), d.asset) ||
        !extra || extra.paymentFlow !== "upfront" || extra.assetTransferMethod !== undefined ||
        !equal(addr(extra.operator), d.operator) || !equal(addr(extra.feeAccount), d.feeAccount) ||
        amount === 0n || equal(recipient, zeroAddress) || equal(recipient, d.feeAccount)) return invalid();
    return { amount, recipient };
  }
  async function check(req: PaymentRequirements, payload: unknown): Promise<PayRequest> {
    const { amount, recipient } = terms(req);
    const p = fields(payload, ["payRequest"]);
    const request = payRequest(p.payRequest);
    const payer = request.payerState.account;
    if (equal(payer, zeroAddress) || equal(payer, d.feeAccount) || equal(recipient, payer)) return invalid();
    let seller = false, fee = 0n;
    for (const credit of request.credits) {
      if (equal(credit.recipient, recipient) && u64(credit.amount) === amount) seller = true;
      else if (equal(credit.recipient, d.feeAccount)) fee = u64(credit.amount);
      else return invalid();
    }
    if (!seller || fee > maxFee || amount + fee >= 1n << 64n ||
        !await verifyState(d, request.payerState, request.signature) ||
        !await verifyState(d, nextState(request), request.nextSignature)) return invalid();
    return request;
  }
  async function receipt(req: PaymentRequirements, p: PayRequest, result: Settlement): Promise<void> {
    const { amount, recipient } = terms(req), digest = requestDigest(p);
    if (!result.success || typeof result.transaction !== "string" || result.network !== d.network || !equal(result.transaction, digest) ||
        (result.payer !== undefined && !equal(result.payer, p.payerState.account)) ||
        !isObject(result.extra) || (result.extra.requestDigest !== undefined && !equal(h32(result.extra.requestDigest), digest))) {
      return invalid("clearing_invalid_receipt");
    }
    await verifyReceipt(d, p, recipient, amount.toString(), result.extra.receipt);
  }
  async function verify(context: VerifyContext) {
    const request = await check(context.requirements, context.payment.payload);
    return { isValid: true, payer: request.payerState.account };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    let payer: Address | undefined;
    const failure = (errorReason: string, transaction = ""): Settlement =>
      ({ success: false, transaction, network: d.network, errorReason, ...(payer ? { payer } : {}) });
    let p: PayRequest;
    try { p = await check(context.requirements, context.payment.payload); }
    catch { return failure("clearing_invalid_payload"); }
    payer = p.payerState.account;
    try { url(); } catch { return failure("clearing_operator_error"); }
    if (!options.store) return failure("clearing_store_unavailable");
    const digest = requestDigest(p), key = d.deploymentId + ":" + digest;
    let lease;
    try { lease = await claimClearing(options.store, key, Date.now(), timeout + 5000); }
    catch { return failure("clearing_store_unavailable"); }
    if (lease.status !== "claimed") return lease.status === "settled"
      ? failure("duplicate_settlement") : failure("settlement_pending", digest);
    const { owner, key: idempotency } = lease;
    const deadline = Date.now() + timeout;
    const park = async () => { await finishClearing(options.store!, key, owner, "parked").catch(() => false); };
    while (Date.now() < deadline) {
      let response: Response, body: unknown;
      try {
        response = await fetcher(url() + "/v1/payments", { method: "POST", redirect: "error",
          headers: { "content-type": "application/json", "idempotency-key": idempotency },
          body: JSON.stringify(p), signal: AbortSignal.timeout(Math.max(1, deadline - Date.now())) });
        body = await readResponse(response).catch((error: unknown) => {
          if (response.ok && !(error instanceof PaymentError)) throw error;
          return undefined;
        });
      } catch {
        if (Date.now() + 100 >= deadline) break;
        await new Promise((resolve) => setTimeout(resolve, 100));
        continue;
      }
      if (response.ok) {
        try {
          if (response.headers.get("idempotent-replayed") === "true" && response.headers.get("idempotency-key") !== idempotency) {
            await park(); return failure("duplicate_settlement");
          }
          if (!isObject(body) || !equal(h32(body.requestDigest), digest) || !isObject(body.ack) || !Array.isArray(body.receipts)) {
            throw new Error("receipt");
          }
          const ack = body.ack;
          const ackState = state({ epoch: ack.epoch, account: ack.account, payments: ack.payments, previous: ack.previous });
          const payerSignature = sig65(ack.payerSignature), operatorSignature = sig65(ack.operatorSignature);
          u64(ack.cumulativeDebit);
          if (!((sameState(ackState, p.payerState) && equal(payerSignature, p.signature)) ||
              (sameState(ackState, nextState(p)) && equal(payerSignature, p.nextSignature)))) throw new Error("state");
          const matching = body.receipts.filter((r: unknown) => isObject(r) && equal(addr(r.recipient), context.requirements.payTo));
          if (matching.length !== 1) throw new Error("recipient");
          const parsed = await verifyReceipt(d, p, context.requirements.payTo as Address, context.requirements.amount, matching[0]);
          const decoded = decodeEntryReceipt(parsed.entryReceipt);
          if (!sameState(decoded.state, ackState) || !equal(decoded.payerSignature, payerSignature) ||
              !equal(decoded.operatorSignature, operatorSignature)) throw new Error("ack");
          const result: Settlement = { success: true, transaction: digest, network: d.network, payer: p.payerState.account,
            extra: { requestDigest: digest, receipt: parsed } };
          await receipt(context.requirements, p, result);
          const marked = await finishClearing(options.store, key, owner, "settled").catch(() => undefined);
          if (marked) return result;
          const settled = marked === false && await options.store.update(key, (record) =>
            ({ ...(record ? { record } : {}), result: record?.status === "settled" })).catch(() => false);
          return settled ? failure("duplicate_settlement") : failure("settlement_pending", digest);
        } catch { await park(); return failure("clearing_invalid_receipt"); }
      }
      const refusal = response.headers.get("x-micropayments-refusal") === "true";
      const code = isObject(body) && isObject(body.error) ? body.error.code : undefined;
      const transient = (!refusal && [502, 503, 504].includes(response.status)) ||
        (refusal && ["invalid_body", "busy", "storage_unavailable", "epoch_limit_reached"].includes(String(code)));
      if (transient) {
        const after = response.headers.get("retry-after") ?? "0.1", seconds = Number(after);
        const retry = Number.isFinite(seconds) ? seconds * 1000 : Date.parse(after) - Date.now();
        const delay = Number.isFinite(retry) ? Math.max(50, retry) : 100;
        if (Date.now() + delay >= deadline) break;
        await new Promise((resolve) => setTimeout(resolve, delay));
        continue;
      }
      if (!refusal) { await park(); return failure("clearing_operator_error"); }
      await finishClearing(options.store, key, owner, "release").catch(() => false);
      if (code === "insufficient_spendable") return failure("clearing_insufficient_funds");
      if (code === "idempotency_key_mismatch") return failure("duplicate_settlement");
      if (["wrong_epoch", "fee_mismatch", "invalid_credits", "duplicate_recipient", "fee_required", "fee_account_payer",
        "fee_account_recipient", "malformed_request", "invalid_parameter", "payload_too_large", "unsupported_media_type"].includes(String(code)) ||
        response.status === 422) return failure("clearing_payment_refused");
      return failure("clearing_operator_error");
    }
    await park();
    return failure("settlement_pending", digest);
  }

  let last: { state: State; entries: Entry[] } | undefined;
  let pending: { request: PayRequest; entries: Entry[]; terms: PaymentRequirements } | undefined;
  let busy = false;
  async function prepare(req: PaymentRequirements, unresolved?: PayRequest): Promise<Prepared> {
    if (!options.signer) return invalid("payment_wallet_unavailable");
    const { amount, recipient } = terms(req), payer = addr(options.signer.address);
    if (equal(payer, recipient) || equal(payer, d.feeAccount) || equal(payer, zeroAddress)) return invalid();
    const response = await fetchOperator("/v1/payments:prepare", { method: "POST",
      headers: { "content-type": "application/json" }, body: JSON.stringify({ payer, credits: [{ recipient, amount: amount.toString() }] }) });
    if (!response.ok) return invalid("clearing_operator_error");
    const body = await readResponse(response);
    if (!isObject(body) || !isObject(body.next) || !isObject(body.previous)) return invalid();
    const current = validateTyped(d, body.typedData), fallback = validateTyped(d, body.next.typedData);
    if (!equal(current.account, payer) || !equal(fallback.account, payer) || u64(current.epoch) === (1n << 64n) - 1n) return invalid();
    const previous = body.previous, priorEntries = entries(previous.entries), nextEntries = entries(body.entries);
    const debit = u64(previous.cumulativeDebit);
    if (priorEntries.reduce((sum, e) => sum + u64(e.cumulative), 0n) !== debit) return invalid();
    let latest = emptyRoot;
    if (previous.payments !== null || previous.payerSignature !== null) {
      latest = h32(previous.payments);
      if (!equal(merkleRoot(priorEntries), latest) ||
          !await verifyState(d, { ...current, payments: latest }, sig65(previous.payerSignature))) return invalid();
    } else if (priorEntries.length || debit !== 0n) return invalid();
    if (last) {
      const epoch = u64(current.epoch), old = u64(last.state.epoch);
      if (epoch < old || (epoch === old && (!equal(current.previous, last.state.previous) || !dominates(priorEntries, last.entries))) ||
          (epoch === old + 1n && !equal(current.previous, last.state.payments) && !(unresolved?.payerState.epoch === last.state.epoch &&
            equal(current.previous, unresolved.payerState.payments)))) return invalid("clearing_state_mismatch");
    }
    const credits: Credit[] = [{ recipient, amount: amount.toString() }];
    if (body.fee !== null && body.fee !== undefined) {
      if (!isObject(body.fee) || !equal(addr(body.fee.account), d.feeAccount)) return invalid();
      const fee = u64(body.fee.amount);
      if (!fee || (!unresolved && fee > maxFee)) return invalid("clearing_fee_limit");
      credits.push({ recipient: d.feeAccount, amount: fee.toString() });
    }
    credits.sort((a, b) => a.recipient.toLowerCase() < b.recipient.toLowerCase() ? -1 : 1);
    if (!Array.isArray(body.credits) || canonical(body.credits.map((c: unknown) => {
      const v = fields(c, ["recipient", "amount"]); return { recipient: addr(v.recipient), amount: v.amount };
    })) !== canonical(credits)) return invalid();
    const total = credits.reduce((n, c) => n + u64(c.amount), 0n);
    const spendable = u64(body.spendable);
    if (total >= 1n << 64n || (!unresolved && ((maxSpend !== undefined && total > maxSpend) || spendable < total))) return invalid("clearing_spend_limit");
    const expectedEntries = addCredits(priorEntries, credits);
    if (canonical(nextEntries) !== canonical(expectedEntries) || !equal(current.payments, merkleRoot(nextEntries)) ||
        !sameState(fallback, { epoch: (u64(current.epoch) + 1n).toString(), account: payer, payments: creditsRoot(credits), previous: latest })) return invalid();
    be(nextEntries.reduce((n, e) => n + u64(e.cumulative), 0n), 8);
    return { state: current, latest, credits, entries: nextEntries, previousEntries: priorEntries };
  }
  async function create({ requirements }: CreateContext) {
    if (busy || pending) return invalid("clearing_payment_unresolved");
    if (!options.signer) return invalid("payment_wallet_unavailable");
    busy = true;
    try {
      const prep = await prepare(requirements);
      const partial = { payerState: prep.state, credits: prep.credits, latest: prep.latest };
      const placeholder = { ...partial, signature: "0x" as Hex, nextSignature: "0x" as Hex };
      const signature = await options.signer.signTypedData(typedState(d, prep.state));
      const nextSignature = await options.signer.signTypedData(typedState(d, nextState(placeholder)));
      const request = payRequest({ ...partial, signature, nextSignature });
      pending = { request, entries: prep.entries, terms: structuredClone(requirements) };
      return { payload: { payRequest: request } };
    } finally { busy = false; }
  }
  async function acceptSettlement(payment: PaymentPayload, result: Settlement) {
    if (!pending || !result.success) return;
    const p = await check(payment.accepted, payment.payload);
    if (!equal(requestDigest(p), requestDigest(pending.request))) return invalid("clearing_invalid_receipt");
    await receipt(payment.accepted, p, result);
    const decoded = decodeEntryReceipt((result.extra!.receipt as { entryReceipt: Hex }).entryReceipt);
    last = { state: decoded.state, entries: sameState(decoded.state, p.payerState)
      ? pending.entries : p.credits.map((c) => ({ recipient: c.recipient, cumulative: c.amount })) };
    pending = undefined;
  }
  async function reconcile(): Promise<"settled" | "not-settled" | "unresolved" | "idle"> {
    if (busy) return "unresolved";
    if (!pending) return "idle";
    busy = true;
    try {
      const p = pending, prep = await prepare(p.terms, p.request), epoch = u64(prep.state.epoch), original = u64(p.request.payerState.epoch);
      if (epoch > original + 1n) { pending = undefined; last = undefined; return "unresolved"; }
      if (epoch === original && equal(merkleRoot(prep.previousEntries), p.request.payerState.payments)) {
        last = { state: p.request.payerState, entries: p.entries }; pending = undefined; return "settled";
      }
      if (epoch === original + 1n && equal(prep.state.previous, p.request.payerState.payments)) {
        last = { state: p.request.payerState, entries: p.entries }; pending = undefined; return "settled";
      }
      if (epoch === original + 1n && equal(merkleRoot(prep.previousEntries), nextState(p.request).payments) &&
          equal(prep.state.previous, p.request.latest)) {
        last = { state: nextState(p.request), entries: p.request.credits.map((c) => ({ recipient: c.recipient, cumulative: c.amount })) };
        pending = undefined; return "settled";
      }
      if (epoch === original && !equal(merkleRoot(prep.previousEntries), p.request.latest) &&
          !dominates(prep.previousEntries, p.entries)) {
        pending = undefined; return "not-settled";
      }
      return "unresolved";
    } finally { busy = false; }
  }
  return { deployment: d, reconcile, scheme: "clearing", network: d.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "upfront", flows: ["upfront"] } },
    supportedExtra: { default: { operator: d.operator, feeAccount: d.feeAccount } },
    tracksSubmission: true,
    ...(options.signer ? { create } : {}), verify, settle, acceptSettlement,
    async validateSettlement(context, result) {
      try { await receipt(context.requirements, await check(context.requirements, context.payment.payload), result); }
      catch { return invalid("clearing_invalid_receipt"); }
    } };
}
