import {
  PaymentError, applyNearIntentsQuote, canonical, isAtomicAmount, isNearIntents, isNetwork, isObject, matchesNearIntents, proofBinding,
} from "x402-typescript-core";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentRequirements, ProofNetwork, ProofStore, SettleContext,
} from "x402-typescript-core";
import type { OneClickApi } from "./api.js";

export interface IntentAsset {
  network: Network;
  asset: string;
  oneClickId: string;
  canonicalAddress(value: string): string;
  canonicalAsset?(value: string): string;
}
export interface IntentKey { id: string; secret: Uint8Array }
export interface IntentFacilitator {
  api: OneClickApi;
  assets: readonly IntentAsset[];
  keys: readonly IntentKey[];
  store: ProofStore;
  slippage?: { min: number; max: number; default: number };
  maxQuoteSeconds?: number;
  quoteLimit?: (resource: string) => Promise<boolean>;
  verifyQuote?: (response: JsonObject) => Promise<boolean>;
  appFees?: readonly { recipient: string; fee: number }[];
  referral?: string;
}
export interface IntentClient {
  refundTo: string;
  slippageTolerance?: number;
  beforeDeposit?: (requirements: PaymentRequirements) => Promise<void>;
  afterDeposit?: (transactionId: string, requirements: PaymentRequirements) => Promise<void>;
}
export interface NearIntentsOptions {
  network: ProofNetwork;
  client?: IntentClient;
  facilitator?: IntentFacilitator;
  now?: () => number;
}

function fail(code: string): never { throw new PaymentError(code); }
function invalid(): never { return fail("invalid_exact_near_intents_quote_request"); }
function unavailable(cause: unknown): never {
  throw new PaymentError("invalid_exact_near_intents_quote_unavailable", undefined, { cause });
}
function text(value: unknown, max = 512): string {
  if (typeof value !== "string" || !value || value.length > max) return invalid();
  return value;
}
function atomic(value: unknown): string {
  if (!isAtomicAmount(value) || value.length > 100 || BigInt(value) < 1n) return invalid();
  return value;
}
function record(value: unknown): JsonObject {
  if (!isObject(value)) return invalid();
  return value;
}
function resourceUrl(value: unknown): string {
  const result = text(value, 4096);
  try { const url = new URL(result); if (url.username || url.password || url.hash) return invalid(); }
  catch { return invalid(); }
  return result;
}
function url64(bytes: Uint8Array): string {
  let raw = "";
  for (const byte of bytes) raw += String.fromCharCode(byte);
  return btoa(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function decode64(value: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]{43}$/.test(value)) return fail("invalid_exact_transaction_proof_credential");
  const raw = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=");
  const result = Uint8Array.from(raw, (char) => char.charCodeAt(0));
  if (result.length !== 32 || url64(result) !== value) return fail("invalid_exact_transaction_proof_credential");
  return result;
}
const utf8 = new TextEncoder();
type Destination = { network: Network; asset: string; amount: string; recipient: string };

function destination(req: PaymentRequirements): Destination {
  const value = record(req.extra?.destination);
  if (Object.keys(value).sort().join(",") !== "amount,asset,network,recipient" || !isNetwork(value.network)) return invalid();
  return { network: value.network, asset: text(value.asset), amount: atomic(value.amount), recipient: text(value.recipient) };
}

export function nearIntents(options: NearIntentsOptions): Mechanism {
  const network = options.network, client = options.client, facilitator = options.facilitator;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  if (!network.modes.includes("instrument")) return fail("invalid_near_intents_configuration");
  if (network.requiresMemo && !network.canonicalMemo) return fail("invalid_near_intents_configuration");
  const limits = facilitator?.slippage ?? { min: 10, max: 300, default: 50 };
  if (![limits.min, limits.max, limits.default].every(Number.isSafeInteger) || limits.min < 0 ||
      limits.max > 10_000 || limits.min > limits.default || limits.default > limits.max) return fail("invalid_near_intents_configuration");
  const maxWindow = facilitator?.maxQuoteSeconds ?? 86_400;
  if (!Number.isSafeInteger(maxWindow) || maxWindow < 1) return fail("invalid_near_intents_configuration");
  const keys = new Map<string, Promise<CryptoKey>>();
  for (const key of facilitator?.keys ?? []) {
    if (!/^[A-Za-z0-9_-]{1,48}$/.test(key.id) || key.secret.length < 32 || keys.has(key.id)) return fail("invalid_near_intents_configuration");
    keys.set(key.id, crypto.subtle.importKey("raw", Uint8Array.from(key.secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]));
  }
  if (facilitator && (!keys.size || !facilitator.assets.length)) return fail("invalid_near_intents_configuration");
  const rates = new Map<string, number>();
  let globalWindow = 0, globalCount = 0;

  function check(req: PaymentRequirements) {
    if (!isNearIntents(req) || req.network !== network.network || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
        req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > maxWindow) return invalid();
    if (Array.isArray(req.extra?.splits) && req.extra.splits.length) return fail("unsupported_payment_splits");
    const dest = destination(req);
    const request = req.extra!;
    const fields = [request.requestHash, request.requestBindingProfile, request.requestBindingParams];
    if (fields.some((part) => part !== undefined) && (typeof request.requestHash !== "string" ||
        !/^[0-9a-f]{64}$/.test(request.requestHash) || !["http:1", "mcp:1"].includes(String(request.requestBindingProfile)) ||
        !isObject(request.requestBindingParams))) return invalid();
    return dest;
  }

  function binding(req: PaymentRequirements, resource: string, expiry: string) {
    const memo = req.extra?.depositMemo;
    if (memo !== undefined && (typeof memo !== "string" || !network.canonicalMemo)) return fail("invalid_exact_transaction_proof_credential");
    return utf8.encode(canonical({
      domain: "x402:exact:near-intents:operation-token:1", network: req.network,
      payTo: network.canonicalAddress(req.payTo), depositMemo: memo === undefined ? "" : network.canonicalMemo!(memo as string),
      asset: network.canonicalAsset(req.asset), amount: req.amount, requestHash: req.extra?.requestHash ?? "",
      resource, destination: destination(req), expiry,
    }));
  }

  async function token(req: PaymentRequirements, resource: string, expiry: string): Promise<string> {
    const first = keys.entries().next().value;
    if (!first) return fail("invalid_near_intents_configuration");
    const mac = new Uint8Array(await crypto.subtle.sign("HMAC", await first[1], binding(req, resource, expiry)));
    return first[0] + "." + expiry + "." + url64(mac);
  }
  async function credential(req: PaymentRequirements, resource: string): Promise<number> {
    const value = req.extra?.operationToken;
    const match = typeof value === "string" && /^([A-Za-z0-9_-]{1,48})\.([1-9][0-9]{0,12})\.([A-Za-z0-9_-]{43})$/.exec(value);
    if (!match) return fail("invalid_exact_transaction_proof_credential");
    const key = keys.get(match[1]!), expiry = Number(match[2]);
    const deadline = Date.parse(String(req.extra?.refundDeadline));
    if (!key || !Number.isSafeInteger(expiry) || !Number.isFinite(deadline) || deadline % 1000 !== 0 ||
        new Date(deadline).toISOString() !== req.extra?.refundDeadline ||
        expiry !== Math.floor(deadline / 1000) + 86_400 || now() > expiry ||
        !await crypto.subtle.verify("HMAC", await key, decode64(match[3]!), binding(req, resource, match[2]!))) {
      return fail("invalid_exact_transaction_proof_credential");
    }
    return expiry;
  }

  function assetId(which: Network, asset: string, address: string, supported?: readonly string[]) {
    const bindings = facilitator!.assets.filter((item) => item.network === which &&
      (item.canonicalAsset ? item.canonicalAsset(item.asset) === item.canonicalAsset(asset) : item.asset === asset));
    if (bindings.length !== 1 || supported?.includes(bindings[0]!.oneClickId) === false) return invalid();
    return { id: bindings[0]!.oneClickId, address: bindings[0]!.canonicalAddress(address) };
  }

  function mapped(req: PaymentRequirements, supported?: readonly string[]) {
    const dest = check(req);
    const target = assetId(dest.network, dest.asset, dest.recipient, supported);
    const originBinding = facilitator!.assets.filter((item) => item.network === req.network &&
      (item.canonicalAsset ? item.canonicalAsset(item.asset) === item.canonicalAsset(req.asset) :
        network.canonicalAsset(item.asset) === network.canonicalAsset(req.asset)));
    if (originBinding.length !== 1 || supported?.includes(originBinding[0]!.oneClickId) === false) return invalid();
    return { dest, originId: originBinding[0]!.oneClickId, targetId: target.id, recipient: target.address };
  }

  async function allowQuote(resource: string) {
    if (facilitator!.quoteLimit) return facilitator!.quoteLimit(resource);
    const time = now(), origin = new URL(resource).origin;
    const minute = Math.floor(time / 60);
    if (globalWindow !== minute) { globalWindow = minute; globalCount = 0; rates.clear(); }
    const count = rates.get(origin) ?? 0;
    if (count >= 30 || globalCount >= 300 || (rates.size >= 1024 && !rates.has(origin))) return false;
    rates.set(origin, count + 1); globalCount++;
    return true;
  }

  function matchRequest(actual: JsonObject, expected: JsonObject): boolean {
    for (const key of ["dry", "swapType", "originAsset", "destinationAsset", "amount", "refundTo", "recipient",
      "depositType", "depositMode", "refundType", "recipientType", "slippageTolerance"]) if (actual[key] !== expected[key]) return false;
    for (const key of ["appFees", "referral"]) {
      if (canonical(actual[key] ?? null) !== canonical(expected[key] ?? null)) return false;
    }
    return actual.deadline === expected.deadline;
  }

  async function quote(context: SettleContext, resource: string) {
    if (!facilitator || context.payment.accepted.payTo !== "x402:unresolved" ||
        !matchesNearIntents(context.payment, context.requirements)) return invalid();
    check(context.requirements);
    let refund: string;
    try { refund = network.canonicalAddress(text(context.payment.payload.refundTo)); } catch { return invalid(); }
    const requested = context.payment.payload.slippageTolerance;
    if (requested !== undefined && !Number.isSafeInteger(requested)) return invalid();
    if (!await allowQuote(resource)) return fail("near_intents_quote_rate_limit");
    const map = mapped(context.requirements, await facilitator.api.tokens().catch(unavailable));
    const slippage = Math.max(limits.min, Math.min(limits.max, requested as number | undefined ?? limits.default));
    const deadline = new Date((now() + context.requirements.maxTimeoutSeconds) * 1000).toISOString();
    const request: JsonObject = { dry: false, swapType: "EXACT_OUTPUT", depositType: "ORIGIN_CHAIN",
      depositMode: network.requiresMemo ? "MEMO" : "SIMPLE",
      originAsset: map.originId, destinationAsset: map.targetId, amount: map.dest.amount, recipient: map.recipient,
      recipientType: "DESTINATION_CHAIN", refundTo: refund, refundType: "ORIGIN_CHAIN", deadline, slippageTolerance: slippage,
      ...(facilitator.appFees ? { appFees: facilitator.appFees } : {}), ...(facilitator.referral ? { referral: facilitator.referral } : {}) };
    let payTo: string, amount: string, memo: string | undefined;
    try {
      const response = await facilitator.api.quote(request);
      if ((facilitator.verifyQuote && !await facilitator.verifyQuote(response)) ||
          !matchRequest(record(response.quoteRequest), request)) return fail("invalid_exact_near_intents_quote_unavailable");
      const result = record(response.quote);
      payTo = network.canonicalAddress(text(result.depositAddress));
      amount = atomic(result.amountIn);
      if (atomic(result.amountOut) !== map.dest.amount || BigInt(atomic(result.minAmountIn)) > BigInt(amount)) {
        return fail("invalid_exact_near_intents_quote_unavailable");
      }
      const returned = result.depositMemo === undefined ? undefined : text(result.depositMemo);
      if ((returned !== undefined && !network.canonicalMemo) || (network.requiresMemo && returned === undefined))
        return fail("invalid_exact_near_intents_quote_unavailable");
      memo = returned === undefined ? undefined : network.canonicalMemo!(returned);
    } catch (error) { return unavailable(error); }
    const expiry = String(Math.floor(Date.parse(deadline) / 1000) + 86_400);
    const quoted: PaymentRequirements = { ...context.requirements, payTo, amount, extra: { ...context.requirements.extra,
      refundDeadline: deadline, ...(memo === undefined ? {} : { depositMemo: memo }) } };
    const operationToken = await token(quoted, resource, expiry);
    return { success: false, errorReason: "requirements_unresolved", transaction: "", network: network.network,
      extra: { depositAddress: payTo, amountIn: amount, refundDeadline: deadline, operationToken,
        ...(memo === undefined ? {} : { depositMemo: memo }) } };
  }

  async function settleTransfer(context: SettleContext, resource: string) {
    if (!facilitator || !matchesNearIntents(context.payment, context.requirements)) return invalid();
    const req = context.payment.accepted, expiry = await credential(req, resource);
    const txid = network.canonicalTransaction(text(context.payment.payload.transactionId));
    const receiver = network.canonicalAddress(req.payTo), asset = network.canonicalAsset(req.asset);
    const memo = req.extra?.depositMemo === undefined ? undefined : network.canonicalMemo!(String(req.extra.depositMemo));
    const tx = await network.transaction(txid, req);
    if (!tx) return fail("invalid_exact_transaction_proof_transaction_not_found");
    if (tx.state === "failed") return fail("invalid_exact_transaction_proof_transaction_failed");
    if (network.isOwnSubmission?.(tx)) return fail("duplicate_settlement");
    if (tx.state === "pending") return { success: false, errorReason: "settlement_pending", transaction: txid, network: network.network };
    const matching = tx.transfers.filter((transfer) => {
      try { return network.canonicalAsset(transfer.asset) === asset && network.canonicalAddress(transfer.to) === receiver &&
        (memo === undefined || (transfer.memo !== undefined && network.canonicalMemo!(transfer.memo) === memo)); }
      catch { return false; }
    });
    if (!matching.length) return fail("invalid_exact_transaction_proof_transfer_mismatch");
    const transfer = matching.find((entry) => isAtomicAmount(entry.amount) && BigInt(entry.amount) >= BigInt(req.amount));
    if (!transfer) return fail("invalid_exact_transaction_proof_insufficient_amount");
    const payer = network.canonicalAddress(transfer.from);
    if (!Number.isSafeInteger(tx.blockTime) || tx.blockTime > now() + 60) return fail("invalid_exact_transaction_proof_expired");
    const map = mapped(context.requirements);
    try { await facilitator.api.notify?.(txid, receiver, memo, network.network.startsWith("near:") ? payer : undefined); }
    catch { /* Status remains authoritative if notification fails. */ }
    let status: JsonObject;
    try { status = await facilitator.api.status(receiver, memo); }
    catch { return { success: false, errorReason: "settlement_pending", transaction: txid, network: network.network }; }
    const response = record(status.quoteResponse);
    if (facilitator.verifyQuote && !await facilitator.verifyQuote(response)) return fail("invalid_exact_near_intents_quote_mismatch");
    const request = record(response.quoteRequest), details = record(response.quote);
    const requestedRecipient = map.targetId === request.destinationAsset && request.amount === map.dest.amount &&
      facilitator.assets.find((item) => item.network === map.dest.network && item.oneClickId === map.targetId)?.canonicalAddress(text(request.recipient)) === map.recipient;
    if (!requestedRecipient || request.originAsset !== map.originId || request.swapType !== "EXACT_OUTPUT" ||
        request.dry !== false || request.depositType !== "ORIGIN_CHAIN" ||
        request.depositMode !== (network.requiresMemo ? "MEMO" : "SIMPLE") ||
        request.recipientType !== "DESTINATION_CHAIN" || request.refundType !== "ORIGIN_CHAIN" ||
        network.canonicalAddress(text(details.depositAddress)) !== receiver || details.amountIn !== req.amount ||
        (details.depositMemo === undefined ? undefined : network.canonicalMemo?.(String(details.depositMemo))) !== memo ||
        request.deadline !== req.extra?.refundDeadline) {
      return fail("invalid_exact_near_intents_quote_mismatch");
    }
    const state = text(status.status);
    if (["KNOWN_DEPOSIT_TX", "PENDING_DEPOSIT", "PROCESSING", "INCOMPLETE_DEPOSIT"].includes(state)) {
      return { success: false, errorReason: "settlement_pending", transaction: txid, network: network.network, extra: { status: state } };
    }
    if (["REFUNDED", "FAILED", "KYT_BLOCKED"].includes(state)) {
      return { success: false, errorReason: "invalid_exact_near_intents_payment_failed", transaction: "", network: network.network,
        extra: { status: state, ...(typeof request.refundTo === "string" ? { refundTo: request.refundTo } : {}) } };
    }
    if (state !== "SUCCESS") return fail("invalid_exact_near_intents_quote_mismatch");
    const swaps = record(status.swapDetails);
    // The service may leave the delivered amount empty. Its status already says that the exact output was delivered.
    if ((swaps.amountOut ?? null) !== null && BigInt(atomic(swaps.amountOut)) < BigInt(map.dest.amount)) return fail("invalid_exact_near_intents_quote_mismatch");
    const hashes = swaps.destinationChainTxHashes;
    const hash = Array.isArray(hashes) && isObject(hashes[0]) && typeof hashes[0].hash === "string" ? hashes[0].hash : undefined;
    if (now() > expiry) return fail("invalid_exact_transaction_proof_credential");
    const key = [req.network, receiver, ...(memo === undefined ? [] : [memo])].join(":");
    if (!await facilitator.store.claim(key, expiry + 120)) return fail("duplicate_settlement");
    return { success: true, network: network.network, transaction: txid, payer, amount: req.amount,
      extra: { destinationNetwork: map.dest.network, destinationAmount: map.dest.amount, ...(hash ? { destinationTxHash: hash } : {}) } };
  }

  async function create(context: CreateContext) {
    if (context.version !== 2 || !client || !network.submit) return fail("payment_wallet_unavailable");
    const req = context.requirements;
    check(req); resourceUrl(context.resource.url);
    network.canonicalAsset(req.asset);
    if (req.payTo === "x402:unresolved" && req.extra?.operationToken === undefined) {
      const refundTo = network.canonicalAddress(client.refundTo);
      if (client.slippageTolerance !== undefined && !Number.isSafeInteger(client.slippageTolerance)) return invalid();
      return { payload: { type: "quote", refundTo,
        ...(client.slippageTolerance === undefined ? {} : { slippageTolerance: client.slippageTolerance }) } };
    }
    const deadline = Date.parse(String(req.extra?.refundDeadline)) / 1000;
    if (!Number.isFinite(deadline) || now() >= deadline || typeof req.extra?.operationToken !== "string" ||
        !req.extra.operationToken || req.payTo === "x402:unresolved") return fail("invalid_exact_transaction_proof_credential");
    network.canonicalAddress(req.payTo);
    if (req.extra.depositMemo !== undefined && !network.canonicalMemo) return invalid();
    proofBinding(req, network);
    await client.beforeDeposit?.(req);
    context.reportSubmission?.("pending");
    const sent = await network.submit(req);
    const transactionId = network.canonicalTransaction(sent.transactionId);
    await client.afterDeposit?.(transactionId, req);
    return { payload: { transactionId } };
  }

  return {
    scheme: "exact", network: network.network, defaultMethod: "transaction-proof", deliveryMethod: "near-intents",
    methods: { "transaction-proof": { defaultFlow: "upfront", flows: ["upfront"] } },
    supportedExtra: { "transaction-proof": {
      "transaction-proof": { bindingModes: ["instrument"] }, "near-intents": { slippageTolerance: limits },
    } },
    tracksSubmission: true,
    create,
    resolveQuote(requirements, payment, settlement) {
      if (!isNearIntents(requirements) || payment.payload.type !== "quote" ||
          settlement.errorReason !== "requirements_unresolved") return undefined;
      return applyNearIntentsQuote(requirements, settlement);
    },
    async settle(context) {
      const resource = resourceUrl(context.payment.resource?.url);
      if (context.payment.payload.type === "quote") return quote(context, resource);
      return settleTransfer(context, resource);
    },
  };
}
