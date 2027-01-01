import { createHash, randomBytes } from "node:crypto";
import {
  canonicalJcs, isObject, PaymentError,
} from "x402-typescript-core";
import type { JsonObject, Mechanism, PaymentPayload, PaymentRequirements, ProofStore } from "x402-typescript-core";
import { decodeBolt11, lightningPayee, type Bolt11Invoice, type LightningCurrency } from "./bolt11.js";

export type LightningNetwork = "lnbtc:000000000019d6689c085ae165831e93" | "lnbtc:000000000933ea01ad0ee984209779ba";
export interface LightningReceiver {
  publicKey: string;
  createInvoice(input: { network: LightningNetwork; amountMsat: string; descriptionHash: string;
    expirySeconds: number; preimage: Uint8Array }): Promise<string>;
}
export type LightningPayment =
  | { status: "paid"; invoice: string; paymentHash: string; amountMsat: string; preimage: string; feeMsat?: string }
  | { status: "in_flight" | "failed" };
export interface LightningPayer {
  pay(input: { network: LightningNetwork; invoice: string; amountMsat: string }): Promise<LightningPayment>;
}
export interface LightningOptions {
  network: LightningNetwork;
  receiver?: LightningReceiver;
  payer?: LightningPayer;
  store?: ProofStore;
  clockSkewSeconds?: number;
  now?: () => number;
  allowInvoice?: (requirements: PaymentRequirements) => boolean | Promise<boolean>;
}

const currencies: Record<LightningNetwork, LightningCurrency> = {
  "lnbtc:000000000019d6689c085ae165831e93": "bc",
  "lnbtc:000000000933ea01ad0ee984209779ba": "tb",
};
const hex32 = /^[0-9a-f]{64}$/;
function error(reason: string): never { throw new PaymentError(reason); }
function invalid(reason: string): never { return error("invalid_exact_lnbtc_" + reason); }
function hash(data: Uint8Array): string { return createHash("sha256").update(data).digest("hex"); }
function validAmount(value: unknown): value is string {
  return typeof value === "string" && /^[1-9][0-9]{0,99}$/.test(value);
}

export function lightningBinding(extra: JsonObject | undefined): { hash: string; profile: string; params: JsonObject } {
  if (!extra || typeof extra.requestHash !== "string" || !hex32.test(extra.requestHash) ||
      !isObject(extra.requestBindingParams)) return invalid("request_binding");
  const profile = extra.requestBindingProfile, params = extra.requestBindingParams;
  const sortedNames = (value: unknown, http: boolean): boolean => Array.isArray(value) &&
    value.every((name) => typeof name === "string" && (http
      ? /^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name) && name !== "payment-signature" && name !== "x-payment"
      : name.length > 0 && name !== "x402/payment" && name !== "progressToken")) &&
    new Set(value).size === value.length && [...value].sort().every((name, index) => name === value[index]);
  if (profile === "http:1") {
    if (Object.keys(params).join(",") !== "headers" || !sortedNames(params.headers, true)) return invalid("request_binding");
  } else if (profile === "mcp:1") {
    if (Object.keys(params).sort().join(",") !== "metadata,server" || typeof params.server !== "string" ||
        !/^[\x21-\x7e]+$/.test(params.server) || !sortedNames(params.metadata, false)) return invalid("request_binding");
    try {
      const url = new URL(params.server);
      if (url.username || url.password || params.server.includes("#")) return invalid("request_binding");
    } catch { return invalid("request_binding"); }
  } else return invalid("request_binding");
  try { canonicalJcs(params); } catch { return invalid("request_binding"); }
  return { hash: extra.requestHash, profile, params };
}

export function lightningExact(options: LightningOptions): Mechanism {
  if (!Object.hasOwn(currencies, options.network)) return error("unsupported_network");
  const currency = currencies[options.network], skew = options.clockSkewSeconds ?? 60;
  if (!Number.isSafeInteger(skew) || skew < 0) return invalid("configuration");
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  let issuedWindow = 0, issuedCount = 0;

  function terms(req: PaymentRequirements, requireInvoice: boolean) {
    if (req.scheme !== "exact") return error("unsupported_scheme");
    if (req.network !== options.network) return error("unsupported_network");
    if (req.asset !== "BTC") return invalid("asset");
    if (!validAmount(req.amount)) return invalid("amount");
    lightningPayee(req.payTo);
    if (!Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 1) return invalid("max_timeout");
    const extra = req.extra;
    if (extra?.assetTransferMethod !== undefined && extra.assetTransferMethod !== "bolt11") return invalid("asset_transfer_method");
    if (extra?.paymentFlow !== "upfront") return invalid("payment_flow");
    if (Array.isArray(extra.splits) && extra.splits.length) return error("unsupported_payment_splits");
    const binding = lightningBinding(extra);
    if (requireInvoice && (typeof extra?.invoice !== "string" || !extra.invoice)) return invalid("invoice_missing");
    return binding;
  }

  function binding(payment: PaymentPayload, req: PaymentRequirements) {
    if (payment.x402Version !== 2) return error("invalid_x402_version");
    const accepted = payment.accepted;
    if (accepted.scheme !== "exact" || req.scheme !== "exact") return error("unsupported_scheme");
    if (accepted.network !== req.network) return error("network_mismatch");
    if (accepted.amount !== req.amount) return invalid("amount_mismatch");
    if (accepted.payTo !== req.payTo) return invalid("pay_to_mismatch");
    if (accepted.maxTimeoutSeconds !== req.maxTimeoutSeconds) return invalid("max_timeout_mismatch");
    const left = terms(req, true), right = terms(accepted, true);
    if (left.hash !== right.hash || left.profile !== right.profile || canonicalJcs(left.params) !== canonicalJcs(right.params)) {
      return invalid("request_mismatch");
    }
    for (const [key, value] of Object.entries(req.extra ?? {})) {
      if (["invoice", "requestHash", "requestBindingProfile", "requestBindingParams", "assetTransferMethod"].includes(key)) continue;
      if (accepted.extra?.[key] === undefined || canonicalJcs(accepted.extra[key]) !== canonicalJcs(value)) return invalid("extra_mismatch");
    }
  }

  function invoice(req: PaymentRequirements, value: unknown, mode: "client" | "server" | "settle"): Bolt11Invoice {
    const expected = terms(req, false);
    if (typeof value !== "string" || !value) return invalid("invoice_missing");
    const decoded = decodeBolt11(value);
    if (!decoded.descriptionHash) return invalid("invoice_description");
    if (decoded.descriptionHash !== expected.hash) return invalid("invoice_request_mismatch");
    if (decoded.payee !== req.payTo) return invalid("invoice_payee_mismatch");
    if (decoded.currency !== currency) return invalid("invoice_currency_mismatch");
    if (decoded.amountMsat !== BigInt(req.amount)) return invalid("invoice_amount_mismatch");
    if (decoded.expiry !== req.maxTimeoutSeconds) return invalid("invoice_expiry_mismatch");
    const time = now();
    if (!Number.isSafeInteger(time) || decoded.timestamp > time + skew) return invalid("invoice_created_in_future");
    if (mode !== "settle" && time >= decoded.timestamp + decoded.expiry) return invalid("invoice_expired");
    return decoded;
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "bolt11",
    errorCodes: { method: "invalid_exact_lnbtc_asset_transfer_method", flow: "invalid_exact_lnbtc_payment_flow" },
    methods: { bolt11: { defaultFlow: "upfront", flows: ["upfront"] } }, dynamicExtra: ["invoice"],
    validatePaymentBinding: binding,
    async prepareRequired(req) {
      const expected = terms(req, false), receiver = options.receiver;
      if (!receiver || lightningPayee(receiver.publicKey) !== req.payTo) return invalid("receiver_unavailable");
      const window = Math.floor(now() / 60);
      if (issuedWindow !== window) { issuedWindow = window; issuedCount = 0; }
      if (options.allowInvoice ? !await options.allowInvoice(req) : issuedCount++ >= 60) return error("exact_lnbtc_invoice_issuance_denied");
      const preimage = randomBytes(32);
      const encoded = await receiver.createInvoice({ network: options.network, amountMsat: req.amount,
        descriptionHash: expected.hash, expirySeconds: req.maxTimeoutSeconds, preimage: Uint8Array.from(preimage) });
      const decoded = invoice(req, encoded, "server");
      if (decoded.paymentHash !== hash(preimage)) return invalid("invoice_decode_failed");
      return { ...req, extra: { ...req.extra, invoice: encoded } };
    },
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.payer) return invalid("payer_unavailable");
      const req = context.requirements, expected = terms(req, true);
      if (!context.verifiedRequestBindings?.some((item) => item.profile === expected.profile && item.hash === expected.hash)) {
        return invalid("request_binding");
      }
      const encoded = req.extra!.invoice as string, decoded = invoice(req, encoded, "client");
      context.reportSubmission?.("pending");
      const result = await options.payer.pay({ network: options.network, invoice: encoded, amountMsat: req.amount });
      if (result.status === "in_flight") return error("exact_lnbtc_payment_in_flight");
      if (result.status !== "paid") {
        if (result.status === "failed") { context.reportSubmission?.("unpaid"); }
        return error("exact_lnbtc_payment_not_paid");
      }
      context.reportSubmission?.("paid");
      if (result.invoice !== encoded) return invalid("payer_invoice_mismatch");
      if (result.paymentHash !== decoded.paymentHash) return invalid("payer_payment_hash_mismatch");
      if (result.amountMsat !== req.amount) return invalid("payer_amount_mismatch");
      if (result.preimage === undefined) return invalid("payer_preimage_required");
      if (typeof result.preimage !== "string" || !hex32.test(result.preimage)) return invalid("payer_preimage_malformed");
      if (hash(Buffer.from(result.preimage, "hex")) !== decoded.paymentHash) return invalid("payer_preimage_hash_mismatch");
      return { payload: { preimage: result.preimage } };
    },
    async settle({ payment, requirements: req }) {
      binding(payment, req);
      if (!options.store) return invalid("replay_store_required");
      const decoded = invoice(req, payment.accepted.extra?.invoice, "settle");
      const preimage = payment.payload.preimage;
      if (preimage === undefined) return invalid("preimage_missing");
      if (typeof preimage !== "string" || !/^[0-9a-f]*$/.test(preimage)) return invalid("preimage_malformed");
      if (!hex32.test(preimage)) return invalid("preimage_length");
      if (hash(Buffer.from(preimage, "hex")) !== decoded.paymentHash) return invalid("preimage_hash_mismatch");
      const end = BigInt(decoded.timestamp) + BigInt(decoded.expiry) + BigInt(skew), expires = end + 3600n;
      if (BigInt(now()) > end) return invalid("invoice_expired");
      if (expires > BigInt(Number.MAX_SAFE_INTEGER)) return invalid("max_timeout");
      if (!await options.store.claim(options.network + ":" + decoded.paymentHash, Number(expires))) return error("duplicate_settlement");
      return { success: true, transaction: decoded.paymentHash, network: options.network };
    },
  };
}
