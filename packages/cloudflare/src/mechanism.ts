import { createHash } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { alignDefaults, canonical, isAtomicAmount, isObject, parsePayment, PaymentError, randomHex } from "x402-typescript-core";
import type {
  HttpRequestEvidence, Mechanism, PaymentMessage, PaymentRequirements, SettleContext, VerifyContext,
} from "x402-typescript-core";
import { httpSignatureHints, readHttpSignatures, signHttpMessage, verifyHttpMessage } from "x402-typescript-extensions";
import type { HttpSignature } from "x402-typescript-extensions";
import { decodeHeader } from "x402-typescript-http";
import { agentOrigin, cloudflareKeyId } from "./directory.js";
import type { CloudflareRegistry } from "./directory.js";
import type { SettlementStore } from "x402-typescript-core";

export const cloudflareRegistration = "https://developers.cloudflare.com/ai-crawl-control/features/pay-per-crawl/use-pay-per-crawl-as-ai-owner/verify-ai-crawler/";
export const cloudflareNetwork = "cloudflare:402";
const components = [{ name: "@authority" }, { name: "signature-agent" }, { name: "payment-signature" }];
function fail(code: string): never { throw new PaymentError(code); }
function terms(req: PaymentRequirements) {
  if (req.network !== cloudflareNetwork || req.scheme !== "batch-settlement" || req.payTo !== "merchant" ||
      typeof req.extra?.version !== "string" || !/^1\.[0-9]+\.[0-9]+$/.test(req.extra.version) ||
      (req.extra.assetTransferMethod !== undefined && req.extra.assetTransferMethod !== "default") ||
      (req.extra.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization") ||
      !/^[A-Z]{3}$/.test(req.asset) || !isAtomicAmount(req.amount) || req.amount.length > 39) return fail("invalid_payment_requirements");
}
export function cloudflareHints() {
  return { "http-message-signatures": httpSignatureHints(cloudflareRegistration, ["ed25519"], ["web-bot-auth", "agent-browser-auth"]) };
}
export interface CloudflareSignerOptions {
  origin: string; key: KeyObject; tag?: "web-bot-auth" | "agent-browser-auth"; lifetimeSeconds?: number;
  allowedOrigins?: readonly string[];
}
export function cloudflareRequestSigner(options: CloudflareSignerOptions) {
  const origin = agentOrigin(options.origin), keyId = cloudflareKeyId(options.key);
  const ttl = options.lifetimeSeconds ?? 60;
  if (options.key.type !== "private" || !Number.isSafeInteger(ttl) || ttl < 1 || ttl > 300) return fail("invalid_payment_requirements");
  const allowed = options.allowedOrigins ? new Set(options.allowedOrigins.map((v) => new URL(v).origin)) : undefined;
  return async (request: Request, payment: PaymentMessage): Promise<Request> => {
    if (payment.x402Version !== 2 || payment.accepted.network !== cloudflareNetwork) return request;
    if (!request.headers.has("payment-signature") || (allowed && !allowed.has(new URL(request.url).origin))) return fail("invalid_payment_signature");
    const headers = new Headers(request.headers);
    headers.set("signature-agent", JSON.stringify(origin));
    const unsigned = new Request(request, { headers }), now = Math.floor(Date.now() / 1000);
    const signed = signHttpMessage(unsigned, { key: options.key, keyId, algorithm: "ed25519", label: "sig",
      components: [...components, { name: "@method" }, { name: "@target-uri" }],
      tag: options.tag ?? "web-bot-auth", created: now, expires: now + ttl, nonce: randomHex(16) });
    return new Request(unsigned, { headers: signed });
  };
}
export interface CloudflareCommitment {
  id: string; billingIdentifier: string; agent: string; amount: string; asset: string; url: string; timestamp: number;
}
export interface CloudflareOptions {
  registry?: CloudflareRegistry;
  store?: SettlementStore;
  record?: (commitment: CloudflareCommitment) => Promise<void>;
  maxAgeSeconds?: number;
  skewSeconds?: number;
  allowAuthorityOnly?: boolean;
}

const defaultMethod = "default", methods: Mechanism["methods"] = { default: { defaultFlow: "authorization", flows: ["authorization"] } };
export function cloudflareBatch(options: CloudflareOptions = {}): Mechanism {
  const age = options.maxAgeSeconds ?? 60, skew = options.skewSeconds ?? 5;
  if (!Number.isSafeInteger(age) || age < 1 || age > 3600 || !Number.isSafeInteger(skew) || skew < 0 || skew > 60) return fail("invalid_payment_requirements");
  async function check(context: VerifyContext | SettleContext): Promise<CloudflareCommitment> {
    const req = context.requirements, payment = context.payment, evidence = context.requestEvidence;
    terms(req); terms(payment.accepted);
    if (payment.x402Version !== 2 || !isObject(payment.payload)) return fail("invalid_payment_signature");
    if (payment.payload.amount !== payment.accepted.amount || payment.payload.asset !== req.asset ||
        BigInt(req.amount) > BigInt(payment.accepted.amount)) return fail("price_not_acceptable");
    if (!options.registry || !options.store || !options.record) return fail("server_error");
    const request = evidenceRequest(evidence, payment);
    const agentHeader = request.headers.get("signature-agent")!;
    const match = /^(?:"(https:\/\/[^"\\]+)"|([A-Za-z0-9.-]+))$/.exec(agentHeader);
    if (!match) return fail("signature_agent_unknown");
    const origin = agentOrigin(match[1] ?? "https://" + match[2]);
    const { label, params, signature, values: { keyid: keyId, tag, created, expires } } = agentSignature(request);
    if (typeof keyId !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(keyId) || typeof tag !== "string" ||
        typeof created !== "number" || typeof expires !== "number" || expires <= created) return fail("invalid_signature");
    const identity = await options.registry.resolve(origin, keyId);
    if (!identity || cloudflareKeyId(identity.key) !== keyId) return fail("signature_agent_unknown");
    if (!identity.billingIdentifier) return fail("payment_failed");
    const required = options.allowAuthorityOnly ? components : [...components, { name: "@method" }, { name: "@target-uri" }];
    let valid = false;
    try {
      valid = await verifyHttpMessage(request, { label, components: required, tag, maxAgeSeconds: age, skewSeconds: skew,
        allowImplicitAlgorithm: true, async resolve(id) { return id === keyId ? { key: identity.key, algorithm: "ed25519" } : undefined; } });
    } catch { return fail("invalid_signature"); }
    if (!valid) return fail("invalid_signature");
    // Only signed values may identify the commitment: another label or spacing must not make it look new.
    const id = createHash("sha256").update(canonical({ origin, keyId, input: params, signature,
      payment: request.headers.get("payment-signature") })).digest("hex");
    return { id, billingIdentifier: identity.billingIdentifier, agent: origin, amount: ("amount" in context ? context.amount : undefined) ?? req.amount, asset: req.asset,
      url: request.url, timestamp: created };
  }
  /** A request may carry other signatures, but only one may identify the paying agent. */
  function agentSignature(request: Request): HttpSignature {
    let found: HttpSignature[];
    try { found = readHttpSignatures(request.headers).filter(({ values }) => ["web-bot-auth", "agent-browser-auth"].includes(String(values.tag))); }
    catch { return fail("invalid_signature"); }
    return found.length === 1 ? found[0]! : fail("invalid_signature");
  }
  function evidenceRequest(evidence: HttpRequestEvidence | undefined, payment: VerifyContext["payment"]): Request {
    if (!evidence || evidence.type !== "http:1" || !/^[A-Z]{1,20}$/.test(evidence.method) || !isObject(evidence.headers)) return fail("invalid_signature");
    let url: URL, request: Request;
    try {
      url = new URL(evidence.url);
      if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.hash || url.href !== evidence.url) return fail("invalid_signature");
      const names = ["signature-agent", "signature-input", "signature", "payment-signature"];
      if (Object.keys(evidence.headers).length !== names.length || names.some((name) =>
        typeof evidence.headers[name] !== "string" || !evidence.headers[name] || evidence.headers[name]!.length > 131072)) return fail("invalid_signature");
      request = new Request(url, { method: evidence.method, headers: evidence.headers });
      const decoded = parsePayment(decodeHeader(evidence.headers["payment-signature"]!));
      // The resource server restates defaults in `accepted` and describes the resource itself, so only its URL has to agree.
      if (decoded.x402Version !== 2 ||
          canonical(alignDefaults(decoded.accepted, payment.accepted, { defaultMethod, methods })) !== canonical(payment.accepted) ||
          canonical(decoded.payload) !== canonical(payment.payload) || canonical(decoded.extensions ?? {}) !== canonical(payment.extensions ?? {}) ||
          (decoded.resource !== undefined && decoded.resource.url !== payment.resource?.url)) return fail("invalid_payment_signature");
    } catch { return fail("invalid_payment_signature"); }
    return request;
  }
  const storeKey = (id: string) => "cloudflare:402:" + id;
  return {
    scheme: "batch-settlement", network: cloudflareNetwork, defaultMethod, methods,
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2) return fail("invalid_x402_version");
      terms(context.requirements);
      return { payload: { amount: context.requirements.amount, asset: context.requirements.asset } };
    },
    async verify(context) {
      const commitment = await check(context), key = storeKey(commitment.id);
      if (await options.store!.reference(key) !== undefined &&
          !await options.store!.isPending(key, Math.floor(Date.now() / 1000))) return fail("duplicate_settlement");
      return { isValid: true, payer: commitment.agent };
    },
    async settle(context) {
      const commitment = await check(context), key = storeKey(commitment.id), now = Math.floor(Date.now() / 1000), store = options.store!;
      if (await store.reference(key) === undefined) {
        const claim = await store.claim(key, now, now + age + skew + 60);
        if (!claim) return fail("duplicate_settlement");
        await store.markPending(key, claim, commitment.id);
      }
      const token = await store.resume(key, now);
      if (!token) return fail("duplicate_settlement");
      try { await options.record!(commitment); }
      catch { await store.markPending(key, token); return { success: false, transaction: commitment.id, network: cloudflareNetwork, errorReason: "settlement_pending" }; }
      return { success: true, transaction: "", network: cloudflareNetwork, payer: commitment.agent, amount: commitment.amount,
        asset: commitment.asset, extra: { timestamp: commitment.timestamp, commitmentId: commitment.id } };
    },
  };
}
