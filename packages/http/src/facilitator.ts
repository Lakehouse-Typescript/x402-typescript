import {
  LegacyNetworks, PaymentError, PaymentFacilitator, isObject, normalizeLegacyRequirements,
  parseLegacySettlement, parsePayment, parseRequired, parseRequirements, parseSettlement, parseSupported, parseVerify,
  toLegacyPayment, toLegacyRequired,
} from "@x402-typescript/core";
import type {
  FacilitatorPort, HttpRequestEvidence, LegacyPaymentPayload, PaymentPayload, PaymentRequirements, ResourceInfo,
  JsonObject, Network, Settlement, SettlementOptions, Supported, SupportedKind, VerifyResult,
} from "@x402-typescript/core";
import { requestScheduler, type HttpConcurrencyOptions } from "./concurrency.js";
import { decodeHeader, encodeHeader, jsonResponse, readJson } from "./wire.js";

const extensionResponsesHeader = "extension-responses";
const facilitatorBodyLimit = 1_048_576;

export interface FacilitatorHttpOptions extends HttpConcurrencyOptions {
  fetch?: typeof globalThis.fetch;
  headers?: () => HeadersInit | Promise<HeadersInit>;
  /** How long to wait for an answer. The default of 120 seconds leaves time for on-chain confirmation. */
  timeoutMs?: number;
  legacyNetworks?: LegacyNetworks;
}

export class HttpFacilitator implements FacilitatorPort {
  private readonly base: string;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly networks: LegacyNetworks;
  private readonly schedule: ReturnType<typeof requestScheduler>;

  constructor(baseUrl: string, private readonly options: FacilitatorHttpOptions = {}) {
    const url = new URL(baseUrl);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
      throw new PaymentError("invalid_facilitator_url");
    }
    this.base = url.href.replace(/\/$/, "");
    this.schedule = requestScheduler(options);
    this.fetcher = options.fetch ?? globalThis.fetch;
    this.networks = options.legacyNetworks ?? new LegacyNetworks();
  }

  private async request(path: string, body?: unknown, outcome?: "isValid" | "success"): Promise<unknown> {
    const signal = AbortSignal.timeout(this.options.timeoutMs ?? 120_000);
    // Header providers and custom fetch implementations may never observe the deadline.
    // Reject inside the scheduler so a timeout also hands the slot to the next waiter.
    const send = () => new Promise<unknown>((resolve, reject) => {
      signal.throwIfAborted();
      const abort = () => reject(signal.reason);
      signal.addEventListener("abort", abort, { once: true });
      this.send(path, signal, body, outcome).then(resolve, reject)
        .finally(() => signal.removeEventListener("abort", abort));
    });
    return this.schedule ? this.schedule(this.base, signal, send) : send();
  }

  private async send(path: string, signal: AbortSignal, body?: unknown, outcome?: "isValid" | "success"): Promise<unknown> {
    const headers = new Headers(await this.options.headers?.());
    signal.throwIfAborted();
    if (body !== undefined) headers.set("content-type", "application/json");
    const response = await this.fetcher(this.base + path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal,
      redirect: "error",
    });
    if (signal.aborted) {
      // A custom fetch can still return a response after the caller timed out.
      void response.body?.cancel().catch(() => {});
      signal.throwIfAborted();
    }
    if (!response.ok) {
      if (!outcome) void response.body?.cancel().catch(() => {});
      // Some facilitators report a refused payment with an error status. An error status never means success.
      const refusal = outcome ? await readJson(response, facilitatorBodyLimit, signal).catch(() => undefined) : undefined;
      if (!outcome || !isObject(refusal) || refusal[outcome] !== false) {
        throw new PaymentError("facilitator_http_error", `Facilitator returned HTTP ${response.status}`);
      }
      return refusal;
    }
    const result = await readJson(response, facilitatorBodyLimit, signal);
    if (!outcome || !isObject(result)) return result;
    const { extensionResponses: _untrusted, ...rest } = result;
    const responses = readExtensionResponses(response);
    return responses ? { ...rest, extensionResponses: responses } : rest;
  }

  private envelope(payment: PaymentPayload, requirements: PaymentRequirements, version: 1 | 2): unknown {
    if (version === 2) return { x402Version: 2, paymentPayload: payment, paymentRequirements: requirements };
    if (!payment.resource) throw new PaymentError("invalid_resource");
    const required = toLegacyRequired({ x402Version: 2, resource: payment.resource, accepts: [requirements] }, this.networks);
    return { x402Version: 1, paymentPayload: toLegacyPayment(payment, this.networks), paymentRequirements: required.accepts[0] };
  }

  async supported(): Promise<Supported> {
    return parseSupported(await this.request("/supported"));
  }

  async verify(payment: PaymentPayload, requirements: PaymentRequirements, version: 1 | 2 = 2, requestEvidence?: HttpRequestEvidence): Promise<VerifyResult> {
    const envelope = this.envelope(payment, requirements, version);
    return parseVerify(await this.request("/verify", requestEvidence && isObject(envelope) ? { ...envelope, requestEvidence } : envelope, "isValid"));
  }

  async settle(payment: PaymentPayload, requirements: PaymentRequirements, options: SettlementOptions = {}): Promise<Settlement> {
    const version = options.version ?? 2;
    const envelope = this.envelope(payment, requirements, version);
    const result = await this.request("/settle", isObject(envelope) ? { ...envelope, ...(options.amount !== undefined ? { amount: options.amount } : {}),
      ...(options.phase ? { phase: options.phase } : {}), ...(options.requestEvidence ? { requestEvidence: options.requestEvidence } : {}) } : envelope, "success");
    const settlement = version === 1 ? parseLegacySettlement(result, this.networks, requirements.network) : parseSettlement(result, requirements.network);
    return settlement.network ? settlement : { ...settlement, network: requirements.network };
  }
}

function readExtensionResponses(response: Response): JsonObject | undefined {
  const header = response.headers.get(extensionResponsesHeader);
  if (header === null) return undefined;
  try {
    const value = decodeHeader(header);
    return isObject(value) ? value : undefined;
  } catch { return undefined; }
}

function legacyKinds(kinds: readonly SupportedKind[], networks: LegacyNetworks): SupportedKind[] {
  return kinds.flatMap((kind) => {
    const name = networks.name(kind.network as Network);
    return kind.x402Version === 2 && kind.scheme === "exact" && kind.extra?.assetTransferMethod === undefined && name !== kind.network
      ? [{ ...kind, x402Version: 1, network: name }] : [];
  });
}

function resultResponse({ extensionResponses, ...result }: VerifyResult | Settlement): Response {
  return jsonResponse(result, 200, extensionResponses ? { [extensionResponsesHeader]: encodeHeader(extensionResponses) } : undefined);
}

interface Envelope {
  payment: PaymentPayload;
  requirements: PaymentRequirements;
  version: 1 | 2;
  options: SettlementOptions;
}

function parseEnvelope(value: unknown, networks: LegacyNetworks): Envelope {
  if (!isObject(value) || (value.x402Version !== 1 && value.x402Version !== 2)) {
    throw new PaymentError("invalid_x402_version");
  }
  const options: SettlementOptions = { version: value.x402Version };
  if (value.amount !== undefined) {
    if (typeof value.amount !== "string") throw new PaymentError("invalid_payment_requirements");
    options.amount = value.amount;
  }
  if (value.phase !== undefined) {
    if (value.phase !== "deposit" && value.phase !== "charge" && value.phase !== "cancel") throw new PaymentError("invalid_payment_requirements");
    options.phase = value.phase;
  }
  if (value.requestEvidence !== undefined) {
    const e = value.requestEvidence;
    if (!isObject(e) || e.type !== "http:1" || typeof e.method !== "string" || !/^[A-Z]{1,20}$/.test(e.method) ||
        typeof e.url !== "string" || e.url.length > 8192 || !isObject(e.headers) ||
        Object.entries(e.headers).some(([key, item]) => !["signature-agent", "signature-input", "signature", "payment-signature"].includes(key) ||
          typeof item !== "string" || item.length > 131072 || /[\r\n]/.test(item))) throw new PaymentError("invalid_request_evidence");
    options.requestEvidence = e as unknown as HttpRequestEvidence;
  }
  const payment = parsePayment(value.paymentPayload);
  if (payment.x402Version !== value.x402Version) throw new PaymentError("invalid_x402_version");
  if (payment.x402Version === 2) {
    return { payment, requirements: parseRequirements(value.paymentRequirements), version: 2, options };
  }
  const raw = value.paymentRequirements;
  if (!isObject(raw)) throw new PaymentError("invalid_payment_requirements");
  const message = parseRequired({ x402Version: 1, error: "", accepts: [raw] });
  if (message.x402Version !== 1) throw new PaymentError("invalid_payment_requirements");
  const legacy = message.accepts[0]!;
  const requirements = normalizeLegacyRequirements(legacy, networks);
  if (payment.scheme !== requirements.scheme || networks.normalize(payment.network) !== requirements.network) {
    throw new PaymentError("invalid_payment_requirements");
  }
  const resource: ResourceInfo = { url: legacy.resource, description: legacy.description };
  const normalized: PaymentPayload = {
    x402Version: 2, resource, accepted: requirements, payload: (payment as LegacyPaymentPayload).payload,
  };
  return { payment: normalized, requirements, version: 1, options };
}

export function facilitatorHandler(
  facilitator: PaymentFacilitator,
  options: { networks?: LegacyNetworks; maxBodyBytes?: number; prefix?: string } = {},
): (request: Request) => Promise<Response> {
  const networks = options.networks ?? new LegacyNetworks();
  const prefix = (options.prefix ?? "").replace(/\/$/, "");
  return async (request) => {
    const path = new URL(request.url).pathname;
    if (path === prefix + "/supported" && request.method === "GET") {
      const supported = await facilitator.supported();
      return jsonResponse({ ...supported, kinds: [...supported.kinds, ...legacyKinds(supported.kinds, networks)] });
    }
    if (![prefix + "/verify", prefix + "/settle"].includes(path)) return jsonResponse({ error: "not_found" }, 404);
    if (request.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
    let body: unknown;
    try {
      body = await readJson(request, options.maxBodyBytes);
      const { payment, requirements, version, options: settlementOptions } = parseEnvelope(body, networks);
      if (path.endsWith("/verify")) return resultResponse(await facilitator.verify(payment, requirements, version, settlementOptions.requestEvidence));
      const result = await facilitator.settle(payment, requirements, settlementOptions);
      return resultResponse(version === 1 ? { ...result, network: networks.name(result.network as typeof requirements.network) } : result);
    } catch (error) {
      const code = error instanceof PaymentError ? error.code : "invalid_payload";
      const terms = isObject(body) && isObject(body.paymentRequirements) ? body.paymentRequirements : {};
      return jsonResponse({
        error: code,
        ...(path.endsWith("/verify") ? { isValid: false, invalidReason: code } :
          { success: false, errorReason: code, transaction: "", network: typeof terms.network === "string" ? terms.network : "" }),
      }, code === "request_too_large" ? 413 : 400);
    }
  };
}
