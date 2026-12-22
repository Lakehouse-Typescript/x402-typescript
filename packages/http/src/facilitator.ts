import {
  LegacyNetworks, PaymentError, PaymentFacilitator, isObject, normalizeLegacyRequirements,
  parsePayment, parseRequired, parseRequirements, parseSettlement, parseSupported, parseVerify,
  toLegacyPayment, toLegacyRequired,
} from "@x402-typescript/core";
import type {
  FacilitatorPort, LegacyPaymentPayload, PaymentPayload, PaymentRequirements, ResourceInfo,
  Settlement, SettlementOptions, Supported, VerifyResult,
} from "@x402-typescript/core";
import { jsonResponse, readJson } from "./wire.js";

export interface FacilitatorHttpOptions {
  fetch?: typeof globalThis.fetch;
  headers?: () => HeadersInit | Promise<HeadersInit>;
  timeoutMs?: number;
  legacyNetworks?: LegacyNetworks;
}

export class HttpFacilitator implements FacilitatorPort {
  private readonly base: string;
  private readonly fetcher: typeof globalThis.fetch;
  private readonly networks: LegacyNetworks;

  constructor(baseUrl: string, private readonly options: FacilitatorHttpOptions = {}) {
    const url = new URL(baseUrl);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.search || url.hash) {
      throw new PaymentError("invalid_facilitator_url");
    }
    this.base = url.href.replace(/\/$/, "");
    this.fetcher = options.fetch ?? globalThis.fetch;
    this.networks = options.legacyNetworks ?? new LegacyNetworks();
  }

  private async request(path: string, body?: unknown): Promise<unknown> {
    const headers = new Headers(await this.options.headers?.());
    if (body !== undefined) headers.set("content-type", "application/json");
    const response = await this.fetcher(this.base + path, {
      method: body === undefined ? "GET" : "POST",
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(this.options.timeoutMs ?? 30_000),
      redirect: "error",
    });
    if (!response.ok) throw new PaymentError("facilitator_http_error", `Facilitator returned HTTP ${response.status}`);
    return readJson(new Request(response.url || this.base, {
      method: "POST", body: response.body, duplex: "half",
    } as RequestInit));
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

  async verify(payment: PaymentPayload, requirements: PaymentRequirements, version: 1 | 2 = 2): Promise<VerifyResult> {
    return parseVerify(await this.request("/verify", this.envelope(payment, requirements, version)));
  }

  async settle(payment: PaymentPayload, requirements: PaymentRequirements, options: SettlementOptions = {}): Promise<Settlement> {
    const version = options.version ?? 2;
    const result = await this.request("/settle", this.envelope(payment, requirements, version));
    if (version === 1 && isObject(result) && typeof result.network === "string") {
      return parseSettlement({ ...result, network: this.networks.normalize(result.network) });
    }
    return parseSettlement(result);
  }
}

interface Envelope {
  payment: PaymentPayload;
  requirements: PaymentRequirements;
  version: 1 | 2;
}

function parseEnvelope(value: unknown, networks: LegacyNetworks): Envelope {
  if (!isObject(value) || (value.x402Version !== 1 && value.x402Version !== 2)) {
    throw new PaymentError("invalid_x402_version");
  }
  const payment = parsePayment(value.paymentPayload);
  if (payment.x402Version !== value.x402Version) throw new PaymentError("invalid_x402_version");
  if (payment.x402Version === 2) {
    return { payment, requirements: parseRequirements(value.paymentRequirements), version: 2 };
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
  return { payment: normalized, requirements, version: 1 };
}

export function facilitatorHandler(
  facilitator: PaymentFacilitator,
  options: { networks?: LegacyNetworks; maxBodyBytes?: number; prefix?: string } = {},
): (request: Request) => Promise<Response> {
  const networks = options.networks ?? new LegacyNetworks();
  const prefix = (options.prefix ?? "").replace(/\/$/, "");
  return async (request) => {
    const path = new URL(request.url).pathname;
    if (path === prefix + "/supported" && request.method === "GET") return jsonResponse(await facilitator.supported());
    if (![prefix + "/verify", prefix + "/settle"].includes(path)) return jsonResponse({ error: "not_found" }, 404);
    if (request.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
    try {
      const { payment, requirements, version } = parseEnvelope(await readJson(request, options.maxBodyBytes), networks);
      if (path.endsWith("/verify")) return jsonResponse(await facilitator.verify(payment, requirements));
      const result = await facilitator.settle(payment, requirements, { version });
      return jsonResponse(version === 1 ? { ...result, network: networks.name(result.network as typeof requirements.network) } : result);
    } catch (error) {
      const code = error instanceof PaymentError ? error.code : "invalid_payload";
      return jsonResponse({ error: code }, code === "request_too_large" ? 413 : 400);
    }
  };
}
