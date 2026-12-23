import { ChargedOperationError, PaymentError, ResourceServer, parsePayment, toLegacyRequired } from "@x402-typescript/core";
import type { ExecutionResult, PaymentPayload, PaymentRequired, RequiredMessage, Settlement } from "@x402-typescript/core";
import { headers } from "./client.js";
import { bindHttpRequirements, httpRequestEvidence } from "./binding.js";
import { decodeHeader, encodeHeader, jsonResponse, keepPrivate, mergeHeader } from "./wire.js";

export type RouteResolver = (request: Request) => PaymentRequired | undefined | Promise<PaymentRequired | undefined>;

export interface HttpServerOptions {
  version?: 1 | 2;
  /** Returns the atomic amount to charge for metered schemes. It receives a copy of the response, so reading the body is safe. */
  amount?: (response: Response, requirements: PaymentRequired["accepts"][number]) => string | Promise<string>;
  cors?: (origin: string) => boolean;
  /** Request headers that browsers may send in addition to `Content-Type` and the payment headers, such as `Authorization`. */
  allowHeaders?: readonly string[];
  maxHeaderLength?: number;
  bindPayment?: (request: Request, payment: PaymentPayload) => void | Promise<void>;
  /**
   * Creates the response when the handler throws after the buyer was charged, as can happen with the `upfront` flow.
   * The receipt is added to it. By default, the error is logged and the buyer receives a 500 response.
   */
  onChargedError?: (error: unknown, request: Request) => Response | Promise<Response>;
}

function corsHeaders(result: Headers, request: Request, allow?: (origin: string) => boolean): void {
  const origin = request.headers.get("origin");
  if (!origin || !allow?.(origin)) return;
  result.set("access-control-allow-origin", origin);
  mergeHeader(result, "vary", ["Origin"]);
  mergeHeader(result, "access-control-expose-headers", [headers.required, headers.response, headers.legacyResponse]);
}

function withHeaders(response: Response, change: (result: Headers) => void): Response {
  const result = new Headers(response.headers);
  change(result);
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers: result });
}

// The payment identifier specification asks for 400 instead of a new payment challenge.
function requiredStatus(required: RequiredMessage): number {
  return required.error === "payment_identifier_required" ? 400 : 402;
}

export function requiredResponse(required: RequiredMessage, settlement?: Settlement): Response {
  const result = new Headers({ "cache-control": "no-store" });
  if (required.x402Version === 2) result.set(headers.required, encodeHeader(required));
  if (settlement) result.set(required.x402Version === 1 ? headers.legacyResponse : headers.response, encodeHeader(settlement));
  return jsonResponse(required, requiredStatus(required), result);
}

export function paymentHandler(
  server: ResourceServer,
  resolve: RouteResolver,
  next: (request: Request) => Response | Promise<Response>,
  options: HttpServerOptions = {},
): (request: Request) => Promise<Response> {
  return async (request) => {
    if (request.method === "OPTIONS" && request.headers.has("access-control-request-method") &&
        options.cors?.(request.headers.get("origin") ?? "")) {
      const result = new Headers();
      corsHeaders(result, request, options.cors);
      result.set("access-control-allow-methods", request.headers.get("access-control-request-method")!);
      mergeHeader(result, "access-control-allow-headers", ["content-type", headers.signature, headers.legacySignature, ...options.allowHeaders ?? []]);
      result.set("access-control-max-age", "600");
      return new Response(null, { status: 204, headers: result });
    }
    const route = await resolve(request);
    if (!route) return withHeaders(await next(request), (result) => corsHeaders(result, request, options.cors));
    const refuse = (error: string): Response =>
      withHeaders(jsonResponse({ error }, 400), (result) => corsHeaders(result, request, options.cors));
    let required: PaymentRequired;
    try { required = await bindHttpRequirements(request, route); }
    catch (error) {
      if (error instanceof PaymentError) return refuse(error.code);
      throw error;
    }
    const modern = request.headers.get(headers.signature);
    const legacy = request.headers.get(headers.legacySignature);
    if (modern !== null && legacy !== null) return refuse("ambiguous_payment");
    const version = legacy !== null ? 1 : modern !== null ? 2 : options.version ?? 2;
    let payment;
    try {
      const raw = modern ?? legacy;
      if (raw !== null) {
        payment = parsePayment(decodeHeader(raw, options.maxHeaderLength));
        if (payment.x402Version !== version) throw new PaymentError("invalid_x402_version");
      }
    } catch (error) {
      return refuse(error instanceof PaymentError ? error.code : "invalid_payload");
    }
    const evidence = httpRequestEvidence(request);
    const paid = (response: Response, settlement: Settlement): Response => withHeaders(response, (outgoing) => {
      outgoing.set(version === 1 ? headers.legacyResponse : headers.response, encodeHeader(settlement));
      keepPrivate(outgoing);
      corsHeaders(outgoing, request, options.cors);
    });
    let result: ExecutionResult<Response>;
    try {
      result = await server.execute(required, payment, () => next(request), {
        version, ...(evidence ? { requestEvidence: evidence } : {}),
        ...(options.bindPayment ? { bindPayment: (p: PaymentPayload) => options.bindPayment!(request.clone(), p) } : {}),
        shouldSettle: (response) => response.status < 400,
        ...(options.amount ? { amount: (response: Response, terms: PaymentRequired["accepts"][number]) => options.amount!(response.clone(), terms) } : {}),
      });
    } catch (error) {
      if (!(error instanceof ChargedOperationError)) throw error;
      if (!options.onChargedError) console.error(error.cause);
      return paid(await options.onChargedError?.(error.cause, request) ?? jsonResponse({ error: "internal_error" }, 500), error.settlement);
    }
    if (result.status === "ok") return paid(result.value, result.settlement);
    if (result.status === "operation") return paid(jsonResponse({}), result.settlement);
    return withHeaders(result.status === "required" ? requiredResponse(result.required, result.settlement) : result.value,
      (outgoing) => corsHeaders(outgoing, request, options.cors));
  };
}

export function legacyRequiredResponse(required: PaymentRequired): Response {
  return requiredResponse(toLegacyRequired(required));
}
