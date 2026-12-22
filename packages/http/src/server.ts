import { PaymentError, ResourceServer, parsePayment, toLegacyRequired } from "@x402-typescript/core";
import type { PaymentRequired, RequiredMessage, Settlement } from "@x402-typescript/core";
import { headers } from "./client.js";
import { bindHttpRequirements } from "./binding.js";
import { decodeHeader, encodeHeader, jsonResponse, mergeHeader } from "./wire.js";

export type RouteResolver = (request: Request) => PaymentRequired | undefined | Promise<PaymentRequired | undefined>;

export interface HttpServerOptions {
  version?: 1 | 2;
  amount?: (response: Response, requirements: PaymentRequired["accepts"][number]) => string | Promise<string>;
  cors?: (origin: string) => boolean;
  maxHeaderLength?: number;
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

export function requiredResponse(required: RequiredMessage, settlement?: Settlement): Response {
  const result = new Headers({ "cache-control": "no-store" });
  if (required.x402Version === 2) result.set(headers.required, encodeHeader(required));
  if (settlement) result.set(required.x402Version === 1 ? headers.legacyResponse : headers.response, encodeHeader(settlement));
  return jsonResponse(required, 402, result);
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
      mergeHeader(result, "access-control-allow-headers", ["content-type", headers.signature, headers.legacySignature]);
      result.set("access-control-max-age", "600");
      return new Response(null, { status: 204, headers: result });
    }
    const route = await resolve(request);
    if (!route) return withHeaders(await next(request), (result) => corsHeaders(result, request, options.cors));
    const required = await bindHttpRequirements(request, route);
    const modern = request.headers.get(headers.signature);
    const legacy = request.headers.get(headers.legacySignature);
    if (modern !== null && legacy !== null) return jsonResponse({ error: "ambiguous_payment" }, 400);
    const version = legacy !== null ? 1 : modern !== null ? 2 : options.version ?? 2;
    let payment;
    try {
      const raw = modern ?? legacy;
      if (raw !== null) {
        payment = parsePayment(decodeHeader(raw, options.maxHeaderLength));
        if (payment.x402Version !== version) throw new PaymentError("invalid_x402_version");
      }
    } catch (error) {
      return withHeaders(jsonResponse({ error: error instanceof PaymentError ? error.code : "invalid_payload" }, 400),
        (result) => corsHeaders(result, request, options.cors));
    }
    const result = await server.execute(required, payment, () => next(request), {
      version,
      shouldSettle: (response) => response.status < 400,
      ...(options.amount ? { amount: options.amount } : {}),
    });
    let response: Response;
    if (result.status === "required") response = requiredResponse(result.required, result.settlement);
    else if (result.status === "operation") response = jsonResponse({}, 200, { [headers.response]: encodeHeader(result.settlement) });
    else if (result.status === "unsettled") response = result.value;
    else {
      response = withHeaders(result.value, (outgoing) => {
        outgoing.set(version === 1 ? headers.legacyResponse : headers.response, encodeHeader(result.settlement));
      });
    }
    return withHeaders(response, (outgoing) => corsHeaders(outgoing, request, options.cors));
  };
}

export function legacyRequiredResponse(required: PaymentRequired): Response {
  return requiredResponse(toLegacyRequired(required));
}
