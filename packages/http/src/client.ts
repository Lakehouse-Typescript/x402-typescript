import { type PaymentClient, PaymentError, isNearIntents, isObject, matchesNearIntents, parseLegacySettlement, parseRequired, parseSettlement } from "x402-typescript-core";
import type { PaymentMessage, RequiredMessage, Settlement } from "x402-typescript-core";
import { requestScheduler, type HttpConcurrencyOptions } from "./concurrency.js";
import { decodeHeader, encodeHeader, readJson } from "./wire.js";
import { verifyHttpChallenge } from "./binding.js";

export const headers = {
  required: "payment-required",
  signature: "payment-signature",
  response: "payment-response",
  legacySignature: "x-payment",
  legacyResponse: "x-payment-response",
} as const;

function discardBody(response: Response): void {
  // A tee may wait for its other branch. Cleanup must never block a retry or change its outcome.
  void response.body?.cancel().catch(() => {});
}

/** An undefined result passes the original 402 back to the caller, who still needs its body. */
async function forRetry<T>(response: Response, read: () => Promise<T>): Promise<T> {
  let keep = false;
  try {
    const result = await read();
    keep = result === undefined;
    return result;
  } finally {
    if (!keep) discardBody(response);
  }
}

/** Reads an x402 challenge, or nothing when the 402 response belongs to another payment system. */
async function findRequired(response: Response): Promise<RequiredMessage | undefined> {
  const header = response.headers.get(headers.required);
  if (header !== null) {
    const parsed = parseRequired(decodeHeader(header), { skipUnreadable: true });
    if (parsed.x402Version !== 2) throw new PaymentError("invalid_x402_version");
    return parsed;
  }
  let value: unknown;
  try { value = await readJson(response.clone(), 1_048_576); }
  catch (error) {
    if (error instanceof PaymentError) return undefined;
    throw error;
  }
  if (!isObject(value) || value.x402Version === undefined) return undefined;
  if (value.x402Version !== 1) throw new PaymentError("missing_payment_required_header");
  return parseRequired(value, { skipUnreadable: true });
}

export async function readRequired(response: Response): Promise<RequiredMessage> {
  if (response.status !== 402) throw new PaymentError("payment_required_expected");
  const required = await findRequired(response);
  if (!required) throw new PaymentError("missing_payment_required_header");
  return required;
}

export function readSettlement(response: Response): Settlement | undefined {
  const value = response.headers.get(headers.response) ?? response.headers.get(headers.legacyResponse);
  if (value === null) return undefined;
  const decoded = decodeHeader(value);
  return response.headers.has(headers.response) ? parseSettlement(decoded) : parseLegacySettlement(decoded);
}

function withoutFragment(url: string): string {
  const result = new URL(url);
  result.hash = "";
  return result.href;
}

/** The request to pay for: the original one, or its target when a safe request was redirected within its origin. */
function payableRequest(request: Request, response: Response): Request {
  if (!response.url || withoutFragment(response.url) === withoutFragment(request.url)) return request;
  if (!["GET", "HEAD"].includes(request.method) || new URL(response.url).origin !== new URL(request.url).origin) {
    throw new PaymentError("redirected_payment_request");
  }
  return new Request(response.url, request);
}

export interface FetchOptions extends HttpConcurrencyOptions {
  fetch?: typeof globalThis.fetch;
  signRequest?: (request: Request, payment: PaymentMessage) => Request | Promise<Request>;
  onSettlement?: (settlement: Settlement) => void | Promise<void>;
  /** Called when a paid response carries a receipt that cannot be read. The response is still returned. */
  onReceiptError?: (error: unknown, response: Response) => void | Promise<void>;
}

export function wrapFetch(client: PaymentClient, options: FetchOptions = {}): typeof globalThis.fetch {
  const fetcher = options.fetch ?? globalThis.fetch;
  const schedule = requestScheduler(options);
  const send = (request: Request, dispatch = () => fetcher(request)) =>
    schedule ? schedule(request.url, request.signal, dispatch) : dispatch();
  async function sendPayment(retry: Request, payment: PaymentMessage) {
    let dispatched = false;
    try {
      const outgoing = new Headers(retry.headers);
      outgoing.delete(headers.signature);
      outgoing.delete(headers.legacySignature);
      outgoing.set(payment.x402Version === 1 ? headers.legacySignature : headers.signature, encodeHeader(payment));
      // Following a redirect would send the payment elsewhere.
      let request = new Request(retry.clone(), { headers: outgoing, redirect: "manual" });
      if (options.signRequest) { request = await options.signRequest(request, payment); }
      return await send(request, () => {
        dispatched = true;
        return fetcher(request);
      });
    } catch (error) {
      if (!dispatched) { client.discardUnsent(payment); }
      throw error;
    }
  }
  return async (input, init) => {
    const request = new Request(input, init);
    const original = request.clone();
    const response = await send(request);
    if (response.status !== 402) return response;
    const required = await forRetry(response, () => findRequired(response));
    if (!required) return response;
    const retry = payableRequest(original, response);
    if (required.x402Version === 2) await verifyHttpChallenge(retry, required);
    const bindings = required.x402Version === 2 ? required.accepts.flatMap((item) =>
      item.extra?.requestBindingProfile === "http:1" && typeof item.extra.requestHash === "string"
        ? [{ profile: "http:1", hash: item.extra.requestHash }] : []) : [];
    let payment = await client.create(required, bindings);
    for (let step = 0; ; step++) {
      const paid = await sendPayment(retry, payment);
      if (step === 0 && paid.status === 402 && payment.x402Version === 2 &&
          payment.payload.type === "quote" && isNearIntents(payment.accepted)) {
        const quotePayment = payment;
        const resolved = await forRetry(paid, () => readRequired(paid));
        if (resolved.x402Version !== 2 || resolved.resource.url !== withoutFragment(retry.url)) throw new PaymentError("invalid_resource");
        await verifyHttpChallenge(retry, resolved);
        const quote = resolved.accepts.find((accepted) => accepted.extra?.operationToken &&
          matchesNearIntents({ ...quotePayment, accepted, payload: { transactionId: "unsubmitted" } }, quotePayment.accepted));
        if (!quote) throw new PaymentError("invalid_exact_near_intents_quote_unavailable");
        payment = await client.create({ ...resolved, accepts: [quote] }, bindings);
        continue;
      }
      if (step === 0 && paid.status === 402 && payment.x402Version === 2) {
        const refusal = await findRequired(paid).catch(() => undefined);
        const corrected = refusal && await forRetry(paid, () => client.correct(payment, refusal, bindings));
        if (corrected) {
          payment = corrected;
          continue;
        }
      }
      let settlement: Settlement | undefined;
      try { settlement = readSettlement(paid); }
      catch (error) { await options.onReceiptError?.(error, paid); }
      if (settlement) {
        await client.acceptSettlement(payment, settlement);
        await options.onSettlement?.(settlement);
      }
      return paid;
    }
  };
}
