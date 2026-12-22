import { LegacyNetworks, PaymentClient, PaymentError, isNearIntents, isObject, matchesNearIntents, parseRequired, parseSettlement } from "@x402-typescript/core";
import type { RequiredMessage, Settlement } from "@x402-typescript/core";
import { decodeHeader, encodeHeader } from "./wire.js";
import { verifyHttpChallenge } from "./binding.js";

export const headers = {
  required: "payment-required",
  signature: "payment-signature",
  response: "payment-response",
  legacySignature: "x-payment",
  legacyResponse: "x-payment-response",
} as const;

export function readRequired(response: Response): Promise<RequiredMessage> {
  if (response.status !== 402) throw new PaymentError("payment_required_expected");
  const header = response.headers.get(headers.required);
  if (header !== null) {
    const parsed = parseRequired(decodeHeader(header));
    if (parsed.x402Version !== 2) throw new PaymentError("invalid_x402_version");
    return Promise.resolve(parsed);
  }
  return response.clone().json().then((value: unknown) => {
    const parsed = parseRequired(value);
    if (parsed.x402Version !== 1) throw new PaymentError("missing_payment_required_header");
    return parsed;
  });
}

export function readSettlement(response: Response): Settlement | undefined {
  const value = response.headers.get(headers.response) ?? response.headers.get(headers.legacyResponse);
  if (value === null) return undefined;
  const decoded = decodeHeader(value);
  if (response.headers.has(headers.legacyResponse) && isObject(decoded) && typeof decoded.network === "string") {
    return parseSettlement({ ...decoded, network: new LegacyNetworks().normalize(decoded.network) });
  }
  return parseSettlement(decoded);
}

export interface FetchOptions {
  fetch?: typeof globalThis.fetch;
  onSettlement?: (settlement: Settlement) => void | Promise<void>;
}

export function wrapFetch(client: PaymentClient, options: FetchOptions = {}): typeof globalThis.fetch {
  const fetcher = options.fetch ?? globalThis.fetch;
  return async (input, init) => {
    const request = new Request(input, init);
    const retry = request.clone();
    const response = await fetcher(request);
    if (response.status !== 402) return response;
    if (response.url && response.url !== retry.url) throw new PaymentError("redirected_payment_request");
    const required = await readRequired(response);
    if (required.x402Version === 2) await verifyHttpChallenge(retry, required);
    let payment = await client.create(required);
    for (let step = 0; ; step++) {
      const outgoing = new Headers(retry.headers);
      outgoing.delete(headers.signature);
      outgoing.delete(headers.legacySignature);
      outgoing.set(payment.x402Version === 1 ? headers.legacySignature : headers.signature, encodeHeader(payment));
      const paid = await fetcher(new Request(retry.clone(), { headers: outgoing, redirect: "error" }));
      if (step === 0 && paid.status === 402 && payment.x402Version === 2 &&
          payment.payload.type === "quote" && isNearIntents(payment.accepted)) {
        const quotePayment = payment;
        const resolved = await readRequired(paid);
        if (resolved.x402Version !== 2 || resolved.resource.url !== retry.url) throw new PaymentError("invalid_resource");
        await verifyHttpChallenge(retry, resolved);
        const quote = resolved.accepts.find((accepted) => accepted.extra?.operationToken &&
          matchesNearIntents({ ...quotePayment, accepted, payload: { transactionId: "unsubmitted" } }, quotePayment.accepted));
        if (!quote) throw new PaymentError("invalid_exact_near_intents_quote_unavailable");
        payment = await client.create({ ...resolved, accepts: [quote] });
        continue;
      }
      const settlement = readSettlement(paid);
      if (settlement) {
        await client.acceptSettlement(payment, settlement);
        await options.onSettlement?.(settlement);
      }
      return paid;
    }
  };
}
