import { PaymentError } from "./errors.js";
import { canonical, isAtomicAmount, isObject } from "./validation.js";
import type { PaymentPayload, PaymentRequirements, Settlement } from "./types.js";

export function isNearIntents(requirements: PaymentRequirements): boolean {
  const extra = requirements.extra;
  return requirements.scheme === "exact" && extra?.assetTransferMethod === "transaction-proof" &&
    extra.bindingMode === "instrument" && extra.assetDeliveryMethod === "near-intents" && extra.paymentFlow === "upfront";
}

export function matchesNearIntents(payment: PaymentPayload, server: PaymentRequirements): boolean {
  const accepted = payment.accepted, extra = accepted.extra;
  if (!isNearIntents(server) || !isNearIntents(accepted) || server.payTo !== "x402:unresolved" ||
      !payment.resource?.url || !extra || !server.extra || server.extra.operationToken !== undefined ||
      server.extra.refundDeadline !== undefined || server.extra.depositMemo !== undefined) return false;
  const { operationToken, refundDeadline, depositMemo, ...common } = extra;
  const quote = payment.payload.type === "quote";
  if (quote ? accepted.payTo !== "x402:unresolved" || operationToken !== undefined || refundDeadline !== undefined || depositMemo !== undefined
    : accepted.payTo === "x402:unresolved" || typeof operationToken !== "string" || !operationToken ||
      typeof refundDeadline !== "string" || !Number.isFinite(Date.parse(refundDeadline)) ||
      (depositMemo !== undefined && typeof depositMemo !== "string")) return false;
  if (quote ? typeof payment.payload.refundTo !== "string" : typeof payment.payload.transactionId !== "string") return false;
  return canonical({ ...accepted, amount: server.amount, payTo: server.payTo, extra: common }) === canonical(server);
}

export function applyNearIntentsQuote(server: PaymentRequirements, settlement: Settlement): PaymentRequirements {
  const quote = settlement.extra;
  if (!isNearIntents(server) || settlement.success || settlement.errorReason !== "requirements_unresolved" ||
      settlement.network !== server.network || !isObject(quote) || typeof quote.depositAddress !== "string" ||
      !quote.depositAddress || quote.depositAddress === "x402:unresolved" || !isAtomicAmount(quote.amountIn) ||
      BigInt(quote.amountIn) < 1n || typeof quote.refundDeadline !== "string" || !Number.isFinite(Date.parse(quote.refundDeadline)) ||
      typeof quote.operationToken !== "string" || !quote.operationToken ||
      (quote.depositMemo !== undefined && typeof quote.depositMemo !== "string")) {
    throw new PaymentError("invalid_exact_near_intents_quote_unavailable");
  }
  return { ...server, payTo: quote.depositAddress, amount: quote.amountIn,
    extra: { ...server.extra, refundDeadline: quote.refundDeadline, operationToken: quote.operationToken,
      ...(quote.depositMemo === undefined ? {} : { depositMemo: quote.depositMemo }) } };
}
