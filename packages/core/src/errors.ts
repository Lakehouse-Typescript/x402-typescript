import type { Settlement } from "./types.js";

export class PaymentError extends Error {
  constructor(readonly code: string, message = code, options?: ErrorOptions) {
    super(message, options);
    this.name = "PaymentError";
  }
}

/**
 * Thrown when an operation fails after its buyer was charged, as can happen with the `upfront` flow.
 * `cause` is the original error, and `settlement` is the receipt to give the buyer.
 */
export class ChargedOperationError extends Error {
  constructor(readonly settlement: Settlement, cause: unknown) {
    super("The operation failed after the buyer was charged", { cause });
    this.name = "ChargedOperationError";
  }
}

/** The explanation of a typed error, or nothing when it only repeats the code or the error is unexpected. */
export function errorMessage(error: unknown): string | undefined {
  return error instanceof PaymentError && error.message !== error.code ? error.message : undefined;
}

export function errorCode(error: unknown, fallback: string): string {
  return error instanceof PaymentError ? error.code : fallback;
}

/** Match PaymentError and optionally narrow its code. */
export function isPaymentError<Code extends PaymentError["code"]>(
  error: unknown, code: Code, ...others: Code[]
): error is PaymentError & { readonly code: Code };
export function isPaymentError(
  error: unknown, ...codes: PaymentError["code"][]
): error is PaymentError;
export function isPaymentError(
  error: unknown, ...codes: PaymentError["code"][]
): error is PaymentError {
  return error instanceof PaymentError &&
    (codes.length === 0 || codes.includes(error.code));
}
