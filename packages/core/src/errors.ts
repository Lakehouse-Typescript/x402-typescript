export class PaymentError extends Error {
  constructor(readonly code: string, message = code, options?: ErrorOptions) {
    super(message, options);
    this.name = "PaymentError";
  }
}

export function errorCode(error: unknown, fallback: string): string {
  return error instanceof PaymentError ? error.code : fallback;
}
