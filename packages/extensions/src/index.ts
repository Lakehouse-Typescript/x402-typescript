export * from "./bazaar.js";
export * from "./identifier.js";
export * from "./auth-hints.js";
export * from "./builder.js";
export * from "./siwx.js";
export * from "./artifacts.js";
export * from "./http-signatures.js";

import { validateIdentifier } from "./identifier.js";
import { validateBuilderEcho } from "./builder.js";
import type { PaymentPayload, PaymentRequired } from "@x402-typescript/core";

export function validateExtensions(required: PaymentRequired, payment: PaymentPayload): void {
  validateIdentifier(required, payment);
  validateBuilderEcho(required, payment);
}
