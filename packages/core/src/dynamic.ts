import { PaymentError } from "./errors.js";
import { canonical, isObject } from "./validation.js";
import type { PaymentRequirements } from "./types.js";

export function matchesDynamicRequirements(
  accepted: PaymentRequirements, required: PaymentRequirements, fields: readonly string[],
): boolean {
  if (!fields.length) return false;
  const { extra: actual, ...a } = accepted, { extra: expected, ...b } = required;
  if (canonical(a) !== canonical(b)) return false;
  for (const [key, value] of Object.entries(expected ?? {})) {
    if (!fields.includes(key) && (actual?.[key] === undefined || canonical(actual[key]) !== canonical(value))) return false;
  }
  return true;
}

export function withDynamicRequirements(
  required: PaymentRequirements, accepted: PaymentRequirements, fields: readonly string[],
): PaymentRequirements {
  const extra = { ...required.extra };
  for (const key of fields) if (accepted.extra?.[key] !== undefined) extra[key] = accepted.extra[key];
  return { ...required, extra };
}

export function requestBindingDomain(requirements: PaymentRequirements): string {
  return requirements.scheme === "exact" && requirements.network.startsWith("lnbtc:")
    ? "x402:exact:lnbtc:bolt11" : "x402:exact:transaction-proof";
}

export function canonicalJcs(value: unknown): string {
  function check(item: unknown, depth: number): void {
    if (depth > 64) throw new PaymentError("invalid_request_binding");
    if (typeof item === "string") {
      for (let i = 0; i < item.length; i++) {
        const c = item.charCodeAt(i);
        if (c >= 0xd800 && c <= 0xdbff) {
          const next = item.charCodeAt(++i);
          if (!(next >= 0xdc00 && next <= 0xdfff)) throw new PaymentError("invalid_request_binding");
        } else if (c >= 0xdc00 && c <= 0xdfff) throw new PaymentError("invalid_request_binding");
      }
    } else if (Array.isArray(item)) item.forEach((entry) => check(entry, depth + 1));
    else if (isObject(item)) for (const [key, entry] of Object.entries(item)) { check(key, depth + 1); check(entry, depth + 1); }
  }
  check(value, 0);
  return canonical(value);
}
