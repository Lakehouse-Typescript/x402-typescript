import { PaymentError } from "./errors.js";
import { sanitizeResourceServiceMetadata } from "./metadata.js";
import type {
  JsonObject, LegacyPaymentPayload, LegacyPaymentRequired, LegacyRequirements, Network,
  PaymentPayload, PaymentRequired, PaymentRequirements, RequiredMessage, PaymentMessage,
  ResourceInfo, Settlement, VerifyResult, Supported,
} from "./types.js";

export function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalid(code: string): never {
  throw new PaymentError(code);
}

export function isNetwork(value: unknown): value is Network {
  return typeof value === "string" && /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/.test(value);
}

export function isAtomicAmount(value: unknown): value is string {
  return typeof value === "string" && /^(0|[1-9][0-9]*)$/.test(value);
}

export function isDecimalAmount(value: unknown): value is string {
  return typeof value === "string" && value.length <= 192 && /^(0|[1-9][0-9]*)(\.[0-9]+)?$/.test(value);
}

export function isPaymentAmount(value: unknown, network: string, asset?: string): value is string {
  return isAtomicAmount(value) || (network.startsWith("xrpl:") && asset !== "XRP" && isDecimalAmount(value));
}

export function compareAmounts(left: string, right: string): -1 | 0 | 1 {
  if (!isDecimalAmount(left) || !isDecimalAmount(right)) return invalid("invalid_amount");
  const [li = "", lf = ""] = left.split(".");
  const [ri = "", rf = ""] = right.split(".");
  if (li.length !== ri.length) return li.length < ri.length ? -1 : 1;
  if (li !== ri) return li < ri ? -1 : 1;
  const width = Math.max(lf.length, rf.length);
  const a = lf.padEnd(width, "0"), b = rf.padEnd(width, "0");
  return a === b ? 0 : a < b ? -1 : 1;
}

function text(value: unknown): value is string {
  return typeof value === "string" && value.length > 0;
}

function optionalString(value: unknown): boolean {
  return value === undefined || typeof value === "string";
}

function optionalObject(value: unknown): boolean {
  return value === undefined || isObject(value);
}

function timeout(value: unknown): boolean {
  return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

export function parseResource(value: unknown): ResourceInfo {
  if (!isObject(value) || !text(value.url) || !optionalString(value.description) || !optionalString(value.mimeType)) {
    return invalid("invalid_resource");
  }
  return sanitizeResourceServiceMetadata(value as unknown as ResourceInfo);
}

export function parseRequirements(value: unknown): PaymentRequirements {
  if (!isObject(value) || !text(value.scheme) || !isNetwork(value.network) ||
      !isPaymentAmount(value.amount, value.network, typeof value.asset === "string" ? value.asset : undefined) || !text(value.asset) || !text(value.payTo) ||
      !timeout(value.maxTimeoutSeconds) || !optionalObject(value.extra)) {
    return invalid("invalid_payment_requirements");
  }
  return value as unknown as PaymentRequirements;
}

export function parseLegacyRequirements(value: unknown): LegacyRequirements {
  if (!isObject(value) || !text(value.scheme) || !text(value.network) ||
      !isAtomicAmount(value.maxAmountRequired) || !text(value.asset) || !text(value.payTo) ||
      !text(value.resource) || typeof value.description !== "string" || !timeout(value.maxTimeoutSeconds) ||
      !optionalString(value.mimeType) || !optionalObject(value.extra) ||
      (value.outputSchema !== null && !optionalObject(value.outputSchema))) {
    return invalid("invalid_payment_requirements");
  }
  return value as unknown as LegacyRequirements;
}

export function parseRequired(value: unknown): RequiredMessage {
  if (!isObject(value) || !Array.isArray(value.accepts) || !optionalString(value.error)) {
    return invalid("invalid_payment_required");
  }
  if (value.x402Version === 1) {
    if (typeof value.error !== "string") return invalid("invalid_payment_required");
    value.accepts.forEach(parseLegacyRequirements);
    return value as unknown as LegacyPaymentRequired;
  }
  if (value.x402Version !== 2) return invalid("invalid_x402_version");
  const resource = parseResource(value.resource);
  value.accepts.forEach(parseRequirements);
  if (!optionalObject(value.extensions)) return invalid("invalid_payment_required");
  return { ...value, resource } as unknown as PaymentRequired;
}

export function parsePayment(value: unknown): PaymentMessage {
  if (!isObject(value) || !isObject(value.payload)) return invalid("invalid_payload");
  if (value.x402Version === 1) {
    if (!text(value.scheme) || !text(value.network)) return invalid("invalid_payload");
    return value as unknown as LegacyPaymentPayload;
  }
  if (value.x402Version !== 2) return invalid("invalid_x402_version");
  parseRequirements(value.accepted);
  const resource = value.resource === undefined ? undefined : parseResource(value.resource);
  if (!optionalObject(value.extensions)) return invalid("invalid_payload");
  return { ...value, ...(resource ? { resource } : {}) } as unknown as PaymentPayload;
}

export function parseVerify(value: unknown): VerifyResult {
  if (!isObject(value) || typeof value.isValid !== "boolean" ||
      !optionalString(value.invalidReason) || !optionalString(value.invalidMessage) ||
      !optionalString(value.payer) || !optionalObject(value.extensions) || !optionalObject(value.extra)) {
    return invalid("invalid_verify_response");
  }
  return value as unknown as VerifyResult;
}

export function parseSettlement(value: unknown): Settlement {
  if (!isObject(value) || typeof value.success !== "boolean" || typeof value.transaction !== "string" ||
      !isNetwork(value.network) || !optionalString(value.errorReason) || !optionalString(value.errorMessage) ||
      !optionalString(value.payer) || !optionalString(value.asset) || !optionalObject(value.extra) ||
      (value.amount !== undefined && value.amount !== "" && !isPaymentAmount(value.amount, value.network, typeof value.asset === "string" ? value.asset : undefined)) ||
      !optionalObject(value.extensions) || (value.errorReason === "settlement_pending" && !value.transaction)) {
    return invalid("invalid_settle_response");
  }
  return value as unknown as Settlement;
}

export function parseSupported(value: unknown): Supported {
  if (!isObject(value) || !Array.isArray(value.kinds) || !Array.isArray(value.extensions) ||
      !value.extensions.every((item) => typeof item === "string") || !isObject(value.signers)) {
    return invalid("invalid_supported_response");
  }
  for (const kind of value.kinds) {
    if (!isObject(kind) || !Number.isSafeInteger(kind.x402Version) || !text(kind.scheme) ||
        !isNetwork(kind.network) || !optionalObject(kind.extra)) return invalid("invalid_supported_response");
  }
  for (const addresses of Object.values(value.signers)) {
    if (!Array.isArray(addresses) || !addresses.every((item) => typeof item === "string")) return invalid("invalid_supported_response");
  }
  return value as unknown as Supported;
}

export function canonical(value: unknown, depth = 0): string {
  if (depth > 64) return invalid("invalid_json");
  if (value === null || typeof value === "string" || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number" && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((entry) => canonical(entry, depth + 1)).join(",")}]`;
  if (isObject(value) && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonical(value[key], depth + 1)}`).join(",")}}`;
  }
  return invalid("invalid_json");
}

export function equalRequirements(left: PaymentRequirements, right: PaymentRequirements): boolean {
  return canonical(left) === canonical(right);
}

export function validateExtensionEcho(declared: JsonObject | undefined, echoed: JsonObject | undefined): void {
  function contains(expected: unknown, actual: unknown): boolean {
    if (Array.isArray(expected)) {
      return Array.isArray(actual) && expected.every((item) => actual.some((other) => contains(item, other)));
    }
    if (Array.isArray(actual)) return actual.some((item) => contains(expected, item));
    if (isObject(expected)) {
      return isObject(actual) && Object.entries(expected).every(([key, value]) =>
        Object.hasOwn(actual, key) && contains(value, actual[key]));
    }
    return actual !== undefined && canonical(expected) === canonical(actual);
  }
  for (const [name, extension] of Object.entries(declared ?? {})) {
    if (!isObject(extension) || !isObject(echoed?.[name]) ||
        (extension.info !== undefined && !contains(extension.info, echoed[name].info))) {
      return invalid("extension_echo_mismatch");
    }
  }
}
