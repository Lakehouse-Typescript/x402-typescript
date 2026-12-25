import { PaymentError } from "./errors.js";
import { sanitizeResourceServiceMetadata } from "./metadata.js";
import type {
  JsonObject, LegacyPaymentPayload, LegacyPaymentRequired, LegacyRequirements, Mechanism, Network,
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
  return typeof value === "string" && (value === "cloudflare:402" || /^[-a-z0-9]{3,8}:[-_a-zA-Z0-9]{1,32}$/.test(value));
}

export function normalizeNetwork(network: Network): Network {
  switch (network) {
    case "cip34:1-764824073": return "cardano:mainnet";
    case "cip34:0-1": return "cardano:preprod";
    case "cip34:0-2": return "cardano:preview";
    default: return network;
  }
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

/**
 * Cloudflare terms may leave out the timeout or set it to 0. Channel operations that a server authors, such as claims
 * and refunds, carry 0 because no buyer is waiting. All other terms have to state one.
 */
function completionWindow(terms: JsonObject): boolean {
  const seconds = terms.maxTimeoutSeconds;
  return timeout(seconds) || (String(terms.network).startsWith("cloudflare:") && (seconds === undefined || seconds === 0)) ||
    (terms.scheme === "batch-settlement" && seconds === 0);
}

/** Drops optional fields without a value. Peers written in other languages often send `null` for them. */
function withoutNulls(input: unknown, optional: readonly string[]): unknown {
  if (!isObject(input) || !optional.some((name) => Object.hasOwn(input, name) && (input[name] ?? null) === null)) return input;
  return Object.fromEntries(Object.entries(input).filter(([name, value]) => (value ?? null) !== null || !optional.includes(name)));
}

export function parseResource(input: unknown): ResourceInfo {
  const value = withoutNulls(input, ["description", "mimeType", "serviceName", "tags", "iconUrl"]);
  if (!isObject(value) || !text(value.url) || !optionalString(value.description) || !optionalString(value.mimeType)) {
    return invalid("invalid_resource");
  }
  return sanitizeResourceServiceMetadata(value as unknown as ResourceInfo);
}

export function parseRequirements(input: unknown): PaymentRequirements {
  const value = withoutNulls(input, ["extra"]);
  if (!isObject(value) || !text(value.scheme) || !isNetwork(value.network) ||
      !isPaymentAmount(value.amount, value.network, typeof value.asset === "string" ? value.asset : undefined) || !text(value.asset) || !text(value.payTo) ||
      !completionWindow(value) || !optionalObject(value.extra)) {
    return invalid("invalid_payment_requirements");
  }
  return value as unknown as PaymentRequirements;
}

export function parseLegacyRequirements(input: unknown): LegacyRequirements {
  const value = withoutNulls(input, ["extra", "mimeType"]);
  if (!isObject(value) || !text(value.scheme) || !text(value.network) ||
      !isAtomicAmount(value.maxAmountRequired) || !text(value.asset) || !text(value.payTo) ||
      !text(value.resource) || typeof value.description !== "string" || !timeout(value.maxTimeoutSeconds) ||
      !optionalString(value.mimeType) || !optionalObject(value.extra) ||
      (value.outputSchema !== null && !optionalObject(value.outputSchema))) {
    return invalid("invalid_payment_requirements");
  }
  return value as unknown as LegacyRequirements;
}

export interface ParseRequiredOptions {
  /**
   * Leaves out payment options that cannot be read, as long as at least one can. This is meant for clients, because a
   * server may also offer schemes that the client does not know.
   */
  skipUnreadable?: boolean;
}

export function parseRequired(input: unknown, options: ParseRequiredOptions = {}): RequiredMessage {
  const value = withoutNulls(input, ["error", "extensions"]);
  function read<T>(items: readonly unknown[], parse: (item: unknown) => T): T[] {
    if (!options.skipUnreadable) return items.map(parse);
    let failure: PaymentError | undefined;
    const result = items.flatMap((item) => {
      try { return [parse(item)]; }
      catch (error) {
        if (!(error instanceof PaymentError)) throw error;
        failure ??= error;
        return [];
      }
    });
    if (failure && !result.length) throw failure;
    return result;
  }
  if (!isObject(value) || !Array.isArray(value.accepts) || !optionalString(value.error)) {
    return invalid("invalid_payment_required");
  }
  if (value.x402Version === 1) {
    if (typeof value.error !== "string") return invalid("invalid_payment_required");
    return { ...value, accepts: read(value.accepts, parseLegacyRequirements) } as unknown as LegacyPaymentRequired;
  }
  if (value.x402Version !== 2) return invalid("invalid_x402_version");
  const resource = parseResource(value.resource);
  const accepts = read(value.accepts, parseRequirements);
  if (!optionalObject(value.extensions)) return invalid("invalid_payment_required");
  return { ...value, resource, accepts } as unknown as PaymentRequired;
}

export function parsePayment(input: unknown): PaymentMessage {
  const value = withoutNulls(input, ["resource", "extensions"]);
  if (!isObject(value) || !isObject(value.payload)) return invalid("invalid_payload");
  if (value.x402Version === 1) {
    if (!text(value.scheme) || !text(value.network)) return invalid("invalid_payload");
    return value as unknown as LegacyPaymentPayload;
  }
  if (value.x402Version !== 2) return invalid("invalid_x402_version");
  const accepted = parseRequirements(value.accepted);
  const resource = value.resource === undefined ? undefined : parseResource(value.resource);
  if (!optionalObject(value.extensions)) return invalid("invalid_payload");
  return { ...value, accepted, ...(resource ? { resource } : {}) } as unknown as PaymentPayload;
}

export function parseVerify(input: unknown): VerifyResult {
  const value = withoutNulls(input, ["invalidReason", "invalidMessage", "payer", "extensions", "extra"]);
  if (!isObject(value) || typeof value.isValid !== "boolean" ||
      !optionalString(value.invalidReason) || !optionalString(value.invalidMessage) ||
      !optionalString(value.payer) || !optionalObject(value.extensions) || !optionalObject(value.extra)) {
    return invalid("invalid_verify_response");
  }
  return value as unknown as VerifyResult;
}

/** Drops optional fields that cannot be read. The payment has gone through, so they must not turn it into a failure. */
function readableSettlement(value: JsonObject, network: Network | undefined): JsonObject {
  const named = isNetwork(value.network) ? value : { ...value, network: network ?? value.network };
  const asset = typeof named.asset === "string" ? named.asset : undefined;
  const readable: Record<string, boolean> = {
    errorReason: optionalString(named.errorReason), errorMessage: optionalString(named.errorMessage),
    payer: optionalString(named.payer), asset: optionalString(named.asset),
    amount: named.amount === "" || isPaymentAmount(named.amount, String(named.network), asset),
    extra: optionalObject(named.extra), extensions: optionalObject(named.extensions),
  };
  return Object.fromEntries(Object.entries(named).filter(([name]) => !Object.hasOwn(readable, name) || readable[name]));
}

/** Reads a settlement result. `network` stands in for the network of a successful result that names it in an unknown way. */
export function parseSettlement(input: unknown, network?: Network): Settlement {
  let value = withoutNulls(input, ["errorReason", "errorMessage", "payer", "amount", "asset", "extensions", "extra"]);
  // A failure that happened before submission may have no transaction or network to report.
  if (isObject(value) && value.success === false) {
    value = { ...value, transaction: value.transaction ?? "", network: value.network ?? "" };
  } else if (isObject(value) && value.success === true) value = readableSettlement(value, network);
  if (!isObject(value) || typeof value.success !== "boolean" || typeof value.transaction !== "string" || typeof value.network !== "string" ||
      (!isNetwork(value.network) && (value.success || value.network !== "")) || !optionalString(value.errorReason) || !optionalString(value.errorMessage) ||
      !optionalString(value.payer) || !optionalString(value.asset) || !optionalObject(value.extra) ||
      (value.amount !== undefined && value.amount !== "" && !isPaymentAmount(value.amount, value.network, typeof value.asset === "string" ? value.asset : undefined)) ||
      !optionalObject(value.extensions) || (value.errorReason === "settlement_pending" && !value.transaction)) {
    return invalid("invalid_settle_response");
  }
  return value as unknown as Settlement;
}

export function parseSupported(value: unknown): Supported {
  if (!isObject(value) || !Array.isArray(value.kinds)) return invalid("invalid_supported_response");
  const kinds = value.kinds.map((item) => withoutNulls(item, ["extra"]));
  const extensions = value.extensions ?? [];
  const signers = value.signers ?? {};
  if (!Array.isArray(extensions) || !extensions.every((item) => typeof item === "string") || !isObject(signers) ||
      !Object.values(signers).every((addresses) => Array.isArray(addresses) && addresses.every((item) => typeof item === "string")) ||
      !kinds.every((kind) => isObject(kind) && Number.isSafeInteger(kind.x402Version) && text(kind.scheme) &&
        (kind.x402Version === 1 ? text(kind.network) : isNetwork(kind.network)) && optionalObject(kind.extra))) {
    return invalid("invalid_supported_response");
  }
  return { ...value, kinds, extensions, signers } as unknown as Supported;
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
  // An empty `extra` means the same as none. Implementations differ in which of the two they echo.
  const comparable = ({ extra, ...terms }: PaymentRequirements): string =>
    canonical({ ...terms, network: normalizeNetwork(terms.network), ...(extra && Object.keys(extra).length ? { extra } : {}) });
  return comparable(left) === comparable(right);
}

/**
 * Restates the reserved `extra` keys of an echo the way the terms declare them. Leaving out the transfer method or
 * the payment flow means the mechanism's default, so an echo may state a default that the terms omit, and the reverse.
 * An `upto` echo may leave out the facilitator address, because the signature names it.
 */
export function alignDefaults(
  accepted: PaymentRequirements, declared: PaymentRequirements, mechanism: Pick<Mechanism, "defaultMethod" | "methods">,
): PaymentRequirements {
  const method = declared.extra?.assetTransferMethod ?? mechanism.defaultMethod;
  const flow = typeof method === "string" && Object.hasOwn(mechanism.methods, method) ? mechanism.methods[method]!.defaultFlow : undefined;
  let extra = accepted.extra;
  const named = declared.scheme === "upto" ? declared.extra?.facilitatorAddress : undefined;
  for (const [key, standard] of [["assetTransferMethod", mechanism.defaultMethod], ["paymentFlow", flow], ["facilitatorAddress", named]] as const) {
    const sent = accepted.extra?.[key], expected = declared.extra?.[key];
    if (sent === expected || (sent ?? standard) !== (expected ?? standard)) continue;
    const { [key]: _sent, ...rest } = extra ?? {};
    extra = expected === undefined ? rest : { ...rest, [key]: expected };
  }
  if (extra === accepted.extra) return accepted;
  const { extra: _extra, ...terms } = accepted;
  return declared.extra === undefined && !Object.keys(extra!).length ? terms : { ...terms, extra: extra! };
}

/** Fields a server creates anew for every challenge, so an echo from an earlier challenge may differ. */
export const dynamicExtensionFields: Readonly<Record<string, readonly string[]>> = {
  "sign-in-with-x": ["nonce", "issuedAt", "expirationTime", "notBefore", "requestId"],
  "offer-receipt": ["offers"],
};

/**
 * Rejects a payment whose echoed extension information contradicts what the server declared.
 * A client that does not support an extension may leave it out.
 */
export function validateExtensionEcho(
  declared: JsonObject | undefined, echoed: JsonObject | undefined,
  dynamic: Readonly<Record<string, readonly string[]>> = dynamicExtensionFields,
): void {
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
    if (!echoed || !Object.hasOwn(echoed, name)) continue;
    const echo = echoed[name];
    if (!isObject(extension) || !isObject(echo)) return invalid("extension_echo_mismatch");
    const ignored = Object.hasOwn(dynamic, name) ? dynamic[name]! : [];
    const expected = isObject(extension.info)
      ? Object.fromEntries(Object.entries(extension.info).filter(([field]) => !ignored.includes(field))) : extension.info;
    if (expected !== undefined && !contains(expected, echo.info)) return invalid("extension_echo_mismatch");
  }
}
