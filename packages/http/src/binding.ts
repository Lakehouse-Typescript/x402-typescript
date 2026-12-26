import { PaymentError, canonicalJcs, isObject, requestBindingDomain, sha256 } from "@x402-typescript/core";
import type { HttpRequestEvidence, PaymentRequired } from "@x402-typescript/core";

const utf8 = new TextEncoder();

function names(value: unknown): string[] {
  if (!Array.isArray(value) || !value.every((name) => typeof name === "string" &&
      /^[a-z0-9!#$%&'*+.^_`|~-]+$/.test(name) && name !== "payment-signature" && name !== "x-payment")) {
    throw new PaymentError("invalid_exact_transaction_proof_request_binding");
  }
  const sorted = [...new Set(value)].sort();
  if (sorted.length !== value.length || sorted.some((name, index) => name !== value[index])) {
    throw new PaymentError("invalid_exact_transaction_proof_request_binding");
  }
  return sorted;
}

async function valueHash(value: string | null): Promise<string> {
  if (value === null) return sha256(Uint8Array.of(0));
  if (!/^[\x20-\x7e]*$/.test(value)) throw new PaymentError("invalid_exact_transaction_proof_request_binding");
  const data = utf8.encode(value);
  const bytes = new Uint8Array(data.length + 1);
  bytes[0] = 1;
  bytes.set(data, 1);
  return sha256(bytes);
}

const defaultBodyLimit = 8 * 1024 * 1024;

async function hashBody(request: Request, maxBytes: number): Promise<string> {
  const reader = request.clone().body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  if (reader) {
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > maxBytes) { void reader.cancel().catch(() => {}); throw new PaymentError("request_too_large"); }
        chunks.push(value);
      }
    } finally { reader.releaseLock(); }
  }
  const body = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { body.set(chunk, offset); offset += chunk.length; }
  return sha256(body);
}

// Offers in one challenge share the body, but can bind different headers and payment domains.
function requestHasher(request: Request, maxBytes = defaultBodyLimit) {
  let bodyHash: Promise<string> | undefined;
  return async (parameters: unknown, domain: string): Promise<string> => {
    if (!isObject(parameters) || Object.keys(parameters).join(",") !== "headers") throw new PaymentError("invalid_exact_transaction_proof_request_binding");
    const selected = names(parameters.headers);
    const url = new URL(request.url);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) {
      throw new PaymentError("invalid_exact_transaction_proof_request_binding");
    }
    url.hash = "";
    bodyHash ??= hashBody(request, maxBytes);
    const digest = await bodyHash;
    const boundHeaders = await Promise.all(selected.map(async (name) => ({
      name, valueHash: await valueHash(request.headers.get(name)),
    })));
    const value = {
      domain: domain + ":http:1", method: request.method, url: url.href,
      bodyHash: digest, headers: boundHeaders,
    };
    return sha256(utf8.encode(canonicalJcs(value)));
  };
}

export async function httpRequestHash(request: Request, parameters: unknown, maxBytes = defaultBodyLimit,
  domain = "x402:exact:transaction-proof"): Promise<string> {
  return requestHasher(request, maxBytes)(parameters, domain);
}

export async function bindHttpRequirements(request: Request, required: PaymentRequired): Promise<PaymentRequired> {
  const hash = requestHasher(request);
  const accepts = await Promise.all(required.accepts.map(async (item) => {
    if (item.extra?.requestBindingProfile !== "http:1") return item;
    const target = new URL(request.url);
    target.hash = "";
    if (required.resource.url !== target.href) throw new PaymentError("invalid_exact_transaction_proof_request_binding");
    const requestHash = await hash(item.extra.requestBindingParams, requestBindingDomain(item));
    return { ...item, extra: { ...item.extra, requestHash } };
  }));
  return { ...required, accepts };
}

export async function verifyHttpChallenge(request: Request, required: PaymentRequired): Promise<void> {
  const hash = requestHasher(request);
  for (const item of required.accepts) {
    if (item.extra?.requestBindingProfile !== "http:1") continue;
    const target = new URL(request.url);
    target.hash = "";
    if (required.resource.url !== target.href ||
        await hash(item.extra.requestBindingParams, requestBindingDomain(item)) !== item.extra.requestHash) {
      throw new PaymentError("invalid_exact_transaction_proof_request_mismatch");
    }
  }
}

export function httpRequestEvidence(request: Request): HttpRequestEvidence | undefined {
  const names = ["signature-agent", "signature-input", "signature", "payment-signature"];
  const headers: Record<string, string> = {};
  for (const name of names) {
    const value = request.headers.get(name);
    if (!value || value.length > 131072) return undefined;
    headers[name] = value;
  }
  const url = new URL(request.url);
  url.hash = "";
  return { type: "http:1", method: request.method, url: url.href, headers };
}
