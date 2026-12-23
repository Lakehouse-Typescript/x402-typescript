import { PaymentError, canonical, isObject, randomHex, sha256 } from "@x402-typescript/core";
import type { JsonObject, PaymentPayload, PaymentRequired } from "@x402-typescript/core";

export function paymentIdentifier(required = false): JsonObject {
  return {
    info: { required },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema", type: "object",
      properties: { required: { type: "boolean" }, id: { type: "string", minLength: 16, maxLength: 128, pattern: "^[a-zA-Z0-9_-]+$" } },
      required: ["required"],
    },
  };
}

export function validPaymentId(id: unknown): id is string {
  return typeof id === "string" && /^[a-zA-Z0-9_-]{16,128}$/.test(id);
}

export function paymentId(payment: PaymentPayload): string | undefined {
  const extension = payment.extensions?.["payment-identifier"];
  if (extension === undefined) return undefined;
  if (!isObject(extension) || !isObject(extension.info)) throw new PaymentError("invalid_payment_identifier");
  if (extension.info.id === undefined) return undefined;
  if (!validPaymentId(extension.info.id)) throw new PaymentError("invalid_payment_identifier");
  return extension.info.id;
}

export function identifierClient(extensions: JsonObject, id = "pay_" + randomHex(16)): JsonObject {
  if (!validPaymentId(id)) throw new PaymentError("invalid_payment_identifier");
  const extension = extensions["payment-identifier"];
  if (!isObject(extension) || !isObject(extension.info)) return {};
  return { "payment-identifier": { info: { id } } };
}

export function validateIdentifier(required: PaymentRequired, payment: PaymentPayload): void {
  const declaration = required.extensions?.["payment-identifier"];
  if (declaration === undefined) return;
  if (!isObject(declaration) || !isObject(declaration.info) || typeof declaration.info.required !== "boolean") {
    throw new PaymentError("invalid_payment_identifier");
  }
  if (!paymentId(payment) && declaration.info.required) throw new PaymentError("payment_identifier_required");
}

/**
 * Runs an operation once per scope and identifier, and returns its result to every repeat of the same request.
 * A store must forget an operation that rejects, so that the client can try again.
 */
export interface IdempotencyStore {
  run<T>(scope: string, id: string, fingerprint: string, operation: () => Promise<T>): Promise<T>;
}

interface Entry { fingerprint: string; result: Promise<unknown>; expires: number }

export class MemoryIdempotencyStore implements IdempotencyStore {
  private readonly entries = new Map<string, Entry>();
  constructor(private readonly ttlMs = 300_000, private readonly capacity = 10_000) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0 || !Number.isSafeInteger(capacity) || capacity <= 0) {
      throw new PaymentError("invalid_idempotency_configuration");
    }
  }
  async run<T>(scope: string, id: string, fingerprint: string, operation: () => Promise<T>): Promise<T> {
    if (!scope || !validPaymentId(id) || !fingerprint) throw new PaymentError("invalid_payment_identifier");
    const key = canonical([scope, id]);
    const now = Date.now();
    for (const [name, entry] of this.entries) if (entry.expires <= now) this.entries.delete(name);
    const existing = this.entries.get(key);
    if (existing) {
      if (existing.fingerprint !== fingerprint) throw new PaymentError("idempotency_conflict");
      return existing.result as Promise<T>;
    }
    if (this.entries.size >= this.capacity) throw new PaymentError("idempotency_capacity_exceeded");
    const result = Promise.resolve().then(operation);
    const entry: Entry = { fingerprint, result, expires: Infinity };
    this.entries.set(key, entry);
    void result.then(() => { entry.expires = Date.now() + this.ttlMs; }, () => { this.entries.delete(key); });
    return result;
  }
}

export interface IdempotentHttpOptions {
  scope: (request: Request) => string;
  store: IdempotencyStore;
  headers?: readonly string[];
  maxBytes?: number;
}

async function boundedBody(body: ReadableStream<Uint8Array> | null, limit: number): Promise<Uint8Array<ArrayBuffer>> {
  if (!body) return new Uint8Array();
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > limit) { void reader.cancel(); throw new PaymentError("request_too_large"); }
      chunks.push(chunk.value);
    }
  } finally { reader.releaseLock(); }
  const bytes = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
  return bytes;
}

interface CapturedResponse { bytes: Uint8Array<ArrayBuffer>; status: number; statusText: string; headers: [string, string][] }

const refusals: Readonly<Record<string, number>> = {
  idempotency_conflict: 409, idempotency_response_too_large: 409, request_too_large: 413, idempotency_capacity_exceeded: 503,
};

/** Carries a response that callers waiting on the same request receive, but that later attempts must not. */
class UnfinishedResponse extends Error {
  constructor(readonly response: CapturedResponse) { super("Response is not final"); }
}

/** Only a success or a charged request is final. Any other answer may change on a later attempt and costs nothing to create. */
function isFinal(response: Response): boolean {
  return response.status !== 402 && (response.status < 400 || response.headers.has("payment-response"));
}

/**
 * Repeats of a paid request with the same payment identifier receive the first completed response.
 * A response above `maxBytes` goes to its buyer, but is not kept for repeats.
 */
export function withPaymentIdempotency(
  handler: (request: Request) => Response | Promise<Response>, options: IdempotentHttpOptions,
): (request: Request) => Promise<Response> {
  const limit = options.maxBytes ?? 8 * 1024 * 1024;
  return async (request) => {
    const raw = request.headers.get("payment-signature");
    if (!raw) return handler(request);
    let payment: PaymentPayload;
    try {
      if (raw.length > 131_072) throw new Error();
      payment = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(atob(raw), (c) => c.charCodeAt(0)))) as PaymentPayload;
      if (!isObject(payment) || payment.x402Version !== 2) throw new Error();
      if (!paymentId(payment)) return handler(request);
    } catch { return Response.json({ error: "invalid_payment_identifier" }, { status: 400 }); }
    try {
      const id = paymentId(payment)!;
      const body = await boundedBody(request.clone().body, limit);
      const names = [...new Set((options.headers ?? []).map((name) => name.toLowerCase()))].sort();
      if (names.includes("payment-signature") || names.includes("x-payment")) throw new PaymentError("invalid_idempotency_configuration");
      const fingerprint = await sha256(new TextEncoder().encode(canonical({
        method: request.method, url: request.url, headers: names.map((name) => [name, request.headers.get(name)]),
        body: await sha256(body), payment,
      })));
      let oversize: Response | undefined;
      const cached = await options.store.run(options.scope(request), id, fingerprint, async () => {
        const response = await handler(request), [kept, sent] = response.body ? response.body.tee() : [null, null];
        let bytes: Uint8Array<ArrayBuffer>;
        try { bytes = await boundedBody(kept, limit); }
        catch (error) {
          if (!(error instanceof PaymentError)) throw error;
          oversize = new Response(sent, response);
          throw new PaymentError("idempotency_response_too_large");
        }
        void sent?.cancel().catch(() => {});
        const captured: CapturedResponse = { bytes, status: response.status, statusText: response.statusText, headers: [...response.headers.entries()] };
        if (!isFinal(response)) throw new UnfinishedResponse(captured);
        return captured;
      }).catch((error: unknown) => {
        if (error instanceof UnfinishedResponse) return error.response;
        if (oversize) return undefined;
        throw error;
      });
      if (!cached) return oversize!;
      return new Response([204, 205, 304].includes(cached.status) || request.method === "HEAD" ? null : cached.bytes.slice(), {
        status: cached.status, statusText: cached.statusText, headers: cached.headers,
      });
    } catch (error) {
      const status = error instanceof PaymentError ? refusals[error.code] : undefined;
      if (status === undefined) throw error;
      return Response.json({ error: (error as PaymentError).code }, { status, ...(status === 503 ? { headers: { "retry-after": "5" } } : {}) });
    }
  };
}
