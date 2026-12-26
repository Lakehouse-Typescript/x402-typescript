import { PaymentError, canonical } from "@x402-typescript/core";

const defaultLimit = 131_072;

export function encodeHeader(value: unknown): string {
  const bytes = new TextEncoder().encode(canonical(value));
  let binary = "";
  for (let start = 0; start < bytes.length; start += 8192) {
    binary += String.fromCharCode(...bytes.subarray(start, start + 8192));
  }
  return btoa(binary);
}

export function decodeHeader(value: string, limit = defaultLimit): unknown {
  if (value.length > limit || !/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 === 1) {
    throw new PaymentError("invalid_header");
  }
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch (cause) {
    throw new PaymentError("invalid_header", "Invalid payment header", { cause });
  }
}

export async function readJson(message: Request | Response, limit = defaultLimit, signal?: AbortSignal): Promise<unknown> {
  signal?.throwIfAborted();
  const declared = message.headers.get("content-length");
  if (declared && Number(declared) > limit) {
    // Cancelling an incoming request could close the socket before the server sends its 413.
    if ("status" in message) void message.body?.cancel().catch(() => {});
    throw new PaymentError("request_too_large");
  }
  const reader = message.body?.getReader();
  if (!reader) throw new PaymentError("invalid_json");
  const chunks: Uint8Array[] = [];
  let size = 0;
  const abort = () => { void reader.cancel(signal?.reason).catch(() => {}); };
  signal?.addEventListener("abort", abort, { once: true });
  try {
    for (;;) {
      const { done, value } = await reader.read();
      signal?.throwIfAborted();
      if (done) break;
      size += value.byteLength;
      if (size > limit) {
        // Cancelling a copy settles only once the original is cancelled too, so do not wait for it.
        void reader.cancel().catch(() => {});
        throw new PaymentError("request_too_large");
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.length;
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  } catch (cause) {
    signal?.throwIfAborted();
    if (cause instanceof PaymentError) throw cause;
    throw new PaymentError("invalid_json", "Invalid JSON body", { cause });
  } finally {
    signal?.removeEventListener("abort", abort);
    reader.releaseLock();
  }
}

export function jsonResponse(value: unknown, status = 200, headers?: HeadersInit): Response {
  const result = new Headers(headers);
  result.set("content-type", "application/json; charset=utf-8");
  return new Response(JSON.stringify(value), { status, headers: result });
}

/** A paid response belongs to its buyer, so shared caches must not keep it. */
export function keepPrivate(headers: Headers): void {
  const directives = (headers.get("cache-control") ?? "").split(",").map((item) => item.trim())
    .filter((item) => item && !/^(?:public|s-maxage(?:=.*)?)$/i.test(item));
  if (!directives.some((item) => /^(?:private|no-store)$/i.test(item))) directives.push("private");
  headers.set("cache-control", directives.join(", "));
  headers.delete("cdn-cache-control");
  headers.delete("surrogate-control");
}

export function mergeHeader(headers: Headers, name: string, values: readonly string[]): void {
  const existing = (headers.get(name) ?? "").split(",").map((item) => item.trim()).filter(Boolean);
  const seen = new Set(existing.map((item) => item.toLowerCase()));
  for (const value of values) {
    if (!seen.has(value.toLowerCase())) {
      existing.push(value);
      seen.add(value.toLowerCase());
    }
  }
  headers.set(name, existing.join(", "));
}
