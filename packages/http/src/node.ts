import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { IncomingMessage, ServerResponse } from "node:http";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import { PaymentError, ResourceServer, parsePayment } from "@x402-typescript/core";
import type { PaymentRequired } from "@x402-typescript/core";
import { headers } from "./client.js";
import { requiredResponse } from "./server.js";
import { bindHttpRequirements } from "./binding.js";
import type { FetchHandler } from "./frameworks.js";
import { decodeHeader, jsonResponse } from "./wire.js";

export function nodeRequest(request: IncomingMessage, origin: string, includeBody = true): Request {
  const url = new URL(request.url ?? "/", origin);
  if (url.origin !== new URL(origin).origin) throw new Error("Request origin differs from configured origin");
  const headers = new Headers();
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    headers.append(request.rawHeaders[i]!, request.rawHeaders[i + 1]!);
  }
  const method = request.method ?? "GET";
  const body = includeBody && method !== "GET" && method !== "HEAD" && !request.readableEnded
    ? Readable.toWeb(request) : undefined;
  return new Request(url, {
    method, headers, ...(body ? { body, duplex: "half" } : {}),
  } as RequestInit);
}

export async function writeNodeResponse(response: Response, target: ServerResponse): Promise<void> {
  target.statusCode = response.status;
  for (const [key, value] of response.headers) {
    if (key !== "set-cookie") target.setHeader(key, value);
  }
  const cookies = response.headers.getSetCookie();
  if (cookies.length) target.setHeader("set-cookie", cookies);
  if (!response.body) {
    target.end();
    return;
  }
  await pipeline(Readable.fromWeb(response.body as NodeReadableStream<Uint8Array>), target);
}

export function nodeRoute(handler: FetchHandler, origin: string) {
  return (request: IncomingMessage, response: ServerResponse, next: (error?: unknown) => void): void => {
    void Promise.resolve().then(() => handler(nodeRequest(request, origin)))
      .then((result) => writeNodeResponse(result, response)).catch(next);
  };
}

export interface ExpressOptions {
  origin: string;
  version?: 1 | 2;
  maxResponseBytes?: number;
}

export function expressMiddleware(
  server: ResourceServer,
  resolve: (request: Request) => PaymentRequired | undefined | Promise<PaymentRequired | undefined>,
  options: ExpressOptions,
) {
  return (request: IncomingMessage, response: ServerResponse, next: (error?: unknown) => void): void => {
    void (async () => {
      const metadata = nodeRequest(request, options.origin, false);
      const route = await resolve(metadata);
      if (!route) { next(); return; }
      let required = route;
      if (route.accepts.some((item) => item.extra?.requestBindingProfile === "http:1")) {
        try {
          const rawBody = (request as IncomingMessage & { rawBody?: Uint8Array }).rawBody;
          const framed = request.headers["transfer-encoding"] !== undefined ||
            Number(request.headers["content-length"] ?? "0") !== 0;
          if ((framed && !rawBody) || (rawBody?.length && ["GET", "HEAD"].includes(metadata.method))) {
            throw new PaymentError("request_binding_body_unavailable");
          }
          const bound = rawBody?.length ? new Request(metadata, { body: new Uint8Array(rawBody) }) : metadata;
          required = await bindHttpRequirements(bound, route);
        } catch (error) {
          await writeNodeResponse(jsonResponse({ error: error instanceof PaymentError ? error.code : "invalid_request_binding" }, 400), response);
          return;
        }
      }
      const modern = metadata.headers.get(headers.signature);
      const legacy = metadata.headers.get(headers.legacySignature);
      if (modern && legacy) {
        await writeNodeResponse(jsonResponse({ error: "ambiguous_payment" }, 400), response);
        return;
      }
      const version = legacy ? 1 : modern ? 2 : options.version ?? 2;
      let payment;
      try {
        const raw = modern ?? legacy;
        if (raw) {
          payment = parsePayment(decodeHeader(raw));
          if (payment.x402Version !== version) throw new Error("Payment version mismatch");
        }
      } catch {
        await writeNodeResponse(jsonResponse({ error: "invalid_payload" }, 400), response);
        return;
      }

      const result = await server.execute(required, payment, () => captureResponse(response, next, options.maxResponseBytes), {
        version, shouldSettle: (value) => value.status < 400,
      });
      let outgoing: Response;
      if (result.status === "required") {
        for (const name of response.getHeaderNames()) response.removeHeader(name);
        outgoing = requiredResponse(result.required, result.settlement);
      } else if (result.status === "operation") {
        outgoing = jsonResponse({}, 200, { [headers.response]: encodeHeader(result.settlement) });
      } else {
        outgoing = result.value;
        if (result.status === "ok") {
          const resultHeaders = new Headers(outgoing.headers);
          resultHeaders.set(version === 1 ? headers.legacyResponse : headers.response, encodeHeader(result.settlement));
          outgoing = new Response(outgoing.body, { status: outgoing.status, headers: resultHeaders });
        }
      }
      await writeNodeResponse(outgoing, response);
    })().catch(next);
  };
}

import { encodeHeader } from "./wire.js";

function captureResponse(response: ServerResponse, next: (error?: unknown) => void, maxBytes = 8 * 1024 * 1024): Promise<Response> {
  return new Promise((resolve, reject) => {
    const write = response.write;
    const end = response.end;
    const writeHead = response.writeHead;
    const flushHeaders = response.flushHeaders;
    const chunks: Uint8Array[] = [];
    let length = 0;
    let finished = false;
    const restore = () => {
      response.write = write;
      response.end = end;
      response.writeHead = writeHead;
      response.flushHeaders = flushHeaders;
      response.off("close", close);
    };
    const close = () => { if (!finished) { restore(); reject(new Error("Response closed")); } };
    const append = (chunk: unknown, encoding?: BufferEncoding) => {
      if (chunk === undefined || chunk === null) return;
      const bytes = typeof chunk === "string" ? Buffer.from(chunk, encoding) : Buffer.from(chunk as Uint8Array);
      length += bytes.length;
      if (length > maxBytes) throw new Error("Response exceeds payment buffer limit");
      chunks.push(bytes);
    };
    response.once("close", close);
    response.write = ((chunk: unknown, encoding?: BufferEncoding | (() => void), callback?: () => void) => {
      try {
        append(chunk, typeof encoding === "string" ? encoding : undefined);
        (typeof encoding === "function" ? encoding : callback)?.();
        return true;
      } catch (error) {
        finished = true; restore(); reject(error); return false;
      }
    }) as typeof response.write;
    response.writeHead = ((status: number, message?: string | Record<string, string>, supplied?: Record<string, string>) => {
      response.statusCode = status;
      const values = typeof message === "object" ? message : supplied;
      if (typeof message === "string") response.statusMessage = message;
      if (values) for (const [name, value] of Object.entries(values)) response.setHeader(name, value);
      return response;
    }) as typeof response.writeHead;
    response.flushHeaders = () => {};
    response.end = ((chunk?: unknown, encoding?: BufferEncoding | (() => void), callback?: () => void) => {
      try {
        append(chunk, typeof encoding === "string" ? encoding : undefined);
        const resultHeaders = new Headers();
        for (const [name, value] of Object.entries(response.getHeaders())) {
          if (Array.isArray(value)) for (const part of value) resultHeaders.append(name, part);
          else if (value !== undefined) resultHeaders.set(name, String(value));
        }
        const status = response.statusCode;
        const body = [204, 205, 304].includes(status) ? null : Buffer.concat(chunks);
        finished = true; restore();
        resolve(new Response(body, { status, headers: resultHeaders }));
        (typeof encoding === "function" ? encoding : callback)?.();
      } catch (error) {
        finished = true; restore(); reject(error);
      }
      return response;
    }) as typeof response.end;
    try { next(); } catch (error) { finished = true; restore(); reject(error); }
  });
}
