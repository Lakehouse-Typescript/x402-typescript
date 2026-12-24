import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import type { IncomingMessage, OutgoingHttpHeader, OutgoingHttpHeaders, ServerResponse } from "node:http";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import { ChargedOperationError, PaymentError, ResourceServer, parsePayment } from "@x402-typescript/core";
import type { ExecutionResult, PaymentPayload, PaymentRequired } from "@x402-typescript/core";
import { headers } from "./client.js";
import { requiredResponse } from "./server.js";
import { bindHttpRequirements, httpRequestEvidence } from "./binding.js";
import type { FetchHandler } from "./frameworks.js";
import { decodeHeader, encodeHeader, jsonResponse, keepPrivate } from "./wire.js";

/** An error that Express, Fastify, and `nodeRoute` answer with status 400. */
function badRequest(code: string, message: string): PaymentError {
  return Object.assign(new PaymentError(code, message), { statusCode: 400 });
}

/**
 * Reads the URL a client asked for, also below a mounted Express router. A URL parser rewrites dot segments and
 * backslashes, but routers match the raw path. Such targets are refused, so that both always see the same path.
 */
function requestUrl(request: IncomingMessage, origin: string): URL {
  const target = (request as IncomingMessage & { originalUrl?: string }).originalUrl ?? request.url ?? "/";
  const path = target.split(/[?#]/, 1)[0]!;
  if (path.includes("\\") || path.split("/").some((segment) => /^(?:\.|%2e){1,2}$/i.test(segment))) {
    throw badRequest("invalid_request_target", "Request path contains dot segments or backslashes");
  }
  let url: URL;
  try { url = new URL(target, origin); } catch { throw badRequest("invalid_request_target", "Request URL cannot be parsed"); }
  if (url.origin !== new URL(origin).origin) throw badRequest("invalid_request_target", "Request origin differs from configured origin");
  return url;
}

export function nodeRequest(request: IncomingMessage, origin: string, includeBody = true): Request {
  const url = requestUrl(request, origin);
  const headers = new Headers();
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    // HTTP/2 lists pseudo-headers such as `:path` here, which `Headers` refuses.
    if (!request.rawHeaders[i]!.startsWith(":")) headers.append(request.rawHeaders[i]!, request.rawHeaders[i + 1]!);
  }
  const method = request.method ?? "GET";
  const body = includeBody && method !== "GET" && method !== "HEAD" && !request.readableEnded
    ? Readable.toWeb(request) : undefined;
  return new Request(url, {
    method, headers, ...(body ? { body, duplex: "half" } : {}),
  } as RequestInit);
}

function writeHead(status: number, values: Headers, target: ServerResponse): void {
  target.statusCode = status;
  for (const [key, value] of values) {
    if (key !== "set-cookie") target.setHeader(key, value);
  }
  const cookies = values.getSetCookie();
  if (cookies.length) target.setHeader("set-cookie", cookies);
}

export async function writeNodeResponse(response: Response, target: ServerResponse): Promise<void> {
  writeHead(response.status, response.headers, target);
  if (!response.body) {
    target.end();
    return;
  }
  await pipeline(Readable.fromWeb(response.body as NodeReadableStream<Uint8Array>), target);
}

/** Serves a Fetch handler from `node:http` or Express. Errors go to `next`, or become a 400 or 500 response without it. */
export function nodeRoute(handler: FetchHandler, origin: string) {
  return (request: IncomingMessage, response: ServerResponse, next?: (error?: unknown) => void): void => {
    void Promise.resolve().then(() => handler(nodeRequest(request, origin)))
      .then((result) => writeNodeResponse(result, response))
      .catch(next ?? ((error: unknown) => {
        if (!response.headersSent) response.writeHead((error as { statusCode?: unknown } | undefined)?.statusCode === 400 ? 400 : 500);
        response.end();
      }));
  };
}

export interface ExpressOptions {
  origin: string;
  version?: 1 | 2;
  maxResponseBytes?: number;
  maxHeaderLength?: number;
  /** Returns the atomic amount to charge for metered schemes. It receives a copy of the response, so reading the body is safe. */
  amount?: (response: Response, requirements: PaymentRequired["accepts"][number]) => string | Promise<string>;
  bindPayment?: (request: Request, payment: PaymentPayload) => void | Promise<void>;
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
      if (modern !== null && legacy !== null) {
        await writeNodeResponse(jsonResponse({ error: "ambiguous_payment" }, 400), response);
        return;
      }
      const version = legacy !== null ? 1 : modern !== null ? 2 : options.version ?? 2;
      let payment;
      try {
        const raw = modern ?? legacy;
        if (raw !== null) {
          payment = parsePayment(decodeHeader(raw, options.maxHeaderLength));
          if (payment.x402Version !== version) throw new PaymentError("invalid_x402_version");
        }
      } catch (error) {
        await writeNodeResponse(jsonResponse({ error: error instanceof PaymentError ? error.code : "invalid_payload" }, 400), response);
        return;
      }

      const evidence = httpRequestEvidence(metadata);
      const receiptHeader = version === 1 ? headers.legacyResponse : headers.response;
      const initial = { status: response.statusCode, message: response.statusMessage, headers: { ...response.getHeaders() } };
      let captured: CapturedResponse | undefined;
      // Hands the connection back in the state it had before the handler ran, as earlier middleware such as CORS left it.
      const reset = (): void => {
        captured?.release();
        for (const name of response.getHeaderNames()) response.removeHeader(name);
        for (const [name, value] of Object.entries(initial.headers)) if (value !== undefined) response.setHeader(name, value);
        response.statusCode = initial.status;
        response.statusMessage = initial.message;
      };
      let result: ExecutionResult<Response>;
      try {
        result = await server.execute(required, payment, () => {
          captured = captureResponse(response, next, options.maxResponseBytes);
          return captured.response;
        }, {
          version, ...(evidence ? { requestEvidence: evidence } : {}), shouldSettle: (value) => value.status < 400,
          ...(options.amount ? { amount: (value: Response, terms: PaymentRequired["accepts"][number]) => options.amount!(value.clone(), terms) } : {}),
          ...(options.bindPayment ? { bindPayment: async (p: PaymentPayload) => {
            const raw = (request as IncomingMessage & { rawBody?: Uint8Array }).rawBody;
            const framed = request.headers["transfer-encoding"] !== undefined || Number(request.headers["content-length"] ?? "0") !== 0;
            if (framed && !raw) throw new PaymentError("request_binding_body_unavailable");
            const bound = raw?.length ? new Request(metadata, { body: new Uint8Array(raw) }) : metadata;
            await options.bindPayment!(bound, p);
          } } : {}),
        });
      } catch (error) {
        reset();
        if (!(error instanceof ChargedOperationError)) throw error;
        response.setHeader(receiptHeader, encodeHeader(error.settlement));
        throw error.cause;
      }
      if (result.status === "required") {
        reset();
        await writeNodeResponse(requiredResponse(result.required, result.settlement), response);
        return;
      }
      const outgoing = result.status === "operation" ? jsonResponse({}) : result.value;
      const resultHeaders = new Headers(outgoing.headers);
      if (result.status !== "unsettled") {
        resultHeaders.set(receiptHeader, encodeHeader(result.settlement));
        keepPrivate(resultHeaders);
      }
      const body = Buffer.from(await outgoing.arrayBuffer());
      reset();
      // The captured headers include the initial ones, except those that the handler removed.
      if (result.status !== "operation") for (const name of response.getHeaderNames()) if (!resultHeaders.has(name)) response.removeHeader(name);
      response.statusMessage = captured?.message() ?? response.statusMessage;
      writeHead(outgoing.status, resultHeaders, response);
      // Written in one go, so that a handler that still writes cannot get in between.
      if (body.length) response.end(body); else response.end();
    })().catch(next);
  };
}

interface CapturedResponse {
  response: Promise<Response>;
  /** The status text that the handler chose. Known once `response` has resolved. */
  message(): string | undefined;
  release(): void;
}

/**
 * Holds back what a handler writes until the outcome of the payment is known. The response is complete at the first
 * `end`. Anything written after that is dropped until `release` gives the connection back.
 */
function captureResponse(response: ServerResponse, next: (error?: unknown) => void, maxBytes = 8 * 1024 * 1024): CapturedResponse {
  const { write, end, writeHead, flushHeaders } = response;
  const chunks: Uint8Array[] = [];
  let length = 0, complete = false, message: string | undefined;
  let closed = (): void => {};
  const append = (chunk: unknown, encoding?: BufferEncoding): void => {
    if (complete || chunk === undefined || chunk === null) return;
    const bytes = typeof chunk === "string" ? Buffer.from(chunk, encoding) : Buffer.from(chunk as Uint8Array);
    length += bytes.length;
    if (length > maxBytes) chunks.length = 0;
    else chunks.push(bytes);
  };
  return {
    message: () => message,
    release: () => {
      Object.assign(response, { write, end, writeHead, flushHeaders });
      response.off("close", closed);
    },
    response: new Promise((resolve, reject) => {
      closed = () => { if (!complete) { complete = true; reject(new Error("Response closed")); } };
      response.once("close", closed);
      response.write = ((chunk: unknown, encoding?: BufferEncoding | (() => void), callback?: () => void) => {
        append(chunk, typeof encoding === "string" ? encoding : undefined);
        (typeof encoding === "function" ? encoding : callback)?.();
        return true;
      }) as typeof response.write;
      type HeaderInput = OutgoingHttpHeaders | OutgoingHttpHeader[];
      response.writeHead = ((status: number, text?: string | HeaderInput, supplied?: HeaderInput) => {
        response.statusCode = status;
        if (typeof text === "string") response.statusMessage = text;
        const values = typeof text === "string" ? supplied : text ?? supplied;
        if (Array.isArray(values)) {
          const pairs = Array.from({ length: values.length / 2 }, (_, i) => [String(values[2 * i]), values[2 * i + 1]!] as const);
          for (const [name] of pairs) response.removeHeader(name);
          for (const [name, value] of pairs) response.appendHeader(name, typeof value === "number" ? String(value) : value);
        } else if (values) {
          for (const [name, value] of Object.entries(values)) if (value !== undefined) response.setHeader(name, value);
        }
        return response;
      }) as typeof response.writeHead;
      response.flushHeaders = () => {};
      response.end = ((chunk?: unknown, encoding?: BufferEncoding | (() => void), callback?: () => void) => {
        const done = [chunk, encoding, callback].find((item) => typeof item === "function") as (() => void) | undefined;
        append(typeof chunk === "function" ? undefined : chunk, typeof encoding === "string" ? encoding : undefined);
        if (!complete) {
          complete = true;
          try {
            if (length > maxBytes) throw new Error("Response exceeds payment buffer limit");
            const resultHeaders = new Headers();
            for (const [name, value] of Object.entries(response.getHeaders())) {
              if (Array.isArray(value)) for (const part of value) resultHeaders.append(name, part);
              else if (value !== undefined) resultHeaders.set(name, String(value));
            }
            const status = response.statusCode;
            message = response.statusMessage;
            resolve(new Response([204, 205, 304].includes(status) ? null : Buffer.concat(chunks), { status, headers: resultHeaders }));
          } catch (error) { reject(error); }
        }
        done?.();
        return response;
      }) as typeof response.end;
      try { next(); } catch (error) { complete = true; reject(error); }
    }),
  };
}
