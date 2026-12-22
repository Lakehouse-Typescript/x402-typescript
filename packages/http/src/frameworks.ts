export type FetchHandler = (request: Request) => Promise<Response>;

export function honoAdapter(handler: FetchHandler): (context: { req: { raw: Request } }) => Promise<Response> {
  return (context) => handler(context.req.raw);
}

export function nextAdapter(handler: FetchHandler): (request: Request) => Promise<Response> {
  return handler;
}

import { Readable } from "node:stream";
import type { IncomingMessage } from "node:http";
import type { ReadableStream as NodeReadableStream } from "node:stream/web";
import { nodeRequest } from "./node.js";

interface FastifyReply {
  code(status: number): FastifyReply;
  header(name: string, value: string | string[]): FastifyReply;
  send(value?: unknown): unknown;
}

export function fastifyRoute(handler: FetchHandler, origin: string) {
  return async (request: { raw: IncomingMessage; body?: unknown }, reply: FastifyReply): Promise<unknown> => {
    let web = nodeRequest(request.raw, origin, false);
    if (request.body !== undefined && web.method !== "GET" && web.method !== "HEAD") {
      const body = request.body instanceof Uint8Array ? new Uint8Array(request.body) :
        typeof request.body === "string" ? request.body : JSON.stringify(request.body);
      web = new Request(web, { body });
    } else if (!request.raw.readableEnded) {
      web = nodeRequest(request.raw, origin);
    }
    const response = await handler(web);
    reply.code(response.status);
    for (const [name, value] of response.headers) if (name !== "set-cookie") reply.header(name, value);
    const cookies = response.headers.getSetCookie();
    if (cookies.length) reply.header("set-cookie", cookies);
    return reply.send(response.body ? Readable.fromWeb(response.body as NodeReadableStream<Uint8Array>) : undefined);
  };
}
