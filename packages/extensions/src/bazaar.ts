import { Ajv2020 } from "ajv/dist/2020.js";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { JsonObject, PaymentPayload, PaymentRequirements, ResourceInfo } from "@x402-typescript/core";

const draft = "https://json-schema.org/draft/2020-12/schema";
export { isValidServiceName, sanitizeTags, isValidIconUrl, sanitizeResourceServiceMetadata } from "@x402-typescript/core";
import { sanitizeResourceServiceMetadata } from "@x402-typescript/core";

export function isValidRouteTemplate(value: unknown): value is string {
  if (typeof value !== "string" || !/^\/[a-zA-Z0-9_/:.\-~%]+$/.test(value)) return false;
  try {
    const decoded = decodeURIComponent(value);
    return !decoded.includes("..") && !decoded.includes("://") && !decoded.startsWith("//") && !/[?#\\\x00-\x1f]/.test(decoded);
  } catch { return false; }
}

function safeSchema(schema: unknown): asserts schema is JsonObject {
  let nodes = 0;
  function visit(value: unknown, depth: number): void {
    if (++nodes > 20_000 || depth > 64) throw new PaymentError("invalid_bazaar_schema");
    if (Array.isArray(value)) { for (const item of value) visit(item, depth + 1); return; }
    if (!isObject(value)) return;
    for (const [key, child] of Object.entries(value)) {
      if (["__proto__", "constructor", "prototype", "$async", "$dynamicRef", "$recursiveRef"].includes(key) ||
          ((key === "$ref" || key === "$id") && (typeof child !== "string" || !child.startsWith("#"))) ||
          key === "pattern" || key === "patternProperties") throw new PaymentError("invalid_bazaar_schema");
      visit(child, depth + 1);
    }
  }
  if (!isObject(schema) || schema.$schema !== draft) throw new PaymentError("invalid_bazaar_schema");
  visit(schema, 0);
}

export interface DiscoveryInfo {
  input: JsonObject;
  output?: JsonObject;
}

export function validateDiscovery(info: unknown, schema: unknown): DiscoveryInfo {
  safeSchema(schema);
  if (!isObject(info) || !isObject(info.input)) throw new PaymentError("invalid_bazaar_info");
  const input = info.input;
  if (input.type === "http") {
    const query = ["GET", "HEAD", "DELETE"].includes(String(input.method));
    const body = ["POST", "PUT", "PATCH"].includes(String(input.method));
    if ((!query && !body) || (body && (!["json", "form-data", "text"].includes(String(input.bodyType)) || !Object.hasOwn(input, "body"))) ||
        (query && input.bodyType !== undefined)) throw new PaymentError("invalid_bazaar_info");
  } else if (input.type === "mcp") {
    if (typeof input.toolName !== "string" || !input.toolName || !isObject(input.inputSchema) ||
        input.inputSchema.type !== "object" || (input.transport !== undefined && !["streamable-http", "sse"].includes(String(input.transport)))) {
      throw new PaymentError("invalid_bazaar_info");
    }
    safeSchema({ $schema: draft, ...input.inputSchema });
  } else throw new PaymentError("invalid_bazaar_info");
  if (info.output !== undefined && (!isObject(info.output) || typeof info.output.type !== "string")) throw new PaymentError("invalid_bazaar_info");
  try {
    const ajv = new Ajv2020({ strict: false, allErrors: false, validateFormats: false, addUsedSchema: false });
    if (!ajv.validateSchema(schema) || !ajv.compile(schema)(info)) throw new Error();
  } catch { throw new PaymentError("invalid_bazaar_schema"); }
  return info as unknown as DiscoveryInfo;
}

export function bazaarExtension(info: DiscoveryInfo, routeTemplate?: string): JsonObject {
  const schema = {
    $schema: draft, type: "object", properties: {
      input: { type: "object", properties: { type: { enum: ["http", "mcp"] } }, required: ["type"] },
      output: { type: "object", properties: { type: { type: "string" } }, required: ["type"] },
    }, required: ["input"],
  };
  validateDiscovery(info, schema);
  if (routeTemplate !== undefined && !isValidRouteTemplate(routeTemplate)) throw new PaymentError("invalid_route_template");
  return { info, schema, ...(routeTemplate === undefined ? {} : { routeTemplate }) };
}

export interface CatalogEntry {
  resource: ResourceInfo;
  type: "http" | "mcp";
  input: JsonObject;
  output?: JsonObject;
  accepts: PaymentRequirements[];
  extensions: string[];
  routeTemplate?: string;
}

export interface CatalogFilter {
  type?: string;
  payTo?: string;
  scheme?: string;
  network?: string;
  extensions?: string;
  query?: string;
  limit?: number;
  offset?: number;
}

export class DiscoveryCatalog {
  private readonly entries = new Map<string, CatalogEntry>();

  ingest(payment: PaymentPayload): { status: "success" | "rejected"; rejectedReason?: string } {
    try {
      const extension = payment.extensions?.bazaar;
      if (!payment.resource || !isObject(extension)) throw new PaymentError("missing_bazaar");
      const info = validateDiscovery(extension.info, extension.schema);
      const resource = sanitizeResourceServiceMetadata(payment.resource);
      const url = new URL(resource.url);
      if (!["http:", "https:"].includes(url.protocol) || url.username || url.password) throw new PaymentError("invalid_resource");
      const template = isValidRouteTemplate(extension.routeTemplate) && info.input.type === "http" ? extension.routeTemplate : undefined;
      const key = info.input.type === "mcp"
        ? `mcp:${resource.url}:${String(info.input.toolName)}`
        : `http:${url.origin}${template ?? url.pathname}:${String(info.input.method)}`;
      const old = this.entries.get(key);
      const entry: CatalogEntry = {
        resource: { ...resource, url: template ? `${url.origin}${template}` : resource.url },
        type: info.input.type as "http" | "mcp", input: structuredClone(info.input),
        accepts: [structuredClone(payment.accepted)], extensions: Object.keys(payment.extensions ?? {}),
        ...(info.output ? { output: structuredClone(info.output) } : {}),
        ...(template ? { routeTemplate: template } : {}),
      };
      if (template) delete entry.input.pathParams;
      if (old) {
        const acceptKey = (r: PaymentRequirements) => [r.scheme, r.network, r.asset, r.payTo, r.amount].join(":");
        if (!old.accepts.some((r) => acceptKey(r) === acceptKey(payment.accepted))) entry.accepts.push(...old.accepts);
      }
      this.entries.set(key, entry);
      return { status: "success" };
    } catch (error) {
      return { status: "rejected", rejectedReason: error instanceof Error ? error.message : "invalid_bazaar" };
    }
  }

  list(filter: CatalogFilter = {}): { resources: CatalogEntry[]; pagination: { limit: number; cursor: string | null }; partialResults: boolean } {
    const limit = Math.max(1, Math.min(100, Math.trunc(filter.limit ?? 20) || 20));
    const offset = Math.max(0, Math.trunc(filter.offset ?? 0) || 0);
    const query = filter.query?.toLowerCase().trim();
    const matches = [...this.entries.values()].filter((entry) =>
      (!filter.type || entry.type === filter.type) &&
      (!filter.extensions || entry.extensions.includes(filter.extensions)) &&
      entry.accepts.some((r) => (!filter.payTo || r.payTo === filter.payTo) &&
        (!filter.scheme || r.scheme === filter.scheme) && (!filter.network || r.network === filter.network)) &&
      (!query || JSON.stringify([entry.resource, entry.input]).toLowerCase().includes(query)));
    const end = offset + limit;
    return { resources: structuredClone(matches.slice(offset, end)), pagination: { limit, cursor: end < matches.length ? String(end) : null }, partialResults: end < matches.length };
  }

  handle(request: Request): Response | undefined {
    const url = new URL(request.url);
    if (request.method !== "GET" || !["/discovery/resources", "/discovery/search"].includes(url.pathname)) return undefined;
    const params = url.searchParams;
    if (url.pathname.endsWith("/search") && !params.get("query")?.trim()) return Response.json({ error: "query_required" }, { status: 400 });
    const filter: CatalogFilter = {};
    for (const key of ["type", "payTo", "scheme", "network", "extensions", "query"] as const) {
      const value = params.get(key); if (value !== null) filter[key] = value;
    }
    for (const key of ["limit", "offset"] as const) {
      const value = params.get(key) ?? (key === "offset" ? params.get("cursor") : null);
      if (value !== null) {
        if (!/^[0-9]+$/.test(value) || !Number.isSafeInteger(Number(value))) return Response.json({ error: "invalid_pagination" }, { status: 400 });
        filter[key] = Number(value);
      }
    }
    return Response.json(this.list(filter));
  }
}
