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

/** Keywords that follow references or run regular expressions out of this module's control. */
const unsafe = ["$async", "$dynamicRef", "$recursiveRef", "pattern", "patternProperties"];

function safeSchema(schema: unknown): asserts schema is JsonObject {
  let nodes = 0;
  /** Under `named`, keys are names that the schema's author chose, such as a property called `pattern`. */
  function visit(value: unknown, depth: number, named = false): void {
    if (++nodes > 20_000 || depth > 64) throw new PaymentError("invalid_bazaar_schema");
    if (Array.isArray(value)) { for (const item of value) visit(item, depth + 1); return; }
    if (!isObject(value)) return;
    for (const [key, child] of Object.entries(value)) {
      if (["__proto__", "constructor", "prototype"].includes(key) || (!named &&
          (unsafe.includes(key) ||
          ((key === "$ref" || key === "$id") && (typeof child !== "string" || !child.startsWith("#")))))) throw new PaymentError("invalid_bazaar_schema");
      visit(child, depth + 1, !named && ["properties", "$defs", "definitions", "dependentSchemas"].includes(key));
    }
  }
  if (!isObject(schema) || schema.$schema !== draft) throw new PaymentError("invalid_bazaar_schema");
  visit(schema, 0);
}

/** Keywords whose subschemas apply to the members of a value, and those whose subschemas apply to the value itself. */
const forMembers = new Set(["properties", "additionalProperties", "unevaluatedProperties", "propertyNames", "items", "prefixItems", "unevaluatedItems", "contains"]);
const forValue = new Set(["allOf", "anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas", "dependencies"]);
const byName = new Set(["properties", "dependentSchemas", "dependencies"]);
const maxWork = 2_000_000, maxObjects = 1000;

/**
 * Refuses a schema that takes too long to evaluate. Ajv follows every path, so with references that each lead twice to the
 * next one, every step doubles the work. This counts the subschemas along the paths into `info`, for each value in it.
 * The time to compile a schema grows with the square of its size, so that is limited too.
 */
function limitWork(schema: JsonObject, info: unknown): void {
  const refuse = (): never => { throw new PaymentError("invalid_bazaar_schema"); };
  const members = (value: unknown): unknown[] => typeof value === "object" && value !== null ? Object.values(value) : [];
  let size = 0, levels = 0;
  function measure(value: unknown, level: number): void {
    if (level > 64) return refuse();
    size++; levels = Math.max(levels, level);
    for (const item of members(value)) measure(item, level + 1);
  }
  measure(info, 0);
  const targets = new Map<string, unknown>([["#", schema]]);
  let objects = 0;
  function anchors(value: unknown): void {
    if (isObject(value) && ++objects > maxObjects) return refuse();
    if (isObject(value)) for (const name of new Set([value.$anchor, value.$dynamicAnchor])) {
      if (typeof name !== "string") continue;
      if (targets.has("#" + name)) return refuse();
      targets.set("#" + name, value);
    }
    members(value).forEach(anchors);
  }
  anchors(schema);
  function target(ref: string): unknown {
    if (targets.has(ref)) return targets.get(ref);
    if (!ref.startsWith("#/")) return refuse();
    const found = decodeURIComponent(ref.slice(2)).split("/").reduce<unknown>((value, part) => {
      const name = part.replace(/~1/g, "/").replace(/~0/g, "~");
      return typeof value === "object" && value !== null && Object.hasOwn(value, name) ? (value as Record<string, unknown>)[name] : refuse();
    }, schema);
    targets.set(ref, found);
    return found;
  }
  const known = new Map<JsonObject, number[]>();
  /** The work for one value that has `left` levels of members below it. Zero marks a schema whose work is being counted. */
  function work(node: unknown, left: number): number {
    if (!isObject(node) || left < 0) return 1;
    const counted = known.get(node) ?? [];
    known.set(node, counted);
    if (counted[left] !== undefined) return counted[left] || refuse();
    counted[left] = 0;
    let total = 1;
    for (const [key, child] of Object.entries(node)) {
      // `safeSchema` takes these for names inside `properties`, but a reference can use that object as a schema.
      if (unsafe.includes(key)) return refuse();
      if (key === "$ref") total += work(target(String(child)), left);
      else if (key === "uniqueItems" && child === true) total += size;
      else if (key === "enum" || key === "const" || key === "required") total += JSON.stringify(child).length / 8;
      else if (forMembers.has(key) || forValue.has(key)) {
        for (const part of Array.isArray(child) || byName.has(key) ? members(child) : [child]) total += work(part, forMembers.has(key) ? left - 1 : left);
      }
      if (total * size > maxWork) return refuse();
    }
    return counted[left] = total;
  }
  work(schema, levels);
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
    limitWork(schema, info);
    const ajv = new Ajv2020({ strict: false, allErrors: false, validateFormats: false, addUsedSchema: false, inlineRefs: false, code: { optimize: false } });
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
  /** ISO 8601 time of the last payment that described this resource. */
  lastUpdated: string;
}

/** A resource as listed by the discovery endpoints. */
export interface DiscoveredResource {
  resource: string;
  type: "http" | "mcp";
  x402Version: 2;
  accepts: PaymentRequirements[];
  lastUpdated: string;
  description?: string;
  mimeType?: string;
  serviceName?: string;
  tags?: string[];
  iconUrl?: string;
  extensions: JsonObject;
}

export function discoveredResource(entry: CatalogEntry): DiscoveredResource {
  const { url, ...metadata } = entry.resource;
  return {
    resource: url, type: entry.type, x402Version: 2, accepts: entry.accepts, lastUpdated: entry.lastUpdated, ...metadata,
    extensions: {
      ...Object.fromEntries(entry.extensions.map((name) => [name, {}])),
      bazaar: {
        info: { input: entry.input, ...(entry.output ? { output: entry.output } : {}) },
        ...(entry.routeTemplate ? { routeTemplate: entry.routeTemplate } : {}),
      },
    },
  };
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
        lastUpdated: new Date().toISOString(),
        ...(info.output ? { output: structuredClone(info.output) } : {}),
        ...(template ? { routeTemplate: template } : {}),
      };
      if (template) delete entry.input.pathParams;
      if (old) {
        const acceptKey = (r: PaymentRequirements) => [r.scheme, r.network, r.asset, r.payTo, r.amount].join(":");
        entry.accepts.push(...old.accepts.filter((r) => acceptKey(r) !== acceptKey(payment.accepted)));
      }
      this.entries.set(key, entry);
      return { status: "success" };
    } catch (error) {
      return { status: "rejected", rejectedReason: error instanceof Error ? error.message : "invalid_bazaar" };
    }
  }

  list(filter: CatalogFilter = {}): {
    resources: CatalogEntry[]; total: number; pagination: { limit: number; cursor: string | null }; partialResults: boolean;
  } {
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
    return { resources: structuredClone(matches.slice(offset, end)), total: matches.length, pagination: { limit, cursor: end < matches.length ? String(end) : null }, partialResults: end < matches.length };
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
    const { resources, total, pagination, partialResults } = this.list(filter);
    const items = resources.map(discoveredResource);
    return Response.json(url.pathname.endsWith("/search") ? { x402Version: 2, resources: items, pagination, partialResults } :
      { x402Version: 2, items, pagination: { limit: pagination.limit, offset: filter.offset ?? 0, total } });
  }
}
