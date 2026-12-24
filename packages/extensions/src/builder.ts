import { PaymentError, isObject, mergeExtensions } from "@x402-typescript/core";
import type { JsonObject, PaymentPayload, PaymentRequired } from "@x402-typescript/core";

const marker = "80218021802180218021802180218021";
const pattern = /^[a-z0-9_]{1,32}$/;
const encoder = new TextEncoder();

function fail(): never { throw new PaymentError("invalid_builder_code"); }
function code(value: unknown): string { return typeof value === "string" && pattern.test(value) ? value : fail(); }
function services(value: unknown, max: number): string[] {
  if (value === undefined) return [];
  const list = Array.isArray(value) ? value : [value];
  if (list.length > max) return fail();
  return list.map(code);
}

export function builderCode(app?: string, service?: string | readonly string[]): JsonObject {
  const s = services(service, 5);
  return {
    info: { ...(app === undefined ? {} : { a: code(app) }), ...(s.length ? { s: s.length === 1 ? s[0] : s } : {}) },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema", type: "object",
      properties: {
        a: { type: "string", pattern: "^[a-z0-9_]{1,32}$" },
        w: { type: "string", pattern: "^[a-z0-9_]{1,32}$" },
        s: { anyOf: [{ type: "string", pattern: "^[a-z0-9_]{1,32}$" },
          { type: "array", items: { type: "string", pattern: "^[a-z0-9_]{1,32}$" } }] },
      }, additionalProperties: false,
    },
  };
}

export function builderClient(service: string | readonly string[]): (extensions: JsonObject) => JsonObject {
  const own = services(service, 5);
  return () => ({ "builder-code": { info: { s: own.length === 1 ? own[0] : own } } });
}

export function mergeBuilderCodes(original: JsonObject, additions: JsonObject): JsonObject {
  const extra = additions["builder-code"];
  if (!isObject(extra) || !isObject(extra.info) || extra.info.s === undefined) return mergeExtensions(original, additions);
  const own = services(extra.info.s, 5);
  const current = original["builder-code"];
  const declared = isObject(current) && isObject(current.info) ? services(current.info.s, 5) : [];
  const merged = [...new Set([...own, ...declared])];
  const rest = { ...additions };
  delete rest["builder-code"];
  const result = mergeExtensions(original, rest);
  const previous = isObject(current) ? current : {};
  const info = isObject(previous.info) ? previous.info : {};
  return { ...result, "builder-code": { ...previous, info: { ...info, s: merged.length === 1 ? merged[0] : merged } } };
}

export function validateBuilderEcho(required: PaymentRequired, payment: PaymentPayload): void {
  const declared = required.extensions?.["builder-code"];
  const echoed = payment.extensions?.["builder-code"];
  if (echoed === undefined) return;
  if (!isObject(echoed) || !isObject(echoed.info)) return fail();
  const app = isObject(declared) && isObject(declared.info) ? declared.info.a : undefined;
  const info = echoed.info;
  if ((info.a !== undefined && info.a !== app) || info.w !== undefined || info.m !== undefined) {
    throw new PaymentError("extension_echo_mismatch");
  }
  if (info.a !== undefined) code(info.a);
  if (Array.isArray(info.s) && info.s.length > 10) throw new PaymentError("extension_echo_mismatch");
  services(info.s, 10);
}

export interface BuilderFields { a?: string; w?: string; s?: string | readonly string[]; m?: JsonObject }

function join(parts: Uint8Array[]): Uint8Array {
  const result = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) { result.set(part, offset); offset += part.length; }
  return result;
}

function head(major: number, value: bigint): Uint8Array {
  if (value < 0n || value > 0xffffffffffffffffn) return fail();
  if (value < 24n) return Uint8Array.of((major << 5) | Number(value));
  const bytes = value <= 255n ? 1 : value <= 65535n ? 2 : value <= 0xffffffffn ? 4 : 8;
  const out = new Uint8Array(bytes + 1);
  out[0] = (major << 5) | (bytes === 1 ? 24 : bytes === 2 ? 25 : bytes === 4 ? 26 : 27);
  for (let i = bytes; i > 0; i--) { out[i] = Number(value & 255n); value >>= 8n; }
  return out;
}

function compare(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
}

function cbor(value: unknown, depth = 0): Uint8Array {
  if (depth > 32) return fail();
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return head(0, BigInt(value));
  if (typeof value === "string") {
    const data = encoder.encode(value);
    return join([head(3, BigInt(data.length)), data]);
  }
  if (Array.isArray(value)) return join([head(4, BigInt(value.length)), ...value.map((v) => cbor(v, depth + 1))]);
  if (isObject(value)) {
    const entries = Object.entries(value).map(([key, item]) => [cbor(key, depth + 1), cbor(item, depth + 1)] as const)
      .sort(([a], [b]) => compare(a, b));
    return join([head(5, BigInt(entries.length)), ...entries.flatMap(([k, v]) => [k, v])]);
  }
  return fail();
}

export function builderSuffix(fields: BuilderFields): `0x${string}` {
  const entries: [string, unknown][] = [];
  if (fields.a !== undefined) entries.push(["a", code(fields.a)]);
  if (fields.w !== undefined) entries.push(["w", code(fields.w)]);
  if (fields.s !== undefined) {
    const s = services(fields.s, 11);
    if (s.length) entries.push(["s", s.length === 1 && !Array.isArray(fields.s) ? s[0] : s]);
  }
  if (fields.m !== undefined) {
    if (Object.keys(fields.m).some((key) => !key.startsWith("x402"))) return fail();
    entries.push(["m", fields.m]);
  }
  if (!entries.length) return "0x";
  const data = join([head(5, BigInt(entries.length)), ...entries.flatMap(([k, v]) => [cbor(k), cbor(v)])]);
  if (data.length > 65535) return fail();
  const hex = [...data].map((n) => n.toString(16).padStart(2, "0")).join("");
  return `0x${hex}${data.length.toString(16).padStart(4, "0")}02${marker}`;
}

export function appendBuilderCode(calldata: `0x${string}`, fields: BuilderFields): `0x${string}` {
  if (!/^0x(?:[a-fA-F0-9]{2})*$/.test(calldata)) return fail();
  return (calldata + builderSuffix(fields).slice(2)) as `0x${string}`;
}

export function parseBuilderSuffix(calldata: string): { calldata: string; fields?: BuilderFields } {
  if (!/^0x(?:[a-fA-F0-9]{2})*$/.test(calldata)) return fail();
  const raw = calldata.slice(2).toLowerCase();
  if (!raw.endsWith(marker) || raw.length < 38 || raw.slice(-34, -32) !== "02") return { calldata };
  const size = parseInt(raw.slice(-38, -34), 16);
  if (size * 2 > raw.length - 38) return fail();
  const start = raw.length - 38 - size * 2;
  const bytes = Uint8Array.from(raw.slice(start, start + size * 2).match(/../g) ?? [], (x) => parseInt(x, 16));
  let at = 0, count = 0;
  function read(depth: number): unknown {
    if (depth > 32 || ++count > 20_000 || at >= bytes.length) return fail();
    const first = bytes[at++]!, major = first >> 5, arg = first & 31;
    let n = BigInt(arg);
    if (arg >= 24) {
      const len = arg === 24 ? 1 : arg === 25 ? 2 : arg === 26 ? 4 : arg === 27 ? 8 : fail();
      if (at + len > bytes.length) return fail();
      n = 0n;
      for (let i = 0; i < len; i++) n = (n << 8n) | BigInt(bytes[at++]!);
    }
    if (n > BigInt(Number.MAX_SAFE_INTEGER)) return fail();
    const length = Number(n);
    if (major === 0) return length;
    if (length > bytes.length) return fail();
    if (major === 3) {
      if (at + length > bytes.length) return fail();
      const result = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(at, at + length));
      at += length; return result;
    }
    if (major === 4) return Array.from({ length }, () => read(depth + 1));
    if (major === 5) {
      const result: JsonObject = Object.create(null) as JsonObject;
      for (let i = 0; i < length; i++) {
        const k = read(depth + 1);
        if (typeof k !== "string" || Object.hasOwn(result, k)) return fail();
        result[k] = read(depth + 1);
      }
      return result;
    }
    return fail();
  }
  const fields = read(0);
  if (at !== bytes.length || !isObject(fields) || Object.keys(fields).some((k) => !["a", "w", "s", "m"].includes(k))) return fail();
  const result = fields as BuilderFields;
  if (builderSuffix(result).slice(2).toLowerCase() !== raw.slice(start)) return fail();
  return { calldata: "0x" + raw.slice(0, start), fields: result };
}
