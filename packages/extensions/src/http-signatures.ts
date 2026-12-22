import { constants, createHash, sign, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { PaymentError } from "@x402-typescript/core";
import type { JsonObject, ProofStore } from "@x402-typescript/core";

export type SignatureAlgorithm = "ed25519" | "ecdsa-p256-sha256" | "rsa-pss-sha512";
export interface SignatureComponent { name: string; request?: boolean }
export interface SignatureOptions {
  key: KeyObject; keyId: string; algorithm: SignatureAlgorithm; components: SignatureComponent[];
  tag?: string; nonce?: string; created?: number; expires?: number; label?: string;
}
export interface SignatureTrust {
  resolve(keyId: string): Promise<{ key: KeyObject; algorithm: SignatureAlgorithm } | undefined>;
  components: SignatureComponent[];
  tag?: string; maxAgeSeconds?: number; skewSeconds?: number; nonces?: ProofStore; label?: string;
}

function fail(): never { throw new PaymentError("invalid_http_message_signature"); }
function quoted(value: string): string {
  if (!/^[\x20-\x7e]*$/.test(value)) return fail();
  return '"' + value.replace(/["\\]/g, "\\$&") + '"';
}
function component(value: SignatureComponent): string {
  if (!/^(?:@[a-z-]+|[a-z0-9!#$%&'*+.^_`|~-]+)$/.test(value.name) ||
      ["signature", "signature-input", "@signature-params"].includes(value.name)) return fail();
  return quoted(value.name) + (value.request ? ";req" : "");
}

function valueFor(part: SignatureComponent, message: Request | Response, request?: Request): string {
  const subject = part.request ? request : message;
  if (!subject) return fail();
  if (part.name === "@status") return subject instanceof Response && !part.request ? String(subject.status) : fail();
  if (part.name.startsWith("@")) {
    if (!(subject instanceof Request)) return fail();
    const url = new URL(subject.url);
    if (part.name === "@method") return subject.method;
    if (part.name === "@target-uri") { url.hash = ""; return url.href; }
    if (part.name === "@authority") return url.host.toLowerCase();
    if (part.name === "@path") return url.pathname || "/";
    if (part.name === "@query") return url.search || "?";
    return fail();
  }
  const value = subject.headers.get(part.name);
  if (value === null || /[\r\n]/.test(value)) return fail();
  return value.trim().replace(/[\t ]+/g, " ");
}

function base(parts: SignatureComponent[], params: string, message: Request | Response, request?: Request): Buffer {
  if (!parts.length || new Set(parts.map(component)).size !== parts.length) return fail();
  return Buffer.from([...parts.map((part) => `${component(part)}: ${valueFor(part, message, request)}`),
    `"@signature-params": ${params}`].join("\n"));
}

function algorithm(alg: SignatureAlgorithm, key: KeyObject): { digest: string | null; options: object } {
  if (alg === "ed25519" && key.asymmetricKeyType === "ed25519") return { digest: null, options: { key } };
  if (alg === "ecdsa-p256-sha256" && key.asymmetricKeyType === "ec" && key.asymmetricKeyDetails?.namedCurve === "prime256v1") {
    return { digest: "sha256", options: { key, dsaEncoding: "ieee-p1363" } };
  }
  if (alg === "rsa-pss-sha512" && ["rsa", "rsa-pss"].includes(key.asymmetricKeyType ?? "") &&
      (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048) {
    return { digest: "sha512", options: { key, padding: constants.RSA_PKCS1_PSS_PADDING, saltLength: 64 } };
  }
  return fail();
}

function labelName(label: string): string {
  return /^[a-z*][a-z0-9_.*-]*$/.test(label) ? label : fail();
}

export function signHttpMessage(message: Request | Response, options: SignatureOptions, request?: Request): Headers {
  const label = labelName(options.label ?? "sig1");
  const created = options.created ?? Math.floor(Date.now() / 1000);
  if (!Number.isSafeInteger(created) || created < 0 ||
      (options.expires !== undefined && (!Number.isSafeInteger(options.expires) || options.expires < created))) return fail();
  const params = `(${options.components.map(component).join(" ")});created=${created};keyid=${quoted(options.keyId)};alg=${quoted(options.algorithm)}` +
    (options.expires === undefined ? "" : `;expires=${options.expires}`) +
    (options.nonce === undefined ? "" : `;nonce=${quoted(options.nonce)}`) +
    (options.tag === undefined ? "" : `;tag=${quoted(options.tag)}`);
  const { digest, options: key } = algorithm(options.algorithm, options.key);
  const signature = sign(digest, base(options.components, params, message, request), key as never).toString("base64");
  const headers = new Headers(message.headers);
  headers.set("signature-input", `${label}=${params}`);
  headers.set("signature", `${label}=:${signature}:`);
  return headers;
}

function parseInput(input: string): { parts: SignatureComponent[]; params: string; values: Record<string, string | number> } {
  const match = /^\((.*)\)((?:;.*)?)$/.exec(input);
  if (!match) return fail();
  const parts: SignatureComponent[] = [];
  let rest = match[1]!;
  while (rest) {
    const item = /^"([@a-z0-9!#$%&'*+.^_`|~-]+)"(;req)?(?: |$)/.exec(rest);
    if (!item) return fail();
    parts.push({ name: item[1]!, ...(item[2] ? { request: true } : {}) });
    rest = rest.slice(item[0].length);
  }
  const values: Record<string, string | number> = Object.create(null) as Record<string, string | number>;
  rest = match[2]!;
  while (rest) {
    const param = /^;([a-z][a-z0-9_-]*)=(?:"((?:[^"\\]|\\["\\])*)"|([0-9]+))/.exec(rest);
    if (!param || Object.hasOwn(values, param[1]!) || !["created", "expires", "keyid", "alg", "nonce", "tag"].includes(param[1]!)) return fail();
    const value = param[2] === undefined ? Number(param[3]) : param[2].replace(/\\(["\\])/g, "$1");
    if (typeof value === "number" && !Number.isSafeInteger(value)) return fail();
    values[param[1]!] = value;
    rest = rest.slice(param[0].length);
  }
  return { parts, params: input, values };
}

export async function verifyHttpMessage(message: Request | Response, trust: SignatureTrust, request?: Request): Promise<boolean> {
  const label = labelName(trust.label ?? "sig1");
  const input = message.headers.get("signature-input"), signature = message.headers.get("signature");
  if (!input?.startsWith(label + "=") || !signature?.startsWith(label + "=:") || !signature.endsWith(":")) return false;
  const parsed = parseInput(input.slice(label.length + 1));
  const { values, parts, params } = parsed;
  if (typeof values.keyid !== "string" || typeof values.alg !== "string" || typeof values.created !== "number" ||
      (trust.tag !== undefined && values.tag !== trust.tag) ||
      !trust.components.every((required) => parts.some((part) => component(part) === component(required)))) return false;
  const now = Math.floor(Date.now() / 1000), skew = trust.skewSeconds ?? 30;
  if (values.created > now + skew || now - values.created > (trust.maxAgeSeconds ?? 300) + skew ||
      (values.expires !== undefined && (typeof values.expires !== "number" || values.expires < now - skew || values.expires < values.created))) return false;
  const resolved = await trust.resolve(values.keyid);
  if (!resolved || resolved.algorithm !== values.alg) return false;
  const raw = signature.slice(label.length + 2, -1);
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(raw)) return false;
  const bytes = Buffer.from(raw, "base64");
  if (bytes.toString("base64") !== raw) return false;
  const { digest, options } = algorithm(resolved.algorithm, resolved.key);
  if (!verify(digest, base(parts, params, message, request), options as never, bytes)) return false;
  if (parts.some((part) => part.name === "content-digest")) {
    const subject = parts.find((part) => part.name === "content-digest")?.request ? request : message;
    if (!subject || subject.headers.get("content-digest") !== await contentDigest(subject)) return false;
  }
  if (trust.nonces) {
    if (typeof values.nonce !== "string" || !values.nonce) return false;
    if (!await trust.nonces.claim(`http-signature:${values.keyid}:${values.nonce}`, now + (trust.maxAgeSeconds ?? 300) + skew)) return false;
  }
  return true;
}

export async function contentDigest(message: Request | Response): Promise<string> {
  const body = Buffer.from(await message.clone().arrayBuffer());
  return "sha-256=:" + createHash("sha256").update(body).digest("base64") + ":";
}

export function httpSignatureHints(registrationUrl: string, schemes: SignatureAlgorithm[], tags: string[] = []): JsonObject {
  let url: URL;
  try { url = new URL(registrationUrl); } catch { return fail(); }
  if (url.protocol !== "https:" || url.username || url.password || !schemes.length) return fail();
  return { info: { registrationUrl, signatureSchemes: schemes, tags } };
}
