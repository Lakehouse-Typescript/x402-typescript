import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import type { JsonWebKey, KeyObject } from "node:crypto";
import { lookup } from "node:dns/promises";
import { request as httpsRequest } from "node:https";
import { BlockList, isIP } from "node:net";
import { PaymentError, isObject } from "@x402-typescript/core";
import { readHttpSignatures, signHttpMessage, verifyHttpMessage } from "@x402-typescript/extensions";

export const directoryPath = "/.well-known/http-message-signatures-directory";
const mediaType = "application/http-message-signatures-directory+json";
function fail(): never { throw new PaymentError("signature_agent_unknown"); }
export function agentOrigin(value: string): string {
  let url: URL;
  try { url = new URL(value); } catch { return fail(); }
  if (url.protocol !== "https:" || url.username || url.password || url.port || url.search || url.hash ||
      (url.pathname !== "/" && url.pathname !== directoryPath) || !url.hostname.includes(".") ||
      url.hostname.endsWith(".local") || isIP(url.hostname.replace(/^\[|\]$/g, ""))) return fail();
  return url.origin;
}
export function cloudflareKeyId(key: KeyObject): string {
  const pub = key.type === "public" ? key : createPublicKey(key);
  if (pub.asymmetricKeyType !== "ed25519") return fail();
  const jwk = pub.export({ format: "jwk" });
  if (!jwk.x) return fail();
  return createHash("sha256").update(JSON.stringify({ crv: "Ed25519", kty: "OKP", x: jwk.x })).digest("base64url");
}
export function cloudflareDirectory(origin: string, keys: readonly KeyObject[], lifetimeSeconds = 300): Response {
  const base = agentOrigin(origin);
  if (!keys.length || keys.length > 16 || !Number.isSafeInteger(lifetimeSeconds) || lifetimeSeconds < 1) return fail();
  const unique = new Set<string>(), jwks = keys.map((key) => {
    if (key.type !== "private" || key.asymmetricKeyType !== "ed25519") return fail();
    const pub = createPublicKey(key), kid = cloudflareKeyId(pub);
    if (unique.has(kid)) return fail();
    unique.add(kid);
    return { ...pub.export({ format: "jwk" }), kid, use: "sig", alg: "EdDSA" };
  });
  const request = new Request(base + directoryPath);
  const response = new Response(JSON.stringify({ keys: jwks }), { headers: { "content-type": mediaType } });
  const now = Math.floor(Date.now() / 1000), inputs: string[] = [], signatures: string[] = [];
  keys.forEach((key, i) => {
    const headers = signHttpMessage(response, { key, keyId: cloudflareKeyId(key), algorithm: "ed25519",
      components: [{ name: "@authority", request: true }], tag: "http-message-signatures-directory",
      label: "sig" + i, created: now, expires: now + lifetimeSeconds }, request);
    inputs.push(headers.get("signature-input")!); signatures.push(headers.get("signature")!);
  });
  response.headers.set("signature-input", inputs.join(", "));
  response.headers.set("signature", signatures.join(", "));
  return response;
}

const blocked4 = new BlockList(), blocked6 = new BlockList(), global6 = new BlockList();
for (const [ip, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8],
  ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24],
  ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const)
  blocked4.addSubnet(ip, bits, "ipv4");
global6.addSubnet("2000::", 3, "ipv6");
for (const [ip, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]] as const)
  blocked6.addSubnet(ip, bits, "ipv6");
async function fetchDirectory(origin: string): Promise<Response> {
  const url = new URL(agentOrigin(origin) + directoryPath);
  const addresses = await lookup(url.hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(({ address, family }) => family === 4 ? blocked4.check(address, "ipv4")
    : family !== 6 || !global6.check(address, "ipv6") || blocked6.check(address, "ipv6"))) return fail();
  const selected = addresses[0]!;
  return new Promise((resolve, reject) => {
    const request = httpsRequest(url, { method: "GET", headers: { accept: mediaType },
      lookup: (_host, options, callback) => options.all ? callback(null, [selected]) : callback(null, selected.address, selected.family) }, (response) => {
      if (response.statusCode !== 200) { response.resume(); reject(new PaymentError("server_error")); return; }
      const chunks: Buffer[] = []; let size = 0;
      response.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > 65_536) { request.destroy(); reject(new PaymentError("server_error")); }
        else chunks.push(chunk);
      });
      response.on("end", () => {
        const headers = new Headers();
        for (const [key, value] of Object.entries(response.headers)) {
          if (typeof value === "string") headers.set(key, value);
          else if (Array.isArray(value)) headers.set(key, value.join(", "));
        }
        resolve(new Response(Buffer.concat(chunks), { headers }));
      });
      response.on("error", reject);
    });
    request.setTimeout(10_000, () => request.destroy(new Error("Directory timeout")));
    request.on("error", reject);
    request.end();
  });
}
export interface RegisteredCloudflareAgent { origin: string; billingIdentifier: string }
export interface CloudflareIdentity { billingIdentifier: string; key: KeyObject }
export interface CloudflareRegistry { resolve(origin: string, keyId: string): Promise<CloudflareIdentity | undefined> }

export function cloudflareDirectoryRegistry(
  registered: readonly RegisteredCloudflareAgent[],
  load: (origin: string) => Promise<Response> = fetchDirectory,
): CloudflareRegistry {
  const agents = new Map(registered.map((item) => [agentOrigin(item.origin), item.billingIdentifier]));
  if (agents.size !== registered.length || [...agents.values()].some((id) => !id)) return fail();
  return { async resolve(origin, keyId) {
    const base = agentOrigin(origin), billingIdentifier = agents.get(base);
    if (!billingIdentifier || !/^[A-Za-z0-9_-]{43}$/.test(keyId)) return undefined;
    let response: Response;
    try { response = await load(base); } catch { throw new PaymentError("server_error"); }
    if (!response.ok || response.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() !== mediaType) return undefined;
    const declared = Number(response.headers.get("content-length") ?? 0);
    if (declared > 65_536) return undefined;
    const reader = response.clone().body?.getReader();
    if (!reader) return undefined;
    let size = 0; const chunks: Uint8Array[] = [];
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        size += part.value.length;
        if (size > 65_536) { void reader.cancel(); return undefined; }
        chunks.push(part.value);
      }
    } finally { reader.releaseLock(); }
    let body: unknown;
    try { body = JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return undefined; }
    if (!isObject(body) || !Array.isArray(body.keys) || body.keys.length > 16) return undefined;
    let key: KeyObject | undefined;
    for (const jwk of body.keys) {
      if (!isObject(jwk) || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.x !== "string" ||
          !/^[A-Za-z0-9_-]{43}$/.test(jwk.x) || jwk.d !== undefined) continue;
      try {
        const candidate = createPublicKey({ key: jwk as JsonWebKey, format: "jwk" });
        if (cloudflareKeyId(candidate) === keyId) { key = candidate; break; }
      } catch { /* Ignore malformed directory entries. */ }
    }
    if (!key) return undefined;
    const proof = new Response(null, { headers: response.headers }), request = new Request(base + directoryPath);
    for (const { label } of readHttpSignatures(response.headers)) {
      try {
        if (await verifyHttpMessage(proof, { label, components: [{ name: "@authority", request: true }],
          tag: "http-message-signatures-directory", maxAgeSeconds: 86400, allowImplicitAlgorithm: true,
          async resolve(id) { return id === keyId ? { key: key!, algorithm: "ed25519" } : undefined; },
        }, request)) return { billingIdentifier, key };
      } catch { /* Try the next signature. */ }
    }
    return undefined;
  } };
}

export function cloudflarePrivateKey(pem: string | Buffer): KeyObject {
  const key = createPrivateKey(pem);
  if (key.asymmetricKeyType !== "ed25519") return fail();
  return key;
}
