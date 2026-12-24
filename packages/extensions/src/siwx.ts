import { bytesToHex, getAddress, verifyMessage } from "viem";
import { createSiweMessage } from "viem/siwe";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { PaymentError, canonical, isNetwork, isObject, randomHex } from "@x402-typescript/core";
import type { JsonObject, Network } from "@x402-typescript/core";

export interface SignInChain { chainId: Network; type: "eip191" | "ed25519"; signatureScheme?: string }
export interface SignInInfo {
  domain: string; uri: string; version: "1"; nonce: string; issuedAt: string;
  statement?: string; expirationTime?: string; notBefore?: string; requestId?: string; resources?: string[];
}
export interface SignInChallenge { info: SignInInfo; supportedChains: SignInChain[] }
export interface SignInProof extends SignInInfo {
  address: string; chainId: Network; type: "eip191" | "ed25519"; signature: string; signatureScheme?: string;
}

export interface SignInStore {
  put(nonce: string, challenge: SignInChallenge, expiresAt: number): Promise<boolean>;
  get(nonce: string): Promise<SignInChallenge | undefined>;
  consume(nonce: string): Promise<boolean>;
}

export class MemorySignInStore implements SignInStore {
  private readonly entries = new Map<string, { challenge: SignInChallenge; expires: number }>();
  constructor(private readonly capacity = 10_000) {}
  async put(nonce: string, challenge: SignInChallenge, expiresAt: number) {
    for (const [key, value] of this.entries) if (value.expires <= Date.now()) this.entries.delete(key);
    if (this.entries.has(nonce) || this.entries.size >= this.capacity) return false;
    this.entries.set(nonce, { challenge: structuredClone(challenge), expires: expiresAt });
    return true;
  }
  async get(nonce: string) {
    const entry = this.entries.get(nonce);
    if (!entry || entry.expires <= Date.now()) { this.entries.delete(nonce); return undefined; }
    return structuredClone(entry.challenge);
  }
  async consume(nonce: string) {
    const entry = this.entries.get(nonce);
    if (!entry || entry.expires <= Date.now()) return false;
    this.entries.delete(nonce);
    return true;
  }
}

function fail(code = "invalid_siwx"): never { throw new PaymentError(code); }
function origin(value: string): URL {
  try {
    const url = new URL(value);
    if (!["http:", "https:"].includes(url.protocol) || url.username || url.password || url.hash) return fail("invalid_siwx_uri_mismatch");
    return url;
  } catch { return fail("invalid_siwx_uri_mismatch"); }
}
function chainValid(chain: SignInChain): boolean {
  return isNetwork(chain.chainId) && ((/^eip155:[1-9][0-9]*$/.test(chain.chainId) && chain.type === "eip191") ||
    (chain.chainId.startsWith("solana:") && chain.type === "ed25519"));
}
function clean(value: string): string {
  if (/[\x00-\x1f\x7f]/.test(value) || value.length > 2048) return fail();
  return value;
}

export async function signInChallenge(
  publicOrigin: string, resourceUrl: string, chains: SignInChain[], store: SignInStore,
  options: { statement?: string; resources?: string[]; ttlMs?: number } = {},
): Promise<SignInChallenge> {
  const configured = origin(publicOrigin), resource = origin(resourceUrl);
  if (configured.origin !== resource.origin || !chains.length || chains.some((chain) => !chainValid(chain))) return fail();
  const ttl = options.ttlMs ?? 300_000;
  if (!Number.isSafeInteger(ttl) || ttl <= 0 || ttl > 300_000) return fail();
  const now = Date.now(), nonce = randomHex(16);
  const info: SignInInfo = {
    domain: configured.host, uri: resource.href, version: "1", nonce, issuedAt: new Date(now).toISOString(),
    expirationTime: new Date(now + ttl).toISOString(),
    ...(options.statement === undefined ? {} : { statement: clean(options.statement) }),
    ...(options.resources === undefined ? {} : { resources: options.resources.map((value) => origin(value).href) }),
  };
  const challenge = { info, supportedChains: structuredClone(chains) };
  if (!await store.put(nonce, challenge, now + ttl)) return fail("siwx_store_unavailable");
  return challenge;
}

export function signInMessage(info: SignInInfo, address: string, chain: SignInChain): string {
  if (!chainValid(chain) || info.version !== "1" || !/^[a-fA-F0-9]{32}$/.test(info.nonce)) return fail();
  clean(info.domain); clean(info.uri); clean(address);
  const evm = chain.type === "eip191";
  if (evm) {
    try {
      address = getAddress(address);
      createSiweMessage({
        domain: info.domain, address: address as `0x${string}`, uri: info.uri, version: "1",
        chainId: Number(chain.chainId.split(":")[1]), nonce: info.nonce,
        ...(info.resources === undefined ? {} : { resources: info.resources.map((v) => origin(v).href as `${string}:${string}`) }),
      });
      for (const time of [info.issuedAt, info.expirationTime, info.notBefore]) if (time !== undefined && Number.isNaN(Date.parse(time))) return fail();
    } catch { return fail("invalid_siwx"); }
  } else {
    try { if (bs58.decode(address).length !== 32) return fail("invalid_siwx_malformed_signature"); } catch { return fail("invalid_siwx_malformed_signature"); }
  }
  // Servers rebuild the message from the strings in the proof, so every value has to appear exactly as it was sent.
  const lines = [`${info.domain} wants you to sign in with your ${evm ? "Ethereum" : "Solana"} account:\n${address}`];
  if (info.statement) lines.push(clean(info.statement));
  lines.push([
    // EIP-4361 keeps the empty line of a missing statement.
    (evm && !info.statement ? "\n" : "") + `URI: ${info.uri}`, "Version: 1", `Chain ID: ${evm ? Number(chain.chainId.split(":")[1]) : chain.chainId.slice(7)}`, `Nonce: ${info.nonce}`,
    `Issued At: ${clean(info.issuedAt)}`,
    ...(info.expirationTime ? [`Expiration Time: ${clean(info.expirationTime)}`] : []),
    ...(info.notBefore ? [`Not Before: ${clean(info.notBefore)}`] : []),
    ...(info.requestId ? [`Request ID: ${clean(info.requestId)}`] : []),
    ...(info.resources?.length ? ["Resources:", ...info.resources.map((v) => "- " + clean(v))] : []),
  ].join("\n"));
  return lines.join("\n\n");
}

export async function signInProof(
  challenge: SignInChallenge, resourceUrl: string, address: string, network: Network,
  sign: (message: string, chain: SignInChain) => Promise<string>,
): Promise<SignInProof> {
  const url = origin(resourceUrl), declared = origin(challenge.info.uri);
  if (url.origin !== declared.origin || url.href !== declared.href || challenge.info.domain !== url.host) return fail("invalid_siwx_domain_mismatch");
  const chain = challenge.supportedChains.find((item) => item.chainId === network && chainValid(item));
  if (!chain) return fail("invalid_siwx_unsupported_chain");
  const message = signInMessage(challenge.info, address, chain), signature = await sign(message, chain);
  if (chain.type === "eip191") address = getAddress(address);
  return { ...challenge.info, address, chainId: chain.chainId, type: chain.type, ...(chain.signatureScheme ? { signatureScheme: chain.signatureScheme } : {}), signature };
}

/** Keys for which anyone can write a valid Ed25519 signature. Nobody owns them. */
const smallOrderKeys = new Set([
  "00".repeat(32), "01" + "00".repeat(31), "ec" + "ff".repeat(30) + "7f", "ed" + "ff".repeat(30) + "7f", "ee" + "ff".repeat(30) + "7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
].map((key) => "0x" + key));

function smallOrder(key: Uint8Array): boolean {
  const unsigned = key.slice();
  unsigned[31]! &= 0x7f;
  return smallOrderKeys.has(bytesToHex(unsigned));
}

export async function verifySignIn(
  raw: unknown, publicOrigin: string, resourceUrl: string, store: SignInStore,
  evmVerifier?: (address: `0x${string}`, message: string, signature: `0x${string}`, chain: Network) => Promise<boolean>,
): Promise<{ address: string; chainId: Network }> {
  if (!isObject(raw) || typeof raw.nonce !== "string" || typeof raw.address !== "string" ||
      typeof raw.signature !== "string" || typeof raw.chainId !== "string") return fail();
  const challenge = await store.get(raw.nonce);
  if (!challenge) return fail("invalid_siwx_nonce");
  const configured = origin(publicOrigin), resource = origin(resourceUrl), uri = origin(challenge.info.uri);
  if (challenge.info.domain !== configured.host || resource.origin !== configured.origin) return fail("invalid_siwx_domain_mismatch");
  if (uri.origin !== configured.origin || uri.href !== resource.href) return fail("invalid_siwx_uri_mismatch");
  const infoFields = ["domain", "uri", "version", "nonce", "issuedAt", "statement", "expirationTime", "notBefore", "requestId", "resources"] as const;
  for (const field of infoFields) {
    if (raw[field] === undefined && challenge.info[field] === undefined) continue;
    if (raw[field] === undefined || challenge.info[field] === undefined || canonical(raw[field]) !== canonical(challenge.info[field])) return fail();
  }
  const now = Date.now(), issued = Date.parse(challenge.info.issuedAt);
  if (!Number.isFinite(issued)) return fail("invalid_siwx_issued_at");
  if (issued > now) return fail("invalid_siwx_issued_at_in_future");
  if (now - issued >= 300_000) return fail("invalid_siwx_issued_at_too_old");
  if (challenge.info.expirationTime !== undefined) {
    const expires = Date.parse(challenge.info.expirationTime);
    if (!Number.isFinite(expires)) return fail("invalid_siwx_expiration_time");
    if (expires <= now) return fail("invalid_siwx_expired");
  }
  if (challenge.info.notBefore !== undefined) {
    const starts = Date.parse(challenge.info.notBefore);
    if (!Number.isFinite(starts)) return fail("invalid_siwx_not_before");
    if (starts > now) return fail("invalid_siwx_not_yet_valid");
  }
  // `signatureScheme` only tells wallets how to sign. The configured verifier decides which signatures count.
  const chain = challenge.supportedChains.find((item) => item.chainId === raw.chainId && item.type === raw.type);
  if (!chain || !chainValid(chain)) return fail("invalid_siwx_unsupported_chain");
  const message = signInMessage(challenge.info, raw.address, chain);
  let valid = false;
  try {
    if (chain.type === "eip191") {
      if (!/^0x[0-9a-fA-F]{40}$/.test(raw.address) || !/^0x[0-9a-fA-F]+$/.test(raw.signature)) return fail("invalid_siwx_malformed_signature");
      if (chain.signatureScheme && chain.signatureScheme !== "eip191" && !evmVerifier) return fail("invalid_siwx_verifier_error");
      valid = evmVerifier ? await evmVerifier(raw.address as `0x${string}`, message, raw.signature as `0x${string}`, chain.chainId) :
        await verifyMessage({ address: raw.address as `0x${string}`, message, signature: raw.signature as `0x${string}` });
    } else {
      const address = bs58.decode(raw.address), signature = bs58.decode(raw.signature);
      if (address.length !== 32 || signature.length !== 64) return fail("invalid_siwx_malformed_signature");
      if (smallOrder(address)) return fail("invalid_siwx_signature");
      valid = nacl.sign.detached.verify(new TextEncoder().encode(message), signature, address);
    }
  } catch (error) {
    if (error instanceof PaymentError) throw error;
    return fail("invalid_siwx_verifier_error");
  }
  if (!valid) return fail("invalid_siwx_signature");
  if (!await store.consume(raw.nonce)) return fail("invalid_siwx_nonce");
  return { address: chain.type === "eip191" ? getAddress(raw.address) : raw.address, chainId: chain.chainId };
}

const proofSchema = {
  $schema: "https://json-schema.org/draft/2020-12/schema", type: "object",
  properties: {
    domain: { type: "string" }, address: { type: "string" }, statement: { type: "string" },
    uri: { type: "string", format: "uri" }, version: { type: "string" }, chainId: { type: "string" }, type: { type: "string" },
    nonce: { type: "string" }, issuedAt: { type: "string", format: "date-time" },
    expirationTime: { type: "string", format: "date-time" }, notBefore: { type: "string", format: "date-time" },
    requestId: { type: "string" }, resources: { type: "array", items: { type: "string", format: "uri" } },
    signatureScheme: { type: "string" }, signature: { type: "string" },
  },
  required: ["domain", "address", "uri", "version", "chainId", "type", "nonce", "issuedAt", "signature"],
};

/** The `sign-in-with-x` declaration for a payment challenge, with the schema of the proof the client sends back. */
export function signInExtension(challenge: SignInChallenge): JsonObject {
  return { ...challenge, schema: structuredClone(proofSchema) };
}
