import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import type { KeyObject } from "node:crypto";
import { gzipSync, inflateRawSync } from "node:zlib";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";
import { decodePrepared, malformed } from "./hash.js";

export const hashingScheme = "HASHING_SCHEME_VERSION_V2";
export const cantonNetworks = ["canton:mainnet", "canton:testnet", "canton:devnet"] as const;
export function cantonError(reason: string): never { throw new PaymentError(reason); }
export function party(value: unknown): string {
  if (typeof value !== "string" || value.length > 255 ||
      !/^[A-Za-z0-9_.:-]{1,188}::1220[0-9a-f]{64}$/.test(value) || value.indexOf("::") !== value.lastIndexOf("::")) return malformed();
  return value;
}
export function cid(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64,1024}$/.test(value) || value.length % 2) return malformed();
  return value;
}
function base64(value: unknown, limit: number): Buffer {
  if (typeof value !== "string" || !value.length || value.length > Math.ceil(limit / 3) * 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return malformed();
  const bytes = Buffer.from(value, "base64");
  if (bytes.length > limit || bytes.toString("base64") !== value) return malformed();
  return bytes;
}
function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (const b of bytes) {
    crc ^= b;
    for (let j = 0; j < 8; j++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}
export function decodeGzip(value: unknown): Buffer {
  const b = base64(value, 8192);
  if (b.length < 18 || b[0] !== 31 || b[1] !== 139 || b[2] !== 8 || (b[3]! & 0xfc)) return malformed();
  let offset = 10;
  if (b[3]! & 2) {
    if (b.length < 20 || (crc32(b.subarray(0, 10)) & 0xffff) !== b.readUInt16LE(10)) return malformed();
    offset += 2;
  }
  try {
    const result = inflateRawSync(b.subarray(offset), { info: true, maxOutputLength: 65536 }) as unknown as
      { buffer: Buffer; engine: { bytesWritten: number } };
    const trailer = offset + result.engine.bytesWritten;
    if (trailer + 8 !== b.length || b.readUInt32LE(trailer) !== crc32(result.buffer) ||
        b.readUInt32LE(trailer + 4) !== result.buffer.length) return malformed();
    return result.buffer;
  } catch (e) { if (e instanceof PaymentError) throw e; return malformed(); }
}
export function encodeGzip(bytes: Uint8Array): string {
  if (!bytes.length || bytes.length > 65536) return malformed();
  const compressed = gzipSync(bytes);
  if (compressed.length > 8192) return malformed();
  return compressed.toString("base64");
}
export function atomic(value: unknown): bigint {
  if (typeof value !== "string" || !/^[1-9][0-9]{0,37}$/.test(value)) return cantonError("invalid_payment_requirements");
  return BigInt(value);
}
export function decimal(value: unknown): bigint {
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]{0,27})(?:\.[0-9]{1,10})?$/.test(value)) return malformed();
  const [whole, fraction = ""] = value.split(".");
  return BigInt(whole!) * 10000000000n + BigInt(fraction.padEnd(10, "0"));
}
export function decimalText(value: bigint): string {
  if (value <= 0n || value >= 10n ** 38n) return malformed();
  return (value / 10000000000n).toString() + "." + (value % 10000000000n).toString().padStart(10, "0");
}
export interface CantonTerms {
  network: Network;
  coin: boolean;
  receiver: string;
  amount: bigint;
  feePayer: string;
  synchronizer: string;
  instrument: { admin: string; id: string };
  executeBeforeSeconds: number;
  memo?: string;
}
export function cantonTerms(r: PaymentRequirements, network: Network): CantonTerms {
  const e = r.extra;
  if (r.scheme !== "exact") return cantonError("unsupported_scheme");
  if (r.network !== network || !cantonNetworks.some((n) => n === network)) return cantonError("invalid_network");
  if (!e || e.assetTransferMethod !== "transfer-factory" || !isObject(e.instrumentId) ||
      typeof e.instrumentId.id !== "string" || !e.instrumentId.id.length || Buffer.byteLength(e.instrumentId.id) > 255 ||
      typeof r.asset !== "string" || !r.asset.length || Buffer.byteLength(r.asset) > 255 ||
      !Number.isSafeInteger(e.executeBeforeSeconds) || (e.executeBeforeSeconds as number) < 1 ||
      (e.executeBeforeSeconds as number) > 86400 || !Number.isSafeInteger(r.maxTimeoutSeconds) || r.maxTimeoutSeconds < 1 ||
      (e.memo !== undefined && (typeof e.memo !== "string" || Buffer.byteLength(e.memo) > 256))) return cantonError("invalid_payment_requirements");
  if (Array.isArray(e.splits) && e.splits.length) return cantonError("unsupported_payment_splits");
  const instrument = { admin: party(e.instrumentId.admin), id: e.instrumentId.id };
  if (r.asset === "CC" && instrument.id !== "Amulet") return cantonError("invalid_payment_requirements");
  const result: CantonTerms = { network, coin: r.asset === "CC", receiver: party(r.payTo), amount: atomic(r.amount), feePayer: party(e.feePayer),
    synchronizer: party(e.synchronizerId), instrument, executeBeforeSeconds: e.executeBeforeSeconds as number };
  if (typeof e.memo === "string") result.memo = e.memo;
  return result;
}
export interface CantonPayload {
  assetTransferMethod: "transfer-factory";
  preparedTransaction: string;
  preparedTxHash: string;
  signature: string;
  hashingSchemeVersion: typeof hashingScheme;
}
export function parseCantonPayload(payload: Record<string, unknown>) {
  if (!payload.preparedTransaction || !payload.preparedTxHash || !payload.signature) return cantonError("invalid_exact_canton_missing_proof");
  if (payload.assetTransferMethod !== "transfer-factory" ||
      (payload.hashingSchemeVersion !== undefined && payload.hashingSchemeVersion !== hashingScheme) ||
      typeof payload.preparedTxHash !== "string" || !/^[0-9a-f]{64}$/.test(payload.preparedTxHash)) return malformed();
  const signature = base64(payload.signature, 64);
  if (signature.length !== 64) return malformed();
  const bytes = decodeGzip(payload.preparedTransaction), prepared = decodePrepared(bytes);
  return { bytes, prepared, hash: Buffer.from(payload.preparedTxHash, "hex"), signature,
    encoded: bytes.toString("base64") };
}
const spki = Buffer.from("302a300506032b6570032100", "hex");
export function cantonPublicKey(raw: Uint8Array): KeyObject {
  if (raw.length !== 32) return malformed();
  try { return createPublicKey({ key: Buffer.concat([spki, raw]), format: "der", type: "spki" }); }
  catch { return malformed(); }
}
export function cantonKeyFingerprint(raw: Uint8Array): string {
  if (raw.length !== 32) return malformed();
  return "1220" + createHash("sha256").update(Buffer.from([0, 0, 0, 12])).update(raw).digest("hex");
}
export function verifyCantonSignature(hash: Uint8Array, signature: Uint8Array, raw: Uint8Array): boolean {
  try { return hash.length === 32 && signature.length === 64 && verify(null, hash, cantonPublicKey(raw), signature); }
  catch { return false; }
}
export interface CantonSigner {
  party: string;
  publicKey: Uint8Array;
  sign(hash: Uint8Array): Promise<Uint8Array>;
}
export function cantonEd25519Signer(partyId: string, key: string | KeyObject): CantonSigner {
  const privateKey = typeof key === "string" ? createPrivateKey(key) : key;
  if (privateKey.type !== "private" || privateKey.asymmetricKeyType !== "ed25519") return malformed();
  const der = createPublicKey(privateKey).export({ format: "der", type: "spki" });
  const publicKey = Buffer.from(der.subarray(-32));
  return { party: party(partyId), publicKey, async sign(hash) {
    if (hash.length !== 32) return malformed();
    return sign(null, hash, privateKey);
  } };
}
