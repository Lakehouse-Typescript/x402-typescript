import { createPrivateKey, createPublicKey, randomBytes, sign, verify } from "node:crypto";
import { blake2b } from "@noble/hashes/blake2.js";
import { isObject, PaymentError } from "@x402-typescript/core";

export type AttoNetwork = "atto:live" | "atto:beta" | "atto:dev" | "atto:local";
export type NativeNetwork = "LIVE" | "BETA" | "DEV" | "LOCAL";
export interface AttoBlock {
  type: "SEND"; network: NativeNetwork; version: 0; algorithm: "V1"; address: string;
  height: string; balance: string; timestamp: string; previous: string; receiverAddress: string; amount: string;
  publicKey?: string; receiverAlgorithm?: "V1"; receiverPublicKey?: string;
}
export interface AttoTransaction { block: AttoBlock; signature: string; work: string }
export interface AttoSigner { address: string; sign(hash: Uint8Array): Promise<Uint8Array> }
export const ATTO_MAX = 18_000_000_000_000_000_000n;
const networks: Record<AttoNetwork, NativeNetwork> = {
  "atto:live": "LIVE", "atto:beta": "BETA", "atto:dev": "DEV", "atto:local": "LOCAL",
};
const codes: Record<NativeNetwork, number> = { LIVE: 0, BETA: 1, DEV: 2, LOCAL: 3 };
const factors: Record<NativeNetwork, bigint> = { LIVE: 1n, BETA: 10n, DEV: 100n, LOCAL: 100_000n };
const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
const spki = Buffer.from("302a300506032b6570032100", "hex");
const pkcs8 = Buffer.from("302e020100300506032b657004220420", "hex");

const shared: Readonly<Record<string, string>> = {
  payload: "invalid_payload", address: "invalid_payload", requirements: "invalid_payment_requirements", network: "invalid_network",
};
export function fail(reason: string): never { throw new PaymentError(shared[reason] ?? "invalid_exact_atto_" + reason); }
export function nativeNetwork(network: unknown): NativeNetwork {
  if (typeof network !== "string" || !Object.hasOwn(networks, network)) return fail("network");
  return networks[network as AttoNetwork];
}
export function decimal(value: unknown, min: bigint, max: bigint, signed = false): bigint {
  const pattern = signed ? /^(?:0|-?[1-9][0-9]{0,19})$/ : /^(?:0|[1-9][0-9]{0,19})$/;
  if (typeof value !== "string" || !pattern.test(value)) return fail("payload");
  const n = BigInt(value);
  if (n < min || n > max) return fail("payload");
  return n;
}
function base32(bytes: Uint8Array): string {
  let bits = 0, buffer = 0, out = "";
  for (const byte of bytes) {
    buffer = (buffer << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; out += alphabet[(buffer >>> bits) & 31]; }
  }
  if (bits) out += alphabet[(buffer << (5 - bits)) & 31];
  return out;
}
function unbase32(value: string): Uint8Array {
  let bits = 0, buffer = 0;
  const out: number[] = [];
  for (const char of value) {
    const digit = alphabet.indexOf(char);
    if (digit < 0) return fail("address");
    buffer = (buffer << 5) | digit; bits += 5;
    if (bits >= 8) { bits -= 8; out.push((buffer >>> bits) & 255); }
  }
  const result = Uint8Array.from(out);
  if (base32(result) !== value) return fail("address");
  return result;
}
function hex(value: unknown, length: number): Buffer {
  if (typeof value !== "string" || value.length !== length * 2 || !/^[0-9a-fA-F]+$/.test(value)) return fail("payload");
  return Buffer.from(value, "hex");
}
export function attoAddress(publicKey: Uint8Array): string {
  if (publicKey.length !== 32) return fail("address");
  const body = Buffer.concat([Buffer.from([0]), publicKey]);
  return "atto://" + base32(Buffer.concat([body, blake2b(body, { dkLen: 5 })]));
}
export function attoPublicKey(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^atto:\/\/[a-z2-7]{61}$/.test(value)) return fail("address");
  const data = unbase32(value.slice(7));
  if (data.length !== 38 || data[0] !== 0 || !Buffer.from(blake2b(data.slice(0, 33), { dkLen: 5 })).equals(data.slice(33))) return fail("address");
  return data.slice(1, 33);
}
export function attoKeySigner(seed: Uint8Array): AttoSigner {
  if (seed.length !== 32) return fail("key");
  const key = createPrivateKey({ key: Buffer.concat([pkcs8, seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  return { address: attoAddress(publicKey), async sign(hash) { return sign(null, hash, key); } };
}

export function attoBlockBytes(value: unknown): Buffer {
  if (!isObject(value) || value.type !== "SEND" || value.version !== 0 || value.algorithm !== "V1" ||
      typeof value.network !== "string" || !Object.hasOwn(codes, value.network)) return fail("payload");
  const allowed = ["type","network","version","algorithm","address","height","balance","timestamp","previous",
    "receiverAddress","amount","publicKey","receiverAlgorithm","receiverPublicKey"];
  if (Object.keys(value).some((key) => !allowed.includes(key))) return fail("payload");
  const sender = attoPublicKey(value.address), receiver = attoPublicKey(value.receiverAddress);
  if (Buffer.from(sender).equals(receiver) ||
      value.publicKey !== undefined && !hex(value.publicKey, 32).equals(sender) ||
      value.receiverAlgorithm !== undefined && value.receiverAlgorithm !== "V1" ||
      value.receiverPublicKey !== undefined && !hex(value.receiverPublicKey, 32).equals(receiver)) return fail("payload");
  const height = decimal(value.height, 2n, (1n << 64n) - 1n), balance = decimal(value.balance, 0n, ATTO_MAX);
  const timestamp = decimal(value.timestamp, -(1n << 63n), (1n << 63n) - 1n, true), amount = decimal(value.amount, 1n, ATTO_MAX);
  const bytes = Buffer.alloc(134);
  bytes[0] = 2; bytes[1] = codes[value.network as NativeNetwork]; bytes[4] = 0;
  bytes.set(sender, 5); bytes.writeBigUInt64LE(height, 37); bytes.writeBigUInt64LE(balance, 45);
  bytes.writeBigInt64LE(timestamp, 53); bytes.set(hex(value.previous, 32), 61);
  bytes[93] = 0; bytes.set(receiver, 94); bytes.writeBigUInt64LE(amount, 126);
  return bytes;
}
export function attoBlockHash(block: AttoBlock): string {
  return Buffer.from(blake2b(attoBlockBytes(block), { dkLen: 32 })).toString("hex").toUpperCase();
}
export function attoWorkThreshold(network: NativeNetwork, timestamp: bigint): bigint {
  if (timestamp < 1_704_067_200_000n || timestamp > 7_258_118_400_000n || !Object.hasOwn(factors, network)) return fail("pow");
  const year = new Date(Number(timestamp)).getUTCFullYear();
  const divisor = BigInt(Math.floor(2 ** ((year - 2024) / 2)));
  return 8_589_934_591n * factors[network] / divisor;
}
export function attoValidWork(network: NativeNetwork, timestamp: bigint, previous: string, work: string): boolean {
  const digest = Buffer.from(blake2b(Buffer.concat([hex(work, 8), hex(previous, 32)]), { dkLen: 8 }));
  return digest.readBigUInt64LE() <= attoWorkThreshold(network, timestamp);
}
export async function generateAttoWork(network: NativeNetwork, timestamp: bigint, previous: string,
  maxAttempts = 5_000_000): Promise<string> {
  if (!Number.isSafeInteger(maxAttempts) || maxAttempts < 1) return fail("pow");
  const target = hex(previous, 32), nonce = randomBytes(8), start = nonce.readBigUInt64LE();
  const threshold = attoWorkThreshold(network, timestamp);
  for (let i = 0; i < maxAttempts; i++) {
    nonce.writeBigUInt64LE((start + BigInt(i)) & ((1n << 64n) - 1n));
    const result = Buffer.from(blake2b(Buffer.concat([nonce, target]), { dkLen: 8 }));
    if (result.readBigUInt64LE() <= threshold) return nonce.toString("hex").toUpperCase();
    if (i % 4096 === 4095) await new Promise<void>((resolve) => setTimeout(resolve, 0));
  }
  return fail("pow_exhausted");
}
export function inspectAttoTransaction(value: unknown, network: AttoNetwork): { transaction: AttoTransaction; hash: string } {
  if (!isObject(value) || Object.keys(value).sort().join(",") !== "block,signature,work" || !isObject(value.block)) return fail("payload");
  const block = value.block as unknown as AttoBlock;
  if (block.network !== nativeNetwork(network)) throw new PaymentError("invalid_network");
  const bytes = attoBlockBytes(block), hash = blake2b(bytes, { dkLen: 32 });
  const signature = hex(value.signature, 64), work = hex(value.work, 8);
  const key = createPublicKey({ key: Buffer.concat([spki, attoPublicKey(block.address)]), format: "der", type: "spki" });
  if (!verify(null, hash, key, signature)) return fail("signature");
  if (!attoValidWork(block.network, BigInt(block.timestamp), block.previous, work.toString("hex"))) return fail("pow");
  return { transaction: { block: structuredClone(block), signature: signature.toString("hex").toUpperCase(),
    work: work.toString("hex").toUpperCase() }, hash: Buffer.from(hash).toString("hex").toUpperCase() };
}
export function attoNativeJson(tx: AttoTransaction): string {
  const b = tx.block;
  attoBlockBytes(b);
  const sender = Buffer.from(attoPublicKey(b.address)).toString("hex").toUpperCase();
  const receiver = Buffer.from(attoPublicKey(b.receiverAddress)).toString("hex").toUpperCase();
  const strings = JSON.stringify({ type: b.type, network: b.network, version: 0, algorithm: "V1", publicKey: sender,
    address: b.address, previous: b.previous.toUpperCase(), receiverAlgorithm: "V1",
    receiverPublicKey: receiver, receiverAddress: b.receiverAddress });
  return `{"block":${strings.slice(0, -1)},"height":${b.height},"balance":${b.balance},"timestamp":${b.timestamp},"amount":${b.amount}},"signature":${JSON.stringify(tx.signature)},"work":${JSON.stringify(tx.work)}}`;
}
