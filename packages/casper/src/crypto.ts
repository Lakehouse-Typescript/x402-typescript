import { ed25519 } from "@noble/curves/ed25519.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { blake2b } from "@noble/hashes/blake2.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { PaymentError } from "@x402-typescript/core";

export function fail(reason: string): never { throw new PaymentError("invalid_casper_" + reason); }

export function hex(value: unknown, size: number): string {
  if (typeof value !== "string" || value.length !== size * 2 || !/^[0-9a-fA-F]+$/.test(value)) return fail("payload");
  return value.toLowerCase();
}

export function address(value: unknown, tag?: "00" | "01"): string {
  const result = hex(value, 33);
  if ((!result.startsWith("00") && !result.startsWith("01")) || (tag && !result.startsWith(tag))) return fail("address");
  return result;
}

export function uint(value: unknown, bits = 256): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 78) return fail("number");
  const number = BigInt(value);
  if (number >= 1n << BigInt(bits)) return fail("number");
  return number;
}

export function word(value: bigint): Uint8Array {
  if (value < 0n || value >= 1n << 256n) return fail("number");
  return hexToBytes(value.toString(16).padStart(64, "0"));
}

const hash = (...parts: Uint8Array[]) => keccak_256(concatBytes(...parts));
const text = (value: string) => keccak_256(utf8ToBytes(value));
const addr = (value: string) => keccak_256(hexToBytes(address(value)));
const domainType = text("EIP712Domain(string name,string version,string chain_name,bytes32 contract_package_hash)");
const transferType = text("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)");
const tokenType = text("TokenPermissions(address token,uint256 amount)");
const witnessType = text("Witness(address to,address facilitator,uint256 validAfter)");
const permitType = text("PermitWitnessTransferFrom(TokenPermissions permitted,address spender,uint256 nonce,uint256 deadline,Witness witness)TokenPermissions(address token,uint256 amount)Witness(address to,address facilitator,uint256 validAfter)");

export interface CasperAuthorization {
  from: string; to: string; value: string; validAfter: string; validBefore: string; nonce: string;
}

export interface CasperPermit {
  from: string;
  permitted: { token: string; amount: string };
  spender: string;
  nonce: string;
  deadline: string;
  witness: { to: string; facilitator: string; validAfter: string };
}

function domain(name: string, version: string, network: string, packageHash: string) {
  return hash(domainType, text(name), text(version), text(network), hexToBytes(hex(packageHash, 32)));
}

function typed(separator: Uint8Array, body: Uint8Array) {
  return hash(Uint8Array.of(0x19, 0x01), separator, body);
}

export function casperExactDigest(network: string, asset: string, name: string, version: string, auth: CasperAuthorization): Uint8Array {
  const body = hash(transferType, addr(auth.from), addr(auth.to), word(uint(auth.value)),
    word(uint(auth.validAfter, 64)), word(uint(auth.validBefore, 64)), hexToBytes(hex(auth.nonce, 32)));
  return typed(domain(name, version, network, asset), body);
}

export function casperUptoDigest(network: string, permit2: string, permit: CasperPermit) {
  const permissions = hash(tokenType, addr(permit.permitted.token), word(uint(permit.permitted.amount)));
  const witness = hash(witnessType, addr(permit.witness.to), addr(permit.witness.facilitator), word(uint(permit.witness.validAfter, 64)));
  const body = hash(permitType, permissions, addr(permit.spender), word(uint(permit.nonce)), word(uint(permit.deadline, 64)), witness);
  return { witness, body, digest: typed(domain("Permit2", "1", network, permit2), body) };
}

export function casperAccount(publicKey: unknown): string {
  if (typeof publicKey !== "string" || !/^(?:01[0-9a-fA-F]{64}|02(?:02|03)[0-9a-fA-F]{64})$/.test(publicKey)) return fail("public_key");
  const key = hexToBytes(publicKey.slice(2));
  try {
    if (publicKey.startsWith("01")) ed25519.Point.fromBytes(key);
    else secp256k1.Point.fromBytes(key);
  } catch { return fail("public_key"); }
  const algorithm = publicKey.startsWith("01") ? "ed25519" : "secp256k1";
  return "00" + bytesToHex(blake2b(concatBytes(utf8ToBytes(algorithm), Uint8Array.of(0), key), { dkLen: 32 }));
}

export function verifyCasperSignature(publicKey: unknown, signature: unknown, digest: Uint8Array, from: string): boolean {
  try {
    if (casperAccount(publicKey) !== address(from, "00") || typeof publicKey !== "string" ||
        typeof signature !== "string" || !/^(?:01|02)[0-9a-fA-F]{128}$/.test(signature) ||
        publicKey.slice(0, 2) !== signature.slice(0, 2) || digest.length !== 32) return false;
    const key = hexToBytes(publicKey.slice(2)), sig = hexToBytes(signature.slice(2));
    return publicKey.startsWith("01")
      ? ed25519.verify(sig, digest, key, { zip215: false })
      : secp256k1.verify(sig, sha256(digest), key, { prehash: false, lowS: true, format: "compact" });
  } catch { return false; }
}

export interface CasperAuthorizationSigner {
  publicKey: string;
  signDigest(digest: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** The signing methods used by both the buyer and the relayer. */
export interface CasperSigningKey {
  readonly publicKey: { toHex(): string };
  signAndAddAlgorithmBytes(message: Uint8Array): Uint8Array;
}

export function casperKeySigner(key: CasperSigningKey): CasperAuthorizationSigner {
  return { publicKey: key.publicKey.toHex(), signDigest: (digest) => key.signAndAddAlgorithmBytes(digest) };
}
