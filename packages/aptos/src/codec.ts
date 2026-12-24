import {
  AccountAddress, AccountAuthenticatorEd25519, AccountAuthenticatorMultiEd25519, AccountAuthenticatorNoAccountAuthenticator, Deserializer,
  SignedTransaction, TransactionAuthenticatorEd25519, TransactionAuthenticatorFeePayer,
  TransactionAuthenticatorMultiEd25519, TransactionAuthenticatorSingleSender,
} from "@aptos-labs/ts-sdk";
import type { AccountAuthenticator } from "@aptos-labs/ts-sdk";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { PaymentRequirements } from "@x402-typescript/core";

export function fail(reason: string): never {
  throw new PaymentError("invalid_exact_aptos_payload_" + reason);
}

export function address(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(value)) return fail("address");
  return value.toLowerCase();
}

/** Reads an address from a node, which leaves out leading zeros. Payment terms have to state all 64 digits. */
export function nodeAddress(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) return fail("address");
  return "0x" + value.slice(2).toLowerCase().padStart(64, "0");
}

export function amount(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 20 || BigInt(value) < 1n || BigInt(value) >= 1n << 64n) return fail("amount");
  return BigInt(value);
}

export function terms(req: PaymentRequirements, network: string) {
  if (req.scheme !== "exact" || req.network !== network || !["aptos:1", "aptos:2"].includes(network)) return fail("requirements");
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
  return { asset: address(req.asset), recipient: address(req.payTo), amount: amount(req.amount),
    feePayer: req.extra?.feePayer === undefined ? undefined : address(req.extra.feePayer) };
}

export function encode(bytes: Uint8Array): string {
  let value = "";
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value);
}

export function decode(value: unknown): Uint8Array {
  if (typeof value !== "string" || value.length < 4 || value.length > 350_000 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("encoding");
  try {
    const binary = atob(value);
    if (binary.length > 262_144 || btoa(binary) !== value) return fail("encoding");
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch { return fail("encoding"); }
}

export function readSigned(bytes: Uint8Array): SignedTransaction {
  try {
    const input = new Deserializer(bytes), result = SignedTransaction.deserialize(input);
    input.assertFinished();
    const encoded = result.bcsToBytes();
    if (encoded.length !== bytes.length || encoded.some((byte, index) => byte !== bytes[index])) return fail("transaction");
    return result;
  } catch { return fail("transaction"); }
}

export function senderAuth(tx: SignedTransaction, feePayer?: string): AccountAuthenticator {
  const auth = tx.authenticator;
  if (feePayer) {
    if (!(auth instanceof TransactionAuthenticatorFeePayer) || auth.secondary_signer_addresses.length ||
        auth.secondary_signers.length || auth.fee_payer.address.toStringLong() !== feePayer ||
        !(auth.fee_payer.authenticator instanceof AccountAuthenticatorNoAccountAuthenticator)) return fail("fee_payer");
    return auth.sender;
  }
  if (auth instanceof TransactionAuthenticatorEd25519) return new AccountAuthenticatorEd25519(auth.public_key, auth.signature);
  if (auth instanceof TransactionAuthenticatorMultiEd25519) return new AccountAuthenticatorMultiEd25519(auth.public_key, auth.signature);
  if (auth instanceof TransactionAuthenticatorSingleSender) return auth.sender;
  return fail("authenticator");
}

export function hex(bytes: Uint8Array): string {
  return "0x" + Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

function hash(parts: Uint8Array[]): Uint8Array {
  const digest = sha3_256.create();
  for (const part of parts) digest.update(part);
  return digest.digest();
}

const text = new TextEncoder();
export function transactionHash(bytes: Uint8Array): string {
  return hex(hash([sha3_256(text.encode("APTOS::Transaction")), new Uint8Array([0]), bytes]));
}

export function paymentKey(raw: Uint8Array, feePayer?: string): string {
  return hex(hash([text.encode("x402:aptos:payment"), raw, feePayer ? AccountAddress.from(feePayer).toUint8Array() : new Uint8Array()]));
}

export function primaryStore(owner: string, metadata: string): string {
  return hex(hash([AccountAddress.from(owner).toUint8Array(), AccountAddress.from(metadata).toUint8Array(), new Uint8Array([0xfc])]));
}

export function readAddress(bytes: Uint8Array): string {
  if (bytes.length !== 32) return fail("arguments");
  return AccountAddress.from(bytes).toStringLong();
}

export function readU64(bytes: Uint8Array): bigint {
  if (bytes.length !== 8) return fail("arguments");
  let value = 0n;
  for (let i = 7; i >= 0; i--) value = (value << 8n) | BigInt(bytes[i]!);
  return value;
}
