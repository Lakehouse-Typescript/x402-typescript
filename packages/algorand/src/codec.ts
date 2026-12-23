import {
  SignedTransaction, decodeAddress, decodeSignedTransaction, decodeUnsignedTransaction, encodeMsgpack, encodeUnsignedTransaction,
} from "algosdk";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export function fail(reason: string): never { throw new PaymentError("invalid_exact_algorand_" + reason); }
export function same(a: Uint8Array | undefined, b: Uint8Array | undefined): boolean {
  return !!a && !!b && a.length === b.length && a.every((value, index) => value === b[index]);
}
export function address(value: unknown): string {
  if (typeof value !== "string" || !/^[A-Z2-7]{58}$/.test(value)) return fail("address");
  try { if (decodeAddress(value).toString() !== value) return fail("address"); } catch { return fail("address"); }
  return value;
}
export function amount(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 20 || BigInt(value) < 1n || BigInt(value) >= 1n << 64n) return fail("amount");
  return BigInt(value);
}
export function base64(bytes: Uint8Array): string {
  let value = "";
  for (const byte of bytes) value += String.fromCharCode(byte);
  return btoa(value);
}
export function genesis(value: unknown): Uint8Array {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]{43}=$/.test(value)) return fail("genesis");
  const bytes = Uint8Array.from(atob(value), (c) => c.charCodeAt(0));
  if (bytes.length !== 32 || base64(bytes) !== value) return fail("genesis");
  return bytes;
}
export function networkFor(bytes: Uint8Array): Network {
  return ("algorand:" + base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").slice(0, 32)) as Network;
}
export function decodeGroup(value: unknown): SignedTransaction[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 16) return fail("group");
  return value.map((entry: unknown) => {
    if (typeof entry !== "string" || entry.length < 4 || entry.length > 131_072 ||
        !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(entry)) return fail("encoding");
    try {
      const raw = atob(entry);
      if (btoa(raw) !== entry) return fail("encoding");
      const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
      try {
        const tx = decodeSignedTransaction(bytes);
        if (same(bytes, encodeMsgpack(tx))) return tx;
      } catch { /* An unsigned transaction may be sent without the signed envelope. */ }
      const txn = decodeUnsignedTransaction(bytes);
      if (!same(bytes, encodeUnsignedTransaction(txn))) return fail("encoding");
      return new SignedTransaction({ txn });
    } catch { return fail("encoding"); }
  });
}
export function terms(req: PaymentRequirements, network: Network) {
  if (req.scheme !== "exact" || req.network !== network || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > 86_400 || (Array.isArray(req.extra?.splits) && req.extra.splits.length)) return fail("requirements");
  return { asset: amount(req.asset), value: amount(req.amount), recipient: address(req.payTo),
    feePayer: req.extra?.feePayer === undefined ? undefined : address(req.extra.feePayer) };
}
