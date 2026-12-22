import { createHash } from "node:crypto";
import {
  decode, encodeForSigningClaim, isValidClassicAddress, verifyKeypairSignature,
} from "xrpl";
import { PaymentError, compareAmounts, isAtomicAmount, isDecimalAmount } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export function fail(reason: string): never { throw new PaymentError("invalid_xrpl_" + reason); }

export function networkId(network: Network): number {
  const match = /^xrpl:(0|[1-9][0-9]*)$/.exec(network);
  const id = match ? Number(match[1]) : NaN;
  if (!Number.isSafeInteger(id) || id > 0xffffffff) return fail("network");
  return id;
}

export function classic(value: unknown): string {
  if (typeof value !== "string" || !isValidClassicAddress(value)) return fail("address");
  return value;
}

export function drops(value: unknown, allowZero = false): bigint {
  if (!isAtomicAmount(value) || value.length > 20) return fail("amount");
  const result = BigInt(value);
  if (result > 100000000000000000n || (!allowZero && result === 0n)) return fail("amount");
  return result;
}

export function currency(value: unknown): string {
  if (typeof value !== "string" || value === "XRP") return fail("currency");
  if (/^[\x21-\x7e]{3}$/.test(value)) return ("00".repeat(12) + Buffer.from(value, "ascii").toString("hex") + "00".repeat(5)).toUpperCase();
  if (/^[0-9a-fA-F]{40}$/.test(value) && !/^0{40}$/.test(value)) return value.toUpperCase();
  return fail("currency");
}

export function issuedAmount(value: unknown): string {
  if (!isDecimalAmount(value) || compareAmounts(value, "0") <= 0) return fail("amount");
  const digits = value.replace(".", "").replace(/^0+/, "").replace(/0+$/, "");
  const [integer = "", fraction = ""] = value.split(".");
  const exponent = integer !== "0" ? integer.length - 1 : -(fraction.search(/[1-9]/) + 1);
  if (digits.length > 16 || exponent < -81 || exponent > 95) return fail("amount");
  return value;
}

export function invoice(value: unknown): string {
  if (typeof value !== "string" || !value || value.length > 4096) return fail("invoice");
  return createHash("sha256").update(value, "utf8").digest("hex").toUpperCase();
}

export function uint32(value: unknown, reason: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0 || value > 0xffffffff) return fail(reason);
  return value;
}

export function hex(value: unknown, bytes?: number): string {
  if (typeof value !== "string" || !/^(?:[0-9a-fA-F]{2})+$/.test(value) ||
      (bytes !== undefined && value.length !== bytes * 2) || value.length > 131072) return fail("hex");
  return value.toUpperCase();
}

export function decodeBlob(value: unknown): Record<string, unknown> {
  const blob = hex(value);
  try { return decode(blob) as Record<string, unknown>; } catch { return fail("transaction"); }
}

export function exactTerms(req: PaymentRequirements) {
  const id = networkId(req.network);
  if (req.scheme !== "exact" || req.extra?.areFeesSponsored !== false) return fail("requirements");
  const recipient = classic(req.payTo);
  const method = req.extra.assetTransferMethod ?? "sequence";
  if (method !== "sequence" && method !== "ticketSequence") return fail("method");
  const tag = req.extra.destinationTag === undefined ? undefined : uint32(req.extra.destinationTag, "destination_tag");
  const invoiceId = req.extra.invoiceId === undefined ? undefined : invoice(req.extra.invoiceId);
  if (req.asset === "XRP") {
    drops(req.amount);
    return { id, recipient, method, tag, invoiceId, amount: req.amount };
  }
  currency(req.asset);
  issuedAmount(req.amount);
  return { id, recipient, method, tag, invoiceId, amount: req.amount, issuer: classic(req.extra.issuer) };
}

export function channelTerms(req: PaymentRequirements) {
  const id = networkId(req.network);
  if (req.scheme !== "upto" || req.asset !== "XRP" || req.extra?.areFeesSponsored !== false) return fail("requirements");
  const maximum = drops(req.amount);
  const delay = req.extra.minSettleDelay == null ? 0 : uint32(req.extra.minSettleDelay, "settle_delay");
  const validAfter = req.extra.validAfter == null ? 0 : uint32(req.extra.validAfter, "valid_after");
  return { id, recipient: classic(req.payTo), maximum, delay, validAfter };
}

export function verifyClaim(channel: string, amount: string, signature: string, publicKey: string): boolean {
  try {
    const id = hex(channel, 32), key = hex(publicKey), sig = hex(signature);
    drops(amount);
    const message = encodeForSigningClaim({ channel: id, amount } as never);
    return verifyKeypairSignature(message, sig, key);
  } catch { return false; }
}
