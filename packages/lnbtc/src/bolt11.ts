import { createHash } from "node:crypto";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import { PaymentError } from "@x402-typescript/core";

export type LightningCurrency = "bc" | "tb";
export interface Bolt11Invoice {
  currency: LightningCurrency; amountMsat: bigint; timestamp: number; expiry: number;
  paymentHash: string; descriptionHash?: string; payee: string; features: number[];
}
const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
const knownFeatures = new Set([8, 14, 16, 24, 36, 48]);
function invalid(): never { throw new PaymentError("invalid_exact_lnbtc_invoice_decode_failed"); }
function polymod(values: number[]): number {
  let chk = 1;
  for (const value of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= generators[i]!;
  }
  return chk >>> 0;
}
function expand(hrp: string): number[] {
  return [...hrp].map((c) => c.charCodeAt(0) >>> 5).concat([0], [...hrp].map((c) => c.charCodeAt(0) & 31));
}
function convert(words: readonly number[], from: number, to: number, pad: boolean): Uint8Array {
  let acc = 0, bits = 0;
  const result: number[] = [], mask = (1 << to) - 1;
  for (const word of words) {
    if (word < 0 || word >= 1 << from) return invalid();
    acc = ((acc << from) | word) & 0x7fffffff; bits += from;
    while (bits >= to) { bits -= to; result.push((acc >>> bits) & mask); }
  }
  if (pad) { if (bits) result.push((acc << (to - bits)) & mask); }
  else if (bits >= from || ((acc << (to - bits)) & mask) !== 0) return invalid();
  return Uint8Array.from(result);
}
function integer(words: readonly number[]): bigint {
  let n = 0n;
  for (const word of words) n = (n << 5n) | BigInt(word);
  return n;
}
function sha256(data: Uint8Array): Buffer { return createHash("sha256").update(data).digest(); }
export function lightningPayee(value: unknown): string {
  if (typeof value !== "string" || !/^(02|03)[0-9a-f]{64}$/.test(value)) {
    throw new PaymentError("invalid_exact_lnbtc_pay_to_malformed");
  }
  try { secp256k1.Point.fromBytes(Buffer.from(value, "hex")); } catch { throw new PaymentError("invalid_exact_lnbtc_pay_to_malformed"); }
  return value;
}
export function decodeBolt11(invoice: unknown): Bolt11Invoice {
  if (typeof invoice !== "string" || invoice.length < 100 || invoice.length > 16_384 ||
      !/^[!-~]+$/.test(invoice) || invoice !== invoice.toLowerCase() && invoice !== invoice.toUpperCase()) return invalid();
  const normalized = invoice.toLowerCase(), separator = normalized.lastIndexOf("1");
  if (separator < 4) return invalid();
  const hrp = normalized.slice(0, separator), match = /^(lnbc|lntb)([1-9][0-9]{0,99})([munp]?)$/.exec(hrp);
  if (!match) return invalid();
  const values = [...normalized.slice(separator + 1)].map((c) => alphabet.indexOf(c));
  if (values.length < 7 + 104 + 6 || values.some((v) => v < 0) || polymod([...expand(hrp), ...values]) !== 1) return invalid();
  const data = values.slice(0, -6), signed = data.slice(0, -104), sig = convert(data.slice(-104), 5, 8, false);
  if (sig.length !== 65 || sig[64]! > 3) return invalid();
  const timestamp = Number(integer(signed.slice(0, 7))), fields = new Map<string, number[]>();
  let descriptions = 0;
  for (let offset = 7; offset < signed.length;) {
    if (offset + 3 > signed.length) return invalid();
    const tag = alphabet[signed[offset]!]!, size = (signed[offset + 1]! << 5) | signed[offset + 2]!;
    offset += 3;
    if (offset + size > signed.length) return invalid();
    const contents = signed.slice(offset, offset + size); offset += size;
    if ("phsdnx9c".includes(tag)) {
      if (tag === "h" || tag === "d") descriptions++;
      else if (fields.has(tag)) return invalid();
      fields.set(tag, contents);
    }
  }
  for (const tag of ["p", "s", "h"]) if (fields.has(tag) && fields.get(tag)!.length !== 52) return invalid();
  if (!fields.has("p") || !fields.has("s")) return invalid();
  if (fields.has("d")) {
    try { new TextDecoder("utf-8", { fatal: true }).decode(convert(fields.get("d")!, 5, 8, false)); } catch { return invalid(); }
  }
  const paymentHash = Buffer.from(convert(fields.get("p")!, 5, 8, false)).toString("hex");
  convert(fields.get("s")!, 5, 8, false);
  const descriptionHash = fields.has("h") ? Buffer.from(convert(fields.get("h")!, 5, 8, false)).toString("hex") : undefined;
  const features: number[] = [];
  const featureWords = fields.get("9") ?? [];
  for (let i = 0; i < featureWords.length; i++) for (let bit = 0; bit < 5; bit++) {
    if ((featureWords[featureWords.length - 1 - i]! >>> bit) & 1) {
      const position = i * 5 + bit;
      if (position % 2 === 0 && !knownFeatures.has(position)) return invalid();
      features.push(position);
    }
  }
  for (const tag of ["x", "c", "9"]) {
    const words = fields.get(tag);
    if (words && words.length > 1 && words[0] === 0) return invalid();
  }
  const expiryValue = fields.has("x") ? integer(fields.get("x")!) : 3600n;
  if (expiryValue > BigInt(Number.MAX_SAFE_INTEGER - timestamp - 3660)) return invalid();
  const amount = BigInt(match[2]!), multiplier = match[3]!;
  if (multiplier === "p" && amount % 10n !== 0n) return invalid();
  const amountMsat = multiplier === "p" ? amount / 10n :
    amount * ({ "": 100_000_000_000n, m: 100_000_000n, u: 100_000n, n: 100n } as Record<string, bigint>)[multiplier]!;
  const digest = sha256(Buffer.concat([Buffer.from(hrp, "utf8"), convert(signed, 5, 8, true)]));
  const compact = sig.slice(0, 64);
  let payee: Uint8Array;
  try {
    if (fields.has("n")) {
      if (fields.get("n")!.length !== 53) return invalid();
      payee = convert(fields.get("n")!, 5, 8, false);
      if (payee.length !== 33 || !secp256k1.verify(compact, digest, payee, { prehash: false, lowS: true })) return invalid();
      secp256k1.Point.fromBytes(payee);
    } else {
      payee = secp256k1.Signature.fromBytes(compact, "compact").addRecoveryBit(sig[64]!).recoverPublicKey(digest).toBytes(true);
      if (!secp256k1.verify(compact, digest, payee, { prehash: false, lowS: false })) return invalid();
    }
  } catch { return invalid(); }
  if (descriptions !== 1) throw new PaymentError("invalid_exact_lnbtc_invoice_description");
  return { currency: match[1] === "lnbc" ? "bc" : "tb", amountMsat, timestamp, expiry: Number(expiryValue),
    paymentHash, payee: Buffer.from(payee).toString("hex"), features, ...(descriptionHash ? { descriptionHash } : {}) };
}
