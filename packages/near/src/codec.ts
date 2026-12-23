import { KeyType, PublicKey } from "@near-js/crypto";
import { actionCreators, DelegateAction, encodeDelegateAction, encodeSignedDelegate, Signature, SignedDelegate } from "@near-js/transactions";
import { PaymentError } from "@x402-typescript/core";

export function fail(reason: string): never { throw new PaymentError("invalid_exact_near_" + reason); }
export function accountId(value: unknown): string {
  if (typeof value !== "string" || value.length < 2 || value.length > 64 ||
      !/^[a-z0-9]+(?:[._-][a-z0-9]+)*$/.test(value)) return fail("account");
  return value;
}
export function unsigned(value: unknown, bits: number): bigint {
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) value = String(value);
  if (typeof value === "bigint" && value >= 0n) value = String(value);
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 40) return fail("number");
  const number = BigInt(value);
  if (number >= 1n << BigInt(bits)) return fail("number");
  return number;
}
export function base64(bytes: Uint8Array): string {
  let result = "";
  for (const byte of bytes) result += String.fromCharCode(byte);
  return btoa(result);
}
export function unbase64(value: unknown, max = 16_384): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || value.length < 4 || value.length > Math.ceil(max / 3) * 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("encoding");
  const raw = atob(value);
  if (raw.length > max || btoa(raw) !== value) return fail("encoding");
  return Uint8Array.from(raw, (c) => c.charCodeAt(0));
}
export async function digest(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", Uint8Array.from(bytes)));
}
export function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

class Reader {
  private offset = 0;
  constructor(private readonly bytes: Uint8Array) {}
  take(length: number): Uint8Array {
    if (!Number.isSafeInteger(length) || length < 0 || this.offset + length > this.bytes.length) return fail("encoding");
    const result = this.bytes.slice(this.offset, this.offset + length);
    this.offset += length;
    return result;
  }
  number(length: number): bigint {
    const data = this.take(length);
    let result = 0n;
    for (let index = data.length - 1; index >= 0; index--) result = (result << 8n) | BigInt(data[index]!);
    return result;
  }
  blob(max: number): Uint8Array {
    const length = Number(this.number(4));
    if (length > max) return fail("encoding");
    return this.take(length);
  }
  string(max: number): string {
    try { return new TextDecoder("utf-8", { fatal: true }).decode(this.blob(max)); } catch { return fail("encoding"); }
  }
  done(): boolean { return this.offset === this.bytes.length; }
}

export function decodeDelegate(value: unknown) {
  const bytes = unbase64(value), r = new Reader(bytes);
  const senderId = accountId(r.string(64)), receiverId = accountId(r.string(64));
  if (r.number(4) !== 1n || r.number(1) !== 2n) return fail("action");
  const method = r.string(64), args = r.blob(8192), gas = r.number(8), deposit = r.number(16);
  const nonce = r.number(8), maxBlockHeight = r.number(8), keyType = Number(r.number(1));
  if (keyType !== KeyType.ED25519 && keyType !== KeyType.SECP256K1) return fail("key");
  const publicKey = new PublicKey({ keyType, data: r.take(keyType === KeyType.ED25519 ? 32 : 64) });
  const signatureType = Number(r.number(1));
  if (signatureType !== keyType) return fail("signature");
  const signature = r.take(keyType === KeyType.ED25519 ? 64 : 65);
  if (!r.done() || (keyType === KeyType.SECP256K1 && signature[64]! > 3)) return fail("signature");
  const action = new DelegateAction({ senderId, receiverId, actions: [actionCreators.functionCall(method, args, gas, deposit)],
    nonce, maxBlockHeight, publicKey });
  const signed = new SignedDelegate({ delegateAction: action, signature: new Signature({ keyType, data: signature }) });
  if (!equal(bytes, encodeSignedDelegate(signed))) return fail("encoding");
  return { signed, action, method, args, gas, deposit, signature };
}

export async function verifyDelegate(decoded: ReturnType<typeof decodeDelegate>): Promise<void> {
  try {
    if (!decoded.action.publicKey.verify(await digest(encodeDelegateAction(decoded.action)), decoded.signature)) return fail("signature");
  } catch { return fail("signature"); }
}

export function transferArgs(bytes: Uint8Array): { receiver: string; amount: bigint } {
  let text: string;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { return fail("arguments"); }
  let index = 0;
  const whitespace = () => { while (/[ \t\r\n]/.test(text[index] ?? "x")) index++; };
  const string = (): string => {
    whitespace();
    const match = /^"(?:[^"\\\u0000-\u001f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*"/.exec(text.slice(index));
    if (!match) return fail("arguments");
    index += match[0].length;
    return JSON.parse(match[0]) as string;
  };
  whitespace();
  if (text[index++] !== "{") return fail("arguments");
  const fields: Record<string, string> = Object.create(null) as Record<string, string>;
  for (;;) {
    whitespace();
    if (text[index] === "}") { index++; break; }
    const key = string();
    if (!["receiver_id", "amount", "memo"].includes(key) || Object.hasOwn(fields, key)) return fail("arguments");
    whitespace();
    if (text[index++] !== ":") return fail("arguments");
    whitespace();
    if (key === "memo" && text.startsWith("null", index)) { index += 4; fields[key] = ""; }
    else fields[key] = string();
    whitespace();
    if (text[index] === "}") { index++; break; }
    if (text[index++] !== ",") return fail("arguments");
    whitespace();
    if (text[index] === "}") return fail("arguments");
  }
  whitespace();
  if (index !== text.length || (fields.memo !== undefined && fields.memo.length > 256)) return fail("arguments");
  return { receiver: accountId(fields.receiver_id), amount: unsigned(fields.amount, 128) };
}
