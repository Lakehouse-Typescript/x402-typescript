import { lib } from "@keetanetwork/keetanet-client";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { PaymentRequirements } from "@x402-typescript/core";

export function fail(reason: string): never {
  throw new PaymentError("invalid_exact_keeta_payload_" + reason);
}

export function account(value: unknown, kind: "account" | "token") {
  if (typeof value !== "string" || !/^keeta_[a-z2-7]{20,100}$/.test(value)) return fail("address");
  try {
    const parsed = lib.Account.fromPublicKeyString(value);
    if (parsed.publicKeyString.get() !== value || (kind === "token" ? !parsed.isToken() : !parsed.isAccount() && !parsed.isStorage())) return fail("address");
    return parsed;
  } catch { return fail("address"); }
}

export function terms(req: PaymentRequirements, network: string, maxTimeout = 86400) {
  const match = /^keeta:(0|[1-9][0-9]{0,30})$/.exec(network);
  if (!match || req.scheme !== "exact" || req.network !== network ||
      !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > maxTimeout ||
      !isAtomicAmount(req.amount) || req.amount.length > 78 || BigInt(req.amount) < 1n) return fail("requirements");
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
  const external = req.extra?.external;
  if (external !== undefined && (typeof external !== "string" || external.length < 1 || external.length > 256)) return fail("external");
  return { networkId: BigInt(match[1]!), recipient: account(req.payTo, "account"), token: account(req.asset, "token"),
    value: BigInt(req.amount), external: external as string | undefined };
}

export function encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function signatureLimit(bytes: Uint8Array): boolean {
  function item(start: number, end: number) {
    if (start + 2 > end) return undefined;
    const tag = bytes[start++]!;
    let size = bytes[start++]!;
    if (size & 0x80) {
      const count = size & 0x7f;
      if (!count || count > 3 || start + count > end || bytes[start] === 0) return undefined;
      size = 0;
      for (let i = 0; i < count; i++) size = size * 256 + bytes[start++]!;
      if (size < 128) return undefined;
    }
    return start + size <= end ? { tag, start, end: start + size } : undefined;
  }
  const root = item(0, bytes.length);
  if (!root || root.end !== bytes.length) return false;
  if (root.tag === 0x30) return true;
  if (root.tag !== 0xa1) return false;
  const sequence = item(root.start, root.end);
  if (!sequence || sequence.tag !== 0x30 || sequence.end !== root.end) return false;
  let last: ReturnType<typeof item> = undefined, position = sequence.start;
  while (position < sequence.end) {
    last = item(position, sequence.end);
    if (!last) return false;
    position = last.end;
  }
  if (!last) return false;
  if (last.tag === 0x04) return true;
  if (last.tag !== 0x30) return false;
  let count = 0;
  for (position = last.start; position < last.end;) {
    const signature = item(position, last.end);
    if (!signature || signature.tag !== 0x04 || ++count > 32) return false;
    position = signature.end;
  }
  return count > 0;
}

export function decodeBlock(value: unknown): InstanceType<typeof lib.Block> {
  if (typeof value !== "string" || value.length > 87_384 || value.length < 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("encoding");
  try {
    const raw = atob(value);
    if (btoa(raw) !== value || raw.length > 65_536) return fail("encoding");
    const bytes = Uint8Array.from(raw, (c) => c.charCodeAt(0));
    if (!signatureLimit(bytes)) return fail("encoding");
    const block = new lib.Block(bytes.buffer);
    const canonical = new Uint8Array(block.toBytes());
    if (canonical.length !== bytes.length || canonical.some((byte, i) => byte !== bytes[i])) return fail("encoding");
    return block;
  } catch { return fail("signature"); }
}

export function checkBlock(block: InstanceType<typeof lib.Block>, t: ReturnType<typeof terms>) {
  if (block.network !== t.networkId || block.subnet !== undefined || block.purpose !== lib.Block.Purpose.GENERIC ||
      !(block.account.isAccount() || block.account.isStorage()) || block.account.comparePublicKey(t.recipient) || block.operations.length !== 1) return fail("block");
  const op = block.operations[0];
  if (!op || !lib.Block.Operation.SEND.isInstance(op) || !op.to.comparePublicKey(t.recipient) ||
      !op.token.comparePublicKey(t.token) || op.amount !== t.value || op.external !== t.external) return fail("transfer");
  if (!Number.isFinite(block.date.getTime())) return fail("date");
  return block;
}
