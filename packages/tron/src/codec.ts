import { createHash } from "node:crypto";
import { PaymentError, isAtomicAmount, isObject } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";
import { encodeFunctionData, parseAbi, recoverTypedDataAddress } from "viem";
import type { Address, Hex } from "viem";

export const deployments: Readonly<Record<string, { permit2: string; proxy: string }>> = {
  "tron:728126428": { permit2: "TTJxU3P8rHycAyFY4kVtGNfmnMH4ezcuM9", proxy: "TN49yaJmZMZoEdDCqjB4uPzQLHvYkGw95m" },
  "tron:3448148188": { permit2: "TYQuuhGbEMxF7nZxUHV3uHJxAVVAegNU9h", proxy: "TFGoaq2KjizijgjtkVxT7yjffW1A5T1j6F" },
  "tron:2494104990": { permit2: "TJMkP7a3ucTMkvi17p7ChhTCw6zriFX3tg", proxy: "TGZkC38n14f2GpBWPMQLF2BpmcpWW3QNhg" },
};
export function fail(reason: string): never { throw new PaymentError(reason); }
const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest();
function check(bytes: Uint8Array) { return sha(sha(bytes)).subarray(0, 4); }

export function tronAddress(hex: string): string {
  const clean = hex.replace(/^0x/i, "");
  if (!/^(?:41)?[0-9a-fA-F]{40}$/.test(clean)) return fail("invalid_tron_address");
  const raw = Buffer.from(clean.length === 40 ? "41" + clean : clean, "hex");
  const bytes = Buffer.concat([raw, check(raw)]);
  let n = BigInt("0x" + bytes.toString("hex")), result = "";
  while (n) { result = alphabet[Number(n % 58n)]! + result; n /= 58n; }
  return result;
}
export function tronHex(value: unknown): Address {
  if (typeof value !== "string" || value.length !== 34 || !/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(value)) return fail("invalid_tron_address");
  let n = 0n;
  for (const char of value) n = n * 58n + BigInt(alphabet.indexOf(char));
  const bytes = Buffer.from(n.toString(16).padStart(50, "0"), "hex");
  if (bytes.length !== 25 || bytes[0] !== 0x41 || !check(bytes.subarray(0, 21)).equals(bytes.subarray(21)) ||
      tronAddress(bytes.subarray(1, 21).toString("hex")) !== value) return fail("invalid_tron_address");
  return ("0x" + bytes.subarray(1, 21).toString("hex")) as Address;
}
export function evmHex(value: unknown): Address {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(value)) return fail("invalid_payload");
  return value.toLowerCase() as Address;
}
export function uint(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 78 || BigInt(value) >= 1n << 256n) return fail("invalid_payload");
  return BigInt(value);
}
export function nonce(value: unknown): bigint {
  if (typeof value === "string" && /^0x[0-9a-fA-F]{1,64}$/.test(value)) return BigInt(value);
  return uint(value);
}
export function hex(value: unknown, bytes?: number): Hex {
  if (typeof value !== "string" || !/^0x(?:[0-9a-fA-F]{2})*$/.test(value) ||
      (bytes !== undefined && value.length !== 2 + bytes * 2)) return fail("invalid_payload");
  return value.toLowerCase() as Hex;
}
export function signature(value: unknown): { bytes: Hex; r: Hex; s: Hex; v: number } {
  if (typeof value !== "string") return fail("invalid_payload");
  if (!/^0x[0-9a-fA-F]{130}$/.test(value)) return fail("invalid_exact_tron_payload_signature");
  const bytes = hex(value, 65), r = ("0x" + bytes.slice(2, 66)) as Hex, s = ("0x" + bytes.slice(66, 130)) as Hex;
  const v = parseInt(bytes.slice(130), 16);
  const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  if ((v !== 27 && v !== 28) || BigInt(r) < 1n || BigInt(r) >= order || BigInt(s) < 1n || BigInt(s) > order / 2n) return fail("invalid_exact_tron_payload_signature");
  return { bytes, r, s, v };
}
export function terms(req: PaymentRequirements, network: Network) {
  const deployment = deployments[network];
  if (!deployment || req.network !== network || req.scheme !== "exact" || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > 86400 ||
      (Array.isArray(req.extra?.splits) ? req.extra.splits.length > 0 : req.extra?.splits !== undefined) ||
      (req.extra?.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization")) return fail("invalid_payment_requirements");
  const method = req.extra?.assetTransferMethod ?? "tip3009";
  if (method !== "tip3009" && method !== "permit2") return fail("invalid_exact_tron_asset_transfer_method");
  if (method === "tip3009" && (typeof req.extra?.name !== "string" || !req.extra.name || typeof req.extra.version !== "string" || !req.extra.version)) return fail("missing_tip712_domain");
  try {
    const amount = uint(req.amount);
    if (!amount) return fail("invalid_payment_requirements");
    return { method, amount, asset: tronHex(req.asset), recipient: tronHex(req.payTo), deployment, chainId: Number(network.split(":")[1]) };
  } catch { return fail("invalid_payment_requirements"); }
}

export interface TronTypedData {
  domain: { name: string; version?: string; chainId: number; verifyingContract: Address };
  primaryType: string;
  types: Record<string, readonly { name: string; type: string }[]>;
  message: Record<string, unknown>;
}
export interface TronAuthorization {
  from: Address; to: Address; value: string; validAfter: string; validBefore: string; nonce: Hex;
}
export interface TronPermit {
  from: Address; permitted: { token: Address; amount: string }; spender: Address;
  nonce: string; deadline: string; witness: { to: Address; validAfter: string };
}
export function authorization(value: unknown): TronAuthorization {
  if (!isObject(value)) return fail("invalid_payload");
  uint(value.value); uint(value.validAfter); uint(value.validBefore);
  return { from: evmHex(value.from), to: evmHex(value.to), value: value.value as string,
    validAfter: value.validAfter as string, validBefore: value.validBefore as string, nonce: hex(value.nonce, 32) };
}
export function permit(value: unknown): TronPermit {
  if (!isObject(value) || !isObject(value.permitted) || !isObject(value.witness)) return fail("invalid_payload");
  uint(value.permitted.amount); nonce(value.nonce); uint(value.deadline); uint(value.witness.validAfter);
  return { from: evmHex(value.from), permitted: { token: evmHex(value.permitted.token), amount: value.permitted.amount as string },
    spender: evmHex(value.spender), nonce: value.nonce as string, deadline: value.deadline as string,
    witness: { to: evmHex(value.witness.to), validAfter: value.witness.validAfter as string } };
}
const authFields = [
  { name: "from", type: "address" }, { name: "to", type: "address" }, { name: "value", type: "uint256" },
  { name: "validAfter", type: "uint256" }, { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" },
] as const;
export function authorizationData(req: PaymentRequirements, auth: TronAuthorization): TronTypedData {
  const t = terms(req, req.network);
  return { domain: { name: req.extra!.name as string, version: req.extra!.version as string, chainId: t.chainId, verifyingContract: t.asset },
    primaryType: "TransferWithAuthorization", types: { TransferWithAuthorization: authFields },
    message: { ...auth, value: uint(auth.value), validAfter: uint(auth.validAfter), validBefore: uint(auth.validBefore) } };
}
export function permitData(req: PaymentRequirements, p: TronPermit): TronTypedData {
  const t = terms(req, req.network);
  return { domain: { name: "Permit2", chainId: t.chainId, verifyingContract: tronHex(t.deployment.permit2) },
    primaryType: "PermitWitnessTransferFrom", types: {
      PermitWitnessTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" },
        { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "witness", type: "Witness" }],
      TokenPermissions: [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }],
      Witness: [{ name: "to", type: "address" }, { name: "validAfter", type: "uint256" }],
    }, message: { permitted: { token: p.permitted.token, amount: uint(p.permitted.amount) }, spender: p.spender,
      nonce: nonce(p.nonce), deadline: uint(p.deadline), witness: { to: p.witness.to, validAfter: uint(p.witness.validAfter) } } };
}
export async function recover(data: TronTypedData, sig: Hex): Promise<string> {
  try { return (await recoverTypedDataAddress({ ...data, signature: sig } as never)).toLowerCase(); }
  catch { return fail("invalid_exact_tron_payload_signature"); }
}
export const abi = parseAbi([
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner,address spender) view returns (uint256)",
  "function authorizationState(address owner,bytes32 nonce) view returns (bool)",
  "function nonceBitmap(address owner,uint256 word) view returns (uint256)",
  "function transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,uint8 v,bytes32 r,bytes32 s)",
  "function settle(((address token,uint256 amount) permitted,uint256 nonce,uint256 deadline) permit,address owner,(address to,uint256 validAfter) witness,bytes signature)",
]);
export interface TronCall { contract: string; selector: string; data: Hex }
export function call(contract: string, functionName: string, args: readonly unknown[]): TronCall {
  const item = abi.find((entry) => entry.name === functionName);
  if (!item) return fail("invalid_payload");
  const selector = item.name + "(" + item.inputs.map(function format(input): string {
    if (input.type === "tuple" || input.type.startsWith("tuple[")) {
      const components = (input as { components: readonly { type: string; components?: readonly unknown[] }[] }).components;
      return "(" + components.map((part) => format(part as never)).join(",") + ")" + input.type.slice(5);
    }
    return input.type;
  }).join(",") + ")";
  return { contract, selector, data: encodeFunctionData({ abi, functionName, args } as never) };
}
