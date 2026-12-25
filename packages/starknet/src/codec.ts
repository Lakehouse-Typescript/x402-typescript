import { constants, ec, hash, outsideExecution, typedData } from "starknet";
import { canonical, isAtomicAmount, isObject, PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export function fail(code: string): never { throw new PaymentError(code); }
export const prime = (1n << 251n) + 17n * (1n << 192n) + 1n;
const addressBound = (1n << 251n) - 256n;
export const anyCaller = 0x414e595f43414c4c4552n;
export const transferSelector = BigInt(hash.getSelectorFromName("transfer"));
export const transferEvent = BigInt(hash.getSelectorFromName("Transfer"));
export const validSignature = 0x56414c4944n;
export const chains: Readonly<Record<string, string>> = {
  "starknet:SN_MAIN": constants.StarknetChainId.SN_MAIN,
  "starknet:SN_SEPOLIA": constants.StarknetChainId.SN_SEPOLIA,
};
export function felt(value: unknown, bound = prime): bigint {
  if (typeof value !== "string" || !/^(?:0x[0-9a-fA-F]{1,64}|[0-9]{1,78})$/.test(value)) return fail("invalid_payload");
  const n = BigInt(value);
  if (n >= bound) return fail("invalid_payload");
  return n;
}
export function address(value: unknown): string {
  const n = felt(value, addressBound);
  if (!n) return fail("invalid_payload");
  return "0x" + n.toString(16);
}
export function amount(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 78 || BigInt(value) < 1n || BigInt(value) >= 1n << 256n) return fail("invalid_payment_requirements");
  return BigInt(value);
}
export function terms(req: PaymentRequirements, network: Network, minMargin: number) {
  const chain = chains[network];
  if (!chain || req.network !== network || req.scheme !== "exact" || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds <= minMargin || req.maxTimeoutSeconds > 86400 ||
      (req.extra?.assetTransferMethod !== undefined && req.extra.assetTransferMethod !== "default") ||
      (req.extra?.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization") ||
      (Array.isArray(req.extra?.splits) && req.extra.splits.length)) return fail("invalid_payment_requirements");
  const feePayer = address(req.extra?.feePayer);
  if (BigInt(feePayer) === anyCaller) return fail("invalid_payment_requirements");
  return { chain, feePayer, asset: address(req.asset), recipient: address(req.payTo), value: amount(req.amount) };
}
export interface StarknetTypedData {
  types: Record<string, readonly { name: string; type: string }[]>;
  primaryType: string;
  domain: object;
  message: object;
}
export interface StarknetCall {
  contractAddress: string;
  entrypoint: string;
  calldata?: readonly unknown[] | Record<string, unknown> | undefined;
}
export function typed(chain: string, caller: string, nonce: bigint, after: bigint, before: bigint,
  asset: string, recipient: string, value: bigint): StarknetTypedData {
  return outsideExecution.getTypedData(chain, { caller, execute_after: after.toString(), execute_before: before.toString() },
    "0x" + nonce.toString(16), [{ contractAddress: asset, entrypoint: "transfer",
      calldata: [recipient, (value & ((1n << 128n) - 1n)).toString(), (value >> 128n).toString()] }], "2");
}
function keys(value: unknown, expected: string[]): asserts value is Record<string, unknown> {
  if (!isObject(value) || Object.keys(value).length !== expected.length ||
      expected.some((key) => !Object.hasOwn(value, key))) return fail("invalid_payload");
}
export function parseOutside(value: unknown, chain: string) {
  keys(value, ["types", "primaryType", "domain", "message"]);
  keys(value.domain, ["name", "version", "chainId", "revision"]);
  keys(value.message, ["Caller", "Nonce", "Execute After", "Execute Before", "Calls"]);
  const d = value.domain, m = value.message;
  const chainValue = d.chainId === "SN_MAIN" ? chains["starknet:SN_MAIN"] :
    d.chainId === "SN_SEPOLIA" ? chains["starknet:SN_SEPOLIA"] : d.chainId;
  if (value.primaryType !== "OutsideExecution" || d.name !== "Account.execute_from_outside" ||
      d.version !== "2" || d.revision !== "1" || felt(chainValue) !== BigInt(chain)) return fail("invalid_payload");
  if (!Array.isArray(m.Calls) || m.Calls.length !== 1) return fail("invalid_payload");
  const c: unknown = m.Calls[0];
  keys(c, ["To", "Selector", "Calldata"]);
  if (!Array.isArray(c.Calldata) || c.Calldata.length !== 3 || felt(c.Selector) !== transferSelector) return fail("invalid_payload");
  const caller = address(m.Caller), nonce = felt(m.Nonce), after = felt(m["Execute After"], 1n << 128n);
  const before = felt(m["Execute Before"], 1n << 128n), asset = address(c.To), recipient = address(c.Calldata[0]);
  const lo = felt(c.Calldata[1], 1n << 128n), hi = felt(c.Calldata[2], 1n << 128n), quantity = lo + (hi << 128n);
  const canonicalData = typed(chain, caller, nonce, after, before, asset, recipient, quantity);
  if (canonical(value.types) !== canonical(canonicalData.types)) return fail("invalid_payload");
  return { caller, nonce, after, before, asset, recipient, quantity, data: canonicalData };
}
const messages: { getMessageHash(data: StarknetTypedData, account: string): string } = typedData;
export function messageHash(data: StarknetTypedData, account: string): string {
  try { return messages.getMessageHash(data, account); } catch { return fail("invalid_payload"); }
}
export interface StarknetSigner {
  address: string;
  sign(data: ReturnType<typeof typed>): Promise<readonly string[]>;
}
export function starknetKeySigner(account: string, privateKey: string): StarknetSigner {
  const normalized = address(account);
  felt(privateKey);
  return { address: normalized, async sign(data) {
    const sig = ec.starkCurve.sign(messageHash(data, normalized), privateKey);
    return ["0x" + sig.r.toString(16), "0x" + sig.s.toString(16)];
  } };
}
export function signature(value: unknown): string[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > 32) return fail("invalid_payload");
  return value.map((item: unknown) => "0x" + felt(item).toString(16));
}
export function execution(account: string, outside: ReturnType<typeof parseOutside>, sig: string[]): StarknetCall {
  return outsideExecution.buildExecuteFromOutsideCall({
    signerAddress: account, version: "2", signature: sig as never,
    outsideExecution: { caller: outside.caller, nonce: outside.nonce.toString(), execute_after: outside.after.toString(),
      execute_before: outside.before.toString(), calls: [{ to: outside.asset, selector: "0x" + transferSelector.toString(16),
        calldata: [outside.recipient, (outside.quantity & ((1n << 128n) - 1n)).toString(), (outside.quantity >> 128n).toString()] }] },
  })[0]!;
}
