import { isValidStructTag, normalizeStructTag, normalizeSuiAddress } from "@mysten/sui/utils";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { PaymentRequirements } from "@x402-typescript/core";
import type { Transaction } from "@mysten/sui/transactions";

export const SUI = normalizeStructTag("0x2::sui::SUI");

export function fail(reason: string): never {
  throw new PaymentError("invalid_exact_sui_payload_" + reason);
}

export function address(value: unknown): string {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{1,64}$/.test(value)) return fail("address");
  return normalizeSuiAddress(value);
}

export function coinType(value: unknown): string {
  if (typeof value !== "string" || value.length > 1024 || !isValidStructTag(value)) return fail("asset");
  try { return normalizeStructTag(value); } catch { return fail("asset"); }
}

export function amount(value: unknown): bigint {
  if (!isAtomicAmount(value) || value.length > 20 || BigInt(value) < 1n || BigInt(value) >= 1n << 64n) return fail("amount");
  return BigInt(value);
}

export function decode(value: unknown, maximum: number): Uint8Array<ArrayBuffer> {
  if (typeof value !== "string" || value.length < 4 || value.length > maximum * 4 / 3 + 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("encoding");
  try {
    const binary = atob(value);
    if (binary.length > maximum || btoa(binary) !== value) return fail("encoding");
    return Uint8Array.from(binary, (character) => character.charCodeAt(0));
  } catch { return fail("encoding"); }
}

export function encode(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

export function terms(req: PaymentRequirements, network: string) {
  if (req.scheme !== "exact" || req.network !== network) return fail("requirements");
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
  const asset = coinType(req.asset), recipient = address(req.payTo), value = amount(req.amount);
  const nonce = req.extra?.nonce === undefined ? undefined : decode(req.extra.nonce, 1024);
  const feePayer = req.extra?.feePayer === undefined ? undefined : address(req.extra.feePayer);
  const maxGas = req.extra?.maxGasBudget === undefined ? undefined : amount(req.extra.maxGasBudget);
  const station = req.extra?.gasStation;
  if (station !== undefined && (typeof station !== "string" || !/^https?:\/\//.test(station))) return fail("gas_station");
  return { asset, recipient, value, nonce, feePayer, maxGas, station };
}

export type SuiTransactionData = ReturnType<Transaction["getData"]>;

export function expiration(data: SuiTransactionData, chain: string, epoch: number): number {
  const exp = data.expiration;
  if (exp?.$kind === "None" || exp?.$kind === "Epoch") {
    const last = exp.$kind === "None" ? epoch + 1 : Math.min(Number(exp.Epoch), epoch + 1);
    if (!data.gasData.payment?.length || !Number.isSafeInteger(last) || last < epoch) return fail("invalid_expiration");
    return last;
  }
  if (!exp || (exp.$kind !== "ValidDuring" && exp.$kind !== "Validity")) return fail("invalid_expiration");
  const v = exp.$kind === "ValidDuring" ? exp.ValidDuring : exp.Validity;
  if (v.minEpoch === null || v.maxEpoch === null || v.minTimestamp !== null || v.maxTimestamp !== null ||
      v.chain !== chain || !Number.isSafeInteger(epoch)) return fail("invalid_expiration");
  const min = Number(v.minEpoch), max = Number(v.maxEpoch);
  if (!Number.isSafeInteger(min) || !Number.isSafeInteger(max) || min < 0 || max < min || max - min > 1 ||
      epoch < min || epoch > max || max >= Number.MAX_SAFE_INTEGER - 1) return fail("invalid_expiration");
  return max;
}

function gasCoin(value: unknown): boolean {
  if (!value || typeof value !== "object") return false;
  if ("$kind" in value && value.$kind === "GasCoin") return true;
  return Object.values(value).some(gasCoin);
}

export function checkSponsor(data: SuiTransactionData, ceiling: bigint, allowGasObjects = false): void {
  const gas = data.gasData;
  if (!gas.payment || (gas.payment.length && !allowGasObjects) || !gas.budget || amount(String(gas.budget)) > ceiling ||
      !gas.price || amount(String(gas.price)) < 1n || data.inputs.length > 256 || data.commands.length > 256 ||
      gasCoin(data.commands)) return fail("sponsorship_rejected");
  for (const input of data.inputs) {
    if (input.$kind === "Pure") continue;
    if (input.$kind === "Object" && input.Object.$kind === "ImmOrOwnedObject") continue;
    if (input.$kind === "FundsWithdrawal" && input.FundsWithdrawal.withdrawFrom.$kind === "Sender") continue;
    return fail("sponsorship_rejected");
  }
  for (const command of data.commands) {
    if (["SplitCoins", "MergeCoins", "TransferObjects"].includes(command.$kind)) continue;
    if (command.$kind === "MoveCall") {
      const call = command.MoveCall;
      if (address(call.package) === address("0x2") &&
          ((call.module === "coin" && call.function === "send_funds") ||
           (call.module === "balance" && call.function === "send_funds"))) continue;
    }
    return fail("sponsorship_rejected");
  }
}
