import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { Decoder } from "cbor-x";
import { isAtomicAmount, normalizeNetwork, PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export const cardanoNetworks = {
  "cardano:mainnet": { magic: 764824073, id: 1 },
  "cardano:preprod": { magic: 1, id: 0 },
  "cardano:preview": { magic: 2, id: 0 },
} as const;
export type CardanoNetwork = keyof typeof cardanoNetworks;
export function fail(code = "invalid_payload"): never { throw new PaymentError(code); }
export function networkInfo(network: Network) {
  const n = normalizeNetwork(network);
  if (!Object.hasOwn(cardanoNetworks, n)) return fail("invalid_network");
  return { network: n as CardanoNetwork, ...cardanoNetworks[n as CardanoNetwork] };
}
export function hex(value: unknown, max = 262144): string {
  if (typeof value !== "string" || !value.length || value.length > max * 2 || !/^(?:[0-9a-f]{2})+$/.test(value)) return fail();
  return value;
}
export function integer(value: unknown, positive = false): bigint {
  if (!isAtomicAmount(value) || value.length > 20) return fail();
  const n = BigInt(value);
  if ((positive && n === 0n) || n > (1n << 64n) - 1n) return fail();
  return n;
}
export function assetId(value: unknown): string {
  if (value === "lovelace") return value;
  if (typeof value !== "string" || !/^[0-9a-f]{56}\.(?:[0-9a-f]{2}){0,32}$/.test(value)) return fail("invalid_payment_requirements");
  return value;
}
export function address(value: unknown, network: Network, key?: boolean): C.Address {
  try {
    if (typeof value !== "string" || value.length > 200) return fail();
    const a = C.Address.from_bech32(value), credential = a.payment_cred();
    if (a.is_malformed() || a.network_id() !== networkInfo(network).id || !credential ||
        (key !== undefined && credential.has_script_hash() === key) || a.to_bech32() !== value) return fail();
    return a;
  } catch (e) { if (e instanceof PaymentError) throw e; return fail(); }
}
export function paymentKey(a: C.Address): string {
  return a.payment_cred()?.to_keyhash()?.to_hex() ?? fail();
}
export function reference(value: unknown): string {
  if (typeof value !== "string" || !/^[a-f0-9]{64}#(?:0|[1-9][0-9]{0,4})$/.test(value) ||
      Number(value.split("#")[1]) > 65535) return fail();
  return value;
}
export function bytes64(value: unknown, max = 262144): Buffer {
  if (typeof value !== "string" || value.length > Math.ceil(max / 3) * 4 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail();
  const b = Buffer.from(value, "base64");
  if (!b.length || b.toString("base64") !== value) return fail();
  return b;
}
const decoder = new Decoder({ mapsAsObjects: false });
function mapKeys(bytes: Uint8Array, allowed: number[]): void {
  const value: unknown = decoder.decode(bytes);
  if (!(value instanceof Map) || [...value.keys()].some((k) => typeof k !== "number" || !allowed.includes(k))) return fail();
}
export type Amounts = Map<string, bigint>;
export function addAmounts(target: Amounts, source: Amounts, sign = 1n): void {
  for (const [id, amount] of source) target.set(id, (target.get(id) ?? 0n) + sign * amount);
}
export function valueAmounts(value: C.Value): Amounts {
  const result: Amounts = new Map([["lovelace", BigInt(value.coin().to_str())]]);
  const multi = value.multiasset();
  if (!multi) return result;
  const policies = multi.keys();
  for (let i = 0; i < policies.len(); i++) {
    const policy = policies.get(i), assets = multi.get(policy) ?? fail(), names = assets.keys();
    for (let j = 0; j < names.len(); j++) {
      const name = names.get(j), n = BigInt(assets.get(name)?.to_str() ?? fail());
      if (!n) return fail();
      result.set(policy.to_hex() + "." + Buffer.from(name.name()).toString("hex"), n);
    }
  }
  return result;
}
export function makeValue(amounts: Amounts): C.Value {
  const coin = amounts.get("lovelace") ?? 0n;
  const v = C.Value.new(C.BigNum.from_str(coin.toString())), multi = C.MultiAsset.new();
  for (const [id, amount] of amounts) {
    if (amount < 0n || amount > (1n << 64n) - 1n) return fail();
    if (id === "lovelace" || amount === 0n) continue;
    const [policy, name] = assetId(id).split(".");
    const hash = C.ScriptHash.from_hex(policy!), names = multi.get(hash) ?? C.Assets.new();
    names.insert(C.AssetName.new(Buffer.from(name!, "hex")), C.BigNum.from_str(amount.toString()));
    multi.insert(hash, names);
  }
  if (multi.len()) v.set_multiasset(multi);
  return v;
}
export interface CardanoUtxo { ref: string; address: string; amounts: Record<string, string> }
export function utxoAmounts(utxo: CardanoUtxo): Amounts {
  if (!utxo.amounts || typeof utxo.amounts !== "object" || !Object.hasOwn(utxo.amounts, "lovelace")) return fail();
  return new Map(Object.entries(utxo.amounts).map(([id, n]) => [assetId(id), integer(n)]));
}
export interface CardanoTx {
  fixed: C.FixedTransaction; body: C.TransactionBody; bytes: Buffer; id: string; inputs: string[];
  witnesses: Set<string>; outputs: C.TransactionOutput[]; ttl: number; start?: number; fee: bigint;
}
export function parseCardanoTx(value: unknown, network: Network): CardanoTx {
  try {
    const bytes = bytes64(value), decoded: unknown = decoder.decode(bytes);
    if (!Array.isArray(decoded) || decoded.length !== 4 || decoded[2] !== true || decoded[3] !== null) return fail();
    const fixed = C.FixedTransaction.from_bytes(bytes), body = fixed.body(), witness = fixed.witness_set();
    if (!fixed.is_valid() || fixed.auxiliary_data() || body.auxiliary_data_hash()) return fail();
    mapKeys(fixed.raw_body(), [0, 1, 2, 3, 8, 14, 15]);
    mapKeys(fixed.raw_witness_set(), [0]);
    if (witness.native_scripts() || witness.plutus_scripts() || witness.plutus_data() || witness.redeemers() || witness.bootstraps()) return fail();
    const nid = body.network_id();
    if (nid && nid.kind() !== networkInfo(network).id) return fail();
    const ttl = Number(body.ttl_bignum()?.to_str() ?? NaN), startRaw = body.validity_start_interval_bignum();
    const start = startRaw ? Number(startRaw.to_str()) : undefined;
    if (!Number.isSafeInteger(ttl) || ttl < 1 || (start !== undefined && (!Number.isSafeInteger(start) || start >= ttl))) return fail();
    const hash = fixed.transaction_hash(), id = hash.to_hex(), rawHash = hash.to_bytes();
    const keys = witness.vkeys(), witnesses = new Set<string>();
    if (!keys || keys.len() < 1 || keys.len() > 128) return fail();
    for (let i = 0; i < keys.len(); i++) {
      const w = keys.get(i), key = w.vkey().public_key(), kh = key.hash().to_hex();
      if (witnesses.has(kh) || !key.verify(rawHash, w.signature())) return fail();
      witnesses.add(kh);
    }
    const required = body.required_signers();
    if (required) for (let i = 0; i < required.len(); i++) if (!witnesses.has(required.get(i).to_hex())) return fail();
    const ins = body.inputs(), outs = body.outputs(), inputs: string[] = [], outputs: C.TransactionOutput[] = [];
    if (!ins.len() || ins.len() > 128 || !outs.len() || outs.len() > 128) return fail();
    for (let i = 0; i < ins.len(); i++) {
      const x = ins.get(i); inputs.push(reference(x.transaction_id().to_hex() + "#" + x.index()));
    }
    if (new Set(inputs).size !== inputs.length) return fail();
    for (let i = 0; i < outs.len(); i++) {
      const out = outs.get(i);
      if (out.address().network_id() !== networkInfo(network).id || !out.address().payment_cred() ||
          out.has_script_ref() || out.has_data_hash()) return fail();
      valueAmounts(out.amount()); outputs.push(out);
    }
    return { fixed, body, bytes, id, inputs, witnesses, outputs, ttl, fee: BigInt(body.fee().to_str()),
      ...(start === undefined ? {} : { start }) };
  } catch (e) { if (e instanceof PaymentError) throw e; return fail(); }
}
export function confirmationPolicy(req: PaymentRequirements): number {
  const p = req.extra?.confirmationPolicy;
  if (p === undefined) return 1;
  if (!p || typeof p !== "object" || Array.isArray(p) || Object.keys(p).some((k) => k !== "l1Confirmations")) return fail("invalid_payment_requirements");
  const n = (p as Record<string, unknown>).l1Confirmations ?? 1;
  if (!Number.isSafeInteger(n) || (n as number) < -1 || (n as number) > 20) return fail("invalid_payment_requirements");
  return n as number;
}
export function cardanoTerms(req: PaymentRequirements, network: Network) {
  const n = networkInfo(network).network, method = req.extra?.assetTransferMethod ?? "default";
  if (req.scheme !== "exact" || normalizeNetwork(req.network) !== n ||
      !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 1 ||
      (req.extra?.paymentFlow !== undefined && req.extra.paymentFlow !== "authorization") ||
      (req.extra?.areFeesSponsored !== undefined && req.extra.areFeesSponsored !== false) ||
      !["default", "script", "masumi"].includes(String(method))) return fail("invalid_payment_requirements");
  if (Array.isArray(req.extra?.splits) && req.extra.splits.length) return fail("unsupported_payment_splits");
  const recipient = address(req.payTo, n, method === "default" ? true : false);
  return { network: n, method: method as "default" | "script" | "masumi", asset: assetId(req.asset),
    amount: integer(req.amount, true), recipient, confirmations: confirmationPolicy(req) };
}
