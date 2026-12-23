import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { address, fail, networkInfo, paymentKey, valueAmounts } from "./codec.js";
import type { CardanoUtxo } from "./codec.js";
import { sameDatum } from "./script.js";
import type { MasumiValidated } from "./masumi.js";
import type { CardanoParameters } from "./transport.js";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

const bn = (v: bigint | number | string) => C.BigNum.from_str(String(v));
const bytes = (v: string) => C.PlutusData.new_bytes(Buffer.from(v, "hex"));
const int = (v: bigint | number | string) => C.PlutusData.new_integer(C.BigInt.from_str(String(v)));
function constr(tag: number, fields: C.PlutusData[]): C.PlutusData {
  const list = C.PlutusList.new();
  for (const f of fields) list.add(f);
  return C.PlutusData.new_constr_plutus_data(C.ConstrPlutusData.new(bn(tag), list));
}
function credential(c: C.Credential): C.PlutusData {
  const key = c.to_keyhash(), script = c.to_scripthash();
  if (key) return constr(0, [bytes(key.to_hex())]);
  if (script) return constr(1, [bytes(script.to_hex())]);
  return fail();
}
export function addressData(a: C.Address): C.PlutusData {
  const pay = a.payment_cred() ?? fail(), base = C.BaseAddress.from_address(a), pointer = C.PointerAddress.from_address(a);
  let stake = constr(1, []);
  if (base) stake = constr(0, [constr(0, [credential(base.stake_cred())])]);
  else if (pointer) {
    const p = pointer.stake_pointer();
    stake = constr(0, [constr(1, [int(p.slot_bignum().to_str()), int(p.tx_index_bignum().to_str()), int(p.cert_index_bignum().to_str())])]);
  } else if (!C.EnterpriseAddress.from_address(a)) return fail();
  return constr(0, [credential(pay), stake]);
}
function fields(data: C.PlutusData, tag: number, count: number): C.PlutusData[] {
  const c = data.as_constr_plutus_data(), list = c?.data();
  if (!c || c.alternative().to_str() !== String(tag) || !list || list.len() !== count) return fail();
  return Array.from({ length: count }, (_, i) => list.get(i));
}
function alternative(data: C.PlutusData): number {
  const c = data.as_constr_plutus_data();
  return c ? Number(c.alternative().to_str()) : fail();
}
function readBytes(data: C.PlutusData): string {
  const b = data.as_bytes(); return b ? Buffer.from(b).toString("hex") : fail();
}
function readInt(data: C.PlutusData): bigint {
  const n = data.as_integer(); return n ? BigInt(n.to_str()) : fail();
}
function readCredential(data: C.PlutusData): C.Credential {
  const tag = alternative(data), value = readBytes(fields(data, tag, 1)[0]!);
  if (!/^[0-9a-f]{56}$/.test(value)) return fail();
  if (tag === 0) return C.Credential.from_keyhash(C.Ed25519KeyHash.from_hex(value));
  if (tag === 1) return C.Credential.from_scripthash(C.ScriptHash.from_hex(value));
  return fail();
}
export function dataAddress(data: C.PlutusData, network: Network): C.Address {
  const [pay, stake] = fields(data, 0, 2), p = readCredential(pay!), id = networkInfo(network).id;
  if (p.has_script_hash()) return fail();
  const tag = alternative(stake!);
  if (tag === 1) { fields(stake!, 1, 0); return C.EnterpriseAddress.new(id, p).to_address(); }
  if (tag !== 0) return fail();
  const sc = fields(stake!, 0, 1)[0]!, st = alternative(sc);
  if (st === 0) return C.BaseAddress.new(id, p, readCredential(fields(sc, 0, 1)[0]!)).to_address();
  if (st === 1) {
    const [slot, tx, cert] = fields(sc, 1, 3).map(readInt);
    if (slot! < 0n || tx! < 0n || cert! < 0n) return fail();
    return C.PointerAddress.new(id, p, C.Pointer.new_pointer(bn(slot!), bn(tx!), bn(cert!))).to_address();
  }
  return fail();
}
function option(a?: C.Address): C.PlutusData { return a ? constr(0, [addressData(a)]) : constr(1, []); }
function readOption(data: C.PlutusData, network: Network): C.Address | undefined {
  const tag = alternative(data);
  if (tag === 1) { fields(data, 1, 0); return undefined; }
  if (tag === 0) return dataAddress(fields(data, 0, 1)[0]!, network);
  return fail();
}
export function masumiDatum(v: MasumiValidated, buyer: C.Address, buyerReturn: C.Address | undefined, collateral: bigint,
  network: Network, submitted = false): C.PlutusData {
  const t = v.terms, cooldown = BigInt(t.externalDisputeUnlockTime) + BigInt(v.deployment.cooldownPeriod);
  return constr(0, [addressData(buyer), option(buyerReturn), addressData(address(t.sellerAddress, network, true)),
    option(t.sellerReturnAddress ? address(t.sellerReturnAddress, network, true) : undefined),
    bytes(v.key), bytes(v.signature), bytes(t.sellerNonce), bytes(t.buyerNonce), bytes(t.agentIdentifier || ""),
    int(collateral), bytes(t.inputHash), bytes(submitted ? "00".repeat(32) : ""),
    int(t.payByTime), int(t.submitResultTime), int(t.unlockTime), int(t.externalDisputeUnlockTime),
    int(submitted ? cooldown : 0), int(submitted ? cooldown : 0), constr(submitted ? 1 : 0, [])]);
}
export function minimumAda(output: C.TransactionOutput, p: CardanoParameters): bigint {
  return BigInt(C.min_ada_for_output(output, C.DataCost.new_coins_per_byte(bn(p.coinsPerUtxoByte))).to_str());
}
export function verifyMasumiLock(req: PaymentRequirements, v: MasumiValidated, output: C.TransactionOutput,
  nonce: CardanoUtxo, witnesses: Set<string>, p: CardanoParameters): void {
  const data = output.plutus_data() ?? fail(), f = fields(data, 0, 19);
  const buyer = dataAddress(f[0]!, req.network), buyerReturn = readOption(f[1]!, req.network), collateral = readInt(f[9]!);
  const nonceAddress = address(nonce.address, req.network, true), seller = address(v.terms.sellerAddress, req.network, true);
  const escrow = req.payTo;
  const participants = [buyer, buyerReturn, seller, v.terms.sellerReturnAddress ? address(v.terms.sellerReturnAddress, req.network, true) : undefined];
  if (participants.some((a) => a?.to_bech32() === escrow) || paymentKey(buyer) !== paymentKey(nonceAddress) ||
      !witnesses.has(paymentKey(buyer)) ||
      (buyerReturn ?? buyer).to_bech32() === (participants[3] ?? seller).to_bech32() ||
      collateral < 0n || (collateral !== 0n && collateral < 1435230n) || output.has_script_ref() ||
      !sameDatum(data, masumiDatum(v, buyer, buyerReturn, collateral, req.network))) return fail();
  const values = valueAmounts(output.amount()), coin = values.get("lovelace") ?? 0n, amount = BigInt(req.amount);
  if (coin !== (req.asset === "lovelace" ? amount : 0n) + collateral ||
      [...values].some(([id, n]) => id !== "lovelace" && (id !== req.asset || n !== amount)) ||
      (req.asset !== "lovelace" && values.get(req.asset) !== amount)) return fail();
  const post = C.TransactionOutput.new(output.address(), output.amount());
  post.set_plutus_data(masumiDatum(v, buyer, buyerReturn, collateral, req.network, true));
  if (coin < minimumAda(post, p)) return fail();
}
