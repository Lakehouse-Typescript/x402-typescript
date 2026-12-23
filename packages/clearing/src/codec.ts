import { createHash } from "node:crypto";
import {
  type Address, type Hex, bytesToHex, concatHex, getAddress, hexToBytes, isAddress, keccak256,
  recoverAddress, recoverTypedDataAddress,
} from "viem";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";

export interface Deployment {
  network: Network;
  chainId: string;
  settlement: Address;
  salt: Hex;
  asset: Address;
  operator: Address;
  feeAccount: Address;
  deploymentId: Hex;
  genesisEpoch?: string;
}
export interface State { epoch: string; account: Address; payments: Hex; previous: Hex }
export interface Credit { recipient: Address; amount: string }
export interface Entry { recipient: Address; cumulative: string }
export interface Opening { position: number; leafCount: number; siblings: Hex[] }
export interface PayRequest {
  payerState: State; signature: Hex; credits: Credit[]; nextSignature: Hex; latest: Hex;
}
export interface Receipt extends Entry { opening: Opening; entryReceipt: Hex }
export interface Acknowledgement extends State { cumulativeDebit: string; payerSignature: Hex; operatorSignature: Hex }

export const emptyRoot = "0xd4f280154cb1f1ecee668774e73759cdff911f869b36bb77a89b2e1d91166e63" as Hex;
const max64 = (1n << 64n) - 1n;
const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
export function invalid(code = "clearing_invalid_payload"): never { throw new PaymentError(code); }
export function u64(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 20) return invalid();
  const n = BigInt(value);
  return n <= max64 ? n : invalid();
}
export function addr(value: unknown): Address {
  if (typeof value !== "string" || (!isAddress(value, { strict: true }) && !/^0x[0-9A-F]{40}$/.test(value))) return invalid();
  return getAddress(value);
}
export function h32(value: unknown): Hex {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(value)) return invalid();
  return value.toLowerCase() as Hex;
}
export function sig65(value: unknown): Hex {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]{130}$/.test(value)) return invalid();
  const r = BigInt("0x" + value.slice(2, 66)), s = BigInt("0x" + value.slice(66, 130));
  if (!r || r >= order || !s || s > order / 2n || !["1b", "1c"].includes(value.slice(130).toLowerCase())) return invalid();
  return value as Hex;
}
export const equal = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
export function fields(value: unknown, names: readonly string[]): Record<string, unknown> {
  if (!isObject(value) || Object.keys(value).length !== names.length ||
      names.some((name) => !Object.hasOwn(value, name))) return invalid();
  return value;
}
export function state(value: unknown): State {
  const v = fields(value, ["epoch", "account", "payments", "previous"]);
  u64(v.epoch);
  return { epoch: v.epoch as string, account: addr(v.account), payments: h32(v.payments), previous: h32(v.previous) };
}
export function payRequest(value: unknown): PayRequest {
  const v = fields(value, ["payerState", "signature", "credits", "nextSignature", "latest"]);
  if (!Array.isArray(v.credits) || !v.credits.length || v.credits.length > 2) return invalid();
  const credits = v.credits.map((entry: unknown) => {
    const c = fields(entry, ["recipient", "amount"]);
    if (!u64(c.amount)) return invalid();
    return { recipient: addr(c.recipient), amount: c.amount as string };
  });
  if (credits.some((c, i) => i > 0 && c.recipient.toLowerCase() <= credits[i - 1]!.recipient.toLowerCase())) return invalid();
  const payerState = state(v.payerState);
  if (u64(payerState.epoch) === max64 || equal(h32(v.latest), payerState.payments)) return invalid();
  return { payerState, signature: sig65(v.signature), credits, nextSignature: sig65(v.nextSignature), latest: h32(v.latest) };
}
export function hash(bytes: Uint8Array): Hex {
  return ("0x" + createHash("sha256").update(bytes).digest("hex")) as Hex;
}
export function be(n: bigint | number, size: number): Buffer {
  const value = BigInt(n);
  if (value < 0n || value >= (1n << BigInt(size * 8))) return invalid();
  return Buffer.from(value.toString(16).padStart(size * 2, "0"), "hex");
}
export const raw = (hex: Hex) => Buffer.from(hex.slice(2), "hex");
export const account32 = (address: Address) => Buffer.concat([Buffer.alloc(12), raw(addr(address))]);
export function merkleRoot(entries: readonly Entry[]): Hex {
  if (entries.length > 64 || entries.some((e, i) => i && e.recipient.toLowerCase() <= entries[i - 1]!.recipient.toLowerCase())) return invalid();
  let level = entries.map((e, i) => hash(Buffer.concat([be(i, 4), raw(hash(Buffer.concat([account32(e.recipient), be(u64(e.cumulative), 8)])))])));
  if (!level.length) level = [hash(Buffer.alloc(0))];
  while (level.length > 1) {
    const next: Hex[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(hash(Buffer.concat([raw(level[i]!), raw(level[i + 1] ?? level[i]!)])));
    level = next;
  }
  return hash(Buffer.concat([be(entries.length, 4), raw(level[0]!) ]));
}
export function creditsRoot(credits: readonly Credit[]): Hex {
  return merkleRoot(credits.map((c) => ({ recipient: c.recipient, cumulative: c.amount })));
}
export function verifyOpening(entry: Entry, opening: Opening, root: Hex): boolean {
  try {
    const { position, leafCount, siblings } = opening;
    if (!Number.isSafeInteger(position) || !Number.isSafeInteger(leafCount) || position < 0 ||
        leafCount <= position || leafCount > 0xffffffff || !Array.isArray(siblings) || siblings.length > 32) return false;
    let node = hash(Buffer.concat([be(position, 4), raw(hash(Buffer.concat([account32(entry.recipient), be(u64(entry.cumulative), 8)])))]));
    let index = position, count = leafCount, cursor = 0;
    while (count > 1) {
      const sibling = (index ^ 1) >= count ? node : h32(siblings[cursor++]);
      node = hash(Buffer.concat(index % 2 ? [raw(sibling), raw(node)] : [raw(node), raw(sibling)]));
      index = Math.floor(index / 2); count = Math.ceil(count / 2);
    }
    return cursor === siblings.length && equal(hash(Buffer.concat([be(leafCount, 4), raw(node)])), root);
  } catch { return false; }
}
function leb(n: number): Buffer {
  const bytes = [];
  do { const next = n & 127; n >>>= 7; bytes.push(next | (n ? 128 : 0)); } while (n);
  return Buffer.from(bytes);
}
export function encodeState(s: State): Buffer {
  return Buffer.concat([be(u64(s.epoch), 8), account32(s.account), raw(h32(s.payments)), raw(h32(s.previous))]);
}
export function nextState(req: PayRequest): State {
  return { epoch: (u64(req.payerState.epoch) + 1n).toString(), account: req.payerState.account,
    payments: creditsRoot(req.credits), previous: req.latest };
}
export function requestDigest(req: PayRequest): Hex {
  return hash(Buffer.concat([be(u64(req.payerState.epoch), 8), account32(req.payerState.account), leb(req.credits.length),
    ...req.credits.flatMap((c) => [account32(c.recipient), be(u64(c.amount), 8)]), raw(req.payerState.previous),
    raw(req.latest), raw(req.payerState.payments), raw(sig65(req.signature)), raw(sig65(req.nextSignature))]));
}
export function deployment(value: unknown, network: Network): Deployment {
  if (!isObject(value)) return invalid("clearing_operator_error");
  const match = /^eip155:(8453|84532)$/.exec(network);
  if (!match || value.chainId !== match[1]) return invalid("clearing_operator_error");
  const result: Deployment = { network, chainId: match[1]!, settlement: addr(value.settlement), salt: h32(value.salt),
    asset: addr(value.asset), operator: addr(value.operator), feeAccount: addr(value.feeAccount), deploymentId: h32(value.deploymentId),
    ...(value.genesisEpoch === undefined ? {} : { genesisEpoch: value.genesisEpoch as string }) };
  if ([result.settlement, result.asset, result.operator, result.feeAccount].some((a) => BigInt(a) === 0n) ||
      BigInt(result.salt) === 0n || (result.genesisEpoch !== undefined && (typeof result.genesisEpoch !== "string" || !u64(result.genesisEpoch))) ||
      !equal(hash(Buffer.concat([be(u64(result.chainId), 8), raw(result.settlement), raw(result.salt)])), result.deploymentId)) {
    return invalid("clearing_operator_error");
  }
  return result;
}
export function typedState(d: Deployment, s: State) {
  return { domain: { name: "Base Micropayments", version: "1", chainId: Number(d.chainId), verifyingContract: d.settlement, salt: d.salt },
    primaryType: "State" as const, types: { State: [
      { name: "epoch", type: "uint64" }, { name: "account", type: "address" },
      { name: "payments", type: "bytes32" }, { name: "previous", type: "bytes32" },
    ] }, message: { ...s, epoch: u64(s.epoch) } };
}
export function verifyState(d: Deployment, s: State, signature: Hex): Promise<boolean> {
  return recoverTypedDataAddress({ ...typedState(d, s), signature: sig65(signature) })
    .then((a) => equal(a, s.account)).catch(() => false);
}
function union(ns: Uint8Array, msg: Uint8Array): Buffer { return Buffer.concat([leb(ns.length), ns, msg]); }
export function acknowledgementDigest(d: Deployment, s: State): Hex {
  const ns = Buffer.concat([be(u64(d.chainId), 8), raw(d.settlement), raw(d.salt)]);
  const ack = union(ns, Buffer.from("_COMMONWARE_CLEARING_BAJILLION_ACKNOWLEDGEMENT"));
  return keccak256(bytesToHex(union(ack, encodeState(s))));
}
export async function verifyAcknowledgement(d: Deployment, s: State, signature: Hex): Promise<boolean> {
  try { return equal(await recoverAddress({ hash: acknowledgementDigest(d, s), signature: sig65(signature) }), d.operator); }
  catch { return false; }
}
export function decodeEntryReceipt(value: unknown): { state: State; payerSignature: Hex; operatorSignature: Hex; entry: Entry; opening: Opening } {
  if (typeof value !== "string" || !/^0x(?:[0-9a-fA-F]{2})+$/.test(value) || value.length > 2 + 1307 * 2) return invalid("clearing_invalid_receipt");
  const bytes = Buffer.from(value.slice(2), "hex");
  let cursor = 0;
  const take = (n: number) => {
    if (cursor + n > bytes.length) return invalid("clearing_invalid_receipt");
    const result = bytes.subarray(cursor, cursor + n); cursor += n; return result;
  };
  const number = (n: number) => BigInt("0x" + take(n).toString("hex"));
  const hex = (n: number) => bytesToHex(take(n));
  const account = () => {
    if (number(12) !== 0n) return invalid("clearing_invalid_receipt");
    return addr(hex(20));
  };
  const s = { epoch: number(8).toString(), account: account(), payments: hex(32), previous: hex(32) };
  const payerSignature = sig65(hex(65)), operatorSignature = sig65(hex(65));
  const entry = { recipient: account(), cumulative: number(8).toString() };
  const position = Number(number(4)), leafCount = Number(number(4)), count = Number(number(1));
  if (count > 32 || bytes.length - cursor !== count * 32) return invalid("clearing_invalid_receipt");
  const siblings = Array.from({ length: count }, () => hex(32));
  return { state: s, payerSignature, operatorSignature, entry, opening: { position, leafCount, siblings } };
}
export function sameState(a: State, b: State): boolean {
  return a.epoch === b.epoch && equal(a.account, b.account) && equal(a.payments, b.payments) && equal(a.previous, b.previous);
}
export async function verifyReceipt(d: Deployment, req: PayRequest, recipient: Address, amount: string, value: unknown): Promise<Receipt> {
  try {
    const r = fields(value, ["recipient", "cumulative", "opening", "entryReceipt"]);
    const o = fields(r.opening, ["position", "leafCount", "siblings"]);
    const decoded = decodeEntryReceipt(r.entryReceipt);
    const opening: Opening = { position: o.position as number, leafCount: o.leafCount as number, siblings: (o.siblings as unknown[]).map(h32) };
    const entry = { recipient: addr(r.recipient), cumulative: r.cumulative as string };
    if (!equal(entry.recipient, recipient) || u64(entry.cumulative) < u64(amount) ||
        !equal(decoded.entry.recipient, entry.recipient) || decoded.entry.cumulative !== entry.cumulative ||
        JSON.stringify(decoded.opening) !== JSON.stringify(opening) ||
        !(sameState(decoded.state, req.payerState) && equal(decoded.payerSignature, req.signature) ||
          sameState(decoded.state, nextState(req)) && equal(decoded.payerSignature, req.nextSignature)) ||
        !await verifyState(d, decoded.state, decoded.payerSignature) ||
        !await verifyAcknowledgement(d, decoded.state, decoded.operatorSignature) ||
        !verifyOpening(entry, opening, decoded.state.payments)) return invalid("clearing_invalid_receipt");
    return { ...entry, opening, entryReceipt: r.entryReceipt as Hex };
  } catch { return invalid("clearing_invalid_receipt"); }
}
