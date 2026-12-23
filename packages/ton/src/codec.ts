import { Address, Cell, beginCell, contractAddress, internal, loadCommonMessageInfoRelaxed, loadStateInit, storeMessageRelaxed } from "@ton/core";
import type { MessageRelaxed, Slice, StateInit } from "@ton/core";
import { WalletContractV5R1 } from "@ton/ton";
import { sign, signVerify } from "@ton/crypto";
import { isAtomicAmount, PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";

export function fail(reason: string): never { throw new PaymentError(reason); }
export const globalIds: Readonly<Record<string, number>> = { "tvm:-239": -239, "tvm:-3": -3 };
export const w5CodeHash = "20834b7b72b112147e1b2fb457b84e74d1a30f04f737d4f62a668e9552d2b72f";
export const transferOpcode = 0x0f8a7ea5;
export const internalTransferOpcode = 0x178d4519;
export const emptyCell = beginCell().endCell();
const zeroBit = beginCell().storeBit(false).endCell();
export function address(value: unknown): Address {
  if (typeof value !== "string" || !/^-?\d+:[0-9a-fA-F]{64}$/.test(value)) return fail("invalid_payload");
  try {
    const a = Address.parseRaw(value);
    if (a.workChain !== 0 && a.workChain !== -1) return fail("invalid_payload");
    return a;
  } catch { return fail("invalid_payload"); }
}
export function raw(a: Address): string { return a.toRawString(); }
export function coins(value: unknown, positive = false): bigint {
  if (!isAtomicAmount(value) || value.length > 37) return fail("invalid_payment_requirements");
  const n = BigInt(value);
  if (n >= 1n << 120n || (positive && !n)) return fail("invalid_payment_requirements");
  return n;
}
export function cellFromBase64(value: unknown): Cell {
  if (typeof value !== "string" || value.length > 90_000 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) return fail("invalid_payload");
  try {
    const bytes = Buffer.from(value, "base64");
    if (!bytes.length || bytes.toString("base64") !== value) return fail("invalid_payload");
    const cells = Cell.fromBoc(bytes);
    if (cells.length !== 1 || !cells[0] || cells[0].isExotic) return fail("invalid_payload");
    return cells[0];
  } catch { return fail("invalid_payload"); }
}
export function boc(cell: Cell): string { return cell.toBoc({ idx: false, crc32: true }).toString("base64"); }
export function terms(req: PaymentRequirements, network: Network) {
  const globalId = globalIds[network], extra = req.extra ?? {};
  if (!globalId || req.network !== network || req.scheme !== "exact" || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > 86400 || extra.areFeesSponsored !== true ||
      (Array.isArray(extra.splits) ? extra.splits.length > 0 : extra.splits !== undefined) ||
      (extra.assetTransferMethod !== undefined && extra.assetTransferMethod !== "default") ||
      (extra.paymentFlow !== undefined && extra.paymentFlow !== "authorization")) return fail("invalid_payment_requirements");
  const forward = coins(extra.forwardTonAmount ?? "0");
  const forwardPayload = extra.forwardPayload === undefined ? undefined : cellFromBase64(extra.forwardPayload);
  const response = extra.responseDestination === undefined ? null : address(extra.responseDestination);
  return { globalId, asset: address(req.asset), recipient: address(req.payTo), value: coins(req.amount, true), forward, forwardPayload, response };
}
export function walletData(data: Cell) {
  try {
    const s = data.beginParse(), enabled = s.loadBoolean(), seqno = s.loadUint(32), walletId = s.loadUint(32), publicKey = s.loadBuffer(32);
    const extensions = s.loadMaybeRef();
    s.endParse();
    return { enabled, seqno, walletId, publicKey, extensions };
  } catch { return fail("invalid_payload"); }
}
export function walletIdFor(globalId: number, workchain: number, subwallet: number): number {
  if (!Number.isInteger(subwallet) || subwallet < 0 || subwallet >= 32768 || ![-1, 0].includes(workchain)) return fail("invalid_payment_requirements");
  const context = (0x80000000 | ((workchain & 255) << 23) | subwallet) >>> 0;
  return (context ^ (globalId >>> 0)) >>> 0;
}
export function validWalletId(id: number, globalId: number, workchain: number): boolean {
  const context = (id ^ (globalId >>> 0)) >>> 0;
  const wc = (context >>> 23) & 255;
  return (context >>> 31) === 1 && (wc === (workchain & 255)) && ((context >>> 15) & 255) === 0;
}
/** An omitted payload is one zero bit in the reference SDKs and an empty cell in a literal reading of the spec. */
export function samePayload(payload: Cell, expected: Cell | undefined): boolean {
  return (expected ? [expected] : [zeroBit, emptyCell]).some((x) => payload.hash().equals(x.hash()));
}
export function jettonTransfer(t: ReturnType<typeof terms>): Cell {
  const b = beginCell().storeUint(transferOpcode, 32).storeUint(0, 64).storeCoins(t.value)
    .storeAddress(t.recipient).storeAddress(t.response).storeBit(false).storeCoins(t.forward);
  return (t.forwardPayload ? b.storeBit(true).storeRef(t.forwardPayload) : b.storeBit(false).storeBit(false)).endCell();
}
export function parseJettonTransfer(body: Cell, t: ReturnType<typeof terms>): bigint {
  try {
    const s = body.beginParse();
    if (s.loadUint(32) !== transferOpcode) return fail("invalid_payload");
    const queryId = s.loadUintBig(64);
    if (s.loadCoins() !== t.value || !s.loadAddress().equals(t.recipient)) return fail("invalid_exact_ton_recipient_or_amount");
    const response = s.loadMaybeAddress();
    if ((response ? !t.response || !response.equals(t.response) : t.response !== null) || s.loadBoolean() || s.loadCoins() !== t.forward) return fail("invalid_exact_ton_forward");
    const byRef = s.loadBoolean(), payload = byRef ? s.loadRef() : s.asCell();
    if (byRef) s.endParse();
    if (!samePayload(payload, t.forwardPayload)) return fail("invalid_exact_ton_forward");
    return queryId;
  } catch (error) { if (error instanceof PaymentError) throw error; return fail("invalid_payload"); }
}
export function signedParts(body: Cell, auth: "internal" | "external" = "internal") {
  try {
    const s = body.beginParse();
    if (s.remainingBits < 128 + 512 + 2) return fail("invalid_payload");
    const signed = beginCell().storeBits(s.loadBits(s.remainingBits - 512));
    const signature = s.loadBuffer(64);
    while (s.remainingRefs) signed.storeRef(s.loadRef());
    const unsigned = signed.endCell(), u = unsigned.beginParse();
    if (u.loadUint(32) !== (auth === "internal" ? 0x73696e74 : 0x7369676e)) return fail("invalid_payload");
    const walletId = u.loadUint(32), validUntil = u.loadUint(32), seqno = u.loadUint(32);
    const list = u.loadMaybeRef();
    if (!list || u.loadBoolean()) return fail("invalid_payload");
    u.endParse();
    const a = list.beginParse(), previous = a.loadRef().beginParse();
    previous.endParse();
    if (a.loadUint(32) !== 0x0ec3c86d || ![1, 3].includes(a.loadUint(8))) return fail("invalid_payload");
    const message = loadRelaxed(a.loadRef().beginParse());
    a.endParse();
    return { unsigned, signature, walletId, validUntil, seqno, message };
  } catch (error) { if (error instanceof PaymentError) throw error; return fail("invalid_payload"); }
}
function loadRelaxed(s: Slice): MessageRelaxed {
  const info = loadCommonMessageInfoRelaxed(s);
  let init: StateInit | null = null;
  if (s.loadBoolean()) {
    if (s.loadBoolean()) { const r = s.loadRef().beginParse(); init = loadStateInit(r); r.endParse(); }
    else init = loadStateInit(s);
  }
  const byRef = s.loadBoolean(), body = byRef ? s.loadRef() : s.asCell();
  if (byRef) s.endParse();
  return { info, init, body };
}
export function parseSettlement(value: unknown) {
  try {
    const cell = cellFromBase64(value), msg = loadRelaxed(cell.beginParse());
    if (msg.info.type !== "internal" || msg.info.src || msg.info.bounced || msg.info.value.coins !== 0n ||
        msg.info.value.other?.size || msg.info.ihrFee !== 0n || msg.info.forwardFee !== 0n ||
        msg.info.createdLt !== 0n || msg.info.createdAt !== 0) return fail("invalid_payload");
    return { cell, payer: msg.info.dest, init: msg.init, body: msg.body, parts: signedParts(msg.body) };
  } catch (error) { if (error instanceof PaymentError) throw error; return fail("invalid_payload"); }
}
export function wrapSigned(payer: Address, body: Cell, init?: StateInit | null): string {
  const message = internal({ to: payer, value: 0n, bounce: true, body, ...(init ? { init } : {}) });
  return boc(beginCell().store(storeMessageRelaxed(message)).endCell());
}
export interface TonSigner {
  wallet: WalletContractV5R1;
  sign(cell: Cell): Promise<Buffer>;
}
export function tonKeySigner(secretKey: Buffer, network: Network, subwallet = 0, workchain = 0): TonSigner {
  const globalId = globalIds[network];
  if (!globalId || secretKey.length !== 64) return fail("invalid_payment_requirements");
  walletIdFor(globalId, workchain, subwallet);
  const wallet = WalletContractV5R1.create({ publicKey: secretKey.subarray(32), walletId: {
    networkGlobalId: globalId, context: { workchain, walletVersion: "v5r1", subwalletNumber: subwallet },
  } });
  return { wallet, async sign(cell) { return sign(cell.hash(), secretKey); } };
}
export function verifyWalletInit(init: StateInit | null | undefined, payer: Address) {
  if (!init?.code || !init.data || init.splitDepth != null || init.special || init.libraries?.size ||
      init.code.hash().toString("hex") !== w5CodeHash || !contractAddress(payer.workChain, init).equals(payer)) return fail("invalid_payload");
  return walletData(init.data);
}
export function verifySignature(parts: ReturnType<typeof signedParts>, publicKey: Buffer): void {
  if (publicKey.length !== 32 || !signVerify(parts.unsigned.hash(), parts.signature, publicKey)) return fail("invalid_exact_ton_signature");
}
export function checkOutgoing(message: MessageRelaxed, t: ReturnType<typeof terms>, jettonWallet: Address, minGas: bigint, maxGas: bigint) {
  const i = message.info;
  if (i.type !== "internal" || !i.bounce || i.bounced || i.src || message.init || !i.dest.equals(jettonWallet) ||
      i.value.other?.size || i.value.coins < minGas || i.value.coins > maxGas || i.value.coins < t.forward ||
      i.ihrFee !== 0n || i.forwardFee !== 0n || i.createdLt !== 0n || i.createdAt !== 0) return fail("invalid_exact_ton_message");
  parseJettonTransfer(message.body, t);
}
