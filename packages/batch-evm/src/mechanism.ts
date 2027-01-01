import {
  type Address, type Hex, decodeEventLog, encodeAbiParameters, encodeFunctionData, hashTypedData, parseAbi, parseAbiParameters,
  recoverTypedDataAddress, zeroAddress,
} from "viem";
import {
  MemorySettlementStore, PaymentError, SentTransactions, canonical, errorCode, isAtomicAmount, isObject, outcomeUnknown, randomHex, sha256,
} from "x402-typescript-core";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentRequirements, Settlement, SettlementStore, SettleContext, VerifyContext, VerifyResult,
} from "x402-typescript-core";
import {
  address, authorizationData, chainId, hex, isMined, permit2, permitNonce, uint,
} from "x402-typescript-evm";
import type { ContractCall, EvmSigner, EvmTransport, TypedMessage } from "x402-typescript-evm";
import {
  batchAbi, batchContract, batchDomain, channelId, checkConfig, claimData, depositNonce, depositWitness,
  eq, erc3009Collector, fail, parseConfig, parseVoucher, permit2Collector, refundData, u128, voucherData,
} from "./codec.js";
import type { Claim } from "./codec.js";
import { leaving, noteRefund } from "./storage.js";
import type { BatchRecord, BatchStore, ChannelConfig, Voucher } from "./storage.js";

export interface ChannelSnapshot {
  channelId: Hex; balance: string; totalClaimed: string; withdrawRequestedAt: number; refundNonce: string;
}
export interface BatchOptions {
  network: Network;
  contract?: Address;
  transport?: EvmTransport;
  payerSigner?: EvmSigner;
  voucherSigner?: EvmSigner;
  receiverSigner?: EvmSigner;
  refundSigner?: EvmSigner;
  store?: BatchStore;
  /**
   * Remembers sent deposits and refunds whose outcome is unknown, so that a retry looks them up instead of sending them again.
   * The default lives in memory. Facilitators that run several processes should share one.
   */
  transactions?: SettlementStore;
  managed?: { receiverAuthorizer: Address; withdrawDelay: number; delegatedRefund?: boolean };
  authenticatedCaller?: () => Promise<string | undefined>;
  clientChannel?: (requirements: PaymentRequirements) => Promise<{ config: ChannelConfig; charged: string }>;
  maxDeposit?: string;
  now?: () => number;
  authorizeOperation?: (type: "claim" | "settle" | "refund", requirements: PaymentRequirements) => Promise<boolean>;
}

const encoder = new TextEncoder();
const events = parseAbi([
  "event Settled(address indexed receiver,address indexed token,address indexed sender,uint128 amount)",
  "event Refunded(bytes32 indexed channelId,address indexed sender,uint128 amount)",
  "event Deposited(bytes32 indexed channelId,address indexed sender,uint128 amount,uint128 newBalance)",
  "event Claimed(bytes32 indexed channelId,address indexed sender,uint128 claimAmount,uint128 newTotalClaimed)",
]);
/** How long a sent transaction with an unknown outcome is remembered. */
const pendingSeconds = 3600;
interface Slot { key: string; binding: string }
const erc1271 = parseAbi(["function isValidSignature(bytes32 hash,bytes signature) view returns (bytes4)"]);
const halfOrder = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
async function recovers(signer: Address, data: TypedMessage, sig: Hex): Promise<boolean> {
  return sig.length === 132 && ["1b", "1c"].includes(sig.slice(-2).toLowerCase()) && BigInt("0x" + sig.slice(66, 130)) <= halfOrder &&
    eq(await recoverTypedDataAddress({ ...data, signature: sig } as never).catch(() => ""), signer);
}
class ChannelError extends PaymentError {
  constructor(reason: string, readonly payer: Address, readonly snapshot: ChannelSnapshot) { super("invalid_batch_settlement_evm_" + reason); }
}

export function batchEvm(options: BatchOptions): Mechanism {
  const { network, store } = options;
  const contract = address(options.contract ?? batchContract);
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const sent = new SentTransactions(options.transactions ?? new MemorySettlementStore(), now);
  const chain = chainId({ network } as PaymentRequirements);
  function rpc(): EvmTransport { return options.transport ?? fail("rpc_unavailable"); }
  async function checkChain() { if (await rpc().chainId() !== chain) return fail("network"); }
  function key(id: Hex) { return network + ":" + contract.toLowerCase() + ":" + id.toLowerCase(); }
  function call(functionName: string, args: readonly unknown[]): ContractCall { return { address: contract, abi: batchAbi, functionName, args }; }
  async function snapshot(id: Hex): Promise<ChannelSnapshot> {
    const transport = rpc();
    const [state, withdrawal, nonce] = await Promise.all([
      transport.read(call("channels", [id])), transport.read(call("pendingWithdrawals", [id])), transport.read(call("refundNonce", [id])),
    ]);
    if (!Array.isArray(state) || !Array.isArray(withdrawal)) return fail("channel_state");
    return { channelId: id, balance: String(state[0]), totalClaimed: String(state[1]),
      withdrawRequestedAt: Number(withdrawal[1]), refundNonce: String(nonce) };
  }
  async function signedBy(signer: Address, data: TypedMessage, sig: Hex): Promise<boolean> {
    const code = await rpc().code?.(signer);
    if (!code || code === "0x") return recovers(signer, data, sig);
    return await rpc().read({ address: signer, abi: erc1271, functionName: "isValidSignature", args: [hashTypedData(data as never), sig] })
      .catch(() => "") === "0x1626ba7e";
  }
  async function voucherSigned(config: ChannelConfig, voucher: Voucher): Promise<boolean> {
    const data = voucherData(network, voucher.channelId, voucher.maxClaimableAmount, contract);
    return eq(config.payerAuthorizer, zeroAddress) ? signedBy(config.payer, data, voucher.signature)
      : recovers(config.payerAuthorizer, data, voucher.signature);
  }
  async function verifyVoucher(config: ChannelConfig, voucher: Voucher): Promise<void> {
    if (!eq(channelId(network, config, contract), voucher.channelId)) return fail("channel_id_mismatch");
    if (!await voucherSigned(config, voucher)) return fail("voucher_signature");
  }
  async function receiptEvents(transaction: Hex) {
    return (await rpc().logs!(transaction)).flatMap((log) => {
      if (!eq(log.address, contract)) return [];
      try { return [decodeEventLog({ abi: events, data: log.data, topics: [...log.topics] as [Hex, ...Hex[]] })]; } catch { return []; }
    });
  }
  async function settledState(id: Hex, transaction: Hex): Promise<JsonObject> {
    try { return stateFor(await snapshot(id)); } catch {
      const found = rpc().logs ? await receiptEvents(transaction).catch(() => []) : [];
      const balance = found.flatMap((e) => e.eventName === "Deposited" && eq(e.args.channelId, id) ? [e.args.newBalance] : []).at(-1);
      return { channelId: id, ...(balance === undefined ? {} : { balance: balance.toString() }) };
    }
  }
  function depositCall(req: PaymentRequirements, config: ChannelConfig, voucher: Voucher, value: unknown): ContractCall {
    if (!isObject(value) || !isObject(value.authorization)) return fail("deposit_payload");
    const amount = u128(value.amount);
    if (amount === 0n) return fail("deposit_payload");
    const authorization = value.authorization;
    const method = req.extra?.assetTransferMethod ?? "eip3009";
    let collector: Address, data: Hex;
    if (method === "eip3009" && authorization.erc3009Authorization === undefined) return fail("erc3009_authorization_required");
    if (method === "permit2" && authorization.permit2Authorization === undefined) return fail("permit2_authorization_required");
    if (method === "eip3009" && isObject(authorization.erc3009Authorization) && authorization.permit2Authorization === undefined) {
      const a = authorization.erc3009Authorization;
      collector = erc3009Collector;
      data = encodeAbiParameters(parseAbiParameters("uint256,uint256,uint256,bytes"),
        [uint(a.validAfter), uint(a.validBefore), BigInt(hex(a.salt, 32)), hex(a.signature)]);
    } else if (method === "permit2" && isObject(authorization.permit2Authorization) && authorization.erc3009Authorization === undefined) {
      const a = authorization.permit2Authorization;
      if (!isObject(a.permitted) || !isObject(a.witness) || !eq(address(a.from), config.payer) || !eq(address(a.permitted.token), config.token) ||
          !eq(hex(a.witness.channelId, 32), voucher.channelId)) return fail("deposit_payload");
      if (!eq(address(a.spender), permit2Collector)) return fail("permit2_invalid_spender");
      if (uint(a.permitted.amount) !== amount) return fail("permit2_amount_mismatch");
      collector = permit2Collector;
      data = encodeAbiParameters(parseAbiParameters("uint256,uint256,bytes,bytes"),
        [permitNonce(a.nonce), uint(a.deadline), hex(a.signature), "0x"]);
    } else return fail("deposit_payload");
    return call("deposit", [config, amount, collector, data]);
  }
  async function inspect(context: VerifyContext, submittedByClient: boolean) {
    const req = context.requirements, p = context.payment.payload;
    if (req.network !== network || req.scheme !== "batch-settlement") return fail("network");
    await checkChain();
    if (submittedByClient && p.pendingId !== undefined) return fail("unexpected_pending_id");
    if (submittedByClient && p.cancel !== undefined) return fail("unexpected_cancel");
    if (!["deposit", "voucher", "refund"].includes(String(p.type))) return fail("payload_type");
    const config = parseConfig(p.channelConfig), voucher = parseVoucher(p.voucher);
    checkConfig(req, config, p.type === "refund");
    await verifyVoucher(config, voucher);
    const snapshotValue = await snapshot(voucher.channelId);
    const ceiling = u128(voucher.maxClaimableAmount);
    const deposit = p.type === "deposit" && isObject(p.deposit) ? u128(p.deposit.amount) : 0n;
    if (p.type === "deposit" && !deposit) return fail("deposit_payload");
    const balance = u128(snapshotValue.balance), claimed = u128(snapshotValue.totalClaimed), refunding = p.type === "refund";
    // Once a resent deposit has landed, the balance already includes it.
    const slot = p.type === "deposit" ? await depositSlot(context, voucher.channelId) : undefined, before = slot && await sentBefore(slot);
    const incoming = before && await isMined(rpc(), before.transaction) ? 0n : deposit;
    const reject = (reason: string): never => { throw new ChannelError(reason, config.payer, snapshotValue); };
    if (p.type !== "deposit" && !balance) return reject("channel_not_found");
    if (!refunding && snapshotValue.withdrawRequestedAt) return reject("withdrawal_pending");
    if (ceiling > balance + incoming) return reject("cumulative_exceeds_balance");
    if (refunding ? ceiling < claimed : ceiling <= claimed || ceiling < claimed + u128(paymentMax(context))) return reject("cumulative_below_claimed");
    // The server fills these in. A buyer's own claim could state less than was charged.
    if (refunding && submittedByClient && p.claims !== undefined) return fail("refund_payload");
    if (refunding && p.amount !== undefined && (!isAtomicAmount(p.amount) || p.amount === "0")) return fail("refund_amount_invalid");
    const claim = refunding ? refundClaim(context, config, voucher) : undefined;
    if (refunding && balance <= (claim && u128(claim.totalClaimed) > claimed ? u128(claim.totalClaimed) : claimed)) return reject("refund_no_balance");
    const depositTx = p.type === "deposit" ? depositCall(req, config, voucher, p.deposit) : undefined;
    return { config, voucher, snapshot: snapshotValue, deposit: deposit.toString(), depositTx, slot, before, capacity: balance + incoming, reject, claim, type: p.type as "deposit" | "voucher" | "refund" };
  }
  function parseClaim(value: unknown): Claim {
    if (!isObject(value) || !isObject(value.voucher)) return fail("claim_payload");
    const { maxClaimableAmount } = value.voucher;
    if (u128(value.totalClaimed) > u128(maxClaimableAmount)) return fail("claim_payload");
    return { voucher: { channel: parseConfig(value.voucher.channel), maxClaimableAmount: maxClaimableAmount as string },
      signature: hex(value.signature), totalClaimed: value.totalClaimed as string };
  }
  function refundClaim(context: VerifyContext, config: ChannelConfig, voucher: Voucher): Claim | undefined {
    const claims = context.payment.payload.claims;
    if (claims === undefined || managed(context.requirements)) {
      return { voucher: { channel: config, maxClaimableAmount: voucher.maxClaimableAmount }, signature: voucher.signature, totalClaimed: voucher.maxClaimableAmount };
    }
    if (!Array.isArray(claims) || claims.length > 1) return fail("refund_payload");
    if (!claims.length) return undefined;
    const claim = parseClaim(claims[0]);
    return eq(channelId(network, claim.voucher.channel, contract), voucher.channelId) ? claim : fail("refund_payload");
  }
  function claimArgs(claims: Claim[]) {
    return claims.map((c) => ({ voucher: { channel: c.voucher.channel, maxClaimableAmount: u128(c.voucher.maxClaimableAmount) },
      signature: c.signature, totalClaimed: u128(c.totalClaimed) }));
  }
  async function verifyClaim(c: Claim): Promise<void> {
    await verifyVoucher(c.voucher.channel, { channelId: channelId(network, c.voucher.channel, contract),
      maxClaimableAmount: c.voucher.maxClaimableAmount, signature: c.signature });
  }
  function paymentMax(context: VerifyContext) { return context.payment.accepted.amount; }
  async function fingerprint(context: VerifyContext): Promise<string> {
    const { type, channelConfig, voucher, deposit = null } = context.payment.payload;
    return sha256(encoder.encode(canonical({ accepted: context.payment.accepted, type, channelConfig, voucher, deposit })));
  }
  const slotKey = (...parts: string[]) => ["batch-evm", network, contract, ...parts].join(":").toLowerCase();
  async function depositSlot(context: VerifyContext, id: Hex): Promise<Slot> {
    const deposit = await sha256(encoder.encode(canonical(context.payment.payload.deposit ?? null)));
    return { key: slotKey("deposit", id, deposit), binding: await fingerprint(context) };
  }
  /** What was sent for this payment, unless a request already got its outcome. */
  async function sentBefore({ key: name, binding }: Slot): Promise<{ reference: string; transaction: Hex } | undefined> {
    const reference = await sent.find(name);
    if (reference === undefined) return undefined;
    const [transaction, bound] = reference.split("|");
    return bound === binding ? { reference, transaction: transaction as Hex } : fail("duplicate_settlement");
  }
  /** Money that a refund may still take out of the channel cannot pay for anything else. */
  function admit(record: BatchRecord, data: Awaited<ReturnType<typeof inspect>>): void {
    const refund = leaving(record, data.snapshot.refundNonce);
    if (!refund) delete record.refund;
    else if (data.type !== "refund" && u128(data.voucher.maxClaimableAmount) + refund > data.capacity) data.reject("cumulative_exceeds_balance");
  }
  function managed(req: PaymentRequirements) {
    if (req.extra?.voucherManager !== "facilitator") return false;
    if (!options.managed || !eq(address(req.extra.receiverAuthorizer), options.managed.receiverAuthorizer) ||
        req.extra.withdrawDelay !== options.managed.withdrawDelay ||
        (req.extra.refundAuthorizer === undefined && !options.managed.delegatedRefund)) return fail("voucher_manager");
    return true;
  }
  async function caller(req: PaymentRequirements): Promise<string | undefined> {
    if (!managed(req) || req.extra?.refundAuthorizer !== undefined) return undefined;
    const identity = await options.authenticatedCaller?.();
    return identity || fail("delegated_settle_unauthenticated");
  }
  function stateFor(snapshotValue: ChannelSnapshot, record?: BatchRecord): JsonObject {
    return { ...snapshotValue, ...(record ? { chargedCumulativeAmount: record.charged } : {}) };
  }
  function currentRecord(s: ChannelSnapshot, record?: BatchRecord): BatchRecord {
    return record ?? { charged: s.totalClaimed, chargeCount: 0 };
  }
  function mismatch(s: ChannelSnapshot, r: BatchRecord): VerifyResult {
    return { isValid: false, invalidReason: "invalid_batch_settlement_evm_cumulative_amount_mismatch", extra: {
      channelState: stateFor(s, r), voucherState: r.latest ? {
        signedMaxClaimable: r.latest.voucher.maxClaimableAmount, signature: r.latest.voucher.signature,
      } : {},
    } };
  }

  async function create(context: CreateContext) {
    const req = context.requirements, signer = options.voucherSigner ?? options.payerSigner;
    if (!signer || !options.payerSigner || !options.clientChannel) return fail("client_unavailable");
    await checkChain();
    const state = await options.clientChannel(req);
    const config = parseConfig(state.config);
    checkConfig(req, config);
    if (!eq(signer.address, eq(config.payerAuthorizer, zeroAddress) ? config.payer : config.payerAuthorizer) ||
        !eq(options.payerSigner.address, config.payer)) return fail("payer_mismatch");
    const id = channelId(network, config, contract);
    const snap = await snapshot(id);
    let charged = u128(state.charged);
    if (req.extra?.channelState !== undefined || req.extra?.voucherState !== undefined) {
      const correction = req.extra.channelState, proof = req.extra.voucherState;
      if (!isObject(correction) || !eq(hex(correction.channelId, 32), id) || !isObject(proof)) return fail("channel_state");
      charged = u128(correction.chargedCumulativeAmount);
      if (charged > u128(snap.balance) || charged < u128(snap.totalClaimed)) return fail("channel_state");
      if (charged > u128(snap.totalClaimed)) {
        const signed = parseVoucher({ channelId: id, maxClaimableAmount: proof.signedMaxClaimable, signature: proof.signature });
        if (u128(signed.maxClaimableAmount) < charged) return fail("voucher_payload");
        if (!await voucherSigned(config, signed)) return fail("voucher_signature");
      }
    }
    if (charged < u128(snap.totalClaimed)) charged = u128(snap.totalClaimed);
    const ceiling = charged + u128(req.amount);
    if (ceiling > (1n << 128n) - 1n) return fail("amount");
    const voucher: Voucher = { channelId: id, maxClaimableAmount: ceiling.toString(),
      signature: await signer.signTypedData(voucherData(network, id, ceiling.toString(), contract)) };
    if (u128(snap.balance) >= ceiling && u128(snap.balance) > 0n) return { payload: { type: "voucher", channelConfig: config, voucher } };
    const needed = ceiling - u128(snap.balance);
    const target = req.extra?.minDeposit === undefined ? needed : u128(req.extra.minDeposit);
    const limit = options.maxDeposit ? u128(options.maxDeposit) : 0n;
    if (needed > limit) return fail("deposit_limit");
    const amount = target > limit ? limit : target > needed ? target : needed;
    const deadline = String(now() + req.maxTimeoutSeconds);
    let authorization: JsonObject;
    if ((req.extra?.assetTransferMethod ?? "eip3009") === "eip3009") {
      const salt = ("0x" + randomHex()) as Hex;
      const auth = { from: config.payer, to: erc3009Collector, value: amount.toString(), validAfter: "0", validBefore: deadline, nonce: depositNonce(id, salt) };
      const sig = await options.payerSigner.signTypedData(authorizationData(req, auth, true));
      authorization = { erc3009Authorization: { validAfter: "0", validBefore: deadline, salt, signature: sig } };
    } else if (req.extra?.assetTransferMethod === "permit2") {
      const allowance = await rpc().read({ address: config.token, abi: [
        { type: "function", name: "allowance", stateMutability: "view", inputs: [{ name: "owner", type: "address" }, { name: "spender", type: "address" }], outputs: [{ type: "uint256" }] },
      ], functionName: "allowance", args: [config.payer, permit2] });
      if (BigInt(allowance as bigint) < amount) return fail("permit2_allowance_required");
      const nonce = BigInt("0x" + randomHex()).toString();
      const sig = await options.payerSigner.signTypedData(depositWitness(req, config, id, amount.toString(), nonce, deadline));
      authorization = { permit2Authorization: { from: config.payer, permitted: { token: config.token, amount: amount.toString() },
        spender: permit2Collector, nonce, deadline, witness: { channelId: id }, signature: sig } };
    } else return fail("asset_transfer_method");
    return { payload: { type: "deposit", channelConfig: config, voucher, deposit: { amount: amount.toString(), authorization } } };
  }

  function foreign(owner: string | undefined, stored: BatchRecord | undefined, data: Awaited<ReturnType<typeof inspect>>): boolean {
    if (stored?.owner) return stored.owner !== owner;
    return !!owner && (data.type !== "deposit" || !!stored || u128(data.snapshot.balance) > 0n);
  }
  async function verify(context: VerifyContext): Promise<VerifyResult> {
    try { return await check(context); } catch (error) {
      if (!(error instanceof ChannelError)) throw error;
      return { isValid: false, invalidReason: error.code, payer: error.payer, extra: stateFor(error.snapshot) };
    }
  }
  async function check(context: VerifyContext): Promise<VerifyResult> {
    const data = await inspect(context, true);
    if (data.depositTx && !data.before) try { await rpc().simulate(data.depositTx); } catch { return fail("deposit_simulation_failed"); }
    const basic = { isValid: true, payer: data.config.payer, extra: { ...stateFor(data.snapshot) } };
    if (!managed(context.requirements)) return basic;
    if (!store) return fail("store_required");
    const fp = await fingerprint(context);
    const owner = await caller(context.requirements);
    return store.update(key(data.voucher.channelId), async (stored) => {
      const record = currentRecord(data.snapshot, stored);
      if (foreign(owner, stored, data)) return fail("delegated_settle_unauthenticated");
      if (owner) record.owner = owner;
      if (record.pending && record.pending.expires > now()) return fail("channel_busy");
      const expected = u128(record.charged) + (data.type === "refund" ? 0n : u128(paymentMax(context)));
      if (u128(data.voucher.maxClaimableAmount) !== expected) return { record, result: mismatch(data.snapshot, record) };
      admit(record, data);
      const pendingId = ("0x" + randomHex()) as Hex;
      record.pending = { id: pendingId, fingerprint: fp, expires: now() + context.requirements.maxTimeoutSeconds };
      return { record, result: { ...basic, extra: { ...stateFor(data.snapshot, record), pendingId } } };
    });
  }

  async function prepare(context: SettleContext) {
    const extra = context.verification?.extra;
    let payload = { ...context.payment.payload };
    if (extra?.pendingId) {
      payload = { ...payload, pendingId: extra.pendingId, ...(context.phase === "cancel" ? { cancel: true } : {}) };
    }
    if (payload.type === "refund") {
      const { claims: _claims, refundNonce: _nonce, refundAuthorizerSignature: _refund, claimAuthorizerSignature: _claim, ...own } = payload;
      payload = own;
    }
    if (payload.type === "refund" && extra && isObject(payload.voucher)) {
      const config = parseConfig(payload.channelConfig), voucher = parseVoucher(payload.voucher);
      const unclaimed = u128(extra.balance) - u128(voucher.maxClaimableAmount);
      if (unclaimed <= 0n) return { ...context.payment, payload };
      const nonce = String(extra.refundNonce), amount = payload.amount === undefined ? unclaimed.toString() : String(payload.amount);
      const claim: Claim = { voucher: { channel: config, maxClaimableAmount: voucher.maxClaimableAmount },
        signature: voucher.signature, totalClaimed: voucher.maxClaimableAmount };
      const terms = context.requirements.extra;
      const owned = terms?.voucherManager === "facilitator" && terms.refundAuthorizer !== undefined;
      const refundSigner = owned ? options.refundSigner : options.receiverSigner;
      const authorizer = owned ? address(terms.refundAuthorizer) : config.receiverAuthorizer;
      Object.assign(payload, { amount, refundNonce: nonce, claims: [claim] });
      if (refundSigner && eq(refundSigner.address, authorizer)) {
        payload.refundAuthorizerSignature = await refundSigner.signTypedData(refundData(network, voucher.channelId, nonce, amount, contract));
      }
      if (options.receiverSigner && eq(options.receiverSigner.address, config.receiverAuthorizer)) {
        payload.claimAuthorizerSignature = await options.receiverSigner.signTypedData(claimData(network, [claim], contract));
      }
    }
    return { ...context.payment, payload };
  }

  async function submit(kind: "deposit" | "refund" | "claim" | "settle", transactionCall: ContractCall, slot?: Slot): Promise<{ transaction: Hex | ""; success: boolean; errorReason?: string }> {
    const failed = (reason: string, transaction: Hex | "" = "") => ({ transaction, success: false, errorReason: "invalid_batch_settlement_evm_" + reason });
    const before = slot && await sentBefore(slot);
    let transaction = before?.transaction, reference = before?.reference;
    if (!transaction) {
      try { await rpc().simulate(transactionCall); } catch { return failed(kind + "_simulation_failed"); }
      const send = async () => { transaction = await rpc().send(transactionCall); return transaction + "|" + slot?.binding; };
      try { reference = slot ? await sent.send(slot.key, now() + pendingSeconds, send) : await send(); }
      catch (error) {
        return errorCode(error, "") === outcomeUnknown ? { transaction: "", success: false, errorReason: outcomeUnknown } : failed(kind + "_transaction_failed");
      }
      if (!transaction) return fail("duplicate_settlement");
    }
    let success: boolean;
    try { success = await rpc().confirm(transaction) === "success"; } catch { return { transaction, success: false, errorReason: "settlement_pending" }; }
    const first = !slot || await sent.collect(slot.key, reference!, true).catch(() => undefined);
    if (!success) return failed("transaction_reverted", transaction);
    // Without an answer from the store, another request may have reported this transaction. It can be asked for again.
    if (first === undefined) return { transaction, success: false, errorReason: "settlement_pending" };
    return first ? { transaction, success: true } : fail("duplicate_settlement");
  }

  async function settle(context: SettleContext): Promise<Settlement> {
    try { return await commit(context); } catch (error) {
      if (!(error instanceof ChannelError)) throw error;
      return { success: false, transaction: "", network, payer: error.payer, errorReason: error.code, extra: { channelState: stateFor(error.snapshot) } };
    }
  }
  async function commit(context: SettleContext): Promise<Settlement> {
    const req = context.requirements, p = context.payment.payload;
    if (p.type === "claim" || p.type === "settle") return operation(context);
    const data = await inspect(context, false);
    if (!managed(req) && data.type === "voucher") return fail("payload_type");
    const actual = u128(req.amount);
    if (actual > u128(context.payment.accepted.amount)) return fail("amount");
    if (p.cancel !== undefined && (p.cancel !== true || actual !== 0n)) return fail("payload_type");
    if (managed(req)) {
      if (!store) return fail("store_required");
      const fp = await fingerprint(context);
      const owner = await caller(req);
      return store.update<Settlement>(key(data.voucher.channelId), async (stored) => {
        const record = currentRecord(data.snapshot, stored);
        if (foreign(owner, stored, data)) return fail("delegated_settle_unauthenticated");
        if (owner) record.owner = owner;
        if (record.pending && record.pending.expires > now() &&
            (record.pending.fingerprint !== fp || (p.pendingId !== undefined && p.pendingId !== record.pending.id))) return fail("pending_id_mismatch");
        if (p.pendingId !== undefined && (!record.pending || p.pendingId !== record.pending.id)) return fail("pending_id_mismatch");
        const expected = u128(record.charged) + (data.type === "refund" ? 0n : u128(context.payment.accepted.amount));
        if (u128(data.voucher.maxClaimableAmount) !== expected) return fail("cumulative_amount_mismatch");
        if (p.cancel !== true) admit(record, data);
        if (p.cancel === true) {
          delete record.pending;
          return { record, result: { success: true, transaction: "", network, amount: "", extra: { chargedAmount: "0", channelState: stateFor(data.snapshot, record), chargeCount: record.chargeCount } } };
        }
        const result = await finish(context, data).catch((error: unknown): Settlement => {
          if (!(error instanceof PaymentError)) throw error;
          return { success: false, transaction: "", network, payer: data.config.payer, errorReason: error.code };
        });
        if (data.type === "refund") noteRefund(record, p.refundNonce ?? data.snapshot.refundNonce, p.amount ?? result.amount, result);
        if (!result.success) {
          // Nothing was charged. An unresolved refund keeps its amount out of reach on its own.
          delete record.pending;
          return { record, result };
        }
        if (data.type === "refund") {
          if (u128(data.voucher.maxClaimableAmount) > u128(data.snapshot.totalClaimed)) record.chargeCount = 0;
        } else {
          record.charged = (u128(record.charged) + actual).toString();
          record.chargeCount++;
          record.latest = { config: data.config, voucher: data.voucher };
        }
        delete record.pending;
        return { record, result: { ...result, extra: { ...result.extra, ...(data.type === "refund" ? {} : { chargedAmount: actual.toString() }),
          chargeCount: record.chargeCount, channelState: { ...result.extra?.channelState as JsonObject, chargedCumulativeAmount: record.charged } } } };
      });
    }
    return finish(context, data);
  }

  async function finish(context: SettleContext, data: Awaited<ReturnType<typeof inspect>>): Promise<Settlement> {
    const base = { network, payer: data.config.payer };
    if (data.type === "voucher") return { ...base, success: true, transaction: "", amount: "", extra: { channelState: stateFor(data.snapshot) } };
    if (data.type === "deposit" && data.depositTx) {
      const result = await submit("deposit", data.depositTx, data.slot);
      return { ...base, ...result, amount: data.deposit, asset: data.config.token,
        ...(result.success ? { extra: { channelState: await settledState(data.voucher.channelId, result.transaction as Hex) } } : {}) };
    }
    if (data.type === "refund") return refund(context, data);
    return fail("payload_type");
  }

  async function signFor(signer: EvmSigner | undefined, expected: Address, message: ReturnType<typeof refundData>): Promise<Hex> {
    if (!signer || !eq(signer.address, expected)) return fail("authorizer_not_configured");
    return signer.signTypedData(message);
  }
  async function refund(context: SettleContext, data: Awaited<ReturnType<typeof inspect>>): Promise<Settlement> {
    const { config, voucher, snapshot: snap, claim } = data;
    const p = context.payment.payload, consent = managed(context.requirements) ? context.requirements.extra?.refundAuthorizer : undefined;
    const claiming = !!claim && u128(claim.totalClaimed) > u128(snap.totalClaimed);
    if (consent !== undefined && p.refundAuthorizerSignature === undefined) return fail("refund_authorizer_signature");
    if (!managed(context.requirements) && (p.refundAuthorizerSignature === undefined || (claiming && p.claimAuthorizerSignature === undefined)) &&
        !await options.authorizeOperation?.("refund", context.requirements)) return fail("delegated_settle_unauthenticated");
    const unclaimed = u128(snap.balance) - u128(claiming ? claim.totalClaimed : snap.totalClaimed);
    const value = p.amount === undefined ? unclaimed.toString() : String(p.amount);
    if (u128(value) > unclaimed) return fail("refund_payload");
    const calls: Hex[] = [];
    if (claiming) {
      await verifyClaim(claim);
      const claimSig = p.claimAuthorizerSignature === undefined
        ? await signFor(options.receiverSigner, config.receiverAuthorizer, claimData(network, [claim], contract))
        : hex(p.claimAuthorizerSignature);
      if (!await signedBy(config.receiverAuthorizer, claimData(network, [claim], contract), claimSig)) return fail("claim_authorizer_signature");
      calls.push(encodeFunctionData({ abi: batchAbi, functionName: "claimWithSignature", args: [claimArgs([claim]), claimSig] } as never));
    }
    const auth = consent === undefined ? config.receiverAuthorizer : address(consent);
    const nonce = p.refundNonce === undefined ? snap.refundNonce : String(p.refundNonce);
    if (nonce !== snap.refundNonce) return fail("refund_nonce");
    const typed = refundData(network, voucher.channelId, nonce, value, contract);
    const refundSig = p.refundAuthorizerSignature === undefined
      ? await signFor(options.receiverSigner, auth, typed) : hex(p.refundAuthorizerSignature);
    if (!await signedBy(auth, typed, refundSig)) return fail("refund_authorizer_signature");
    const chainRefundSig = eq(auth, config.receiverAuthorizer) ? refundSig :
      await signFor(options.receiverSigner, config.receiverAuthorizer, typed);
    calls.push(encodeFunctionData({ abi: batchAbi, functionName: "refundWithSignature",
      args: [config, u128(value), uint(nonce), chainRefundSig] } as never));
    const slot = { key: slotKey("refund", voucher.channelId, nonce), binding: value + ":" + (claiming ? claim.totalClaimed : "") };
    const result = await submit("refund", call("multicall", [calls]), slot), base = { network, payer: config.payer };
    if (!result.success) return { ...base, ...result, amount: value };
    const moved = rpc().logs ? await receiptEvents(result.transaction as Hex).then((found) => found.reduce((sum, e) =>
      e.eventName === "Refunded" && eq(e.args.channelId, voucher.channelId) ? sum + e.args.amount : sum, 0n), () => undefined) : undefined;
    const extra = { channelState: await settledState(voucher.channelId, result.transaction as Hex) };
    if (moved === 0n) return { ...base, ...result, success: false, amount: "0", errorReason: "invalid_batch_settlement_evm_refund_no_balance", extra };
    return { ...base, ...result, amount: moved?.toString() ?? value, extra };
  }

  async function operation(context: SettleContext): Promise<Settlement> {
    const p = context.payment.payload, type = p.type as "claim" | "settle";
    if (!options.authorizeOperation || !await options.authorizeOperation(type, context.requirements)) return fail("operation_unauthorized");
    await checkChain();
    if (type === "settle") {
      const receiver = address(p.receiver), token = address(p.token);
      if (!eq(receiver, context.requirements.payTo)) return fail("receiver_mismatch");
      if (!eq(token, context.requirements.asset)) return fail("token_mismatch");
      if (!rpc().logs) return fail("receipt_unavailable");
      const result = await submit("settle", call("settle", [receiver, token]));
      if (!result.success) return { ...result, network };
      try {
        const amount = (await receiptEvents(result.transaction as Hex)).reduce((sum, e) =>
          e.eventName === "Settled" && eq(e.args.receiver, receiver) && eq(e.args.token, token) ? sum + e.args.amount : sum, 0n);
        return { ...result, network, amount: amount.toString() };
      } catch { return { ...result, success: false, errorReason: "settlement_pending", network }; }
    }
    if (!Array.isArray(p.claims) || !p.claims.length || p.claims.length > 100) return fail("claim_payload");
    const claims: Claim[] = p.claims.map(parseClaim), contractClaims = claimArgs(claims);
    if (claims.some((c) => !eq(c.voucher.channel.receiverAuthorizer, claims[0]!.voucher.channel.receiverAuthorizer))) return fail("claim_payload");
    for (const c of claims) { checkConfig(context.requirements, c.voucher.channel, true); await verifyClaim(c); }
    const authorizer = claims[0]!.voucher.channel.receiverAuthorizer, typed = claimData(network, claims, contract);
    const signatureValue = p.claimAuthorizerSignature !== undefined ? hex(p.claimAuthorizerSignature)
      : options.receiverSigner && eq(options.receiverSigner.address, authorizer) ? await options.receiverSigner.signTypedData(typed) : undefined;
    if (signatureValue && !await signedBy(authorizer, typed, signatureValue)) return fail("claim_authorizer_signature");
    const rows = claims.map((c) => ({ id: channelId(network, c.voucher.channel, contract), total: u128(c.totalClaimed) }));
    const counts = new Map<Hex, number>();
    if (store) for (const { id } of rows) {
      if (!counts.has(id)) counts.set(id, await store.update(key(id), async (record) => ({ ...(record ? { record } : {}), result: record?.chargeCount ?? 0 })));
    }
    const result = await submit("claim", call(signatureValue ? "claimWithSignature" : "claim",
      signatureValue ? [contractClaims, signatureValue] : [contractClaims]));
    if (store && result.success && rpc().logs) {
      // Only a row that moved the total leaves an event. Charges made since the snapshot stay counted for the next claim.
      const landed = await receiptEvents(result.transaction as Hex).catch(() => []);
      for (const [id, count] of counts) {
        if (!count || !landed.some((e) => e.eventName === "Claimed" && eq(e.args.channelId, id) &&
            rows.some((row) => row.id === id && row.total === e.args.newTotalClaimed))) continue;
        await store.update(key(id), async (record) => ({ ...(record ? { record: { ...record, chargeCount: Math.max(0, record.chargeCount - count) } } : {}), result: undefined }));
      }
    }
    const channel = claims.length === 1 && result.errorReason === "invalid_batch_settlement_evm_claim_simulation_failed"
      ? await snapshot(channelId(network, claims[0]!.voucher.channel, contract)).catch(() => undefined) : undefined;
    return { ...result, network, amount: "", ...(channel ? { extra: { channelState: stateFor(channel) } } : {}) };
  }

  return {
    scheme: "batch-settlement", network, defaultMethod: "eip3009",
    methods: { eip3009: { defaultFlow: "authorization", flows: ["authorization"] },
      permit2: { defaultFlow: "authorization", flows: ["authorization"] } },
    supportedExtra: Object.fromEntries(["eip3009", "permit2"].map((method) => [method, {
      voucherManager: store && options.managed ? ["server", "facilitator"] : ["server"],
      ...(store && options.managed ? { receiverAuthorizer: options.managed.receiverAuthorizer, withdrawDelay: options.managed.withdrawDelay,
        ...(options.managed.delegatedRefund ? { delegatedRefund: true } : {}) } : {}),
    }])),
    ...(options.transport?.sender ? { signerAddresses: [options.transport.sender] } : {}),
    tracksSubmission: true,
    create, verify, settle, prepareSettlement: prepare,
  };
}
