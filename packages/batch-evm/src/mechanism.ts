import {
  type Address, type Hex, decodeEventLog, encodeAbiParameters, encodeFunctionData, parseAbi, parseAbiParameters, zeroAddress,
} from "viem";
import {
  PaymentError, canonical, isObject, randomHex, sha256,
} from "@x402-typescript/core";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentRequirements, Settlement, SettleContext, VerifyContext, VerifyResult,
} from "@x402-typescript/core";
import {
  address, authorizationData, chainId, hex, permit2, permitNonce, uint,
} from "@x402-typescript/evm";
import type { ContractCall, EvmSigner, EvmTransport } from "@x402-typescript/evm";
import {
  batchAbi, batchContract, batchDomain, channelId, checkConfig, claimData, depositNonce, depositWitness,
  eq, erc3009Collector, fail, parseConfig, parseVoucher, permit2Collector, refundData, u128, voucherData,
} from "./codec.js";
import type { Claim } from "./codec.js";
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
]);
const halfOrder = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
function signature(value: unknown, eoa: boolean): Hex {
  const sig = hex(value);
  if (eoa && (sig.length !== 132 || !["1b", "1c"].includes(sig.slice(-2).toLowerCase()) || BigInt("0x" + sig.slice(66, 130)) > halfOrder)) {
    return fail("voucher_signature");
  }
  return sig;
}

export function batchEvm(options: BatchOptions): Mechanism {
  const { network, store } = options;
  const contract = address(options.contract ?? batchContract);
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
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
  async function verifyVoucher(config: ChannelConfig, voucher: Voucher): Promise<void> {
    if (!eq(channelId(network, config, contract), voucher.channelId)) return fail("channel_id_mismatch");
    const zero = eq(config.payerAuthorizer, zeroAddress);
    const signer = zero ? config.payer : config.payerAuthorizer;
    const sig = signature(voucher.signature, !zero);
    if (!await rpc().verifyTyped(signer, voucherData(network, voucher.channelId, voucher.maxClaimableAmount, contract), sig)) return fail("voucher_signature");
  }
  function depositCall(req: PaymentRequirements, config: ChannelConfig, voucher: Voucher, value: unknown): ContractCall {
    if (!isObject(value) || !isObject(value.authorization)) return fail("deposit_payload");
    const amount = u128(value.amount);
    if (amount === 0n) return fail("deposit_payload");
    const authorization = value.authorization;
    const method = req.extra?.assetTransferMethod ?? "eip3009";
    let collector: Address, data: Hex;
    if (method === "eip3009" && isObject(authorization.erc3009Authorization) && authorization.permit2Authorization === undefined) {
      const a = authorization.erc3009Authorization;
      collector = erc3009Collector;
      data = encodeAbiParameters(parseAbiParameters("uint256,uint256,uint256,bytes"),
        [uint(a.validAfter), uint(a.validBefore), BigInt(hex(a.salt, 32)), hex(a.signature)]);
    } else if (method === "permit2" && isObject(authorization.permit2Authorization) && authorization.erc3009Authorization === undefined) {
      const a = authorization.permit2Authorization;
      if (!isObject(a.permitted) || !isObject(a.witness) || !eq(address(a.from), config.payer) ||
          !eq(address(a.spender), permit2Collector) || !eq(address(a.permitted.token), config.token) ||
          uint(a.permitted.amount) !== amount || !eq(hex(a.witness.channelId, 32), voucher.channelId)) return fail("deposit_payload");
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
    if (submittedByClient && (p.pendingId !== undefined || p.cancel !== undefined)) return fail("payload_type");
    if (!["deposit", "voucher", "refund"].includes(String(p.type))) return fail("payload_type");
    const config = parseConfig(p.channelConfig), voucher = parseVoucher(p.voucher);
    checkConfig(req, config);
    await verifyVoucher(config, voucher);
    const snapshotValue = await snapshot(voucher.channelId);
    const ceiling = u128(voucher.maxClaimableAmount);
    const deposit = p.type === "deposit" && isObject(p.deposit) ? u128(p.deposit.amount) : 0n;
    if (p.type === "deposit" && !deposit) return fail("deposit_payload");
    if (p.type !== "refund") {
      if (snapshotValue.withdrawRequestedAt) return fail("withdrawal_pending");
      if (ceiling <= u128(snapshotValue.totalClaimed) || ceiling < u128(snapshotValue.totalClaimed) + u128(paymentMax(context)) ||
          ceiling > u128(snapshotValue.balance) + deposit || (p.type === "voucher" && !u128(snapshotValue.balance))) return fail("deposit_insufficient");
    } else if (ceiling < u128(snapshotValue.totalClaimed)) return fail("voucher_payload");
    const depositTx = p.type === "deposit" ? depositCall(req, config, voucher, p.deposit) : undefined;
    return { config, voucher, snapshot: snapshotValue, deposit: deposit.toString(), depositTx, type: p.type as "deposit" | "voucher" | "refund" };
  }
  function paymentMax(context: VerifyContext) { return context.payment.accepted.amount; }
  async function fingerprint(context: VerifyContext): Promise<string> {
    const { pendingId: _pending, cancel: _cancel, ...payload } = context.payment.payload;
    return sha256(encoder.encode(canonical({ accepted: context.payment.accepted, payload })));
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
        const ceiling = String(proof.signedMaxClaimable);
        if (u128(ceiling) < charged) return fail("voucher_payload");
        const sig = signature(proof.signature, !eq(config.payerAuthorizer, zeroAddress));
        if (!await rpc().verifyTyped(signer.address, voucherData(network, id, ceiling, contract), sig)) return fail("voucher_signature");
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
    const amount = target > needed ? target : needed;
    if (!options.maxDeposit || amount > u128(options.maxDeposit)) return fail("deposit_limit");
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

  async function verify(context: VerifyContext): Promise<VerifyResult> {
    const data = await inspect(context, true);
    if (data.depositTx) await rpc().simulate(data.depositTx);
    const basic = { isValid: true, payer: data.config.payer, extra: { ...stateFor(data.snapshot) } };
    if (!managed(context.requirements)) return basic;
    if (!store) return fail("store_required");
    const fp = await fingerprint(context);
    const owner = await caller(context.requirements);
    return store.update(key(data.voucher.channelId), async (stored) => {
      const record = currentRecord(data.snapshot, stored);
      if (record.owner && record.owner !== owner) return fail("delegated_settle_unauthenticated");
      if (owner && !record.owner && data.type !== "deposit") return fail("delegated_settle_unauthenticated");
      if (owner) record.owner = owner;
      if (record.pending && record.pending.expires > now()) return fail("channel_busy");
      const expected = u128(record.charged) + (data.type === "refund" ? 0n : u128(paymentMax(context)));
      if (u128(data.voucher.maxClaimableAmount) !== expected) return { record, result: mismatch(data.snapshot, record) };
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
    if (payload.type === "refund" && extra && isObject(payload.voucher)) {
      const config = parseConfig(payload.channelConfig), voucher = parseVoucher(payload.voucher);
      const nonce = String(extra.refundNonce);
      const amount = payload.amount === undefined ? (u128(extra.balance) - u128(voucher.maxClaimableAmount)).toString() : String(payload.amount);
      u128(amount);
      const refundSigner = managed(context.requirements) && context.requirements.extra?.refundAuthorizer !== undefined
        ? options.refundSigner : options.receiverSigner;
      const authorizer = managed(context.requirements) && context.requirements.extra?.refundAuthorizer !== undefined
        ? address(context.requirements.extra.refundAuthorizer) : config.receiverAuthorizer;
      payload.refundNonce = nonce;
      if (refundSigner && eq(refundSigner.address, authorizer)) {
        payload.refundAuthorizerSignature = await refundSigner.signTypedData(refundData(network, voucher.channelId, nonce, amount, contract));
      }
      if (options.receiverSigner && eq(options.receiverSigner.address, config.receiverAuthorizer) &&
          u128(voucher.maxClaimableAmount) > u128(extra.totalClaimed)) {
        const claim: Claim = { voucher: { channel: config, maxClaimableAmount: voucher.maxClaimableAmount },
          signature: voucher.signature, totalClaimed: voucher.maxClaimableAmount };
        payload.claimAuthorizerSignature = await options.receiverSigner.signTypedData(claimData(network, [claim], contract));
      }
    }
    return { ...context.payment, payload };
  }

  async function submit(transactionCall: ContractCall): Promise<{ transaction: Hex; success: boolean; errorReason?: string }> {
    await rpc().simulate(transactionCall);
    const transaction = await rpc().send(transactionCall);
    try {
      const result = await rpc().confirm(transaction);
      return result === "success" ? { transaction, success: true } : { transaction, success: false, errorReason: "settlement_failed" };
    } catch { return { transaction, success: false, errorReason: "settlement_pending" }; }
  }

  async function settle(context: SettleContext) {
    const req = context.requirements, p = context.payment.payload;
    if (p.type === "claim" || p.type === "settle") return operation(context);
    const data = await inspect(context, false);
    if (!managed(req) && data.type === "voucher") return fail("server_managed_settlement_required");
    const actual = u128(req.amount);
    if (actual > u128(context.payment.accepted.amount)) return fail("amount");
    if (p.cancel !== undefined && (p.cancel !== true || actual !== 0n)) return fail("payload_type");
    if (managed(req)) {
      if (!store) return fail("store_required");
      const fp = await fingerprint(context);
      const owner = await caller(req);
      return store.update<Settlement>(key(data.voucher.channelId), async (stored) => {
        const record = currentRecord(data.snapshot, stored);
        if ((record.owner && record.owner !== owner) || (owner && !record.owner && data.type !== "deposit")) return fail("delegated_settle_unauthenticated");
        if (owner) record.owner = owner;
        if (record.pending && record.pending.expires > now() &&
            (record.pending.fingerprint !== fp || (p.pendingId !== undefined && p.pendingId !== record.pending.id))) return fail("pending_id_mismatch");
        if (p.pendingId !== undefined && (!record.pending || p.pendingId !== record.pending.id)) return fail("pending_id_mismatch");
        const expected = u128(record.charged) + (data.type === "refund" ? 0n : u128(context.payment.accepted.amount));
        if (u128(data.voucher.maxClaimableAmount) !== expected) return fail("cumulative_amount_mismatch");
        if (p.cancel === true) {
          delete record.pending;
          return { record, result: { success: true, transaction: "", network, amount: "", extra: { chargedAmount: "0", channelState: stateFor(data.snapshot, record), chargeCount: record.chargeCount } } };
        }
        const result = await finish(context, data);
        if (!result.success) return { record, result };
        if (data.type !== "refund") {
          record.charged = (u128(record.charged) + actual).toString();
          record.chargeCount++;
          record.latest = { config: data.config, voucher: data.voucher };
        }
        delete record.pending;
        return { record, result: { ...result, extra: { ...result.extra, ...(data.type === "refund" ? {} : { chargedAmount: actual.toString() }),
          chargeCount: record.chargeCount, channelState: stateFor(await snapshot(data.voucher.channelId), record) } } };
      });
    }
    return finish(context, data);
  }

  async function finish(context: SettleContext, data: Awaited<ReturnType<typeof inspect>>) {
    const base = { network, payer: data.config.payer };
    if (data.type === "voucher") return { ...base, success: true, transaction: "", amount: "", extra: { channelState: stateFor(data.snapshot), chargedAmount: context.requirements.amount } };
    if (data.type === "deposit" && data.depositTx) {
      const result = await submit(data.depositTx);
      return { ...base, ...result, amount: data.deposit, asset: data.config.token,
        ...(result.success ? { extra: { channelState: stateFor(await snapshot(data.voucher.channelId)), chargedAmount: context.requirements.amount } } : {}) };
    }
    if (data.type === "refund") return refund(context, data);
    return fail("payload_type");
  }

  async function signFor(signer: EvmSigner | undefined, expected: Address, message: ReturnType<typeof refundData>): Promise<Hex> {
    if (!signer || !eq(signer.address, expected)) return fail("authorizer_not_configured");
    return signer.signTypedData(message);
  }
  async function refund(context: SettleContext, data: Awaited<ReturnType<typeof inspect>>) {
    const { config, voucher, snapshot: snap } = data;
    const p = context.payment.payload;
    const unclaimed = u128(snap.balance) - u128(voucher.maxClaimableAmount);
    if (unclaimed < 0n) return fail("refund_payload");
    const value = p.amount === undefined ? unclaimed.toString() : String(p.amount);
    if (u128(value) > unclaimed) return fail("refund_payload");
    const claim: Claim = { voucher: { channel: config, maxClaimableAmount: voucher.maxClaimableAmount }, signature: voucher.signature, totalClaimed: voucher.maxClaimableAmount };
    const calls: Hex[] = [];
    if (u128(voucher.maxClaimableAmount) > u128(snap.totalClaimed)) {
      const claimSig = p.claimAuthorizerSignature === undefined
        ? await signFor(options.receiverSigner, config.receiverAuthorizer, claimData(network, [claim], contract))
        : signature(p.claimAuthorizerSignature, true);
      if (!await rpc().verifyTyped(config.receiverAuthorizer, claimData(network, [claim], contract), claimSig)) return fail("claim_authorizer_signature");
      calls.push(encodeFunctionData({ abi: batchAbi, functionName: "claimWithSignature", args: [[{
        voucher: { channel: config, maxClaimableAmount: u128(voucher.maxClaimableAmount) }, signature: voucher.signature, totalClaimed: u128(voucher.maxClaimableAmount),
      }], claimSig] } as never));
    }
    const auth = managed(context.requirements) && context.requirements.extra?.refundAuthorizer !== undefined
      ? address(context.requirements.extra.refundAuthorizer) : config.receiverAuthorizer;
    if (managed(context.requirements) && context.requirements.extra?.refundAuthorizer === undefined && !options.managed?.delegatedRefund) return fail("delegated_settle_unauthenticated");
    const nonce = p.refundNonce === undefined ? snap.refundNonce : String(p.refundNonce);
    if (nonce !== snap.refundNonce) return fail("refund_nonce");
    const typed = refundData(network, voucher.channelId, nonce, value, contract);
    const refundSig = p.refundAuthorizerSignature === undefined
      ? await signFor(managed(context.requirements) && context.requirements.extra?.refundAuthorizer !== undefined ? options.refundSigner : options.receiverSigner, auth, typed)
      : signature(p.refundAuthorizerSignature, true);
    if (!await rpc().verifyTyped(auth, typed, refundSig)) return fail("refund_authorizer_signature");
    const chainRefundSig = eq(auth, config.receiverAuthorizer) ? refundSig :
      await signFor(options.receiverSigner, config.receiverAuthorizer, typed);
    calls.push(encodeFunctionData({ abi: batchAbi, functionName: "refundWithSignature",
      args: [config, u128(value), uint(nonce), chainRefundSig] } as never));
    const result = await submit(call("multicall", [calls]));
    return { ...result, network, payer: config.payer, amount: value,
      ...(result.success ? { extra: { channelState: stateFor(await snapshot(voucher.channelId)) } } : {}) };
  }

  async function operation(context: SettleContext) {
    const p = context.payment.payload, type = p.type as "claim" | "settle";
    if (!options.authorizeOperation || !await options.authorizeOperation(type, context.requirements)) return fail("operation_unauthorized");
    await checkChain();
    if (type === "settle") {
      const receiver = address(p.receiver), token = address(p.token);
      if (!eq(receiver, context.requirements.payTo) || !eq(token, context.requirements.asset)) return fail("channel_config");
      if (!rpc().logs) return fail("receipt_unavailable");
      const result = await submit(call("settle", [receiver, token]));
      if (!result.success) return { ...result, network };
      try {
        let amount = 0n;
        for (const log of await rpc().logs!(result.transaction)) {
          if (!eq(log.address, contract)) continue;
          try {
            const event = decodeEventLog({ abi: events, data: log.data, topics: [...log.topics] as [Hex, ...Hex[]] });
            if (event.eventName === "Settled" && eq(event.args.receiver, receiver) && eq(event.args.token, token)) amount += event.args.amount;
          } catch { /* Other contract events are unrelated to settlement. */ }
        }
        return { ...result, network, amount: amount.toString() };
      } catch { return { ...result, success: false, errorReason: "settlement_pending", network }; }
    }
    if (!Array.isArray(p.claims) || !p.claims.length || p.claims.length > 100) return fail("claim_payload");
    const claims: Claim[] = p.claims.map((item: unknown) => {
      if (!isObject(item) || !isObject(item.voucher)) return fail("claim_payload");
      const config = parseConfig(item.voucher.channel);
      checkConfig(context.requirements, config);
      u128(item.voucher.maxClaimableAmount); u128(item.totalClaimed);
      return { voucher: { channel: config, maxClaimableAmount: item.voucher.maxClaimableAmount as string },
        signature: hex(item.signature), totalClaimed: item.totalClaimed as string };
    });
    for (const c of claims) {
      if (u128(c.totalClaimed) > u128(c.voucher.maxClaimableAmount)) return fail("claim_payload");
      await verifyVoucher(c.voucher.channel, { channelId: channelId(network, c.voucher.channel, contract),
        maxClaimableAmount: c.voucher.maxClaimableAmount, signature: c.signature });
    }
    const contractClaims = claims.map((c) => ({ voucher: { channel: c.voucher.channel, maxClaimableAmount: u128(c.voucher.maxClaimableAmount) },
      signature: c.signature, totalClaimed: u128(c.totalClaimed) }));
    const signatureValue = p.claimAuthorizerSignature === undefined ? undefined : signature(p.claimAuthorizerSignature, true);
    if (signatureValue && !await rpc().verifyTyped(claims[0]!.voucher.channel.receiverAuthorizer, claimData(network, claims, contract), signatureValue)) return fail("claim_authorizer_signature");
    try {
      const result = await submit(call(signatureValue ? "claimWithSignature" : "claim",
        signatureValue ? [contractClaims, signatureValue] : [contractClaims]));
      return { ...result, network, amount: "" };
    } catch {
      const channel = claims.length === 1 ? await snapshot(channelId(network, claims[0]!.voucher.channel, contract)).catch(() => undefined) : undefined;
      return { success: false, transaction: "", network, amount: "", errorReason: "invalid_batch_settlement_evm_claim_simulation_failed",
        ...(channel ? { extra: { channelState: stateFor(channel) } } : {}) };
    }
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
    create, verify, settle, prepareSettlement: prepare,
  };
}
