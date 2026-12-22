import { type Connection, type PublicKey, type TransactionInstruction } from "@solana/web3.js";
import { associatedTokenAddress, TOKEN_2022_PROGRAM_ID, type SolanaSigner } from "@x402-typescript/solana";
import {
  boundPayment, isObject, PaymentError, randomHex, sha256,
  type CreateContext, type Mechanism, type Network, type PaymentPayload, type PaymentRequirements,
  type ProofStore, type SettleContext, type Settlement, type VerifyContext,
} from "@x402-typescript/core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import {
  checkChannel, ed25519VoucherInstruction, finalizeInstruction, MAINNET_TREASURY, openInstruction, publicKey,
  reclaimInstruction, requestCloseInstruction, sealInstruction, settleInstruction, topUpInstruction, u64, voucherMessage,
  distributeInstruction, type ChannelBinding, type ChannelState,
} from "./codec.js";
import {
  authorizationMessage, batchBinding, batchError, batchId, batchTerms, closeMessage, decodeSignature, parseBatchAuthorization,
  parseBatchConfig, parseBatchVoucher, receiverMemo, signBatchVoucher, verifySignature,
  type BatchAuthorization, type BatchChannelConfig, type BatchVoucher,
} from "./batch-codec.js";
import {
  bindingId, buildSetup, buildTransaction, checkMint, checkNetwork, checkOpenSlot, checkPayoutAccounts, getChannel,
  inspectSetup, signAndSubmit, type IdentityStore, type MessageSigner,
} from "./transport.js";

export interface BatchClientChannel {
  config: BatchChannelConfig;
  charged: string;
}
export interface SolanaBatchOptions {
  network: Network;
  connection: Connection;
  wallet?: SolanaSigner;
  payerSigner?: MessageSigner;
  voucherSigner?: MessageSigner;
  receiverSigner?: MessageSigner;
  operatorSigner?: MessageSigner;
  sponsor?: SolanaSigner;
  store?: ProofStore;
  identities?: IdentityStore;
  delegatedReceiver?: PublicKey;
  authenticatedCaller?: (context: SettleContext | VerifyContext) => Promise<string | undefined>;
  authorizeOperation?: (type: "claim" | "settle" | "seal", requirements: PaymentRequirements) => Promise<boolean>;
  clientChannel?: (requirements: PaymentRequirements) => Promise<BatchClientChannel | undefined>;
  onVoucher?: (config: BatchChannelConfig, voucher: BatchVoucher) => Promise<void>;
  trustedOperators?: readonly string[];
  unobservedCeilings?: (requirements: PaymentRequirements) => Promise<string>;
  maxDeposit?: string;
  treasury?: PublicKey;
  maxClaimChannels?: number;
  maxSettleChannels?: number;
  maxIdleSecs?: number;
  now?: () => number;
}
interface BatchInput {
  type: "deposit" | "voucher" | "authorization" | "refund";
  config: BatchChannelConfig;
  binding: ChannelBinding;
  id: PublicKey;
  voucher?: BatchVoucher;
  authorization?: BatchAuthorization;
  state?: ChannelState;
  deposit: bigint;
  transaction?: string;
}
const statuses = ["open", "sealed", "closing", "distributed"] as const;
export function batchState(id: PublicKey, state?: ChannelState) {
  return state ? { channelId: id.toBase58(), status: statuses[state.status]!, balance: state.deposit.toString(),
    totalClaimed: state.settled.toString(), payoutWatermark: state.payout.toString(), withdrawRequestedAt: Number(state.closureStartedAt) }
    : { channelId: id.toBase58(), status: "closed", balance: "0", totalClaimed: "0", payoutWatermark: "0", withdrawRequestedAt: 0 };
}
function requiredNumber(value: number | undefined): number {
  if (value === undefined) return 4;
  if (!Number.isSafeInteger(value) || value < 1 || value > 4) return batchError("capacity");
  return value;
}
async function signAuthorization(signer: MessageSigner, config: BatchChannelConfig, id: PublicKey, operator: PublicKey,
  amount: bigint, expiresAt: number): Promise<BatchAuthorization> {
  if (!signer.address.equals(publicKey(config.payer))) return batchError("payer");
  const requestId = randomHex(16);
  const message = authorizationMessage(id, signer.address, operator, requestId, amount, expiresAt);
  const signature = bs58.encode(await signer.signMessage(message));
  verifySignature(signer.address, message, signature);
  return { type: "proof", channelId: id.toBase58(), payer: config.payer, requestId,
    authorizedAmount: amount.toString(), expiresAt, signature };
}

export function solanaBatch(options: SolanaBatchOptions): Mechanism {
  const { network, connection, sponsor, store, identities } = options;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const maxClaims = requiredNumber(options.maxClaimChannels), maxSettles = requiredNumber(options.maxSettleChannels);
  if (options.maxIdleSecs !== undefined && (!Number.isSafeInteger(options.maxIdleSecs) || options.maxIdleSecs < 1)) return batchError("configuration");
  const treasury = options.treasury ?? (network === "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" ? MAINNET_TREASURY : undefined);
  if (sponsor && (!store || !identities || !treasury) ||
      (options.delegatedReceiver && (!identities || !options.authenticatedCaller))) return batchError("configuration");
  const identityKey = (id: PublicKey, kind: "receiver" | "caller") => "batch:" + kind + ":" + network + ":" + id.toBase58();
  async function caller(context: SettleContext | VerifyContext): Promise<string> {
    try { const identity = await options.authenticatedCaller?.(context); return identity || batchError("delegated_unauthenticated"); }
    catch { return batchError("delegated_unauthenticated"); }
  }
  async function identity(context: SettleContext | VerifyContext, id: PublicKey, receiver: PublicKey, opening = false, closing = false) {
    if (!identities) {
      if (closing) return batchError("receiver_binding_unavailable");
      return;
    }
    let bound: string | undefined;
    try { bound = await identities.get(identityKey(id, "receiver")); } catch { return batchError("receiver_binding_unavailable"); }
    if (bound && bound !== receiver.toBase58()) return batchError("receiver_authorizer_mismatch");
    if (closing && !bound) return batchError("receiver_binding_unavailable");
    if (!options.delegatedReceiver?.equals(receiver)) return;
    const owner = await caller(context);
    if (opening) return;
    let previous: string | undefined;
    try { previous = await identities.get(identityKey(id, "caller")); } catch { return batchError("delegated_unauthenticated"); }
    if (!previous || previous !== owner) return batchError("delegated_unauthenticated");
  }
  async function bindOpen(context: SettleContext, id: PublicKey, receiver: PublicKey) {
    if (!identities) return batchError("receiver_binding_unavailable");
    const receiverKey = identityKey(id, "receiver");
    try {
      if (!await identities.bind(receiverKey, receiver.toBase58()) || await identities.get(receiverKey) !== receiver.toBase58()) {
        return batchError("receiver_authorizer_mismatch");
      }
      if (options.delegatedReceiver?.equals(receiver)) {
        const owner = await caller(context), ownerKey = identityKey(id, "caller");
        if (!await identities.bind(ownerKey, owner) || await identities.get(ownerKey) !== owner) return batchError("delegated_unauthenticated");
      }
    } catch (error) {
      if (error instanceof PaymentError) throw error;
      return batchError("receiver_binding_unavailable");
    }
  }
  async function configState(config: BatchChannelConfig, req: PaymentRequirements) {
    const binding = batchBinding(config, req, network), id = bindingId(binding);
    const state = await getChannel(connection, id);
    if (state) await checkChannel(state, binding);
    return { binding, id, state };
  }
  async function inspect(context: VerifyContext | SettleContext, settling: boolean): Promise<BatchInput> {
    const req = context.requirements, p = context.payment.payload;
    boundPayment(context.payment, req, settling);
    const terms = batchTerms(context.payment.accepted, network);
    if (!["deposit", "voucher", "authorization", "refund"].includes(String(p.type))) return batchError("payload_type");
    if (!settling && (Object.hasOwn(p, "closeAuthorization") || Object.hasOwn(p, "pendingId"))) return batchError("payload_type");
    const type = p.type as BatchInput["type"], config = parseBatchConfig(p.channelConfig, context.payment.accepted, network);
    await checkNetwork(options); await checkMint(connection, publicKey(config.token), terms.tokenProgram);
    const { binding, id, state } = await configState(config, context.payment.accepted);
    const receiver = terms.receiverAuthorizer;
    if (!(type === "refund" && p.transaction !== undefined)) await identity(context, id, receiver, type === "deposit" && !state);
    let voucher: BatchVoucher | undefined, authorization: BatchAuthorization | undefined;
    const price = u64(context.payment.accepted.amount);
    if (terms.operator) {
      if (Object.hasOwn(p, "voucher") && !(settling && type === "refund")) return batchError("payload_type");
      if (type === "voucher") return batchError("payload_type");
      authorization = await parseBatchAuthorization(p.authorization, config, id, terms.operator, type === "refund" ? 0n : price, now());
      if (authorization.expiresAt > now() + req.maxTimeoutSeconds) return batchError("authorization");
      if (settling && type === "refund" && p.transaction === undefined) voucher = parseBatchVoucher(p.voucher, id, terms.operator);
    } else {
      if (Object.hasOwn(p, "authorization") || type === "authorization") return batchError("payload_type");
      voucher = parseBatchVoucher(p.voucher, id, binding.authorizer);
    }
    if (type === "deposit") {
      if (!isObject(p.deposit) || typeof p.deposit.transaction !== "string") return batchError("deposit_payload");
      const deposit = u64(p.deposit.amount);
      if (!deposit || (state && state.status !== 0)) return batchError("deposit_payload");
      const capacity = (state?.deposit ?? 0n) + deposit;
      if (capacity > (1n << 64n) - 1n || (voucher && (u64(voucher.maxClaimableAmount) > capacity ||
          u64(voucher.maxClaimableAmount) < (state?.settled ?? 0n) + price))) return batchError("cumulative_amount_mismatch");
      return { type, config, binding, id, deposit, transaction: p.deposit.transaction,
        ...(voucher ? { voucher } : {}), ...(authorization ? { authorization } : {}), ...(state ? { state } : {}) };
    }
    if (!state) return batchError("channel_state");
    if (type === "refund") {
      if (state.status !== 0 || (voucher && (u64(voucher.maxClaimableAmount) < state.settled || u64(voucher.maxClaimableAmount) > state.deposit))) {
        return batchError("close_state");
      }
    } else {
      if (state.status !== 0) return batchError("channel_closing");
      if (voucher && (u64(voucher.maxClaimableAmount) <= state.settled || u64(voucher.maxClaimableAmount) > state.deposit)) {
        return batchError("cumulative_amount_mismatch");
      }
    }
    return { type, config, binding, id, state, deposit: 0n, ...(voucher ? { voucher } : {}), ...(authorization ? { authorization } : {}) };
  }
  async function setupTransaction(context: VerifyContext | SettleContext, data: BatchInput) {
    if (!data.transaction || !treasury) return batchError("deposit_payload");
    const terms = batchTerms(context.payment.accepted, network);
    if (!data.state) await checkOpenSlot(connection, data.binding.slot);
    const instruction = data.state ? topUpInstruction(data.binding, data.deposit) : openInstruction(data.binding, data.deposit);
    const tx = inspectSetup(data.transaction, data.binding, instruction, terms.memo,
      data.state ? undefined : receiverMemo(terms.receiverAuthorizer));
    if (!await connection.isBlockhashValid(tx.message.recentBlockhash, { commitment: "confirmed" }).then((r) => r.value)) {
      return batchError("blockhash");
    }
    await checkPayoutAccounts(connection, data.binding, treasury);
    const source = associatedTokenAddress(data.binding.mint, data.binding.payer, data.binding.tokenProgram);
    const account = await connection.getAccountInfo(source, "confirmed");
    if (!account || account.data.length < 165 || account.data.readBigUInt64LE(64) < data.deposit) return batchError("deposit_insufficient");
    const fee = await connection.getFeeForMessage(tx.message, "confirmed");
    if (fee.value === null) return batchError("blockhash");
    let cost = fee.value;
    if (!data.state) {
      const accountSize = data.binding.tokenProgram.equals(TOKEN_2022_PROGRAM_ID) ? 170 : 165;
      cost += await connection.getMinimumBalanceForRentExemption(256, "confirmed");
      cost += await connection.getMinimumBalanceForRentExemption(accountSize, "confirmed");
    }
    if (await connection.getBalance(data.binding.feePayer, "confirmed") < cost) return batchError("sponsor_balance");
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return batchError("simulation_failed");
    return tx;
  }
  async function create(context: CreateContext) {
    const req = context.requirements, t = batchTerms(req, network);
    if (!options.wallet || !options.payerSigner) return batchError("wallet_unavailable");
    if (t.operator && !options.trustedOperators?.includes(t.operator.toBase58())) return batchError("operator_untrusted");
    await checkNetwork(options); await checkMint(connection, publicKey(req.asset), t.tokenProgram);
    const previous = await options.clientChannel?.(req);
    const signer = t.operator ? options.payerSigner : options.voucherSigner ?? options.payerSigner;
    const config = previous ? parseBatchConfig(previous.config, req, network) : parseBatchConfig({
      payer: options.wallet.address.toBase58(), payerAuthorizer: t.operator?.toBase58() ?? signer.address.toBase58(),
      receiver: req.payTo, receiverAuthorizer: t.receiverAuthorizer.toBase58(), token: req.asset,
      withdrawDelay: t.grace, salt: BigInt("0x" + randomHex(8)).toString(), openSlot: await connection.getSlot("confirmed"),
      ...(t.operator ? { voucherSigner: "server" } : {}),
    }, req, network);
    if (!options.wallet.address.equals(publicKey(config.payer)) ||
        (!t.operator && !signer.address.equals(publicKey(config.payerAuthorizer)))) return batchError("payer");
    const { binding, id, state } = await configState(config, req);
    if (previous && !state) return batchError("channel_state");
    if (state && state.status !== 0) return batchError("channel_closing");
    let charged = previous ? u64(previous.charged) : state?.settled ?? 0n;
    if (charged < (state?.settled ?? 0n) || charged > (state?.deposit ?? 0n)) return batchError("channel_state");
    const correction = req.extra?.channelState, proof = req.extra?.voucherState;
    if (correction !== undefined || proof !== undefined) {
      if (!isObject(correction) || !publicKey(correction.channelId).equals(id) || !isObject(proof)) return batchError("channel_state");
      charged = u64(correction.chargedCumulativeAmount);
      if (t.operator && charged > (previous ? u64(previous.charged) : 0n) +
          u64(await options.unobservedCeilings?.(req) ?? "0")) return batchError("channel_state");
      if (charged > (state?.deposit ?? 0n) || charged < (state?.settled ?? 0n)) return batchError("channel_state");
      if (charged > (state?.settled ?? 0n)) {
        const voucher = parseBatchVoucher({ channelId: id.toBase58(), maxClaimableAmount: proof.signedMaxClaimable,
          expiresAt: proof.expiresAt, signature: proof.signature }, id, publicKey(config.payerAuthorizer));
        if (u64(voucher.maxClaimableAmount) < charged) return batchError("voucher_payload");
      }
    }
    const ceiling = charged + u64(req.amount);
    const payload: Record<string, unknown> = { channelConfig: config };
    if (t.operator) payload.authorization = await signAuthorization(options.payerSigner, config, id, t.operator, u64(req.amount), now() + req.maxTimeoutSeconds);
    else payload.voucher = await signBatchVoucher(signer, id, ceiling);
    if (state && state.deposit >= ceiling) return { payload: { ...payload, type: t.operator ? "authorization" : "voucher" } };
    const needed = ceiling - (state?.deposit ?? 0n), target = req.extra?.minDeposit === undefined ? needed : u64(req.extra.minDeposit);
    const deposit = target > needed ? target : needed;
    if (!options.maxDeposit || deposit > u64(options.maxDeposit)) return batchError("deposit_limit");
    if (!state) await checkOpenSlot(connection, binding.slot);
    const ix = state ? topUpInstruction(binding, deposit) : openInstruction(binding, deposit);
    const transaction = await buildSetup(connection, binding, ix, options.wallet, t.memo, state ? undefined : receiverMemo(t.receiverAuthorizer));
    return { payload: { ...payload, type: "deposit", deposit: { amount: deposit.toString(), transaction } } };
  }
  async function verify(context: VerifyContext) {
    const data = await inspect(context, false);
    if (data.type === "deposit") await setupTransaction(context, data);
    if (data.type === "refund" && context.payment.payload.transaction !== undefined) {
      const tx = await refundTransaction(context, data);
      const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
      if (simulation.value.err) return batchError("simulation_failed");
    }
    return { isValid: true, payer: data.config.payer, extra: batchState(data.id, data.state) };
  }
  async function prepare(context: SettleContext): Promise<PaymentPayload> {
    const p = context.payment.payload;
    if (p.type !== "refund" || p.transaction !== undefined) return context.payment;
    const config = parseBatchConfig(p.channelConfig, context.payment.accepted, network), id = batchId(config, context.payment.accepted, network);
    const t = batchTerms(context.payment.accepted, network);
    const voucher = t.operator ? context.verification?.extra?.voucher : p.voucher;
    if (!voucher) return batchError("voucher_payload");
    const parsed = parseBatchVoucher(voucher, id, publicKey(config.payerAuthorizer));
    let closeAuthorization;
    if (options.receiverSigner) {
      if (!options.receiverSigner.address.equals(t.receiverAuthorizer)) return batchError("receiver_authorizer_mismatch");
      const validBefore = now() + context.requirements.maxTimeoutSeconds;
      const message = await closeMessage(network, t.feePayer, id, u64(parsed.maxClaimableAmount), validBefore);
      const signature = bs58.encode(await options.receiverSigner.signMessage(message));
      verifySignature(t.receiverAuthorizer, message, signature);
      closeAuthorization = { validBefore, signature };
    }
    return { ...context.payment, payload: { ...p, voucher: parsed, ...(closeAuthorization ? { closeAuthorization } : {}) } };
  }
  async function closeAuthorization(context: SettleContext, id: PublicKey, amount: bigint, receiver: PublicKey): Promise<void> {
    const value = context.payment.payload.closeAuthorization;
    if (options.delegatedReceiver?.equals(receiver)) {
      if (value !== undefined) return batchError("close_authorization");
      await identity(context, id, receiver, false, true); return;
    }
    await identity(context, id, receiver, false, true);
    if (!isObject(value) || !Number.isSafeInteger(value.validBefore) || Number(value.validBefore) <= now() ||
        Number(value.validBefore) > now() + context.requirements.maxTimeoutSeconds) return batchError("close_authorization");
    const t = batchTerms(context.requirements, network);
    verifySignature(receiver, await closeMessage(network, t.feePayer, id, amount, Number(value.validBefore)), value.signature);
  }
  async function claimOnce(key: string): Promise<void> {
    if (!store) return batchError("store_required");
    if (!await store.claim("batch:" + network + ":" + key, now() + 120)) throw new PaymentError("duplicate_settlement");
  }
  async function send(instructions: TransactionInstruction[]): Promise<Settlement> {
    if (!sponsor) return batchError("sponsor_unavailable");
    const tx = await buildTransaction(connection, sponsor.address, instructions);
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return batchError("simulation_failed");
    const result = await signAndSubmit(connection, sponsor, tx);
    return { success: result.confirmed, transaction: result.signature, network, ...(result.confirmed ? {} : { errorReason: "settlement_pending" }) };
  }
  async function refundTransaction(context: VerifyContext | SettleContext, data: BatchInput) {
    const value = context.payment.payload.transaction, t = batchTerms(context.payment.accepted, network);
    if (typeof value !== "string" || !data.state || data.state.status !== 0) return batchError("close_state");
    let bound: string | undefined;
    try { bound = await identities?.get(identityKey(data.id, "receiver")); } catch { return batchError("receiver_binding_unavailable"); }
    if (bound) return batchError("close_state");
    const tx = inspectSetup(value, data.binding, requestCloseInstruction(data.id, data.binding.payer), t.memo, undefined, true);
    if (!await connection.isBlockhashValid(tx.message.recentBlockhash, { commitment: "confirmed" }).then((r) => r.value)) return batchError("blockhash");
    return tx;
  }
  async function refund(context: SettleContext, data: BatchInput): Promise<Settlement> {
    const t = batchTerms(context.payment.accepted, network);
    if (!data.state || !sponsor || !treasury) return batchError("close_state");
    const p = context.payment.payload;
    if (p.transaction !== undefined) {
      const tx = await refundTransaction(context, data);
      await claimOnce("refund:" + await sha256(new Uint8Array(tx.message.serialize())));
      const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
      if (simulation.value.err) return batchError("simulation_failed");
      const sent = await signAndSubmit(connection, sponsor, tx, true);
      const state = await getChannel(connection, data.id);
      if (!sent.confirmed || state?.status !== 2) return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
      return { success: true, transaction: sent.signature, network, amount: "0", payer: data.config.payer,
        extra: { channelState: batchState(data.id, state) } };
    }
    if (!data.voucher) return batchError("voucher_payload");
    const amount = u64(data.voucher.maxClaimableAmount);
    await closeAuthorization(context, data.id, amount, t.receiverAuthorizer);
    await checkPayoutAccounts(connection, data.binding, treasury);
    await claimOnce("close:" + data.id.toBase58() + ":" + amount);
    const instructions: TransactionInstruction[] = [];
    if (amount > data.state.settled) instructions.push(ed25519VoucherInstruction(data.binding.authorizer,
      decodeSignature(data.voucher.signature), voucherMessage(data.id, amount, 0)));
    instructions.push(sealInstruction(data.id, sponsor.address, amount > data.state.settled), distributeInstruction(data.binding, treasury));
    const result = await send(instructions);
    return { ...result, amount: (data.state.deposit - amount).toString(), payer: data.config.payer,
      ...(result.success ? { extra: { channelState: batchState(data.id, await getChannel(connection, data.id)) } } : {}) };
  }
  async function operation(context: SettleContext): Promise<Settlement> {
    const req = context.payment.accepted, p = context.payment.payload, type = p.type as "claim" | "settle" | "seal";
    if (!await options.authorizeOperation?.(type, req) || !sponsor || !treasury) return batchError("operation_unauthorized");
    await checkNetwork(options);
    const t = batchTerms(req, network);
    const entries = type === "seal" ? [p] : type === "claim" ? p.claims : p.channels;
    const max = type === "claim" ? maxClaims : type === "settle" ? maxSettles : 1;
    if (!Array.isArray(entries) || !entries.length || entries.length > max) return batchError("payload_type");
    const seen = new Set<string>(), instructions: TransactionInstruction[] = [];
    const results: { id: PublicKey; state: ChannelState }[] = [];
    let total = 0n;
    for (const entry of entries) {
      if (!isObject(entry)) return batchError("payload_type");
      const config = parseBatchConfig(entry.channelConfig, req, network);
      const { binding, id, state } = await configState(config, req);
      if (!publicKey(entry.channelId).equals(id) || seen.has(id.toBase58()) || !state) return batchError("channel_state");
      seen.add(id.toBase58()); results.push({ id, state });
      await identity(context, id, t.receiverAuthorizer, false, type === "seal");
      await checkMint(connection, binding.mint, binding.tokenProgram);
      if (type === "claim" || type === "seal") {
        const voucher = parseBatchVoucher(entry.voucher, id, binding.authorizer), amount = u64(voucher.maxClaimableAmount);
        if (amount < state.settled || amount > state.deposit || (type === "claim" && (state.status !== 0 || amount === state.settled))) {
          return batchError("cumulative_amount_mismatch");
        }
        if (type === "seal") {
          if (state.status !== 2 || BigInt(now()) >= state.closureStartedAt + BigInt(state.grace)) return batchError("close_state");
          await closeAuthorization(context, id, amount, t.receiverAuthorizer);
        }
        if (amount > state.settled) instructions.push(ed25519VoucherInstruction(binding.authorizer,
          decodeSignature(voucher.signature), voucherMessage(id, amount, 0)));
        instructions.push(type === "claim" ? settleInstruction(id) : sealInstruction(id, sponsor.address, amount > state.settled));
      } else {
        if ((state.status !== 0 && state.status !== 1) || (state.status === 0 && state.settled === state.payout)) {
          return batchError("cumulative_amount_mismatch");
        }
        await checkPayoutAccounts(connection, binding, treasury);
        instructions.push(distributeInstruction(binding, treasury)); total += state.settled - state.payout;
      }
    }
    const key = type + ":" + results.map(({ id, state }) => id.toBase58() + ":" + state.settled + ":" + state.payout).sort().join(",");
    await claimOnce(key);
    const result = await send(instructions);
    if (!result.success) return result;
    const states = await Promise.all(results.map(async ({ id }) => batchState(id, await getChannel(connection, id))));
    return { ...result, amount: type === "settle" ? total.toString() : "",
      extra: { channelStates: states, ...(type === "claim" ? { accepts: states.map((s) => ({ channelId: s.channelId, totalClaimed: s.totalClaimed })) } : {}) } };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const type = context.payment.payload.type;
    if (type === "claim" || type === "settle" || type === "seal") return operation(context);
    const data = await inspect(context, true);
    if (data.type === "refund") return refund(context, data);
    if (data.type !== "deposit") return batchError("server_managed_settlement_required");
    if (!sponsor || !sponsor.address.equals(data.binding.feePayer)) return batchError("fee_payer");
    const tx = await setupTransaction(context, data);
    if (!data.state) await bindOpen(context, data.id, batchTerms(context.payment.accepted, network).receiverAuthorizer);
    await claimOnce("deposit:" + await sha256(new Uint8Array(tx.message.serialize())));
    const sent = await signAndSubmit(connection, sponsor, tx, true);
    if (!sent.confirmed) return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
    const state = await getChannel(connection, data.id);
    if (!state || state.status !== 0 || state.deposit !== (data.state?.deposit ?? 0n) + data.deposit) {
      return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
    }
    await checkChannel(state, data.binding);
    return { success: true, transaction: sent.signature, network, amount: data.deposit.toString(), payer: data.config.payer,
      extra: { channelState: batchState(data.id, state) } };
  }
  async function acceptSettlement(payment: PaymentPayload, settlement: Settlement) {
    const req = payment.accepted, t = batchTerms(req, network);
    if (!settlement.success || payment.payload.type === "refund") return;
    if (settlement.network !== network || (t.operator && !options.trustedOperators?.includes(t.operator.toBase58()))) return batchError("voucher_payload");
    const config = parseBatchConfig(payment.payload.channelConfig, req, network), id = batchId(config, req, network);
    const voucher = parseBatchVoucher(t.operator ? settlement.extra?.voucher : payment.payload.voucher, id, publicKey(config.payerAuthorizer));
    const previous = await options.clientChannel?.(req);
    const previousAmount = previous ? u64(previous.charged) : 0n;
    const charged = u64(voucher.maxClaimableAmount) - previousAmount;
    if (charged < 0n || charged > u64(req.amount) || (!t.operator && charged !== u64(req.amount)) ||
        settlement.extra?.chargedAmount !== charged.toString() ||
        settlement.extra?.commitmentId !== id.toBase58() + ":" + voucher.maxClaimableAmount) return batchError("voucher_payload");
    await options.onVoucher?.(config, voucher);
  }
  return {
    scheme: "batch-settlement", network, defaultMethod: "channel",
    methods: { channel: { defaultFlow: "authorization", flows: ["authorization"] } },
    supportedExtra: { channel: { transactionVersions: [0], maxClaimChannels: maxClaims, maxSettleChannels: maxSettles,
      ...(options.maxIdleSecs === undefined ? {} : { maxIdleSecs: options.maxIdleSecs }),
      ...(sponsor ? { feePayer: sponsor.address.toBase58() } : {}),
      ...(options.delegatedReceiver ? { receiverAuthorizer: options.delegatedReceiver.toBase58() } : {}) } },
    ...(sponsor ? { signerAddresses: [sponsor.address.toBase58()] } : {}),
    create, verify, prepareSettlement: prepare, settle, acceptSettlement,
  };
}

export async function createBatchRefund(
  options: SolanaBatchOptions, requirements: PaymentRequirements, channel: BatchClientChannel, requestClose = false,
): Promise<PaymentPayload> {
  const t = batchTerms(requirements, options.network), config = parseBatchConfig(channel.config, requirements, options.network);
  const binding = batchBinding(config, requirements, options.network), id = bindingId(binding);
  const payload: Record<string, unknown> = { type: "refund", channelConfig: config };
  if (t.operator) {
    if (!options.payerSigner || !options.trustedOperators?.includes(t.operator.toBase58())) return batchError("operator_untrusted");
    payload.authorization = await signAuthorization(options.payerSigner, config, id, t.operator, 0n,
      (options.now?.() ?? Math.floor(Date.now() / 1000)) + requirements.maxTimeoutSeconds);
  } else {
    const signer = options.voucherSigner ?? options.payerSigner;
    if (!signer || !signer.address.equals(binding.authorizer)) return batchError("payer");
    payload.voucher = await signBatchVoucher(signer, id, u64(channel.charged));
  }
  if (requestClose) {
    if (!options.wallet) return batchError("wallet_unavailable");
    payload.transaction = await buildSetup(options.connection, binding, requestCloseInstruction(id, binding.payer),
      options.wallet, t.memo);
  }
  return { x402Version: 2, accepted: requirements, payload };
}

export async function reclaimChannels(
  connection: Connection, sponsor: SolanaSigner, channels: readonly PublicKey[],
): Promise<string> {
  if (!channels.length) return batchError("payload_type");
  const instructions: TransactionInstruction[] = [];
  const slot = BigInt(await connection.getSlot("confirmed"));
  for (const id of channels) {
    const state = await getChannel(connection, id);
    if (!state || state.status !== 3 || slot <= state.slot + 1500n) return batchError("close_state");
    instructions.push(reclaimInstruction(id, state.rentPayer));
  }
  const tx = await buildTransaction(connection, sponsor.address, instructions);
  const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
  if (simulation.value.err) return batchError("simulation_failed");
  const result = await signAndSubmit(connection, sponsor, tx);
  if (!result.confirmed) throw new PaymentError("settlement_pending", result.signature);
  return result.signature;
}
