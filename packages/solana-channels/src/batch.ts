import { type Connection, type PublicKey, TransactionInstruction, VersionedTransaction, type VersionedTransactionResponse } from "@solana/web3.js";
import { associatedTokenAddress, solanaSettlementStore, TOKEN_2022_PROGRAM_ID, type SolanaSigner } from "x402-typescript-solana";
import {
  boundPayment, canonical, isObject, PaymentError, randomHex, sha256,
  type CreateContext, type Mechanism, type Network, type PaymentPayload, type PaymentRequirements,
  type ProofStore, type SettleContext, type Settlement, type SettlementStore, type VerifyContext,
} from "x402-typescript-core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import {
  checkChannel, ed25519VoucherInstruction, MAINNET_TREASURY, MEMO_PROGRAM, OPEN_SLOT_WINDOW, openInstruction, publicKey,
  reclaimInstruction, requestCloseInstruction, sealInstruction, settleInstruction, topUpInstruction, u64, voucherMessage,
  distributeInstruction, type ChannelBinding, type ChannelState,
} from "./codec.js";
import {
  authorizationMessage, batchBinding, batchCheck, batchError, batchId, batchTerms, closeMessage, decodeSignature, parseBatchAuthorization,
  parseBatchConfig, parseBatchVoucher, receiverMemo, signBatchVoucher, verifySignature,
  type BatchAuthorization, type BatchChannelConfig, type BatchVoucher,
} from "./batch-codec.js";
import {
  bindingId, buildSetup, buildTransaction, checkMint, checkNetwork, checkOpenSlot, checkPayoutAccounts, chooseOpenSlot, getChannel,
  inspectSetup, receivedAmount, signAndSubmit, submitOnce, type IdentityStore, type MessageSigner, type Submission, type SubmitOnce,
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
  store?: ProofStore | SettlementStore;
  identities?: IdentityStore;
  delegatedReceiver?: PublicKey;
  authenticatedCaller?: (context: SettleContext | VerifyContext) => Promise<string | undefined>;
  authorizeOperation?: (type: "claim" | "settle" | "seal", requirements: PaymentRequirements) => Promise<boolean>;
  clientChannel?: (requirements: PaymentRequirements) => Promise<BatchClientChannel | undefined>;
  onVoucher?: (config: BatchChannelConfig, voucher: BatchVoucher) => Promise<void>;
  trustedOperators?: readonly string[];
  /** With a server that signs the vouchers: the sum of the amounts of earlier requests on this channel that got no answer. */
  unobservedCeilings?: (requirements: PaymentRequirements) => Promise<string>;
  maxDeposit?: string;
  treasury?: PublicKey;
  maxClaimChannels?: number;
  maxSettleChannels?: number;
  maxIdleSecs?: number;
  now?: () => number;
}
const redemptionHints = ["recentBlockhash", "lastValidBlockHeight", "recentSlot", "maxClaimChannels", "maxSettleChannels"];
const clockSkew = 60;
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
/** A redemption the channels' own state rules out, which the caller resolves from that state. */
class StateError extends PaymentError {
  constructor(code: string) { super("invalid_batch_settlement_svm_" + code); }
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
  const { network, connection, sponsor, identities } = options;
  const store = options.store && solanaSettlementStore(options.store);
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
    let previous: string | undefined;
    try { previous = await identities.get(identityKey(id, "caller")); } catch { return batchError("delegated_unauthenticated"); }
    if (previous ? previous !== owner : !opening) return batchError("delegated_unauthenticated");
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
    if (state) {
      if (!state.rentPayer.equals(binding.feePayer)) return batchError("fee_payer_mismatch");
      if (state.grace !== binding.grace) return batchError("withdraw_delay_mismatch");
      await batchCheck("channel_state", () => checkChannel(state, binding));
    }
    return { binding, id, state };
  }
  // The requirements are the caller's own; the payment can only add to them.
  function agreed(context: VerifyContext | SettleContext): PaymentRequirements {
    return { ...context.requirements, amount: context.payment.accepted.amount };
  }
  async function inspect(context: VerifyContext | SettleContext, settling: boolean): Promise<BatchInput> {
    const req = agreed(context), p = context.payment.payload;
    boundPayment(context.payment, context.requirements, settling, redemptionHints);
    const terms = batchTerms(req, network);
    if (sponsor && !sponsor.address.equals(terms.feePayer)) return batchError("fee_payer_mismatch");
    if (!["deposit", "voucher", "authorization", "refund"].includes(String(p.type))) return batchError("payload_type");
    if (!settling && (Object.hasOwn(p, "closeAuthorization") || Object.hasOwn(p, "pendingId"))) return batchError("payload_type");
    const type = p.type as BatchInput["type"], config = parseBatchConfig(p.channelConfig, req, network);
    if (type === "refund" && Object.hasOwn(p, "amount")) return batchError("close_amount_unsupported");
    await checkNetwork(options); await batchCheck("token_program", () => checkMint(connection, publicKey(config.token), terms.tokenProgram));
    const { binding, id, state } = await configState(config, req);
    const receiver = terms.receiverAuthorizer;
    if (!(type === "refund" && p.transaction !== undefined)) await identity(context, id, receiver, type === "deposit" && !state, type === "refund");
    let voucher: BatchVoucher | undefined, authorization: BatchAuthorization | undefined;
    if (terms.operator) {
      if (Object.hasOwn(p, "voucher") && !(settling && type === "refund")) return batchError("payload_type");
      if (type === "voucher") return batchError("payload_type");
      authorization = await parseBatchAuthorization(p.authorization, config, id, terms.operator, type === "refund" ? 0n : u64(req.amount), now());
      if (authorization.expiresAt > now() + req.maxTimeoutSeconds + clockSkew) return batchError("authorization");
      if (settling && type === "refund" && p.transaction === undefined) voucher = parseBatchVoucher(p.voucher, id, terms.operator);
    } else {
      if (Object.hasOwn(p, "authorization") || type === "authorization") return batchError("payload_type");
      voucher = parseBatchVoucher(p.voucher, id, binding.authorizer);
    }
    let deposit = 0n, transaction: string | undefined;
    if (type === "deposit") {
      if (!isObject(p.deposit) || typeof p.deposit.transaction !== "string") return batchError("setup_transaction");
      deposit = u64(p.deposit.amount); transaction = p.deposit.transaction;
      if (!deposit) return batchError("setup_transaction");
    }
    return { type, config, binding, id, deposit, ...(transaction === undefined ? {} : { transaction }),
      ...(voucher ? { voucher } : {}), ...(authorization ? { authorization } : {}), ...(state ? { state } : {}) };
  }
  /** Checks the payment against the channel as it is now, which a retry of a sent transaction must skip. */
  function admit(data: BatchInput, req: PaymentRequirements): void {
    const { type, state } = data, price = u64(req.amount), settled = state?.settled ?? 0n;
    const amount = data.voucher && u64(data.voucher.maxClaimableAmount), capacity = (state?.deposit ?? 0n) + data.deposit;
    if (type !== "deposit" && !state) return batchError("channel_state");
    if (type === "refund") {
      if (state!.status !== 0 || (amount !== undefined && (amount < settled || amount > capacity))) return batchError("close_state");
      return;
    }
    if (state?.status === 2) return batchError("channel_closing");
    if (state && state.status !== 0) return batchError("channel_state");
    if (capacity > (1n << 64n) - 1n || (amount ?? settled + price) > capacity) return batchError("cumulative_exceeds_deposit");
    if (amount !== undefined && (state ? amount <= settled || amount < settled + price : amount !== price)) return batchError("cumulative_amount_mismatch");
  }
  async function setupTransaction(context: VerifyContext | SettleContext, data: BatchInput) {
    if (!data.transaction || !treasury) return batchError("setup_transaction");
    const terms = batchTerms(agreed(context), network);
    if (!data.state) await batchCheck("setup_transaction", () => checkOpenSlot(connection, data.binding.slot));
    const instruction = data.state ? topUpInstruction(data.binding, data.deposit) : openInstruction(data.binding, data.deposit);
    const tx = await batchCheck("setup_transaction", () => inspectSetup(data.transaction, data.binding, instruction, terms.memo,
      data.state ? undefined : receiverMemo(terms.receiverAuthorizer)));
    if (!await connection.isBlockhashValid(tx.message.recentBlockhash, { commitment: "confirmed" }).then((r) => r.value)) {
      return batchError("setup_transaction");
    }
    await batchCheck("settlement_simulation", () => checkPayoutAccounts(connection, data.binding, treasury));
    const source = associatedTokenAddress(data.binding.mint, data.binding.payer, data.binding.tokenProgram);
    const account = await connection.getAccountInfo(source, "confirmed");
    if (!account || account.data.length < 165 || account.data.readBigUInt64LE(64) < data.deposit) return batchError("settlement_simulation");
    const fee = await connection.getFeeForMessage(tx.message, "confirmed");
    if (fee.value === null) return batchError("setup_transaction");
    let cost = fee.value;
    if (!data.state) {
      const accountSize = data.binding.tokenProgram.equals(TOKEN_2022_PROGRAM_ID) ? 170 : 165;
      cost += await connection.getMinimumBalanceForRentExemption(256, "confirmed");
      cost += await connection.getMinimumBalanceForRentExemption(accountSize, "confirmed");
    }
    if (await connection.getBalance(data.binding.feePayer, "confirmed") < cost) return batchError("settlement_simulation");
    await simulate(tx);
    return tx;
  }
  async function simulate(tx: VersionedTransaction): Promise<void> {
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return batchError("settlement_simulation");
  }
  async function create(context: CreateContext) {
    const req = context.requirements, t = batchTerms(req, network);
    if (!options.wallet || !options.payerSigner) return batchError("wallet_unavailable");
    const versions = req.extra?.transactionVersions === undefined ? [0] : req.extra.transactionVersions;
    if (!Array.isArray(versions) || !versions.every((version) => version === 0 || version === 1) || !versions.includes(0)) throw new PaymentError("unsupported_transaction_version");
    if (t.operator && !options.trustedOperators?.includes(t.operator.toBase58())) return batchError("operator_untrusted");
    await checkNetwork(options); await checkMint(connection, publicKey(req.asset), t.tokenProgram);
    const previous = await options.clientChannel?.(req);
    const signer = t.operator ? options.payerSigner : options.voucherSigner ?? options.payerSigner;
    const config = previous ? parseBatchConfig(previous.config, req, network) : parseBatchConfig({
      payer: options.wallet.address.toBase58(), payerAuthorizer: t.operator?.toBase58() ?? signer.address.toBase58(),
      receiver: req.payTo, receiverAuthorizer: t.receiverAuthorizer.toBase58(), token: req.asset,
      withdrawDelay: t.grace, salt: BigInt("0x" + randomHex(8)).toString(), openSlot: await chooseOpenSlot(connection, req.extra?.recentSlot),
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
    if (correction !== undefined && proof === undefined) charged = state?.settled ?? 0n;
    else if (proof !== undefined) {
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
    const limit = u64(options.maxDeposit ?? "0");
    if (needed > limit) return batchError("deposit_limit");
    const deposit = target < needed ? needed : target < limit ? target : limit;
    if (!state) await checkOpenSlot(connection, binding.slot);
    const ix = state ? topUpInstruction(binding, deposit) : openInstruction(binding, deposit);
    const transaction = await buildSetup(connection, binding, ix, options.wallet, t.memo, state ? undefined : receiverMemo(t.receiverAuthorizer));
    return { payload: { ...payload, type: "deposit", deposit: { amount: deposit.toString(), transaction } } };
  }
  async function verify(context: VerifyContext) {
    const data = await inspect(context, false);
    admit(data, agreed(context));
    if (data.type === "deposit" && !await depositSent(context, data)) await setupTransaction(context, data);
    if (data.type === "refund") {
      if (context.payment.payload.transaction !== undefined) await simulate(await refundTransaction(context, data));
      else if (treasury) await batchCheck("settlement_simulation", () => checkPayoutAccounts(connection, data.binding, treasury));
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
      // Facilitators reject a deadline past their own window, so leave room for a slower clock.
      const validBefore = now() + Math.ceil(context.requirements.maxTimeoutSeconds / 2);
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
  const recordKey = (key: string) => "batch:" + network + ":" + key;
  const depositKey = async (data: BatchInput) => "deposit:" + await messageHash(data.transaction, "setup_transaction");
  /** Names the voucher too: once the deposit has landed, the channel's balance includes it, so it must not back a higher one. */
  async function depositDetail(context: VerifyContext, data: BatchInput): Promise<string> {
    const { voucher, authorization } = context.payment.payload;
    return [data.id.toBase58(), data.deposit, await sha256(new TextEncoder().encode(canonical(voucher ?? authorization ?? null)))].join(":");
  }
  /** Whether this deposit was submitted and still waits for its outcome. By now the chain may refuse the same transaction. */
  async function depositSent(context: VerifyContext, data: BatchInput): Promise<boolean> {
    // `setupTransaction` names what is wrong with a transaction that has no key.
    const key = store && await depositKey(data).then(recordKey, () => undefined);
    return !!key && await store.isPending(key, now()) && (await store.reference(key))?.endsWith(":" + await depositDetail(context, data)) === true;
  }
  async function submit(key: string, detail: string, steps: Pick<SubmitOnce, "check" | "build" | "confirm" | "allowPayerSignature">): Promise<Submission> {
    if (!sponsor || !store) return batchError("sponsor_unavailable");
    return submitOnce({ connection, sponsor, store, key: recordKey(key), detail, now: now(), ...steps });
  }
  async function build(instructions: TransactionInstruction[]): Promise<VersionedTransaction> {
    const tx = await buildTransaction(connection, sponsor!.address, instructions);
    await simulate(tx);
    return tx;
  }
  function unconfirmed(sent: Submission): Settlement {
    return { success: false, transaction: sent.signature, network, errorReason: sent.state === "pending" ? "settlement_pending" : "transaction_failed" };
  }
  async function messageHash(encoded: unknown, code: string): Promise<string> {
    if (typeof encoded !== "string") return batchError(code);
    let message: Uint8Array;
    try { message = VersionedTransaction.deserialize(Buffer.from(encoded, "base64")).message.serialize(); }
    catch { return batchError(code); }
    return sha256(new Uint8Array(message));
  }
  async function refundTransaction(context: VerifyContext | SettleContext, data: BatchInput) {
    let bound: string | undefined;
    try { bound = await identities?.get(identityKey(data.id, "receiver")); } catch { return batchError("receiver_binding_unavailable"); }
    if (bound) return batchError("close_state");
    const tx = await batchCheck("refund_transaction", () => inspectSetup(context.payment.payload.transaction, data.binding,
      requestCloseInstruction(data.id, data.binding.payer), batchTerms(agreed(context), network).memo, undefined, "optional"));
    if (!await connection.isBlockhashValid(tx.message.recentBlockhash, { commitment: "confirmed" }).then((r) => r.value)) return batchError("refund_transaction");
    return tx;
  }
  /** Seals a channel at a voucher and pays it out in one transaction. */
  async function close(type: "refund" | "seal", data: Pick<BatchInput, "binding" | "config" | "id" | "state">, voucher: BatchVoucher,
    check: () => Promise<void>): Promise<Settlement> {
    if (!treasury || !sponsor) return batchError("sponsor_unavailable");
    const { binding, id, state } = data, amount = u64(voucher.maxClaimableAmount), payer = data.config.payer;
    const sent = await submit("close:" + id.toBase58() + ":" + amount, type, { check, build() {
      const advances = amount > state!.settled, instructions: TransactionInstruction[] = [];
      if (advances) instructions.push(ed25519VoucherInstruction(binding.authorizer, decodeSignature(voucher.signature), voucherMessage(id, amount, 0)));
      instructions.push(sealInstruction(id, sponsor.address, advances), distributeInstruction(binding, treasury));
      return build(instructions);
    } });
    if (!sent.transaction) return unconfirmed(sent);
    const owner = type === "seal" ? binding.receiver : binding.payer;
    const moved = binding.receiver.equals(binding.payer) || binding.receiver.equals(treasury) ? undefined
      : receivedAmount(sent.transaction, binding.mint, owner, binding.tokenProgram);
    if (moved === undefined) return ambiguous(sent, payer);
    return { success: true, transaction: sent.signature, network, amount: moved.toString(), payer,
      extra: { channelState: batchState(id, state && { ...state, status: 3, settled: amount, payout: amount }) } };
  }
  function ambiguous(sent: Submission, payer?: string): Settlement {
    return { success: false, transaction: sent.signature, network, errorReason: "invalid_batch_settlement_svm_payout_attribution_ambiguous", ...(payer ? { payer } : {}) };
  }
  async function refund(context: SettleContext, data: BatchInput): Promise<Settlement> {
    const req = agreed(context), p = context.payment.payload;
    if (p.transaction !== undefined) {
      let tx: VersionedTransaction, state: ChannelState | undefined;
      const sent = await submit("refund:" + await messageHash(p.transaction, "refund_transaction"), data.id.toBase58(), { allowPayerSignature: true,
        async check() { admit(data, req); tx = await refundTransaction(context, data); await simulate(tx); },
        async build() { return tx; },
        async confirm() { state = await getChannel(connection, data.id); return !state || state.status !== 0; } });
      if (sent.state !== "confirmed") return unconfirmed(sent);
      return { success: true, transaction: sent.signature, network, amount: "", payer: data.config.payer,
        extra: { channelState: batchState(data.id, state) } };
    }
    if (!data.voucher) return batchError("voucher_signature");
    await closeAuthorization(context, data.id, u64(data.voucher.maxClaimableAmount), batchTerms(req, network).receiverAuthorizer);
    return close("refund", data, data.voucher, async () => {
      admit(data, req);
      if (treasury) await batchCheck("settlement_simulation", () => checkPayoutAccounts(connection, data.binding, treasury));
    });
  }
  async function operation(context: SettleContext): Promise<Settlement> {
    const req = agreed(context), p = context.payment.payload, type = p.type as "claim" | "settle" | "seal";
    if (!await options.authorizeOperation?.(type, req) || !sponsor || !treasury) return batchError("operation_unauthorized");
    await checkNetwork(options);
    const t = batchTerms(req, network);
    if (!t.feePayer.equals(sponsor.address)) return batchError("fee_payer_mismatch");
    const entries = type === "seal" ? [p] : type === "claim" ? p.claims : p.channels;
    const max = type === "claim" ? maxClaims : type === "settle" ? maxSettles : 1;
    if (!Array.isArray(entries) || !entries.length || entries.length > max) return batchError("payload_type");
    await batchCheck("token_program", () => checkMint(connection, publicKey(req.asset), t.tokenProgram));
    const held: [string, string][] = [];
    const items: { config: BatchChannelConfig; binding: ChannelBinding; id: PublicKey; state?: ChannelState; voucher?: BatchVoucher }[] = [];
    for (const entry of entries) {
      if (!isObject(entry)) return batchError("payload_type");
      const config = parseBatchConfig(entry.channelConfig, req, network), { binding, id, state } = await configState(config, req);
      if (!publicKey(entry.channelId).equals(id)) return batchError("channel_id_mismatch");
      if (items.some((item) => item.id.equals(id))) return batchError("payload_type");
      if (type === "claim" && options.delegatedReceiver?.equals(t.receiverAuthorizer)) await identity(context, id, t.receiverAuthorizer);
      items.push({ config, binding, id, ...(state ? { state } : {}), ...(type === "settle" ? {} : { voucher: parseBatchVoucher(entry.voucher, id, binding.authorizer) }) });
    }
    async function present(): Promise<void> {
      if (items.every((item) => item.state)) return;
      const slot = BigInt(await connection.getSlot("confirmed"));
      if (items.some((item) => !item.state && slot <= item.binding.slot + OPEN_SLOT_WINDOW)) return batchError("channel_state");
      throw new StateError("channel_state");
    }
    try {
      if (type === "seal") {
        const [item] = items as [typeof items[0]], amount = u64(item.voucher!.maxClaimableAmount);
        await closeAuthorization(context, item.id, amount, t.receiverAuthorizer);
        return await close("seal", item, item.voucher!, async () => {
          await present();
          const state = item.state!;
          if (state.status !== 2 || BigInt(now()) >= state.closureStartedAt + BigInt(state.grace) ||
              amount < state.settled || amount > state.deposit) throw new StateError("close_state");
        });
      }
      const keys = items.map(({ id, state, voucher }) => id.toBase58() + ":" + (voucher ? voucher.maxClaimableAmount
        : (state && state.status !== 0 ? "sealed:" : "") + state?.settled)).sort();
      const release = async () => { for (const [key, token] of held.splice(0)) await store!.release(key, token); };
      const sent = await submit(type + ":" + keys.join(","), type, {
        async check() {
          await present();
          for (const { state, voucher } of items) {
            if (!voucher) {
              if (state!.status === 2) return batchError("channel_closing");
              if (state!.status === 3 || (state!.status === 0 && state!.settled === state!.payout)) throw new StateError("cumulative_amount_mismatch");
              continue;
            }
            if (state!.status === 2) return batchError("channel_closing");
            if (state!.status !== 0) throw new StateError("channel_state");
            if (u64(voucher.maxClaimableAmount) > state!.deposit) return batchError("cumulative_exceeds_deposit");
            if (u64(voucher.maxClaimableAmount) <= state!.settled) throw new StateError("cumulative_amount_mismatch");
          }
          // Another batch may hold some of the same channels.
          for (const item of keys) {
            const key = "batch:" + network + ":" + type + ":channel:" + item, token = await store!.claim(key, now(), now() + 120);
            if (!token) throw new PaymentError("duplicate_settlement");
            held.push([key, token]);
          }
        },
        build: () => build(items.flatMap(({ binding, id, voucher }) => voucher
          ? [ed25519VoucherInstruction(binding.authorizer, decodeSignature(voucher.signature), voucherMessage(id, u64(voucher.maxClaimableAmount), 0)), settleInstruction(id)]
          : [distributeInstruction(binding, treasury)])
          // Two payouts of one channel under the same blockhash would otherwise be the same transaction.
          .concat(type === "settle" ? new TransactionInstruction({ programId: MEMO_PROGRAM, keys: [], data: Buffer.from(randomHex(16)) }) : [])),
      }).catch(async (error) => { await release(); throw error; });
      if (!sent.transaction) await release();
      if (!sent.transaction) return unconfirmed(sent);
      const states = await landedStates(items, type);
      const extra = states ? { channelStates: states } : {};
      if (type === "claim") return { success: true, transaction: sent.signature, network, amount: "",
        extra: { ...extra, accepts: items.map(({ id, voucher }) => ({ channelId: id.toBase58(), totalClaimed: voucher!.maxClaimableAmount })) } };
      const receiver = publicKey(req.payTo), shared = items.some(({ binding, state }) => state?.status !== 0 && (receiver.equals(binding.payer) || receiver.equals(treasury)));
      const paid = shared ? undefined : receivedAmount(sent.transaction as VersionedTransactionResponse, publicKey(req.asset), receiver, t.tokenProgram);
      if (paid === undefined) return ambiguous(sent);
      return { success: true, transaction: sent.signature, network, amount: paid.toString(), extra: { ...extra, channels: items.map(({ id }) => id.toBase58()) } };
    } catch (error) {
      if (!(error instanceof StateError)) throw error;
      return { success: false, transaction: "", network, errorReason: error.code, extra: { channelStates: items.map(({ id, state }) => batchState(id, state)) } };
    }
  }
  /** Reads the channels after a confirmed redemption, or nothing while the node still shows them as they were. */
  async function landedStates(items: { id: PublicKey; state?: ChannelState; voucher?: BatchVoucher }[], type: "claim" | "settle") {
    for (let i = 0; i < 5; i++) {
      if (i) await new Promise<void>((resolve) => setTimeout(resolve, 400));
      try {
        const states = await Promise.all(items.map(({ id }) => getChannel(connection, id)));
        if (states.every((state, j) => !state || (type === "claim" ? state.settled >= u64(items[j]!.voucher!.maxClaimableAmount)
          : state.status === 3 || state.payout >= (items[j]!.state?.settled ?? 0n)))) return states.map((state, j) => batchState(items[j]!.id, state));
      } catch { /* The next read may succeed. */ }
    }
    return undefined;
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const type = context.payment.payload.type;
    if (type === "claim" || type === "settle" || type === "seal") return operation(context);
    const data = await inspect(context, true);
    if (data.type === "refund") return refund(context, data);
    if (data.type !== "deposit") return batchError("payload_type");
    let tx: VersionedTransaction, state: ChannelState | undefined, target = data.deposit;
    const sent = await submit(await depositKey(data), await depositDetail(context, data), { allowPayerSignature: true,
      async check() {
        admit(data, agreed(context));
        tx = await setupTransaction(context, data);
        if (!data.state) await bindOpen(context, data.id, batchTerms(agreed(context), network).receiverAuthorizer);
        target += data.state?.deposit ?? 0n;
      },
      async build() { return tx; },
      async confirm() { state = await getChannel(connection, data.id); return !!state && state.deposit >= target; } });
    if (sent.state !== "confirmed") return unconfirmed(sent);
    const extra = { channelState: batchState(data.id, state) };
    try { await checkChannel(state!, data.binding); if (state!.status !== 0) return batchError("channel_state"); }
    catch { return { success: false, transaction: sent.signature, network, errorReason: "invalid_batch_settlement_svm_channel_state", extra }; }
    return { success: true, transaction: sent.signature, network, amount: data.deposit.toString(), payer: data.config.payer, extra };
  }
  async function acceptSettlement(payment: PaymentPayload, settlement: Settlement) {
    const req = payment.accepted, t = batchTerms(req, network);
    if (!settlement.success || payment.payload.type === "refund") return;
    if (settlement.network !== network || (t.operator && !options.trustedOperators?.includes(t.operator.toBase58()))) return batchError("voucher_payload");
    const config = parseBatchConfig(payment.payload.channelConfig, req, network), id = batchId(config, req, network);
    const voucher = parseBatchVoucher(t.operator ? settlement.extra?.voucher : payment.payload.voucher, id, publicKey(config.payerAuthorizer));
    const previous = await options.clientChannel?.(req);
    const seen = previous ? u64(previous.charged) : 0n, total = u64(voucher.maxClaimableAmount), price = u64(req.amount);
    // The server counts from a higher total than this client saw after an answer got lost. `create` checked its proof.
    const charged = t.operator ? u64(settlement.extra?.chargedAmount) : price, base = total - charged;
    const unseen = t.operator && base > seen ? u64(await options.unobservedCeilings?.(req) ?? "0") : 0n;
    if (charged > price || (t.operator ? base < seen || base > seen + unseen : base !== seen && req.extra?.channelState === undefined) ||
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
    dynamicExtra: redemptionHints, errorCodes: { flow: "invalid_batch_settlement_svm_payment_flow" },
    tracksSubmission: true,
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
  if (simulation.value.err) return batchError("settlement_simulation");
  const result = await signAndSubmit(connection, sponsor, tx);
  if (result.state !== "confirmed") throw new PaymentError(result.state === "pending" ? "settlement_pending" : "transaction_failed", result.signature);
  return result.signature;
}
