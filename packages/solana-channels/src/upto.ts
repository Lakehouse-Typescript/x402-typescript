import { type Connection, PublicKey, TransactionInstruction, type VersionedTransaction } from "@solana/web3.js";
import { solanaSettlementStore, type SolanaSigner } from "x402-typescript-solana";
import {
  boundPayment, PaymentError, randomHex, sha256, type CreateContext, type Mechanism, type Network,
  type PaymentPayload, type PaymentRequirements, type ProofStore, type SettleContext, type Settlement, type SettlementStore,
} from "x402-typescript-core";
import { Buffer } from "buffer";
import { recordUptoDeadline, type RecoveryStore } from "./recovery.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import {
  channelError, checkChannel, distributeInstruction, ed25519VoucherInstruction, MAINNET_TREASURY, publicKey,
  sealInstruction, u64, voucherMessage, type ChannelBinding, type ChannelState,
} from "./codec.js";
import {
  bindingId, buildOpen, buildTransaction, checkMint, checkNetwork, checkOpenSlot, checkPayoutAccounts, chooseOpenSlot, getChannel,
  inspectOpen, submitOnce, type IdentityStore, type MessageSigner,
} from "./transport.js";

export interface SolanaUptoOptions {
  network: Network;
  connection: Connection;
  wallet?: SolanaSigner;
  sponsor?: SolanaSigner;
  receiverSigner?: MessageSigner;
  delegatedSigner?: MessageSigner;
  store?: ProofStore | SettlementStore;
  identities?: IdentityStore;
  recoveryStore?: RecoveryStore;
  authenticatedCaller?: (context: SettleContext) => Promise<string | undefined>;
  treasury?: PublicKey;
  maxChannelLifetimeSecs?: number;
  clockSkewSeconds?: number;
  now?: () => number;
}
interface UptoTerms {
  binding: Omit<ChannelBinding, "payer" | "salt" | "slot">;
  memo?: string;
  maximum: bigint;
}
interface Authorization {
  binding: ChannelBinding;
  id: PublicKey;
  maximum: bigint;
  expires: number;
  validAfter: number;
  transaction: string;
  memo?: string;
}
const challengeHints = ["recentBlockhash", "lastValidBlockHeight", "recentSlot"];
function fail(code: string): never { throw new PaymentError("invalid_upto_svm_" + code); }
function timestamp(value: unknown): number {
  if (!Number.isSafeInteger(value) || Number(value) < 0) return fail("payload_timestamp");
  return Number(value);
}
function signature(value: unknown): Uint8Array {
  if (typeof value !== "string" || value.length > 90) return fail("voucher_signature");
  try {
    const decoded = bs58.decode(value);
    if (decoded.length !== 64 || bs58.encode(decoded) !== value) return fail("voucher_signature");
    return decoded;
  } catch { return fail("voucher_signature"); }
}
async function signVoucher(signer: MessageSigner, auth: Authorization, amount: bigint): Promise<string> {
  if (!signer.address.equals(auth.binding.authorizer)) return fail("authorizer_address_mismatch");
  const message = voucherMessage(auth.id, amount, auth.expires);
  const sig = await signer.signMessage(message);
  if (sig.length !== 64 || !nacl.sign.detached.verify(message, sig, signer.address.toBytes())) return fail("voucher_signature");
  return bs58.encode(sig);
}

export function solanaUpto(options: SolanaUptoOptions): Mechanism {
  const { network, connection, wallet, sponsor } = options;
  const store = options.store && solanaSettlementStore(options.store);
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const lifetime = options.maxChannelLifetimeSecs ?? 3600;
  const skew = options.clockSkewSeconds ?? 60;
  const treasury = options.treasury ?? (network === "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp" ? MAINNET_TREASURY : undefined);
  if (!Number.isSafeInteger(lifetime) || lifetime < 1 || !Number.isSafeInteger(skew) || skew < 0 ||
      (sponsor && (!store || !treasury)) || (options.delegatedSigner && (!options.identities || !options.authenticatedCaller))) {
    return fail("configuration");
  }
  function terms(req: PaymentRequirements): UptoTerms {
    if (req.network !== network || req.scheme !== "upto") return fail("network");
    const extra = req.extra ?? {};
    const feePayer = publicKey(extra.feePayer), authorizer = publicKey(extra.receiverAuthorizer);
    const mint = publicKey(req.asset), receiver = publicKey(req.payTo), tokenProgram = publicKey(extra.tokenProgram);
    const grace = extra.withdrawDelay;
    if (!Number.isSafeInteger(grace) || Number(grace) < 1 || Number(grace) > 0xffffffff ||
        !PublicKey.isOnCurve(authorizer.toBytes()) || (extra.paymentFlow !== undefined && extra.paymentFlow !== "escrow")) return fail("requirements");
    if (extra.memo !== undefined && (typeof extra.memo !== "string" || Buffer.byteLength(extra.memo) > 256)) return fail("payload_memo");
    const maximum = u64(req.amount);
    if (!maximum) return fail("amount");
    return { binding: { feePayer, authorizer, mint, receiver, tokenProgram, grace: Number(grace) }, maximum,
      ...(typeof extra.memo === "string" ? { memo: extra.memo } : {}) };
  }
  function authorization(req: PaymentRequirements, payload: Record<string, unknown>): Authorization {
    const t = terms(req);
    const payer = publicKey(payload.from), salt = u64(payload.nonce);
    const slot = typeof payload.openSlot === "string" ? u64(payload.openSlot) : BigInt(timestamp(payload.openSlot));
    const expires = timestamp(payload.expiresAt), validAfter = timestamp(payload.validAfter);
    const maximum = u64(payload.maxAmount);
    if (!maximum || maximum !== t.maximum || u64(payload.deposit) !== maximum ||
        !publicKey(payload.authorizedSigner).equals(t.binding.authorizer) || payer.equals(t.binding.feePayer) ||
        typeof payload.openTransaction !== "string" || !expires || validAfter >= expires) return fail("payload");
    const binding: ChannelBinding = { ...t.binding, payer, salt, slot };
    const id = bindingId(binding);
    if (!publicKey(payload.channelId).equals(id)) return fail("channel_id");
    return { binding, id, maximum, expires, validAfter, transaction: payload.openTransaction,
      ...(t.memo === undefined ? {} : { memo: t.memo }) };
  }
  function time(auth: Authorization, req: PaymentRequirements): void {
    const current = now();
    if (auth.validAfter > current) return fail("payload_not_yet_active");
    if (current >= auth.expires) return fail("payload_expired");
    if (req.maxTimeoutSeconds > lifetime || auth.expires > current + lifetime + skew) return fail("payload_channel_lifetime_exceeded");
    if (auth.expires > current + req.maxTimeoutSeconds + skew) return fail("payload_expires_at_mismatch");
  }
  function identityKey(auth: Authorization): string { return "upto:" + network + ":" + auth.id.toBase58(); }
  async function caller(context: SettleContext): Promise<string> {
    let identity: string | undefined;
    try { identity = await options.authenticatedCaller?.(context); } catch { return fail("delegated_settle_unauthenticated"); }
    if (!identity) return fail("delegated_settle_unauthenticated");
    return identity;
  }
  async function bindIdentity(context: SettleContext, auth: Authorization): Promise<void> {
    const identities = options.identities;
    if (!identities) return fail("delegated_auth_store");
    const identity = await caller(context);
    let bound: boolean;
    try { bound = await identities.bind(identityKey(auth), identity) && await identities.get(identityKey(auth)) === identity; }
    catch { return fail("delegated_auth_store"); }
    if (!bound) return fail("delegated_settle_unauthenticated");
  }
  async function delegated(context: SettleContext, auth: Authorization): Promise<MessageSigner> {
    const signer = options.delegatedSigner;
    if (!signer) return fail("authorizer_not_configured");
    if (!signer.address.equals(auth.binding.authorizer)) return fail("authorizer_address_mismatch");
    const identity = await caller(context);
    let bound: string | undefined;
    try { bound = await options.identities?.get(identityKey(auth)); } catch { return fail("delegated_auth_store"); }
    if (bound !== identity) return fail("delegated_settle_unauthenticated");
    return signer;
  }
  async function create({ requirements: req }: CreateContext) {
    if (!wallet) return fail("wallet_unavailable");
    const t = terms(req), extra = req.extra ?? {}, versions = extra.transactionVersions === undefined ? [0] : extra.transactionVersions;
    if (!Array.isArray(versions) || !versions.every((version) => version === 0 || version === 1) || !versions.includes(0)) throw new PaymentError("unsupported_transaction_version");
    await checkNetwork(options); await checkMint(connection, t.binding.mint, t.binding.tokenProgram);
    const slot = await chooseOpenSlot(connection, extra.recentSlot);
    const salt = BigInt("0x" + randomHex(8));
    const binding: ChannelBinding = { ...t.binding, payer: wallet.address, salt, slot: BigInt(slot) };
    const openTransaction = await buildOpen(connection, binding, t.maximum, wallet, t.memo, extra.recentBlockhash);
    const current = now();
    return { payload: { from: wallet.address.toBase58(), maxAmount: req.amount, expiresAt: current + req.maxTimeoutSeconds,
      validAfter: extra.validAfter === undefined ? current : timestamp(extra.validAfter), nonce: salt.toString(), openSlot: slot, channelId: bindingId(binding).toBase58(), deposit: req.amount,
      authorizedSigner: binding.authorizer.toBase58(), openTransaction } };
  }
  async function prepare(context: SettleContext): Promise<PaymentPayload> {
    const payload = context.payment.payload;
    if (Object.hasOwn(payload, "type") || Object.hasOwn(payload, "voucherSignature")) return fail("payload_type");
    const auth = authorization(context.payment.accepted, payload);
    if (context.phase === "deposit") return { ...context.payment, payload: { ...payload, type: "deposit" } };
    const amount = u64(context.amount ?? context.requirements.amount);
    if (amount > auth.maximum) return fail("payload_settlement_exceeds_amount");
    const signer = options.receiverSigner;
    const voucherSignature = signer ? await signVoucher(signer, auth, amount) : undefined;
    return { ...context.payment, payload: { ...payload, type: "claim", ...(voucherSignature ? { voucherSignature } : {}) } };
  }
  async function openCheck(context: SettleContext) {
    boundPayment(context.payment, context.requirements, true, challengeHints);
    const req = { ...context.requirements, amount: context.payment.accepted.amount };
    const auth = authorization(req, context.payment.payload);
    const sponsorKey = sponsor?.address;
    if (!sponsorKey || !sponsorKey.equals(auth.binding.feePayer)) return fail("fee_payer");
    await checkNetwork(options);
    await checkMint(connection, auth.binding.mint, auth.binding.tokenProgram);
    const tx = inspectOpen(auth.transaction, auth.binding, auth.maximum, auth.memo);
    return { auth, tx };
  }
  async function openReady(auth: Authorization, req: PaymentRequirements): Promise<void> {
    if (!treasury) return fail("treasury");
    await checkOpenSlot(connection, auth.binding.slot);
    time(auth, req);
    if (await getChannel(connection, auth.id)) return fail("channel_already_open");
    await checkPayoutAccounts(connection, auth.binding, treasury);
  }
  async function simulate(tx: VersionedTransaction): Promise<void> {
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return fail("settlement_simulation");
  }
  async function verify(context: SettleContext) {
    const { payload } = context.payment;
    if (Object.hasOwn(payload, "voucherSignature")) return fail("payload_unexpected_voucher");
    if (Object.hasOwn(payload, "type")) return fail("payload_type");
    const { auth, tx } = await openCheck(context);
    await openReady(auth, context.payment.accepted);
    await simulate(tx);
    return { isValid: true, payer: auth.binding.payer.toBase58() };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const { auth, tx } = await openCheck(context);
    const { payment, requirements } = context, payload = payment.payload;
    const amount = u64(requirements.amount), hasVoucher = Object.hasOwn(payload, "voucherSignature");
    const delegate = options.delegatedSigner?.address.equals(auth.binding.authorizer) === true;
    const phase = payload.type ?? (delegate ? undefined : hasVoucher ? "claim" : amount === auth.maximum ? "deposit" : undefined);
    if (phase !== "deposit" && phase !== "claim") return fail("payload_type");
    if (amount > auth.maximum) return fail("payload_settlement_exceeds_amount");
    if (!sponsor || !store || !treasury) return fail("configuration");
    const key = identityKey(auth), payer = auth.binding.payer.toBase58();
    if (phase === "deposit") {
      if (hasVoucher) return fail("payload_unexpected_voucher");
      if (amount !== auth.maximum) return fail("payload_type");
      if (delegate) await bindIdentity(context, auth);
      let state: ChannelState | undefined;
      const sent = await submitOnce({ connection, sponsor, store, key: key + ":deposit", detail: await sha256(new Uint8Array(tx.message.serialize())), now: now(),
        allowPayerSignature: true,
        check: () => openReady(auth, payment.accepted),
        async build() {
          await simulate(tx);
          if (options.recoveryStore) await recordUptoDeadline(options.recoveryStore, network, auth.id, auth.expires, now());
          return tx;
        },
        async confirm() { state = await getChannel(connection, auth.id); return !!state; } });
      if (sent.state !== "confirmed") return { success: false, transaction: sent.signature, network,
        errorReason: sent.state === "pending" ? "settlement_pending" : "invalid_upto_svm_channel_broadcast" };
      try { await checkChannel(state!, auth.binding, auth.maximum); if (state!.status !== 0) return fail("channel_state"); }
      catch { return { success: false, transaction: sent.signature, network, errorReason: "invalid_upto_svm_channel_state" }; }
      return { success: true, transaction: sent.signature, network, payer, amount: auth.maximum.toString() };
    }
    const message = voucherMessage(auth.id, amount, auth.expires);
    let sig: Uint8Array;
    if (hasVoucher) {
      sig = signature(payload.voucherSignature);
      if (!nacl.sign.detached.verify(message, sig, auth.binding.authorizer.toBytes())) return fail("voucher_signature");
    } else sig = signature(await signVoucher(await delegated(context, auth), auth, amount));
    const sent = await submitOnce({ connection, sponsor, store, key: key + ":claim", detail: amount.toString(), now: now(),
      async check() {
        if (auth.validAfter > now()) return fail("payload_not_yet_active");
        if (amount > 0n && now() >= auth.expires) return fail("payload_expired");
        const state = await getChannel(connection, auth.id);
        // The sponsor can still apply the final voucher while a payer's close waits out its grace period.
        if (!state || (state.status !== 0 && state.status !== 2) || state.settled !== 0n) return fail("channel_state");
        try { await checkChannel(state, auth.binding, auth.maximum); } catch { return fail("channel_state"); }
      },
      async build() {
        const instructions: TransactionInstruction[] = [];
        if (amount) instructions.push(ed25519VoucherInstruction(auth.binding.authorizer, sig, message));
        instructions.push(sealInstruction(auth.id, sponsor.address, amount > 0n), distributeInstruction(auth.binding, treasury));
        const settlement = await buildTransaction(connection, sponsor.address, instructions);
        await simulate(settlement);
        return settlement;
      } });
    if (sent.state !== "confirmed") return { success: false, transaction: sent.signature, network,
      errorReason: sent.state === "pending" ? "settlement_pending" : "transaction_failed" };
    return { success: true, transaction: sent.signature, network, payer, amount: amount.toString() };
  }
  return {
    scheme: "upto", network, defaultMethod: "channel", implicitFlow: true,
    methods: { channel: { defaultFlow: "escrow", flows: ["escrow"] } },
    supportedExtra: { channel: { ...(sponsor ? { feePayer: sponsor.address.toBase58() } : {}),
      ...(options.delegatedSigner ? { receiverAuthorizer: options.delegatedSigner.address.toBase58() } : {}), transactionVersions: [0] } },
    dynamicExtra: challengeHints, errorCodes: { amount: "invalid_upto_svm_payload_settlement_exceeds_amount" },
    ...(sponsor ? { signerAddresses: [sponsor.address.toBase58()] } : {}),
    tracksSubmission: true,
    create, prepareSettlement: prepare, verify, settle,
  };
}
