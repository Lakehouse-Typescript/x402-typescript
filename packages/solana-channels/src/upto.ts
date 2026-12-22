import { type Connection, PublicKey, TransactionInstruction } from "@solana/web3.js";
import type { SolanaSigner } from "@x402-typescript/solana";
import {
  boundPayment, isObject, PaymentError, randomHex, type CreateContext, type Mechanism, type Network,
  type PaymentPayload, type PaymentRequirements, type ProofStore, type SettleContext, type Settlement,
} from "@x402-typescript/core";
import { Buffer } from "buffer";
import { recordUptoDeadline, type RecoveryStore } from "./recovery.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import {
  channelError, checkChannel, distributeInstruction, ed25519VoucherInstruction, MAINNET_TREASURY, publicKey,
  sealInstruction, u64, voucherMessage, type ChannelBinding,
} from "./codec.js";
import {
  bindingId, buildOpen, buildTransaction, checkMint, checkNetwork, checkOpenSlot, checkPayoutAccounts, getChannel,
  inspectOpen, signAndSubmit, type IdentityStore, type MessageSigner,
} from "./transport.js";

export interface SolanaUptoOptions {
  network: Network;
  connection: Connection;
  wallet?: SolanaSigner;
  sponsor?: SolanaSigner;
  receiverSigner?: MessageSigner;
  delegatedSigner?: MessageSigner;
  store?: ProofStore;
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
  const { network, connection, wallet, sponsor, store } = options;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const lifetime = options.maxChannelLifetimeSecs ?? 3600;
  const skew = options.clockSkewSeconds ?? 0;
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
    const versions = extra.transactionVersions ?? [0];
    if (!Array.isArray(versions) || !versions.length || versions.some((v) => v !== 0 && v !== 1) || !versions.includes(0)) return fail("unsupported_transaction_version");
    if (extra.memo !== undefined && (typeof extra.memo !== "string" || Buffer.byteLength(extra.memo) > 256)) return fail("payload_memo");
    const maximum = u64(req.amount);
    if (!maximum || req.maxTimeoutSeconds > lifetime) return fail("amount");
    return { binding: { feePayer, authorizer, mint, receiver, tokenProgram, grace: Number(grace) }, maximum,
      ...(typeof extra.memo === "string" ? { memo: extra.memo } : {}) };
  }
  function authorization(req: PaymentRequirements, payload: Record<string, unknown>): Authorization {
    const t = terms(req);
    const payer = publicKey(payload.from), salt = u64(payload.nonce);
    const slot = timestamp(payload.openSlot), expires = timestamp(payload.expiresAt), validAfter = timestamp(payload.validAfter);
    const maximum = u64(payload.maxAmount);
    if (!maximum || maximum !== t.maximum || u64(payload.deposit) !== maximum ||
        !publicKey(payload.authorizedSigner).equals(t.binding.authorizer) || payer.equals(t.binding.feePayer) ||
        typeof payload.openTransaction !== "string" || !expires || validAfter >= expires) return fail("payload");
    const binding: ChannelBinding = { ...t.binding, payer, salt, slot: BigInt(slot) };
    const id = bindingId(binding);
    if (!publicKey(payload.channelId).equals(id)) return fail("channel_id");
    return { binding, id, maximum, expires, validAfter, transaction: payload.openTransaction,
      ...(t.memo === undefined ? {} : { memo: t.memo }) };
  }
  function time(auth: Authorization, req: PaymentRequirements, deposit: boolean): void {
    if (auth.validAfter > now() || (deposit && now() >= auth.expires) || auth.expires - now() > lifetime ||
        auth.expires > now() + req.maxTimeoutSeconds + skew) return fail("payload_expired");
  }
  function identityKey(auth: Authorization): string { return "upto:" + network + ":" + auth.id.toBase58(); }
  async function caller(context: SettleContext): Promise<string> {
    let identity: string | undefined;
    try { identity = await options.authenticatedCaller?.(context); } catch { return fail("delegated_auth_store"); }
    if (!identity) return fail("delegated_settle_unauthenticated");
    return identity;
  }
  async function bindIdentity(context: SettleContext, auth: Authorization): Promise<void> {
    const identities = options.identities;
    if (!identities) return fail("delegated_auth_store");
    const identity = await caller(context);
    try {
      if (!await identities.bind(identityKey(auth), identity) || await identities.get(identityKey(auth)) !== identity) return fail("delegated_auth_store");
    } catch { return fail("delegated_auth_store"); }
  }
  async function delegated(context: SettleContext, auth: Authorization): Promise<MessageSigner> {
    const signer = options.delegatedSigner;
    if (!signer) return fail("authorizer_not_configured");
    if (!signer.address.equals(auth.binding.authorizer)) return fail("authorizer_address_mismatch");
    const identity = await caller(context);
    let bound: string | undefined;
    try { bound = await options.identities?.get(identityKey(auth)); } catch { return fail("delegated_auth_store"); }
    if (!bound) return fail("delegated_auth_store");
    if (bound !== identity) return fail("delegated_settle_unauthenticated");
    return signer;
  }
  async function create({ requirements: req }: CreateContext) {
    if (!wallet) return fail("wallet_unavailable");
    const t = terms(req);
    await checkNetwork(options); await checkMint(connection, t.binding.mint, t.binding.tokenProgram);
    const slot = await connection.getSlot("confirmed");
    const salt = BigInt("0x" + randomHex(8));
    const binding: ChannelBinding = { ...t.binding, payer: wallet.address, salt, slot: BigInt(slot) };
    const openTransaction = await buildOpen(connection, binding, t.maximum, wallet, t.memo);
    const validAfter = now();
    return { payload: { from: wallet.address.toBase58(), maxAmount: req.amount, expiresAt: validAfter + req.maxTimeoutSeconds,
      validAfter, nonce: salt.toString(), openSlot: slot, channelId: bindingId(binding).toBase58(), deposit: req.amount,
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
    boundPayment(context.payment, context.requirements, true);
    const req = context.payment.accepted, payload = context.payment.payload;
    const auth = authorization(req, payload);
    const sponsorKey = sponsor?.address;
    if (!sponsorKey || !sponsorKey.equals(auth.binding.feePayer)) return fail("fee_payer");
    await checkNetwork(options);
    await checkMint(connection, auth.binding.mint, auth.binding.tokenProgram);
    const tx = inspectOpen(auth.transaction, auth.binding, auth.maximum, auth.memo);
    return { auth, tx };
  }
  async function verify(context: SettleContext) {
    const { auth, tx } = await openCheck(context);
    await checkOpenSlot(connection, auth.binding.slot);
    time(auth, context.payment.accepted, true);
    if (await getChannel(connection, auth.id)) return fail("channel_already_open");
    if (!treasury) return fail("treasury");
    await checkPayoutAccounts(connection, auth.binding, treasury);
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return fail("simulation_failed");
    return { isValid: true, payer: auth.binding.payer.toBase58() };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const { auth, tx } = await openCheck(context);
    const { payment, requirements } = context, payload = payment.payload;
    const amount = u64(requirements.amount);
    const phase = payload.type ?? (payload.voucherSignature !== undefined ? "claim" : amount === auth.maximum ? "deposit" : undefined);
    if (phase !== "deposit" && phase !== "claim") return fail("payload_type");
    if (amount > auth.maximum) return fail("payload_settlement_exceeds_amount");
    if (!sponsor || !store || !treasury) return fail("configuration");
    const key = identityKey(auth);
    if (phase === "deposit") {
      if (amount !== auth.maximum || Object.hasOwn(payload, "voucherSignature")) return fail("payload_type");
      await checkOpenSlot(connection, auth.binding.slot); time(auth, payment.accepted, true);
      if (await getChannel(connection, auth.id)) return fail("channel_already_open");
      await checkPayoutAccounts(connection, auth.binding, treasury);
      if (options.delegatedSigner?.address.equals(auth.binding.authorizer)) await bindIdentity(context, auth);
      if (!await store.claim(key + ":deposit", now() + 120)) throw new PaymentError("duplicate_settlement");
      const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
      if (simulation.value.err) return fail("simulation_failed");
      if (options.recoveryStore) await recordUptoDeadline(options.recoveryStore, network, auth.id, auth.expires, now());
      const sent = await signAndSubmit(connection, sponsor, tx, true);
      if (!sent.confirmed) return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
      const state = await getChannel(connection, auth.id);
      if (!state || state.status !== 0) return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
      await checkChannel(state, auth.binding, auth.maximum);
      return { success: true, transaction: sent.signature, network, payer: auth.binding.payer.toBase58(), amount: auth.maximum.toString() };
    }
    time(auth, payment.accepted, false);
    if (amount > 0n && now() >= auth.expires) return fail("payload_expired");
    const message = voucherMessage(auth.id, amount, auth.expires);
    let sig: Uint8Array;
    if (Object.hasOwn(payload, "voucherSignature")) {
      sig = signature(payload.voucherSignature);
      if (!nacl.sign.detached.verify(message, sig, auth.binding.authorizer.toBytes())) return fail("voucher_signature");
    } else {
      if (payload.type !== "claim") return fail("payload_type");
      sig = signature(await signVoucher(await delegated(context, auth), auth, amount));
    }
    const state = await getChannel(connection, auth.id);
    if (!state || state.status !== 0) return fail("channel_state");
    await checkChannel(state, auth.binding, auth.maximum);
    if (state.settled !== 0n) return fail("channel_state");
    await checkPayoutAccounts(connection, auth.binding, treasury);
    if (!await store.claim(key + ":claim", now() + 120)) throw new PaymentError("duplicate_settlement");
    const instructions: TransactionInstruction[] = [];
    if (amount) instructions.push(ed25519VoucherInstruction(auth.binding.authorizer, sig, message));
    instructions.push(sealInstruction(auth.id, sponsor.address, amount > 0n), distributeInstruction(auth.binding, treasury));
    const settlement = await buildTransaction(connection, sponsor.address, instructions);
    const simulation = await connection.simulateTransaction(settlement, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return fail("simulation_failed");
    const sent = await signAndSubmit(connection, sponsor, settlement);
    if (!sent.confirmed) return { success: false, transaction: sent.signature, network, errorReason: "settlement_pending" };
    return { success: true, transaction: sent.signature, network, payer: auth.binding.payer.toBase58(), amount: amount.toString() };
  }
  return {
    scheme: "upto", network, defaultMethod: "channel", implicitFlow: true,
    methods: { channel: { defaultFlow: "escrow", flows: ["escrow"] } },
    supportedExtra: { channel: { ...(sponsor ? { feePayer: sponsor.address.toBase58() } : {}),
      ...(options.delegatedSigner ? { receiverAuthorizer: options.delegatedSigner.address.toBase58() } : {}), transactionVersions: [0] } },
    ...(sponsor ? { signerAddresses: [sponsor.address.toBase58()] } : {}),
    create, prepareSettlement: prepare, verify, settle,
  };
}
