import { PublicKey } from "@solana/web3.js";
import { PaymentError, isObject, sha256, type Network, type PaymentRequirements } from "@x402-typescript/core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import nacl from "tweetnacl";
import {
  CHANNEL_PROGRAM, channelAddress, publicKey, signed64, u64, unsigned64, voucherMessage, type ChannelBinding,
} from "./codec.js";
import type { MessageSigner } from "./transport.js";

export interface BatchChannelConfig {
  payer: string;
  payerAuthorizer: string;
  receiver: string;
  receiverAuthorizer: string;
  token: string;
  withdrawDelay: number;
  salt: string;
  openSlot: number;
  voucherSigner?: "client" | "server";
}
export interface BatchVoucher {
  channelId: string;
  maxClaimableAmount: string;
  expiresAt: 0;
  signature: string;
}
export interface BatchAuthorization {
  type: "proof";
  channelId: string;
  payer: string;
  requestId: string;
  authorizedAmount: string;
  expiresAt: number;
  signature: string;
}
export interface CloseAuthorization { validBefore: number; signature: string }
export interface BatchTerms {
  feePayer: PublicKey;
  receiverAuthorizer: PublicKey;
  tokenProgram: PublicKey;
  operator?: PublicKey;
  memo?: string;
  grace: number;
}
export function batchError(code: string): never { throw new PaymentError("invalid_batch_settlement_svm_" + code); }
/** Reports a shared check's failure under the scheme's own reason. */
export async function batchCheck<T>(code: string, run: () => T | Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    if (!(error instanceof PaymentError) || error.code === "unsupported_transaction_version") throw error;
    throw new PaymentError("invalid_batch_settlement_svm_" + code, error.code);
  }
}
export function batchTerms(req: PaymentRequirements, network: Network): BatchTerms {
  if (req.scheme !== "batch-settlement" || req.network !== network) return batchError("network");
  const e = req.extra ?? {}, grace = e.withdrawDelay;
  if (!Number.isSafeInteger(grace) || Number(grace) < 900 || Number(grace) > 2_592_000 ||
      Number(grace) < req.maxTimeoutSeconds) return batchError("withdraw_delay_out_of_range");
  if (e.paymentFlow !== undefined && e.paymentFlow !== "authorization") return batchError("payment_flow");
  if (typeof e.tokenProgram !== "string") return batchError("token_program");
  const feePayer = publicKey(e.feePayer), receiverAuthorizer = publicKey(e.receiverAuthorizer), tokenProgram = publicKey(e.tokenProgram);
  if (!PublicKey.isOnCurve(receiverAuthorizer.toBytes())) return batchError("receiver_authorizer");
  const mode = e.voucherSigner ?? "client";
  if ((mode !== "client" && mode !== "server") || (mode === "server" && e.operator === undefined) ||
      (mode === "client" && e.operator !== undefined)) return batchError("voucher_signer");
  if (e.memo !== undefined && (typeof e.memo !== "string" || Buffer.byteLength(e.memo) > 256)) return batchError("payload_memo");
  if (e.minDeposit !== undefined && (u64(e.minDeposit) < u64(req.amount) || u64(e.minDeposit) === 0n)) return batchError("min_deposit");
  return { feePayer, receiverAuthorizer, tokenProgram, grace: Number(grace),
    ...(mode === "server" ? { operator: publicKey(e.operator) } : {}),
    ...(typeof e.memo === "string" ? { memo: e.memo } : {}) };
}
export function parseBatchConfig(value: unknown, req: PaymentRequirements, network: Network): BatchChannelConfig {
  const t = batchTerms(req, network);
  if (!isObject(value) || !Number.isSafeInteger(value.openSlot) || Number(value.openSlot) < 0) return batchError("channel_config");
  if (value.withdrawDelay !== t.grace) return batchError("withdraw_delay_mismatch");
  if (!publicKey(value.receiverAuthorizer).equals(t.receiverAuthorizer)) return batchError("receiver_authorizer_mismatch");
  const payer = publicKey(value.payer), authorizer = publicKey(value.payerAuthorizer);
  if (payer.equals(t.feePayer) || authorizer.equals(t.feePayer) || !PublicKey.isOnCurve(authorizer.toBytes()) ||
      !publicKey(value.receiver).equals(publicKey(req.payTo)) || !publicKey(value.token).equals(publicKey(req.asset)) ||
      (t.operator ? value.voucherSigner !== "server" || !authorizer.equals(t.operator) : value.voucherSigner !== undefined && value.voucherSigner !== "client")) {
    return batchError("channel_config");
  }
  const salt = u64(value.salt);
  return { payer: payer.toBase58(), payerAuthorizer: authorizer.toBase58(), receiver: String(value.receiver),
    receiverAuthorizer: t.receiverAuthorizer.toBase58(), token: String(value.token), withdrawDelay: t.grace,
    salt: salt.toString(), openSlot: Number(value.openSlot), ...(t.operator ? { voucherSigner: "server" } : {}) };
}
export function batchBinding(config: BatchChannelConfig, req: PaymentRequirements, network: Network): ChannelBinding {
  const t = batchTerms(req, network);
  return { payer: publicKey(config.payer), feePayer: t.feePayer, mint: publicKey(config.token),
    authorizer: publicKey(config.payerAuthorizer), receiver: publicKey(config.receiver), tokenProgram: t.tokenProgram,
    salt: u64(config.salt), slot: BigInt(config.openSlot), grace: config.withdrawDelay };
}
export function batchId(config: BatchChannelConfig, req: PaymentRequirements, network: Network): PublicKey {
  const b = batchBinding(config, req, network);
  return channelAddress(b.payer, b.feePayer, b.mint, b.authorizer, b.salt, b.slot);
}
export function receiverMemo(key: PublicKey): string { return "x402:batch-settlement:svm:rcvauth:v1:" + key.toBase58(); }
export function decodeSignature(value: unknown): Uint8Array {
  if (typeof value !== "string" || value.length > 90) return batchError("voucher_signature");
  try {
    const sig = bs58.decode(value);
    if (sig.length !== 64 || bs58.encode(sig) !== value) return batchError("voucher_signature");
    return sig;
  } catch { return batchError("voucher_signature"); }
}
export function verifySignature(key: PublicKey, message: Uint8Array, signature: unknown): Uint8Array {
  const sig = decodeSignature(signature);
  if (!nacl.sign.detached.verify(message, sig, key.toBytes())) return batchError("voucher_signature");
  return sig;
}
export function parseBatchVoucher(value: unknown, id: PublicKey, signer: PublicKey): BatchVoucher {
  if (!isObject(value)) return batchError("voucher_signature");
  if (value.expiresAt !== 0) return batchError("voucher_expiry");
  if (!publicKey(value.channelId).equals(id)) return batchError("channel_id_mismatch");
  const amount = u64(value.maxClaimableAmount);
  verifySignature(signer, voucherMessage(id, amount, 0), value.signature);
  return { channelId: id.toBase58(), maxClaimableAmount: amount.toString(), expiresAt: 0, signature: String(value.signature) };
}
export async function signBatchVoucher(signer: MessageSigner, id: PublicKey, amount: bigint): Promise<BatchVoucher> {
  const message = voucherMessage(id, amount, 0), signature = bs58.encode(await signer.signMessage(message));
  verifySignature(signer.address, message, signature);
  return { channelId: id.toBase58(), maxClaimableAmount: amount.toString(), expiresAt: 0, signature };
}
function lengthPrefixed(value: string): Buffer {
  const bytes = Buffer.from(value, "utf8");
  if (bytes.length < 1 || bytes.length > 256) return batchError("request_id");
  const size = Buffer.alloc(2); size.writeUInt16LE(bytes.length);
  return Buffer.concat([size, bytes]);
}
export function authorizationMessage(id: PublicKey, payer: PublicKey, operator: PublicKey, requestId: string, amount: bigint, expires: number): Buffer {
  return Buffer.concat([Buffer.from("x402-batch-authorization-v2"), id.toBuffer(), payer.toBuffer(), operator.toBuffer(),
    lengthPrefixed(requestId), unsigned64(amount), signed64(expires)]);
}
export async function parseBatchAuthorization(
  value: unknown, config: BatchChannelConfig, id: PublicKey, operator: PublicKey, amount: bigint, now: number,
): Promise<BatchAuthorization> {
  if (!isObject(value) || value.type !== "proof" || !publicKey(value.channelId).equals(id) ||
      !publicKey(value.payer).equals(publicKey(config.payer)) || typeof value.requestId !== "string" ||
      u64(value.authorizedAmount) !== amount || !Number.isSafeInteger(value.expiresAt) || Number(value.expiresAt) <= now) return batchError("authorization");
  const message = authorizationMessage(id, publicKey(config.payer), operator, value.requestId, amount, Number(value.expiresAt));
  verifySignature(publicKey(config.payer), message, value.signature);
  return { type: "proof", channelId: id.toBase58(), payer: config.payer, requestId: value.requestId,
    authorizedAmount: amount.toString(), expiresAt: Number(value.expiresAt), signature: String(value.signature) };
}
export async function closeMessage(network: Network, feePayer: PublicKey, id: PublicKey, amount: bigint, validBefore: number): Promise<Uint8Array> {
  const message = Buffer.concat([Buffer.from("x402:batch-settlement:svm:close:v1"), Buffer.from([0]), lengthPrefixed(network),
    CHANNEL_PROGRAM.toBuffer(), feePayer.toBuffer(), id.toBuffer(), unsigned64(amount), signed64(0), signed64(validBefore)]);
  const hash = await sha256(new Uint8Array(message));
  return new Uint8Array(Buffer.from(hash, "hex"));
}
