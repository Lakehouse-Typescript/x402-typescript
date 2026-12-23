import {
  PublicKey, SystemProgram, SYSVAR_INSTRUCTIONS_PUBKEY, SYSVAR_RENT_PUBKEY,
  TransactionInstruction, type AccountMeta,
} from "@solana/web3.js";
import { associatedTokenAddress, ASSOCIATED_TOKEN_PROGRAM_ID } from "@x402-typescript/solana";
import { PaymentError, sha256 } from "@x402-typescript/core";
import { Buffer } from "buffer";

export const CHANNEL_PROGRAM = new PublicKey("CHNLxYvVA28MJP9PrFuDXccuoGXAx7jBacfLEkahyGsX");
export const MAINNET_TREASURY = new PublicKey("Cs2zdfUNonRdRGsiZUQQLdTxzxVvJZmgiX2mpLYKuEqP");
export const ED25519_PROGRAM = new PublicKey("Ed25519SigVerify111111111111111111111111111");
export const MEMO_PROGRAM = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
export const LIGHTHOUSE_PROGRAM = new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95");
export const EVENT_AUTHORITY = PublicKey.findProgramAddressSync([Buffer.from("event_authority")], CHANNEL_PROGRAM)[0];
export const OPEN_SLOT_WINDOW = 1500n;
const max64 = (1n << 64n) - 1n;
export function channelError(reason: string): never { throw new PaymentError("invalid_svm_channel_" + reason); }
export function publicKey(value: unknown): PublicKey {
  try { if (typeof value !== "string") return channelError("address"); return new PublicKey(value); }
  catch { return channelError("address"); }
}
export function u64(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value)) return channelError("amount");
  const n = BigInt(value);
  if (n > max64) return channelError("amount");
  return n;
}
export function unsigned64(value: bigint): Buffer {
  if (value < 0n || value > max64) return channelError("amount");
  const bytes = Buffer.alloc(8); bytes.writeBigUInt64LE(value); return bytes;
}
export function signed64(value: number): Buffer {
  if (!Number.isSafeInteger(value)) return channelError("timestamp");
  const bytes = Buffer.alloc(8); bytes.writeBigInt64LE(BigInt(value)); return bytes;
}
export function channelAddress(payer: PublicKey, feePayer: PublicKey, mint: PublicKey, authorizer: PublicKey, salt: bigint, slot: bigint): PublicKey {
  return PublicKey.findProgramAddressSync([
    Buffer.from("channel"), payer.toBuffer(), feePayer.toBuffer(), mint.toBuffer(), authorizer.toBuffer(),
    unsigned64(salt), unsigned64(slot),
  ], CHANNEL_PROGRAM)[0];
}
export function distribution(recipient: PublicKey): Buffer {
  const bytes = Buffer.alloc(38);
  bytes.writeUInt32LE(1, 0); recipient.toBuffer().copy(bytes, 4); bytes.writeUInt16LE(10_000, 36);
  return bytes;
}
export async function distributionHash(recipient: PublicKey): Promise<Buffer> {
  return Buffer.from(await sha256(new Uint8Array(distribution(recipient))), "hex");
}
export function voucherMessage(channel: PublicKey, amount: bigint, expiresAt: number): Buffer {
  return Buffer.concat([Buffer.from([0x56, 0x01]), channel.toBuffer(), unsigned64(amount), signed64(expiresAt)]);
}
const meta = (pubkey: PublicKey, isWritable = false, isSigner = false): AccountMeta => ({ pubkey, isWritable, isSigner });

export interface ChannelBinding {
  payer: PublicKey;
  feePayer: PublicKey;
  mint: PublicKey;
  authorizer: PublicKey;
  receiver: PublicKey;
  tokenProgram: PublicKey;
  salt: bigint;
  slot: bigint;
  grace: number;
}
export function openInstruction(binding: ChannelBinding, deposit: bigint): TransactionInstruction {
  const { payer, feePayer, mint, authorizer, receiver, tokenProgram, salt, slot, grace } = binding;
  if (!Number.isSafeInteger(grace) || grace < 1 || grace > 0xffffffff || deposit < 1n || payer.equals(feePayer)) return channelError("open");
  const channel = channelAddress(payer, feePayer, mint, authorizer, salt, slot);
  const graceBytes = Buffer.alloc(4); graceBytes.writeUInt32LE(grace);
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM,
    data: Buffer.concat([Buffer.from([1]), unsigned64(salt), unsigned64(deposit), graceBytes, unsigned64(slot), distribution(receiver)]),
    keys: [
      meta(payer, true, true), meta(feePayer, true, true), meta(feePayer), meta(mint), meta(authorizer),
      meta(channel, true), meta(associatedTokenAddress(mint, payer, tokenProgram), true),
      meta(associatedTokenAddress(mint, channel, tokenProgram), true), meta(tokenProgram),
      meta(SystemProgram.programId), meta(SYSVAR_RENT_PUBKEY), meta(ASSOCIATED_TOKEN_PROGRAM_ID),
      meta(EVENT_AUTHORITY), meta(CHANNEL_PROGRAM),
    ],
  });
}
export function topUpInstruction(binding: ChannelBinding, amount: bigint): TransactionInstruction {
  if (amount < 1n) return channelError("amount");
  const { payer, mint, tokenProgram } = binding;
  const channel = channelAddress(payer, binding.feePayer, mint, binding.authorizer, binding.salt, binding.slot);
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.concat([Buffer.from([3]), unsigned64(amount)]),
    keys: [meta(payer, true, true), meta(channel, true), meta(associatedTokenAddress(mint, payer, tokenProgram), true),
      meta(associatedTokenAddress(mint, channel, tokenProgram), true), meta(mint), meta(tokenProgram)],
  });
}
export function settleInstruction(channel: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.from([2]),
    keys: [meta(channel, true), meta(SYSVAR_INSTRUCTIONS_PUBKEY)],
  });
}
export function finalizeInstruction(channel: PublicKey): TransactionInstruction {
  return new TransactionInstruction({ programId: CHANNEL_PROGRAM, data: Buffer.from([6]), keys: [meta(channel, true)] });
}
export function ed25519VoucherInstruction(authorizer: PublicKey, signature: Uint8Array, message: Buffer): TransactionInstruction {
  if (signature.length !== 64 || message.length !== 50) return channelError("voucher");
  const header = Buffer.alloc(16);
  header[0] = 1;
  [48, 0xffff, 16, 0xffff, 112, 50, 0xffff].forEach((v, i) => header.writeUInt16LE(v, 2 + i * 2));
  return new TransactionInstruction({
    programId: ED25519_PROGRAM, keys: [],
    data: Buffer.concat([header, authorizer.toBuffer(), Buffer.from(signature), message]),
  });
}
export function sealInstruction(channel: PublicKey, feePayer: PublicKey, hasVoucher: boolean): TransactionInstruction {
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.from([4, Number(hasVoucher)]),
    keys: [meta(feePayer, false, true), meta(channel, true), meta(SYSVAR_INSTRUCTIONS_PUBKEY)],
  });
}
export function distributeInstruction(binding: ChannelBinding, treasury: PublicKey): TransactionInstruction {
  const { payer, feePayer, mint, authorizer, receiver, tokenProgram, salt, slot } = binding;
  const channel = channelAddress(payer, feePayer, mint, authorizer, salt, slot);
  const ata = (owner: PublicKey) => associatedTokenAddress(mint, owner, tokenProgram);
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.concat([Buffer.from([7]), distribution(receiver)]),
    keys: [meta(channel, true), meta(payer, true), meta(feePayer, true), meta(ata(channel), true),
      meta(ata(payer), true), meta(ata(feePayer), true), meta(ata(treasury), true), meta(mint), meta(tokenProgram),
      meta(EVENT_AUTHORITY), meta(CHANNEL_PROGRAM), meta(ata(receiver), true)],
  });
}
export function requestCloseInstruction(channel: PublicKey, payer: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.from([5]), keys: [meta(payer, false, true), meta(channel, true)],
  });
}
export function reclaimInstruction(channel: PublicKey, feePayer: PublicKey): TransactionInstruction {
  return new TransactionInstruction({
    programId: CHANNEL_PROGRAM, data: Buffer.from([9]), keys: [meta(channel, true), meta(feePayer, true)],
  });
}
export interface ChannelState {
  status: number;
  salt: bigint;
  deposit: bigint;
  settled: bigint;
  payout: bigint;
  closureStartedAt: bigint;
  grace: number;
  distributionHash: Buffer;
  payer: PublicKey;
  feePayer: PublicKey;
  authorizer: PublicKey;
  mint: PublicKey;
  rentPayer: PublicKey;
  slot: bigint;
}
export function decodeChannel(data: Buffer): ChannelState {
  if (data.length !== 256 || data[0] !== 1 || data[1] !== 1 || data[3]! > 3) return channelError("state");
  const state: ChannelState = {
    status: data[3]!, salt: data.readBigUInt64LE(4), deposit: data.readBigUInt64LE(12),
    settled: data.readBigUInt64LE(20), payout: data.readBigUInt64LE(28), closureStartedAt: data.readBigInt64LE(36),
    grace: data.readUInt32LE(52), distributionHash: data.subarray(56, 88),
    payer: new PublicKey(data.subarray(88, 120)), feePayer: new PublicKey(data.subarray(120, 152)),
    authorizer: new PublicKey(data.subarray(152, 184)), mint: new PublicKey(data.subarray(184, 216)),
    rentPayer: new PublicKey(data.subarray(216, 248)), slot: data.readBigUInt64LE(248),
  };
  if (state.payout > state.settled || state.settled > state.deposit) return channelError("state");
  return state;
}
export async function checkChannel(state: ChannelState, binding: ChannelBinding, deposit?: bigint): Promise<void> {
  if (!state.payer.equals(binding.payer) || !state.feePayer.equals(binding.feePayer) ||
      !state.rentPayer.equals(binding.feePayer) || !state.authorizer.equals(binding.authorizer) ||
      !state.mint.equals(binding.mint) || state.salt !== binding.salt || state.slot !== binding.slot ||
      state.grace !== binding.grace || !state.distributionHash.equals(await distributionHash(binding.receiver)) ||
      (deposit !== undefined && state.deposit !== deposit)) return channelError("state_binding");
}
