import {
  ComputeBudgetProgram, type AccountInfo, type Connection, type MessageV0, type PublicKey,
  TransactionInstruction, TransactionMessage, VersionedTransaction,
} from "@solana/web3.js";
import { associatedTokenAddress, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@x402-typescript/solana";
import type { SolanaSigner } from "@x402-typescript/solana";
import { PaymentError, randomHex } from "@x402-typescript/core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import nacl from "tweetnacl";
import {
  CHANNEL_PROGRAM, MEMO_PROGRAM, OPEN_SLOT_WINDOW, channelAddress, channelError, decodeChannel,
  openInstruction, type ChannelBinding, type ChannelState,
} from "./codec.js";

export interface ChannelConnection {
  network: string;
  connection: Connection;
}
export interface MessageSigner {
  address: PublicKey;
  signMessage(message: Uint8Array): Promise<Uint8Array>;
}
export function messageKeypairSigner(keypair: { publicKey: PublicKey; secretKey: Uint8Array }): MessageSigner {
  return { address: keypair.publicKey, async signMessage(message) { return nacl.sign.detached(message, keypair.secretKey); } };
}
export interface IdentityStore {
  bind(key: string, identity: string): Promise<boolean>;
  get(key: string): Promise<string | undefined>;
}
export class MemoryIdentityStore implements IdentityStore {
  private readonly identities = new Map<string, string>();
  async bind(key: string, identity: string): Promise<boolean> {
    const previous = this.identities.get(key);
    if (previous !== undefined) return previous === identity;
    this.identities.set(key, identity);
    return true;
  }
  async get(key: string): Promise<string | undefined> { return this.identities.get(key); }
}

export async function checkNetwork(config: ChannelConnection): Promise<void> {
  if (!/^solana:[1-9A-HJ-NP-Za-km-z]{32}$/.test(config.network) ||
      (await config.connection.getGenesisHash()).slice(0, 32) !== config.network.slice(7)) {
    throw new PaymentError("invalid_network");
  }
}
function extensions(data: Buffer, allowed: readonly number[]): boolean {
  let pos = 166;
  while (pos < data.length) {
    if (data.length - pos < 2) return data.subarray(pos).every((byte) => byte === 0);
    const type = data.readUInt16LE(pos);
    if (type === 0) return data.subarray(pos).every((byte) => byte === 0);
    if (!allowed.includes(type) || data.length - pos < 4) return false;
    const size = data.readUInt16LE(pos + 2);
    pos += 4 + size;
    if (pos > data.length) return false;
  }
  return true;
}
export async function checkMint(connection: Connection, mint: PublicKey, tokenProgram: PublicKey): Promise<void> {
  if (!tokenProgram.equals(TOKEN_PROGRAM_ID) && !tokenProgram.equals(TOKEN_2022_PROGRAM_ID)) return channelError("token_program");
  const account = await connection.getAccountInfo(mint, "confirmed");
  if (!account || !account.owner.equals(tokenProgram) || account.data.length < 82 || account.data[45] !== 1) return channelError("mint");
  const data = account.data;
  if (data.length !== 82 && (tokenProgram.equals(TOKEN_PROGRAM_ID) || data.length < 166 || data[165] !== 1 ||
      !data.subarray(82, 165).every((byte) => byte === 0) || !extensions(data, [18, 19, 20, 21, 22, 23]))) return channelError("mint");
}
function validAta(info: AccountInfo<Buffer> | null, owner: PublicKey, mint: PublicKey, tokenProgram: PublicKey): boolean {
  if (!info || !info.owner.equals(tokenProgram)) return false;
  const d = info.data;
  if (d.length < 165 || d[108] !== 1 || !d.subarray(0, 32).equals(mint.toBuffer()) ||
      !d.subarray(32, 64).equals(owner.toBuffer())) return false;
  return d.length === 165 || (tokenProgram.equals(TOKEN_2022_PROGRAM_ID) && d[165] === 2 && extensions(d, [7]));
}
export async function checkPayoutAccounts(connection: Connection, binding: ChannelBinding, treasury: PublicKey): Promise<void> {
  const owners = [binding.payer, binding.feePayer, binding.receiver, treasury];
  const addresses = owners.map((owner) => associatedTokenAddress(binding.mint, owner, binding.tokenProgram));
  const accounts = await connection.getMultipleAccountsInfo(addresses, "confirmed");
  if (accounts.some((account, i) => !validAta(account, owners[i]!, binding.mint, binding.tokenProgram))) return channelError("payout_accounts");
}
export async function getChannel(connection: Connection, address: PublicKey): Promise<ChannelState | undefined> {
  const account = await connection.getAccountInfo(address, "confirmed");
  if (!account) return undefined;
  if (!account.owner.equals(CHANNEL_PROGRAM)) return channelError("state_owner");
  return decodeChannel(account.data);
}

export async function buildSetup(
  connection: Connection, binding: ChannelBinding, instruction: TransactionInstruction, wallet: SolanaSigner,
  memo?: string, bindingMemo?: string,
): Promise<string> {
  if (!wallet.address.equals(binding.payer)) return channelError("payer");
  const { blockhash } = await connection.getLatestBlockhash("confirmed");
  const memos = [memo ?? randomHex(16), ...(bindingMemo === undefined ? [] : [bindingMemo])];
  const ix = [instruction, ...memos.map((data) => new TransactionInstruction({
    programId: MEMO_PROGRAM, keys: [], data: Buffer.from(data, "utf8"),
  }))];
  const message = new TransactionMessage({ payerKey: binding.feePayer, recentBlockhash: blockhash, instructions: ix }).compileToV0Message();
  const original = Buffer.from(message.serialize());
  const signed = await wallet.sign(new VersionedTransaction(message));
  const payerIndex = message.staticAccountKeys.findIndex((key) => key.equals(binding.payer));
  if (payerIndex < 0 || !Buffer.from(signed.message.serialize()).equals(original) || !signed.signatures[payerIndex] ||
      !nacl.sign.detached.verify(original, signed.signatures[payerIndex]!, binding.payer.toBytes())) return channelError("signer");
  const bytes = signed.serialize();
  if (bytes.length > 1232) return channelError("transaction_size");
  return Buffer.from(bytes).toString("base64");
}
export function buildOpen(
  connection: Connection, binding: ChannelBinding, deposit: bigint, wallet: SolanaSigner, memo?: string,
): Promise<string> {
  return buildSetup(connection, binding, openInstruction(binding, deposit), wallet, memo);
}
function matchesInstruction(ix: TransactionInstruction, expected: TransactionInstruction): boolean {
  if (!ix.programId.equals(expected.programId) || !ix.data.equals(expected.data) || ix.keys.length !== expected.keys.length) return false;
  return ix.keys.every((key, i) => key.pubkey.equals(expected.keys[i]!.pubkey));
}
export function inspectSetup(
  encoded: unknown, binding: ChannelBinding, expected: TransactionInstruction, memo?: string, bindingMemo?: string, allowMissingMemo = false,
): VersionedTransaction {
  if (typeof encoded !== "string" || encoded.length > 1644 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return channelError("transaction");
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.length > 1232 || bytes.toString("base64") !== encoded) return channelError("transaction");
  let tx: VersionedTransaction;
  try { tx = VersionedTransaction.deserialize(bytes); } catch { return channelError("transaction"); }
  if (tx.version !== 0 || tx.message.addressTableLookups.length) return channelError("transaction_version");
  const message = tx.message as MessageV0, keys = message.staticAccountKeys;
  if (message.header.numRequiredSignatures !== 2 || !keys[0]?.equals(binding.feePayer) ||
      binding.payer.equals(binding.feePayer)) return channelError("signers");
  const payerIndex = keys.findIndex((key) => key.equals(binding.payer));
  if (payerIndex !== 1 || !tx.signatures[payerIndex] ||
      !nacl.sign.detached.verify(message.serialize(), tx.signatures[payerIndex]!, binding.payer.toBytes())) return channelError("signature");
  const permitted = new Map<string, { writable: boolean; signer: boolean }>();
  function permit(key: PublicKey, writable = false, signer = false): void {
    const name = key.toBase58(), old = permitted.get(name);
    permitted.set(name, { writable: writable || !!old?.writable, signer: signer || !!old?.signer });
  }
  expected.keys.forEach((key) => permit(key.pubkey, key.isWritable, key.isSigner));
  permit(binding.feePayer, true, true); permit(CHANNEL_PROGRAM);
  let opened = false, memoCount = 0, bound = false, budgetLimit = false, budgetPrice = false;
  for (const compiled of message.compiledInstructions) {
    const program = keys[compiled.programIdIndex];
    if (!program) return channelError("transaction");
    const accounts = compiled.accountKeyIndexes.map((i) => keys[i] ?? channelError("transaction"));
    const data = Buffer.from(compiled.data);
    if (program.equals(ComputeBudgetProgram.programId) && !opened) {
      permit(ComputeBudgetProgram.programId);
      if (accounts.length) return channelError("compute_budget");
      if (data[0] === 2 && data.length === 5 && !budgetLimit && !budgetPrice) {
        const units = data.readUInt32LE(1);
        if (!units || units > 400_000) return channelError("compute_budget");
        budgetLimit = true;
      } else if (data[0] === 3 && data.length === 9 && !budgetPrice && data.readBigUInt64LE(1) <= 5_000_000n) {
        budgetPrice = true;
      } else return channelError("compute_budget");
      continue;
    }
    if (program.equals(CHANNEL_PROGRAM) && !opened) {
      const ix = new TransactionInstruction({ programId: program, data, keys: accounts.map((pubkey) => ({ pubkey, isSigner: false, isWritable: false })) });
      if (!matchesInstruction(ix, expected)) return channelError("open_instruction");
      opened = true; continue;
    }
    if (program.equals(MEMO_PROGRAM) && opened && !accounts.length && data.length <= 256) {
      permit(MEMO_PROGRAM);
      if (bindingMemo !== undefined && data.equals(Buffer.from(bindingMemo, "utf8")) && !bound) {
        bound = true; continue;
      }
      if (memoCount || (memo !== undefined ? !data.equals(Buffer.from(memo, "utf8")) : !/^[0-9a-f]{32,}$/.test(data.toString("utf8")))) {
        return channelError("memo");
      }
      memoCount++; continue;
    }
    return channelError("instruction");
  }
  if (!opened || (memoCount !== 1 && !(allowMissingMemo && memoCount === 0)) || (bindingMemo !== undefined && !bound)) return channelError("transaction");
  for (let i = 0; i < keys.length; i++) {
    const allowed = permitted.get(keys[i]!.toBase58());
    if (!allowed || message.isAccountWritable(i) !== allowed.writable || message.isAccountSigner(i) !== allowed.signer) return channelError("privileges");
  }
  if (new Set(keys.map((key) => key.toBase58())).size !== keys.length || keys.length !== permitted.size) return channelError("privileges");
  return tx;
}
export function inspectOpen(encoded: unknown, binding: ChannelBinding, deposit: bigint, memo?: string): VersionedTransaction {
  return inspectSetup(encoded, binding, openInstruction(binding, deposit), memo);
}
export async function checkOpenSlot(connection: Connection, slot: bigint): Promise<void> {
  const current = BigInt(await connection.getSlot("confirmed"));
  if (slot > current || current - slot > OPEN_SLOT_WINDOW) return channelError("open_slot");
}
export async function signAndSubmit(
  connection: Connection, sponsor: SolanaSigner, tx: VersionedTransaction, allowPayerSignature = false,
): Promise<{ signature: string; confirmed: boolean }> {
  const message = Buffer.from(tx.message.serialize());
  const keys = tx.message.staticAccountKeys;
  if (!keys[0]?.equals(sponsor.address)) return channelError("signer");
  const original = tx.signatures.map((sig) => Buffer.from(sig));
  const signed = await sponsor.sign(tx);
  if (!Buffer.from(signed.message.serialize()).equals(message) || !signed.signatures[0] ||
      !nacl.sign.detached.verify(message, signed.signatures[0], sponsor.address.toBytes())) return channelError("signer");
  for (let i = 1; i < signed.signatures.length; i++) {
    if (!allowPayerSignature || !original[i]?.equals(Buffer.from(signed.signatures[i]!)) ||
        !nacl.sign.detached.verify(message, signed.signatures[i]!, keys[i]!.toBytes())) return channelError("signer");
  }
  const signature = bs58.encode(signed.signatures[0]);
  try {
    const submitted = await connection.sendRawTransaction(signed.serialize(), { skipPreflight: false, maxRetries: 2 });
    if (submitted !== signature) return { signature, confirmed: false };
    const result = await connection.confirmTransaction(signature, "confirmed");
    if (result.value.err) return { signature, confirmed: false };
    const landed = await connection.getTransaction(signature, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
    return { signature, confirmed: !!landed?.meta && !landed.meta.err &&
      Buffer.from(landed.transaction.message.serialize()).equals(message) };
  } catch { return { signature, confirmed: false }; }
}
export async function buildTransaction(connection: Connection, feePayer: PublicKey, instructions: TransactionInstruction[]): Promise<VersionedTransaction> {
  const { blockhash } = await connection.getLatestBlockhash("confirmed");
  const message = new TransactionMessage({ payerKey: feePayer, recentBlockhash: blockhash, instructions }).compileToV0Message();
  const tx = new VersionedTransaction(message);
  if (tx.serialize().length > 1232) return channelError("transaction_size");
  return tx;
}
export function bindingId(binding: ChannelBinding): PublicKey {
  return channelAddress(binding.payer, binding.feePayer, binding.mint, binding.authorizer, binding.salt, binding.slot);
}
