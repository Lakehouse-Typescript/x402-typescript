import {
  ComputeBudgetProgram, type AccountInfo, type Connection, type MessageV0, type PublicKey,
  TransactionInstruction, TransactionMessage, VersionedTransaction, type VersionedTransactionResponse,
} from "@solana/web3.js";
import { associatedTokenAddress, broadcast, landed, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID } from "@x402-typescript/solana";
import type { SolanaSigner } from "@x402-typescript/solana";
import { PaymentError, randomHex, type SettlementStore } from "@x402-typescript/core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import nacl from "tweetnacl";
import {
  CHANNEL_PROGRAM, LIGHTHOUSE_PROGRAM, MEMO_PROGRAM, OPEN_SLOT_WINDOW, channelAddress, channelError, decodeChannel,
  openInstruction, publicKey, type ChannelBinding, type ChannelState,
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
  memo?: string, bindingMemo?: string, recentBlockhash?: unknown,
): Promise<string> {
  if (!wallet.address.equals(binding.payer)) return channelError("payer");
  let blockhash: string | undefined;
  try { if (recentBlockhash !== undefined) blockhash = publicKey(recentBlockhash).toBase58(); } catch { /* Fetch a current blockhash. */ }
  blockhash ??= (await connection.getLatestBlockhash("confirmed")).blockhash;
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
  connection: Connection, binding: ChannelBinding, deposit: bigint, wallet: SolanaSigner, memo?: string, recentBlockhash?: unknown,
): Promise<string> {
  return buildSetup(connection, binding, openInstruction(binding, deposit), wallet, memo, undefined, recentBlockhash);
}
function matchesInstruction(ix: TransactionInstruction, expected: TransactionInstruction): boolean {
  if (!ix.programId.equals(expected.programId) || !ix.data.equals(expected.data) || ix.keys.length !== expected.keys.length) return false;
  return ix.keys.every((key, i) => key.pubkey.equals(expected.keys[i]!.pubkey));
}
export function inspectSetup(
  encoded: unknown, binding: ChannelBinding, expected: TransactionInstruction, memo?: string, bindingMemo?: string,
  memoPolicy: "required" | "optional" | "any" = "required",
): VersionedTransaction {
  if (typeof encoded !== "string" || encoded.length > 5464 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return channelError("transaction");
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.toString("base64") !== encoded) return channelError("transaction");
  // A version 1 transaction starts with its message; earlier formats put the signatures first.
  if ((bytes[0]! < 0x80 ? bytes[1 + bytes[0]! * 64] ?? 0 : bytes[0]!) > 0x80) throw new PaymentError("unsupported_transaction_version");
  if (bytes.length > 1232) return channelError("transaction_size");
  let tx: VersionedTransaction;
  try { tx = VersionedTransaction.deserialize(bytes); } catch { return channelError("transaction"); }
  if (tx.version !== 0) throw new PaymentError("unsupported_transaction_version");
  if (tx.message.addressTableLookups.length) return channelError("transaction");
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
  let opened = false, memoCount = 0, guards = 0, bound = false, budgetLimit = false, budgetPrice = false;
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
    if (program.equals(LIGHTHOUSE_PROGRAM) && opened && guards < 3 && !accounts.some((key) => key.equals(binding.feePayer))) {
      permit(LIGHTHOUSE_PROGRAM); accounts.forEach((key) => permit(key));
      guards++; continue;
    }
    if (program.equals(MEMO_PROGRAM) && opened && !accounts.length) {
      permit(MEMO_PROGRAM);
      if (bindingMemo !== undefined && data.equals(Buffer.from(bindingMemo, "utf8")) && !bound) {
        bound = true; continue;
      }
      if (memo !== undefined ? memoCount > 0 || !data.equals(Buffer.from(memo, "utf8"))
        : memoPolicy !== "any" && (memoCount > 0 || (memoPolicy === "required" && !/^[0-9a-f]{32,}$/i.test(data.toString("utf8"))))) return channelError("memo");
      memoCount++; continue;
    }
    return channelError("instruction");
  }
  if (guards + memoCount > 4) return channelError("instruction");
  const memoRequired = memoPolicy === "required" || (memoPolicy === "any" && memo !== undefined);
  if (!opened || (memoRequired && memoCount !== 1) || (bindingMemo !== undefined && !bound)) return channelError("transaction");
  for (let i = 0; i < keys.length; i++) {
    const allowed = permitted.get(keys[i]!.toBase58());
    if (!allowed || message.isAccountWritable(i) !== allowed.writable || message.isAccountSigner(i) !== allowed.signer) return channelError("privileges");
  }
  if (new Set(keys.map((key) => key.toBase58())).size !== keys.length || keys.length !== permitted.size) return channelError("privileges");
  return tx;
}
export function inspectOpen(encoded: unknown, binding: ChannelBinding, deposit: bigint, memo?: string): VersionedTransaction {
  return inspectSetup(encoded, binding, openInstruction(binding, deposit), memo, undefined, "any");
}
/** Facilitators compare the slot with their own, possibly older, view of the chain. */
export async function chooseOpenSlot(connection: Connection, hint: unknown): Promise<number> {
  const current = await connection.getSlot("finalized");
  return Number.isSafeInteger(hint) && Number(hint) > 0 && current - Number(hint) < 1200 ? Math.min(current, Number(hint)) : current;
}
export async function checkOpenSlot(connection: Connection, slot: bigint): Promise<void> {
  const current = BigInt(await connection.getSlot("confirmed"));
  if (slot > current || current - slot > OPEN_SLOT_WINDOW) return channelError("open_slot");
}
async function signTransaction(sponsor: SolanaSigner, tx: VersionedTransaction, allowPayerSignature: boolean): Promise<{ signature: string; bytes: Uint8Array }> {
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
  return { signature: bs58.encode(signed.signatures[0]), bytes: signed.serialize() };
}
/** A failed submission without a signature never reached the network. */
export interface Submission { state: "confirmed" | "failed" | "pending"; signature: string; transaction?: VersionedTransactionResponse }
export async function signAndSubmit(
  connection: Connection, sponsor: SolanaSigner, tx: VersionedTransaction, allowPayerSignature = false,
): Promise<Submission> {
  const { signature, bytes } = await signTransaction(sponsor, tx, allowPayerSignature);
  if (!await broadcast(connection, bytes)) return { state: "failed", signature: "" };
  return { state: (await landed(connection, signature, sponsor.address)).state, signature };
}
export interface SubmitOnce {
  connection: Connection;
  sponsor: SolanaSigner;
  store: SettlementStore;
  key: string;
  detail: string;
  now: number;
  /** Seconds a sent transaction stays reconcilable. */
  retention?: number;
  /** Runs before the key is claimed, and only when nothing was sent for it yet. */
  check(): Promise<void>;
  build(): Promise<VersionedTransaction>;
  /** Reads the state the transaction leaves behind; false means the node does not show it yet. */
  confirm?(): Promise<boolean>;
  allowPayerSignature?: boolean;
}
const blockhashLifetime = 120;
/** Sends one transaction per key. Repeating the call reconciles that transaction, and one caller gets its result. */
export async function submitOnce(options: SubmitOnce): Promise<Submission> {
  const { connection, sponsor, store, key, detail, now } = options;
  let token = await store.resume(key, now), signature = "", sentAt = now;
  if (token) {
    const [sent = "", time, ...rest] = (await store.reference(key) ?? "").split(":");
    if (!sent || rest.join(":") !== detail) { await store.markPending(key, token); throw new PaymentError("duplicate_settlement"); }
    signature = sent; sentAt = Number(time);
  } else {
    await options.check();
    token = await store.claim(key, now, now + (options.retention ?? blockhashLifetime));
    if (!token) throw new PaymentError("duplicate_settlement");
    try {
      const signed = await signTransaction(sponsor, await options.build(), options.allowPayerSignature === true);
      signature = signed.signature;
      await store.markPending(key, token, signature + ":" + now + ":" + detail);
      if (!await broadcast(connection, signed.bytes)) { await store.release(key, token); return { state: "failed", signature: "" }; }
    } catch (error) { await store.release(key, token); throw error; }
    token = undefined;
  }
  const result = await landed(connection, signature, sponsor.address);
  let { state } = result;
  if (state === "confirmed" && options.confirm) {
    let shown = false;
    for (let i = 0; i < 5 && !shown; i++) {
      if (i) await new Promise<void>((resolve) => setTimeout(resolve, 400));
      try { shown = await options.confirm(); } catch { /* The next read may reach a node that has caught up. */ }
    }
    if (!shown) state = "pending";
  }
  if (state === "pending") {
    // The network can no longer accept a transaction this old, so a missing one never landed.
    if (token && result.state === "pending" && now - sentAt > blockhashLifetime) { await store.release(key, token); return submitOnce(options); }
    if (token) await store.markPending(key, token);
    return { state, signature };
  }
  token ??= await store.resume(key, now);
  if (!token) throw new PaymentError("duplicate_settlement");
  if (state === "failed") await store.release(key, token);
  return { state, signature, ...(result.state === "confirmed" ? { transaction: result.transaction } : {}) };
}
/** Reads what a confirmed transaction moved into an owner's token account. */
export function receivedAmount(transaction: VersionedTransactionResponse, mint: PublicKey, owner: PublicKey, tokenProgram: PublicKey): bigint | undefined {
  const { meta } = transaction, account = associatedTokenAddress(mint, owner, tokenProgram);
  const index = transaction.transaction.message.staticAccountKeys.findIndex((key) => key.equals(account));
  if (index < 0 || !meta?.preTokenBalances || !meta.postTokenBalances) return undefined;
  const [before, after] = [meta.preTokenBalances, meta.postTokenBalances].map((balances) =>
    BigInt(balances.find((item) => item.accountIndex === index && item.mint === mint.toBase58())?.uiTokenAmount.amount ?? "0"));
  return after! - before!;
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
