import {
  Connection, PublicKey, SystemProgram, TransactionInstruction, TransactionMessage, VersionedTransaction,
} from "@solana/web3.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { isObject, PaymentError } from "@x402-typescript/core";
import type { Network, ProofNetwork, ProofTransaction, ProofTransfer } from "@x402-typescript/core";
import { ASSOCIATED_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID, associatedTokenAddress,
  createAssociatedTokenAccountIdempotentInstruction, createTransferCheckedInstruction, mintDecimals } from "./token.js";
import { broadcast } from "./settlement.js";
import type { SolanaSigner } from "./index.js";

export interface SolanaInstrumentOptions {
  network: Network;
  connection: Connection;
  wallet?: SolanaSigner;
  createRecipientAta?: boolean;
  memoRequired?: boolean;
}
const memoProgram = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
function fail(): never { throw new PaymentError("invalid_exact_solana_transaction_proof"); }
function key(value: string): PublicKey {
  try { const k = new PublicKey(value); if (k.toBase58() !== value) return fail(); return k; } catch { return fail(); }
}
function signature(value: string): string {
  try { const bytes = bs58.decode(value); if (bytes.length === 64 && bs58.encode(bytes) === value) return value; }
  catch { /* Reported below. */ }
  throw new PaymentError("invalid_exact_transaction_proof_payload");
}
function amount(value: string): bigint {
  if (!/^[1-9][0-9]{0,19}$/.test(value)) return fail();
  const n = BigInt(value); if (n >= 1n << 64n) return fail(); return n;
}
export function solanaInstrumentNetwork(options: SolanaInstrumentOptions): ProofNetwork {
  const { network, connection, wallet } = options;
  if (!/^solana:[1-9A-HJ-NP-Za-km-z]{32}$/.test(network)) return fail();
  const asset = (v: string) => v === "native" ? v : key(v).toBase58();
  function memo(value: string): string {
    if (typeof value !== "string" || !value) return fail();
    const bytes = new TextEncoder().encode(value);
    if (bytes.length > 256 || new TextDecoder("utf-8", { fatal: true }).decode(bytes) !== value) return fail();
    return value;
  }
  function reference(req: Parameters<NonNullable<ProofNetwork["submit"]>>[0]): string | undefined {
    const value = req.extra?.depositMemo;
    if (value === undefined) return options.memoRequired ? fail() : undefined;
    return typeof value === "string" ? memo(value) : fail();
  }
  async function chain() { if ((await connection.getGenesisHash()).slice(0, 32) !== network.slice(7)) return fail(); }
  return {
    network, modes: ["instrument"], requiresMemo: options.memoRequired ?? false, canonicalMemo: memo,
    canonicalAddress: (v) => key(v).toBase58(), canonicalAsset: asset, canonicalTransaction: signature,
    ...(wallet ? { async submit(req) {
      if (req.network !== network) return fail();
      const note = reference(req);
      await chain();
      const payer = wallet.address, recipient = key(req.payTo), n = amount(req.amount), a = asset(req.asset);
      if (payer.equals(recipient)) return fail();
      const instructions = [];
      if (a === "native") instructions.push(SystemProgram.transfer({ fromPubkey: payer, toPubkey: recipient, lamports: n }));
      else {
        const mint = key(a), info = await connection.getAccountInfo(mint, "finalized");
        if (!info || (!info.owner.equals(TOKEN_PROGRAM_ID) && !info.owner.equals(TOKEN_2022_PROGRAM_ID))) return fail();
        const program = info.owner, decimals = mintDecimals(info.data, program);
        const source = associatedTokenAddress(mint, payer, program), destination = associatedTokenAddress(mint, recipient, program);
        const destinationInfo = await connection.getAccountInfo(destination, "finalized");
        if (!destinationInfo) {
          if (!options.createRecipientAta) return fail();
          instructions.push(createAssociatedTokenAccountIdempotentInstruction(payer, destination, recipient, mint, program, ASSOCIATED_TOKEN_PROGRAM_ID));
        } else if (!destinationInfo.owner.equals(program) || destinationInfo.data.length < 165 ||
            !destinationInfo.data.subarray(0, 32).equals(mint.toBuffer()) ||
            !destinationInfo.data.subarray(32, 64).equals(recipient.toBuffer()) || destinationInfo.data[108] !== 1) return fail();
        instructions.push(createTransferCheckedInstruction(source, mint, destination, payer, n, decimals, [], program));
      }
      if (note !== undefined) instructions.push(new TransactionInstruction({ programId: memoProgram, keys: [], data: Buffer.from(note) }));
      const block = await connection.getLatestBlockhash("finalized");
      const tx = new VersionedTransaction(new TransactionMessage({ payerKey: payer, recentBlockhash: block.blockhash, instructions }).compileToV0Message());
      const message = Buffer.from(tx.message.serialize()), signed = await wallet.sign(tx);
      if (!message.equals(Buffer.from(signed.message.serialize())) || signed.signatures.length !== 1 ||
          !nacl.sign.detached.verify(message, signed.signatures[0]!, payer.toBytes())) return fail();
      const id = bs58.encode(signed.signatures[0]!);
      if (!await broadcast(connection, signed.serialize())) throw new PaymentError("transaction_failed");
      return { transactionId: id, payer: payer.toBase58() };
    } } : {}),
    async transaction(id, req): Promise<ProofTransaction | undefined> {
      if (req.network !== network) return fail();
      const note = reference(req);
      await chain(); signature(id);
      const a = asset(req.asset), recipient = key(req.payTo).toBase58(), required = amount(req.amount);
      const tx = await connection.getParsedTransaction(id, { commitment: "finalized", maxSupportedTransactionVersion: 0 });
      if (!tx) {
        const status = (await connection.getSignatureStatuses([id], { searchTransactionHistory: true })).value[0];
        if (!status) return undefined;
        return { state: status.err ? "failed" : "pending", blockTime: 0, transfers: [] };
      }
      if (!tx.meta || tx.meta.err) return { state: "failed", blockTime: tx.blockTime ?? 0, transfers: [] };
      if (!Number.isSafeInteger(tx.blockTime) || tx.blockTime === null) return { state: "pending", blockTime: 0, transfers: [] };
      const keys = tx.transaction.message.accountKeys, transfers: ProofTransfer[] = [];
      if (note !== undefined) {
        const memos = tx.transaction.message.instructions.filter((ix) => ix.programId.equals(memoProgram));
        if (memos.length !== 1) return { state: "final", blockTime: tx.blockTime!, transfers: [] };
        const ix = memos[0]!;
        let text: string | undefined;
        try {
          if ("parsed" in ix && typeof ix.parsed === "string") text = ix.parsed;
          else if ("data" in ix) text = new TextDecoder("utf-8", { fatal: true }).decode(bs58.decode(ix.data));
        } catch { return { state: "final", blockTime: tx.blockTime!, transfers: [] }; }
        if (text !== note) return { state: "final", blockTime: tx.blockTime!, transfers: [] };
      }
      const instructions = [...tx.transaction.message.instructions, ...(tx.meta.innerInstructions ?? []).flatMap((i) => i.instructions)];
      const signed = (address: string) => keys.some((k) => k.signer && k.pubkey.toBase58() === address);
      const at = (index: number) => keys[index]?.pubkey.toBase58();
      if (a === "native") {
        for (const ix of instructions) {
          if (!ix.programId.equals(SystemProgram.programId) || !("parsed" in ix) || !isObject(ix.parsed) ||
              ix.parsed.type !== "transfer" || !isObject(ix.parsed.info)) continue;
          const info = ix.parsed.info;
          if (typeof info.source !== "string" || typeof info.destination !== "string" || info.destination !== recipient ||
              info.source === recipient || !signed(info.source) || typeof info.lamports !== "number" ||
              !Number.isSafeInteger(info.lamports) || info.lamports < 1) continue;
          const moved = BigInt(info.lamports) < required ? BigInt(info.lamports) : required;
          const si = keys.findIndex((k) => k.pubkey.toBase58() === info.source), di = keys.findIndex((k) => k.pubkey.toBase58() === recipient);
          const before = tx.meta.preBalances[di], after = tx.meta.postBalances[di], sb = tx.meta.preBalances[si], sa = tx.meta.postBalances[si];
          if ([before, after, sb, sa].some((n) => !Number.isSafeInteger(n)) || BigInt(after! - before!) < moved ||
              BigInt(sb! - sa!) < moved) continue;
          transfers.push({ asset: a, from: info.source, to: recipient, amount: String(info.lamports), ...(note === undefined ? {} : { memo: note }) });
        }
      } else {
        const pre = new Map((tx.meta.preTokenBalances ?? []).map((b) => [b.accountIndex, b]));
        const post = new Map((tx.meta.postTokenBalances ?? []).map((b) => [b.accountIndex, b]));
        const index = new Map(keys.map((k, i) => [k.pubkey.toBase58(), i]));
        for (const ix of instructions) {
          if ((!ix.programId.equals(TOKEN_PROGRAM_ID) && !ix.programId.equals(TOKEN_2022_PROGRAM_ID)) ||
              !("parsed" in ix) || !isObject(ix.parsed) || !["transfer", "transferChecked"].includes(String(ix.parsed.type)) ||
              !isObject(ix.parsed.info)) continue;
          const info = ix.parsed.info;
          if (typeof info.source !== "string" || typeof info.destination !== "string" || typeof info.authority !== "string" ||
              !signed(info.authority)) continue;
          const si = index.get(info.source), di = index.get(info.destination);
          if (si === undefined || di === undefined || si === di) continue;
          const source = pre.get(si), dest = post.get(di), sp = post.get(si), dp = pre.get(di);
          if (!source || !dest || source.mint !== a || dest.mint !== a || source.owner !== info.authority ||
              dest.owner !== recipient || source.owner === recipient || (source.programId && source.programId !== ix.programId.toBase58()) ||
              (dest.programId && dest.programId !== ix.programId.toBase58()) || !at(si) || !at(di)) continue;
          const raw = isObject(info.tokenAmount) ? info.tokenAmount.amount : info.amount;
          if (typeof raw !== "string" || !/^[0-9]{1,20}$/.test(raw)) continue;
          const n = BigInt(raw);
          try {
            if (!n || BigInt(source.uiTokenAmount.amount) - BigInt(sp?.uiTokenAmount.amount ?? "0") < n ||
                BigInt(dest.uiTokenAmount.amount) - BigInt(dp?.uiTokenAmount.amount ?? "0") < n) continue;
          } catch { continue; }
          transfers.push({ asset: a, from: info.authority, to: recipient, amount: raw, ...(note === undefined ? {} : { memo: note }) });
        }
      }
      return { state: "final", blockTime: tx.blockTime!, transfers,
        ...(keys[0] ? { submittedBy: keys[0].pubkey.toBase58() } : {}) };
    },
  };
}
