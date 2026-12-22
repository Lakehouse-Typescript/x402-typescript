import { PublicKey, SystemProgram, TransactionInstruction } from "@solana/web3.js";
import { PaymentError } from "@x402-typescript/core";
import { Buffer } from "buffer";

export const TOKEN_PROGRAM_ID = new PublicKey("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA");
export const TOKEN_2022_PROGRAM_ID = new PublicKey("TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb");
export const ASSOCIATED_TOKEN_PROGRAM_ID = new PublicKey("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL");

export function associatedTokenAddress(mint: PublicKey, owner: PublicKey, program: PublicKey): PublicKey {
  return PublicKey.findProgramAddressSync([owner.toBuffer(), program.toBuffer(), mint.toBuffer()], ASSOCIATED_TOKEN_PROGRAM_ID)[0];
}
export function mintDecimals(data: Buffer, program: PublicKey): number {
  const invalid = () => { throw new PaymentError("invalid_solana_mint"); };
  if (data.length < 82 || data[45] !== 1) return invalid();
  if (program.equals(TOKEN_PROGRAM_ID) && data.length !== 82) return invalid();
  if (data.length !== 82 && (data.length <= 165 || data[165] !== 1)) return invalid();
  return data[44]!;
}
export function createAssociatedTokenAccountIdempotentInstruction(
  payer: PublicKey, account: PublicKey, owner: PublicKey, mint: PublicKey, program: PublicKey, associated: PublicKey,
): TransactionInstruction {
  return new TransactionInstruction({ programId: associated, data: Buffer.from([1]), keys: [
    { pubkey: payer, isSigner: true, isWritable: true }, { pubkey: account, isSigner: false, isWritable: true },
    { pubkey: owner, isSigner: false, isWritable: false }, { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: SystemProgram.programId, isSigner: false, isWritable: false }, { pubkey: program, isSigner: false, isWritable: false },
  ] });
}
export function createTransferCheckedInstruction(
  source: PublicKey, mint: PublicKey, destination: PublicKey, owner: PublicKey, amount: bigint, decimals: number,
  _multiSigners: readonly PublicKey[], program: PublicKey,
): TransactionInstruction {
  const data = Buffer.alloc(10);
  data[0] = 12; data.writeBigUInt64LE(amount, 1); data[9] = decimals;
  return new TransactionInstruction({ programId: program, data, keys: [
    { pubkey: source, isSigner: false, isWritable: true }, { pubkey: mint, isSigner: false, isWritable: false },
    { pubkey: destination, isSigner: false, isWritable: true }, { pubkey: owner, isSigner: true, isWritable: false },
  ] });
}
