import { type Connection, type PublicKey, type VersionedTransactionResponse } from "@solana/web3.js";
import { MemorySettlementStore } from "@x402-typescript/core";
import type { ProofStore, SettlementStore } from "@x402-typescript/core";
import bs58 from "bs58";
import nacl from "tweetnacl";

const lookups = 5, lookupMs = 400;

export type SolanaLanding = { state: "confirmed"; transaction: VersionedTransactionResponse } | { state: "failed" } | { state: "pending" };

class ClaimSettlementStore extends MemorySettlementStore {
  private readonly released = new Set<string>();
  constructor(private readonly claims: ProofStore) { super(); }

  override async claim(key: string, current: number, until: number): Promise<string | undefined> {
    const token = await super.claim(key, current, until);
    if (!token) return undefined;
    let claimed = false;
    try { claimed = this.released.delete(key) || await this.claims.claim(key, until); }
    finally { if (!claimed) await super.release(key, token); }
    return claimed ? token : undefined;
  }

  override async release(key: string, token: string): Promise<void> {
    await super.release(key, token);
    this.released.add(key);
    if (this.released.size > 4096) for (const oldest of this.released) { this.released.delete(oldest); break; }
  }
}

/** A plain claim store can only record a payment as used, so its pending payments are tracked in this process. */
export function solanaSettlementStore(store: ProofStore | SettlementStore): SettlementStore {
  return "resume" in store ? store : new ClaimSettlementStore(store);
}

/** Returns false only when the node refused the transaction before broadcasting it. */
export async function broadcast(connection: Connection, bytes: Uint8Array): Promise<boolean> {
  try { await connection.sendRawTransaction(bytes, { skipPreflight: false, maxRetries: 2 }); }
  catch (error) {
    // The application may load its own copy of web3.js, so its error class cannot be compared.
    const refused = error instanceof Error && "transactionError" in error;
    return !refused || /already been processed/i.test(error.message);
  }
  return true;
}

export async function landed(connection: Connection, signature: string, feePayer: PublicKey): Promise<SolanaLanding> {
  try { if ((await connection.confirmTransaction(signature, "confirmed")).value.err) return { state: "failed" }; }
  catch { /* The ledger lookup below decides. */ }
  for (let i = 0; i < lookups; i++) {
    if (i) await new Promise<void>((resolve) => setTimeout(resolve, lookupMs));
    try {
      const transaction = await connection.getTransaction(signature, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
      if (!transaction?.meta) continue;
      if (transaction.meta.err) return { state: "failed" };
      return nacl.sign.detached.verify(transaction.transaction.message.serialize(), bs58.decode(signature), feePayer.toBytes())
        ? { state: "confirmed", transaction } : { state: "pending" };
    } catch { /* The node may not have indexed the transaction yet. */ }
  }
  return { state: "pending" };
}
