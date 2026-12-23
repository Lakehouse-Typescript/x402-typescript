import { errorCode } from "./errors.js";
import { randomHex } from "./proof.js";

export interface SettlementStore {
  claim(key: string, current: number, until: number): Promise<string | undefined>;
  resume(key: string, current: number): Promise<string | undefined>;
  markPending(key: string, token: string, reference?: string): Promise<void>;
  isPending(key: string, current: number): Promise<boolean>;
  reference(key: string): Promise<string | undefined>;
  release(key: string, token: string): Promise<void>;
}

type Entry = { token: string; until: number; pending: boolean; reference?: string };

export class MemorySettlementStore implements SettlementStore {
  private readonly entries = new Map<string, Entry>();
  private purgeAt = 4096;

  async claim(key: string, current: number, until: number): Promise<string | undefined> {
    const entry = this.entries.get(key);
    if (!Number.isSafeInteger(current) || !Number.isSafeInteger(until) || until < current || (entry && entry.until >= current)) return undefined;
    const token = randomHex();
    this.entries.set(key, { token, until, pending: false });
    if (this.entries.size > this.purgeAt) {
      for (const [name, item] of this.entries) if (item.until < current) this.entries.delete(name);
      this.purgeAt = Math.max(4096, this.entries.size * 2);
    }
    return token;
  }

  async resume(key: string, current: number): Promise<string | undefined> {
    const entry = this.entries.get(key);
    if (!entry?.pending || entry.until < current) return undefined;
    const token = randomHex();
    this.entries.set(key, { ...entry, token, pending: false });
    return token;
  }

  async isPending(key: string, current: number): Promise<boolean> {
    const entry = this.entries.get(key);
    return !!entry?.pending && entry.until >= current;
  }

  async markPending(key: string, token: string, reference?: string): Promise<void> {
    const entry = this.entries.get(key);
    if (entry?.token === token) {
      entry.pending = true;
      if (reference !== undefined) entry.reference = reference;
    }
  }

  async reference(key: string): Promise<string | undefined> { return this.entries.get(key)?.reference; }

  async release(key: string, token: string): Promise<void> {
    if (this.entries.get(key)?.token === token) this.entries.delete(key);
  }
}

/** The error code of a submission that may or may not have reached the network, with no transaction to look for. */
export const outcomeUnknown = "settlement_outcome_unknown";

/**
 * Sends one transaction for each key. What was sent is recorded before its outcome is known, so a repeated request,
 * also one that reaches another process with the same store, looks that transaction up. One request gets the outcome.
 */
export class SentTransactions {
  /** Transactions that the store could not record after sending. Their claims are still held here. */
  private readonly unrecorded = new Map<string, { token: string; reference: string }>();

  constructor(private readonly store: SettlementStore, private readonly now: () => number) {}

  /** The reference of a sent transaction whose outcome no request has collected yet. */
  async find(key: string): Promise<string | undefined> {
    const held = this.unrecorded.get(key);
    if (held) {
      this.unrecorded.delete(key);
      try { await this.store.markPending(key, held.token, held.reference); }
      catch { this.unrecorded.set(key, held); return held.reference; }
    }
    return await this.store.isPending(key, this.now()) ? this.store.reference(key) : undefined;
  }

  /** Returns the reference that `submit` gives, or undefined when the key is already taken. */
  async send(key: string, until: number, submit: () => Promise<string>): Promise<string | undefined> {
    const token = await this.store.claim(key, this.now(), until);
    if (!token) return undefined;
    this.unrecorded.delete(key);
    let reference: string;
    try { reference = await submit(); }
    catch (error) {
      if (errorCode(error, "") !== outcomeUnknown) await this.store.release(key, token).catch(() => { /* The claim expires on its own. */ });
      throw error;
    }
    try { await this.store.markPending(key, token, reference); }
    catch { this.unrecorded.set(key, { token, reference }); }
    return reference;
  }

  /** True for the one request that may report the outcome. `reusable` frees the key for another transaction. */
  async collect(key: string, reference: string, reusable: boolean): Promise<boolean> {
    const held = this.unrecorded.get(key);
    let token = held?.token;
    if (held) {
      if (held.reference !== reference) return false;
      this.unrecorded.delete(key);
    } else {
      if (await this.store.reference(key) !== reference) return false;
      token = await this.store.resume(key, this.now());
      if (!token) return false;
      if (await this.store.reference(key) !== reference) {
        // The key was freed and used again in between, so this outcome belongs to someone else.
        await this.store.markPending(key, token);
        return false;
      }
    }
    if (reusable) await this.store.release(key, token!).catch(() => { /* The claim expires on its own. */ });
    return true;
  }
}
