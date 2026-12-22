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

  async claim(key: string, current: number, until: number): Promise<string | undefined> {
    const entry = this.entries.get(key);
    if (!Number.isSafeInteger(current) || !Number.isSafeInteger(until) || until < current || (entry && entry.until >= current)) return undefined;
    const token = randomHex();
    this.entries.set(key, { token, until, pending: false });
    if (this.entries.size > 4096) for (const [name, item] of this.entries) if (item.until < current) this.entries.delete(name);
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
