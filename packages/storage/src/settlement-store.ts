import { randomHex } from "@x402-typescript/core";
import type { SettlementStore } from "@x402-typescript/core";
import { JsonFileStore } from "./json-file-store.js";

type Entry = { token: string; until: number; pending: boolean; reference?: string };

export class FileSettlementStore implements SettlementStore {
  private readonly files: JsonFileStore<Entry>;

  constructor(directory: string, lockTimeoutMs = 60_000) {
    this.files = new JsonFileStore(directory, { busyCode: "settlement_store_busy", lockTimeoutMs });
  }

  private update<T>(key: string, action: (entry: Entry | undefined) => { entry?: Entry; result: T }): Promise<T> {
    return this.files.update(key, (current) => {
      const { entry, result } = action(current);
      return { ...(entry ? { record: entry } : {}), result };
    });
  }

  claim(key: string, current: number, until: number): Promise<string | undefined> {
    return this.update(key, (entry) => {
      if (!Number.isSafeInteger(current) || !Number.isSafeInteger(until) || until < current || (entry && entry.until >= current)) {
        return { ...(entry ? { entry } : {}), result: undefined };
      }
      const token = randomHex();
      return { entry: { token, until, pending: false }, result: token };
    });
  }

  resume(key: string, current: number): Promise<string | undefined> {
    return this.update(key, (entry) => {
      if (!entry?.pending || entry.until < current) return { ...(entry ? { entry } : {}), result: undefined };
      const token = randomHex();
      return { entry: { ...entry, token, pending: false }, result: token };
    });
  }

  isPending(key: string, current: number): Promise<boolean> {
    return this.update(key, (entry) => ({ ...(entry ? { entry } : {}), result: !!entry?.pending && entry.until >= current }));
  }

  markPending(key: string, token: string, reference?: string): Promise<void> {
    return this.update(key, (entry) => ({
      ...(entry ? { entry: entry.token === token ? { ...entry, pending: true, ...(reference === undefined ? {} : { reference }) } : entry } : {}), result: undefined,
    }));
  }

  reference(key: string): Promise<string | undefined> {
    return this.update(key, (entry) => ({ ...(entry ? { entry } : {}), result: entry?.reference }));
  }

  release(key: string, token: string): Promise<void> {
    return this.update(key, (entry) => ({
      ...(entry && entry.token !== token ? { entry } : {}), result: undefined,
    }));
  }
}
