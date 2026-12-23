import { randomHex } from "@x402-typescript/core";
import { JsonFileStore } from "@x402-typescript/storage";
import type { XrplSettlementStore } from "./store.js";

interface RecordEntry { token: string; last: number }

export class FileXrplSettlementStore implements XrplSettlementStore {
  private readonly files: JsonFileStore<RecordEntry>;
  constructor(directory: string, lockTimeoutMs = 60_000) {
    this.files = new JsonFileStore(directory, { busyCode: "xrpl_store_busy", lockTimeoutMs });
  }

  claim(key: string, current: number, last: number): Promise<string | undefined> {
    return this.files.update(key, (record) => {
      if (last < current || (record && record.last >= current)) return { ...(record ? { record } : {}), result: undefined };
      const token = randomHex();
      return { record: { token, last }, result: token };
    });
  }

  release(key: string, token: string): Promise<void> {
    return this.files.update(key, (record) => ({
      ...(record && record.token !== token ? { record } : {}), result: undefined,
    }));
  }
}
