import { randomHex } from "@x402-typescript/core";

export interface XrplSettlementStore {
  claim(key: string, currentLedger: number, lastLedger: number): Promise<string | undefined>;
  release(key: string, token: string): Promise<void>;
}

export class MemoryXrplSettlementStore implements XrplSettlementStore {
  private readonly records = new Map<string, { token: string; lastLedger: number }>();

  async claim(key: string, currentLedger: number, lastLedger: number): Promise<string | undefined> {
    const current = this.records.get(key);
    if (lastLedger < currentLedger || (current && current.lastLedger >= currentLedger)) return undefined;
    const token = randomHex();
    this.records.set(key, { token, lastLedger });
    if (this.records.size > 4096) {
      // Records of another network or use count by another clock.
      const kind = key.slice(0, key.lastIndexOf(":") + 1);
      for (const [name, record] of this.records) if (name.startsWith(kind) && record.lastLedger < currentLedger) this.records.delete(name);
    }
    return token;
  }

  async release(key: string, token: string): Promise<void> {
    if (this.records.get(key)?.token === token) this.records.delete(key);
  }
}
