import type { BatchChannelConfig, BatchVoucher } from "./batch-codec.js";

export interface BatchReservation {
  ceiling: string;
  expiresAt: number;
  type: "deposit" | "voucher" | "authorization" | "refund";
  requestId?: string;
}
export interface BatchOperation {
  ceiling: string;
  expiresAt: number;
  status: "running" | "done";
}
export interface BatchChannelRecord {
  config: BatchChannelConfig;
  charged: string;
  count: number;
  latest?: BatchVoucher;
  closing?: boolean;
  reservations: Record<string, BatchReservation>;
  operations: Record<string, BatchOperation>;
}
export interface BatchChannelStore {
  update<T>(key: string, action: (current: BatchChannelRecord | undefined) => Promise<{ record?: BatchChannelRecord; result: T }>): Promise<T>;
}
export class MemoryBatchChannelStore implements BatchChannelStore {
  private readonly records = new Map<string, BatchChannelRecord>();
  private readonly locks = new Map<string, Promise<void>>();
  async update<T>(key: string, action: (current: BatchChannelRecord | undefined) => Promise<{ record?: BatchChannelRecord; result: T }>): Promise<T> {
    const previous = this.locks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const turn = new Promise<void>((resolve) => { release = resolve; });
    const tail = previous.then(() => turn);
    this.locks.set(key, tail);
    await previous;
    try {
      const current = this.records.get(key);
      const { record, result } = await action(current && structuredClone(current));
      if (record) this.records.set(key, structuredClone(record)); else this.records.delete(key);
      return result;
    } finally { release(); if (this.locks.get(key) === tail) this.locks.delete(key); }
  }
}
