import { JsonFileStore } from "@x402-typescript/storage";

export interface BatchRecord {
  charged: string;
  chargeCount: number;
  latest?: { config: ChannelConfig; voucher: Voucher };
  pending?: { id: string; fingerprint: string; expires: number };
  owner?: string;
}
export interface ChannelConfig {
  payer: `0x${string}`; payerAuthorizer: `0x${string}`; receiver: `0x${string}`;
  receiverAuthorizer: `0x${string}`; token: `0x${string}`; withdrawDelay: number; salt: `0x${string}`;
}
export interface Voucher { channelId: `0x${string}`; maxClaimableAmount: string; signature: `0x${string}` }

export interface BatchStore {
  update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T>;
}

export class MemoryBatchStore implements BatchStore {
  private readonly records = new Map<string, BatchRecord>();
  private readonly locks = new Map<string, Promise<void>>();
  async update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T> {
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

export class FileBatchStore implements BatchStore {
  private readonly files: JsonFileStore<BatchRecord>;
  constructor(directory: string, lockTimeoutMs = 5000) {
    this.files = new JsonFileStore(directory, { suffix: ".json", busyCode: "invalid_batch_settlement_evm_channel_busy", lockTimeoutMs });
  }
  update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T> {
    return this.files.update(key, action);
  }
}
