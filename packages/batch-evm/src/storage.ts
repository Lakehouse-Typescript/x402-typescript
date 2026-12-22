import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError } from "@x402-typescript/core";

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
  constructor(private readonly directory: string, private readonly lockTimeoutMs = 5000) {}
  async update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const name = createHash("sha256").update(key).digest("hex");
    const file = join(this.directory, name + ".json");
    const lock = join(this.directory, name + ".lock");
    const deadline = Date.now() + this.lockTimeoutMs;
    for (;;) {
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (Date.now() >= deadline) throw new PaymentError("invalid_batch_settlement_evm_channel_busy");
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
    try {
      let current: BatchRecord | undefined;
      try { current = JSON.parse(await readFile(file, "utf8")) as BatchRecord; }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      const { record, result } = await action(current);
      if (record) {
        const temporary = file + "." + randomBytes(8).toString("hex");
        const handle = await open(temporary, "wx", 0o600);
        try { await handle.writeFile(JSON.stringify(record)); await handle.sync(); }
        finally { await handle.close(); }
        try { await rename(temporary, file); } catch (error) { await unlink(temporary).catch(() => {}); throw error; }
      } else if (current) await unlink(file);
      const dir = await open(this.directory, "r");
      try { await dir.sync(); } finally { await dir.close(); }
      return result;
    } finally { await rmdir(lock); }
  }
}
