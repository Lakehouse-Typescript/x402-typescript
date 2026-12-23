import { randomBytes } from "node:crypto";
import { JsonFileStore } from "@x402-typescript/storage";

export interface ClearingRecord {
  status: "leased" | "parked" | "settled";
  owner: string;
  idempotencyKey: string;
  leaseUntil: number;
}
export interface ClearingStore {
  update<T>(key: string, action: (record: ClearingRecord | undefined) => { record?: ClearingRecord; result: T }): Promise<T>;
}
export class MemoryClearingStore implements ClearingStore {
  private readonly records = new Map<string, ClearingRecord>();
  async update<T>(key: string, action: (record: ClearingRecord | undefined) => { record?: ClearingRecord; result: T }): Promise<T> {
    const old = this.records.get(key);
    const { record, result } = action(old && { ...old });
    if (record) this.records.set(key, { ...record }); else this.records.delete(key);
    return result;
  }
}
export class FileClearingStore implements ClearingStore {
  private readonly files: JsonFileStore<ClearingRecord>;
  constructor(directory: string, lockTimeoutMs = 5000) {
    this.files = new JsonFileStore(directory, { suffix: ".json", busyCode: "clearing_store_busy", lockTimeoutMs });
  }
  update<T>(key: string, action: (record: ClearingRecord | undefined) => { record?: ClearingRecord; result: T }): Promise<T> {
    return this.files.update(key, action);
  }
}

export type Lease = { status: "claimed"; owner: string; key: string } | { status: "busy" | "settled" };
export function claimClearing(store: ClearingStore, digest: string, now: number, leaseMs: number): Promise<Lease> {
  return store.update<Lease>(digest, (record) => {
    if (record?.status === "settled") return { record, result: { status: "settled" } };
    if (record?.status === "leased" && record.leaseUntil > now) return { record, result: { status: "busy" } };
    const owner = randomBytes(16).toString("hex"), key = record?.idempotencyKey ?? randomBytes(24).toString("hex");
    return { record: { status: "leased", owner, idempotencyKey: key, leaseUntil: now + leaseMs },
      result: { status: "claimed", owner, key } };
  });
}
export function finishClearing(store: ClearingStore, digest: string, owner: string, status: "settled" | "parked" | "release"): Promise<boolean> {
  return store.update(digest, (record) => {
    if (!record || record.owner !== owner || record.status !== "leased") return { ...(record ? { record } : {}), result: false };
    if (status === "release") return { result: true };
    return { record: { ...record, status, leaseUntil: 0 }, result: true };
  });
}
