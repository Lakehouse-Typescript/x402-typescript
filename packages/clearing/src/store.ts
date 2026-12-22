import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";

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
  constructor(private readonly directory: string, private readonly lockTimeoutMs = 5000) {}
  async update<T>(key: string, action: (record: ClearingRecord | undefined) => { record?: ClearingRecord; result: T }): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const base = join(this.directory, createHash("sha256").update(key).digest("hex"));
    const lock = base + ".lock", file = base + ".json", deadline = Date.now() + this.lockTimeoutMs;
    for (;;) {
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST" || Date.now() >= deadline) throw error;
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
    try {
      let old: ClearingRecord | undefined;
      try { old = JSON.parse(await readFile(file, "utf8")) as ClearingRecord; }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      const { record, result } = action(old);
      if (record) {
        const temp = file + "." + randomBytes(8).toString("hex");
        const handle = await open(temp, "wx", 0o600);
        try { await handle.writeFile(JSON.stringify(record)); await handle.sync(); } finally { await handle.close(); }
        try { await rename(temp, file); } catch (error) { await unlink(temp).catch(() => {}); throw error; }
      } else if (old) await unlink(file);
      const dir = await open(this.directory, "r");
      try { await dir.sync(); } finally { await dir.close(); }
      return result;
    } finally { await rmdir(lock); }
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
