import { createHash, randomBytes } from "node:crypto";
import { link, mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError } from "@x402-typescript/core";
import type { BatchChannelRecord, BatchChannelStore } from "./batch-store.js";
import type { IdentityStore } from "./transport.js";
import type { RecoveryRecord, RecoveryStore } from "./recovery.js";

const digest = (key: string) => createHash("sha256").update(key).digest("hex");
const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === "ENOENT";
const exists = (error: unknown) => (error as NodeJS.ErrnoException).code === "EEXIST";
async function syncDirectory(directory: string): Promise<void> {
  const handle = await open(directory, "r");
  try { await handle.sync(); } finally { await handle.close(); }
}
async function writeTemporary(path: string, data: string): Promise<string> {
  const temporary = path + "." + randomBytes(12).toString("hex");
  const handle = await open(temporary, "wx", 0o600);
  try { await handle.writeFile(data); await handle.sync(); }
  finally { await handle.close(); }
  return temporary;
}
export class FileIdentityStore implements IdentityStore {
  constructor(private readonly directory: string) {}
  async get(key: string): Promise<string | undefined> {
    try { return await readFile(join(this.directory, digest(key) + ".identity"), "utf8"); }
    catch (error) { if (missing(error)) return undefined; throw error; }
  }
  async bind(key: string, identity: string): Promise<boolean> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, digest(key) + ".identity");
    const temporary = await writeTemporary(path, identity);
    try {
      try { await link(temporary, path); await syncDirectory(this.directory); return true; }
      catch (error) { if (!exists(error)) throw error; return await this.get(key) === identity; }
    } finally { await unlink(temporary).catch(() => {}); }
  }
}
class JsonFileStore<T> {
  constructor(private readonly directory: string, private readonly lockTimeoutMs: number) {}
  async update<R>(key: string, action: (current: T | undefined) => Promise<{ record?: T; result: R }>): Promise<R> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, digest(key) + ".json"), lock = path + ".lock";
    const deadline = Date.now() + this.lockTimeoutMs;
    for (;;) {
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if (!exists(error)) throw error;
        if (Date.now() >= deadline) throw new PaymentError("invalid_svm_channel_store_busy");
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
    }
    try {
      let current: T | undefined;
      try { current = JSON.parse(await readFile(path, "utf8")) as T; }
      catch (error) { if (!missing(error)) throw error; }
      const { record, result } = await action(current);
      if (record) {
        const temporary = await writeTemporary(path, JSON.stringify(record));
        try { await rename(temporary, path); } finally { await unlink(temporary).catch(() => {}); }
      } else if (current) await unlink(path);
      await syncDirectory(this.directory);
      return result;
    } finally { await rmdir(lock); }
  }
}
export class FileBatchChannelStore implements BatchChannelStore {
  private readonly files: JsonFileStore<BatchChannelRecord>;
  constructor(directory: string, lockTimeoutMs = 60_000) { this.files = new JsonFileStore(directory, lockTimeoutMs); }
  update<T>(key: string, action: (current: BatchChannelRecord | undefined) => Promise<{ record?: BatchChannelRecord; result: T }>): Promise<T> {
    return this.files.update(key, action);
  }
}
export class FileRecoveryStore implements RecoveryStore {
  private readonly files: JsonFileStore<RecoveryRecord>;
  constructor(directory: string, lockTimeoutMs = 60_000) { this.files = new JsonFileStore(directory, lockTimeoutMs); }
  update<T>(key: string, action: (current: RecoveryRecord | undefined) => Promise<{ record: RecoveryRecord; result: T }>): Promise<T> {
    return this.files.update(key, action);
  }
}
