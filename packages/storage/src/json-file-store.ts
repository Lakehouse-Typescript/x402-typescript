import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import { join } from "node:path";
import { withDirectoryLock } from "./directory-lock.js";

export interface JsonFileStoreOptions {
  /** Error code thrown when another process keeps a record locked. */
  busyCode: string;
  lockTimeoutMs?: number;
  /** Appended to the hashed key to form a file name. */
  suffix?: string;
}

export interface RecordUpdate<T, R> {
  /** The record to keep. Leaving it out deletes the record. */
  record?: T;
  result: R;
}

/** Keeps one JSON file per key. Updates are atomic, flushed to disk, and serialized across processes. */
export class JsonFileStore<T> {
  constructor(private readonly directory: string, private readonly options: JsonFileStoreOptions) {}

  async update<R>(key: string, action: (current: T | undefined) => RecordUpdate<T, R> | Promise<RecordUpdate<T, R>>): Promise<R> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, createHash("sha256").update(key).digest("hex") + (this.options.suffix ?? ""));
    const { busyCode, lockTimeoutMs = 60_000 } = this.options;
    return withDirectoryLock(path + ".lock", { timeoutMs: lockTimeoutMs, busyCode }, async () => {
      const stored = await readFile(path, "utf8").catch((error: unknown) => {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw error;
      });
      const { record, result } = await action(stored === undefined ? undefined : JSON.parse(stored) as T);
      const next = record === undefined ? undefined : JSON.stringify(record);
      if (next === stored) return result;
      if (next === undefined) await unlink(path);
      else await replace(path, next);
      const directory = await open(this.directory, "r");
      try { await directory.sync(); } finally { await directory.close(); }
      return result;
    });
  }
}

async function replace(path: string, data: string): Promise<void> {
  const temporary = `${path}.${randomBytes(12).toString("hex")}`;
  try {
    const file = await open(temporary, "wx", 0o600);
    try { await file.writeFile(data); await file.sync(); }
    finally { await file.close(); }
    await rename(temporary, path);
  } catch (error) {
    await unlink(temporary).catch(() => {});
    throw error;
  }
}
