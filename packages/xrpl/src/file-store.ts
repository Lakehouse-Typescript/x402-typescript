import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError, randomHex } from "@x402-typescript/core";
import type { XrplSettlementStore } from "./store.js";

interface RecordEntry { token: string; last: number }
const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === "ENOENT";
const exists = (error: unknown) => (error as NodeJS.ErrnoException).code === "EEXIST";

export class FileXrplSettlementStore implements XrplSettlementStore {
  constructor(private readonly directory: string, private readonly lockTimeoutMs = 60_000) {}

  private async update<T>(key: string, action: (record: RecordEntry | undefined) => { record?: RecordEntry; result: T }): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const name = createHash("sha256").update(key).digest("hex");
    const path = join(this.directory, name), lock = path + ".lock", deadline = Date.now() + this.lockTimeoutMs;
    for (;;) {
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if (!exists(error)) throw error;
        if (Date.now() >= deadline) throw new PaymentError("xrpl_store_busy");
        await new Promise<void>((resolve) => setTimeout(resolve, 20));
      }
    }
    try {
      let current: RecordEntry | undefined;
      try { current = JSON.parse(await readFile(path, "utf8")) as RecordEntry; }
      catch (error) { if (!missing(error)) throw error; }
      const { record, result } = action(current);
      if (record) {
        const temporary = path + "." + randomBytes(12).toString("hex");
        try {
          const handle = await open(temporary, "wx", 0o600);
          try { await handle.writeFile(JSON.stringify(record)); await handle.sync(); }
          finally { await handle.close(); }
          await rename(temporary, path);
        } finally { await unlink(temporary).catch(() => {}); }
      } else if (current) await unlink(path);
      const directory = await open(this.directory, "r");
      try { await directory.sync(); } finally { await directory.close(); }
      return result;
    } finally { await rmdir(lock); }
  }

  claim(key: string, current: number, last: number): Promise<string | undefined> {
    return this.update(key, (record) => {
      if (last < current || (record && record.last >= current)) return { ...(record ? { record } : {}), result: undefined };
      const token = randomHex();
      return { record: { token, last }, result: token };
    });
  }

  release(key: string, token: string): Promise<void> {
    return this.update(key, (record) => ({
      ...(record && record.token !== token ? { record } : {}), result: undefined,
    }));
  }
}
