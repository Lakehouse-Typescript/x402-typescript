import { createHash, randomBytes } from "node:crypto";
import { mkdir, open, readFile, rename, rmdir, unlink } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError, randomHex } from "@x402-typescript/core";
import type { SettlementStore } from "@x402-typescript/core";

type Entry = { token: string; until: number; pending: boolean; reference?: string };
const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === "ENOENT";
const exists = (error: unknown) => (error as NodeJS.ErrnoException).code === "EEXIST";

export class FileSettlementStore implements SettlementStore {
  constructor(private readonly directory: string, private readonly lockTimeoutMs = 60_000) {}

  private async update<T>(key: string, action: (entry: Entry | undefined) => { entry?: Entry; result: T }): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, createHash("sha256").update(key).digest("hex"));
    const lock = path + ".lock", deadline = Date.now() + this.lockTimeoutMs;
    for (;;) {
      try { await mkdir(lock, { mode: 0o700 }); break; }
      catch (error) {
        if (!exists(error)) throw error;
        if (Date.now() >= deadline) throw new PaymentError("settlement_store_busy");
        await new Promise<void>((resolve) => setTimeout(resolve, 20));
      }
    }
    try {
      let current: Entry | undefined;
      try { current = JSON.parse(await readFile(path, "utf8")) as Entry; }
      catch (error) { if (!missing(error)) throw error; }
      const { entry, result } = action(current);
      if (entry && entry !== current) {
        const temporary = path + "." + randomBytes(12).toString("hex");
        try {
          const file = await open(temporary, "wx", 0o600);
          try { await file.writeFile(JSON.stringify(entry)); await file.sync(); }
          finally { await file.close(); }
          await rename(temporary, path);
        } finally { await unlink(temporary).catch(() => {}); }
      } else if (!entry && current) await unlink(path);
      const directory = await open(this.directory, "r");
      try { await directory.sync(); } finally { await directory.close(); }
      return result;
    } finally { await rmdir(lock); }
  }

  claim(key: string, current: number, until: number): Promise<string | undefined> {
    return this.update(key, (entry) => {
      if (!Number.isSafeInteger(current) || !Number.isSafeInteger(until) || until < current || (entry && entry.until >= current)) {
        return { ...(entry ? { entry } : {}), result: undefined };
      }
      const token = randomHex();
      return { entry: { token, until, pending: false }, result: token };
    });
  }

  resume(key: string, current: number): Promise<string | undefined> {
    return this.update(key, (entry) => {
      if (!entry?.pending || entry.until < current) return { ...(entry ? { entry } : {}), result: undefined };
      const token = randomHex();
      return { entry: { ...entry, token, pending: false }, result: token };
    });
  }

  isPending(key: string, current: number): Promise<boolean> {
    return this.update(key, (entry) => ({ ...(entry ? { entry } : {}), result: !!entry?.pending && entry.until >= current }));
  }

  markPending(key: string, token: string, reference?: string): Promise<void> {
    return this.update(key, (entry) => ({
      ...(entry ? { entry: entry.token === token ? { ...entry, pending: true, ...(reference === undefined ? {} : { reference }) } : entry } : {}), result: undefined,
    }));
  }

  reference(key: string): Promise<string | undefined> {
    return this.update(key, (entry) => ({ ...(entry ? { entry } : {}), result: entry?.reference }));
  }

  release(key: string, token: string): Promise<void> {
    return this.update(key, (entry) => ({
      ...(entry && entry.token !== token ? { entry } : {}), result: undefined,
    }));
  }
}
