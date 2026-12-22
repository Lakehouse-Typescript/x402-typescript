import { createHash } from "node:crypto";
import { mkdir, rmdir } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError } from "@x402-typescript/core";

export class FileSubmissionLock {
  constructor(private readonly directory: string, private readonly timeoutMs = 120_000) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new PaymentError("invalid_lock_timeout");
  }

  async run<T>(account: string, operation: () => Promise<T>): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, createHash("sha256").update(account).digest("hex") + ".lock");
    const deadline = Date.now() + this.timeoutMs;
    for (;;) {
      try { await mkdir(path, { mode: 0o700 }); break; }
      catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
        if (Date.now() >= deadline) throw new PaymentError("submission_lock_busy");
        await new Promise<void>((resolve) => setTimeout(resolve, 25));
      }
    }
    try { return await operation(); }
    finally { await rmdir(path); }
  }
}
