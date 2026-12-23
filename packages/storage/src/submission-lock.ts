import { createHash } from "node:crypto";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { PaymentError } from "@x402-typescript/core";
import { withDirectoryLock } from "./directory-lock.js";

/** Lets one process at a time submit transactions for an account, so that their sequence numbers do not collide. */
export class FileSubmissionLock {
  constructor(private readonly directory: string, private readonly timeoutMs = 120_000) {
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1) throw new PaymentError("invalid_lock_timeout");
  }

  async run<T>(account: string, operation: () => Promise<T>): Promise<T> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const path = join(this.directory, createHash("sha256").update(account).digest("hex") + ".lock");
    return withDirectoryLock(path, { timeoutMs: this.timeoutMs, busyCode: "submission_lock_busy", retryMs: 25 }, operation);
  }
}
