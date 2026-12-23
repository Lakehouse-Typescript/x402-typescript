import { createHash, randomBytes } from "node:crypto";
import { link, mkdir, open, rm } from "node:fs/promises";
import { join } from "node:path";
import type { ProofStore } from "@x402-typescript/core";

export class FileProofStore implements ProofStore {
  constructor(private readonly directory: string) {}

  async claim(key: string, expiresAt: number): Promise<boolean> {
    if (!Number.isSafeInteger(expiresAt) || expiresAt <= Math.floor(Date.now() / 1000)) return false;
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const name = createHash("sha256").update(key, "utf8").digest("hex");
    const path = join(this.directory, name);
    // The record appears under its name only once it is complete, so a full disk or a crash never uses up a proof.
    const draft = `${path}.${randomBytes(12).toString("hex")}.tmp`;
    try {
      const file = await open(draft, "wx", 0o600);
      try {
        await file.writeFile(JSON.stringify({ key, expiresAt }) + "\n", "utf8");
        await file.sync();
      } finally {
        await file.close();
      }
      await link(draft, path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") return false;
      throw error;
    } finally {
      await rm(draft, { force: true });
    }
    const directory = await open(this.directory, "r");
    try { await directory.sync(); } finally { await directory.close(); }
    return true;
  }
}
export * from "./directory-lock.js";
export * from "./json-file-store.js";
export * from "./settlement-store.js";
export * from "./submission-lock.js";
