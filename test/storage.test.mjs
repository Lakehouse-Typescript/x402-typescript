import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { FileProofStore } from "@x402-typescript/storage";
import { FileBatchStore } from "@x402-typescript/batch-evm";

test("file proof claims are exclusive and survive a restart", async () => {
  const directory = await mkdtemp(join(tmpdir(), "x402-proof-"));
  try {
    const expires = Math.floor(Date.now() / 1000) + 60;
    const stores = [new FileProofStore(directory), new FileProofStore(directory)];
    const claims = await Promise.all(Array.from({ length: 12 }, (_, i) => stores[i % 2].claim("payment", expires)));
    assert.equal(claims.filter(Boolean).length, 1);
    assert.equal(await new FileProofStore(directory).claim("payment", expires), false);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("file batch updates serialize across store instances", async () => {
  const directory = await mkdtemp(join(tmpdir(), "x402-batch-"));
  try {
    const stores = [new FileBatchStore(directory), new FileBatchStore(directory)];
    await Promise.all(Array.from({ length: 10 }, (_, i) => stores[i % 2].update("channel", async (old) => {
      const record = old ?? { charged: "0", chargeCount: 0 };
      record.charged = String(BigInt(record.charged) + 1n);
      record.chargeCount++;
      return { record, result: undefined };
    })));
    const record = await new FileBatchStore(directory).update("channel", async (record) => ({ record, result: record }));
    assert.equal(record.charged, "10");
    assert.equal(record.chargeCount, 10);
  } finally { await rm(directory, { recursive: true, force: true }); }
});
