import test from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { once } from "node:events";
import { mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemorySettlementStore, PaymentError, SentTransactions } from "@x402-typescript/core";
import { FileProofStore, FileSettlementStore, JsonFileStore, withDirectoryLock } from "@x402-typescript/storage";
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

test("a proof that could not be recorded stays usable", async () => {
  const directory = await mkdtemp(join(tmpdir(), "x402-proof-"));
  try {
    const expires = Math.floor(Date.now() / 1000) + 60;
    const claim = (limit) => spawnSync("/bin/sh", ["-c", `trap "" XFSZ; ulimit -f ${limit}; exec "$0" --input-type=module -e "$1" "$2"`, process.execPath,
      `import { FileProofStore } from "@x402-typescript/storage"; process.exitCode = await new FileProofStore(process.argv[1]).claim("payment", ${expires}).then((won) => won ? 0 : 3, () => 4);`,
      directory], { cwd: new URL("..", import.meta.url), encoding: "utf8" });
    assert.equal(claim(0).status, 4);
    assert.deepEqual(await readdir(directory), []);
    assert.equal(claim("unlimited").status, 0);
    assert.equal(claim("unlimited").status, 3);
    assert.equal((await readdir(directory)).length, 1);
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

const storageModule = import.meta.resolve("@x402-typescript/storage");

function child(source, ...args) {
  const process_ = spawn(process.execPath, ["--input-type=module", "-e", source, storageModule, ...args], { stdio: ["ignore", "pipe", "inherit"] });
  return { process: process_, exit: once(process_, "exit"), ready: once(process_.stdout, "data") };
}

const holdLock = `
  const { withDirectoryLock } = await import(process.argv[1]);
  await withDirectoryLock(process.argv[2], { timeoutMs: 5000, busyCode: "busy" }, async () => {
    process.stdout.write("held");
    await new Promise((resolve) => setTimeout(resolve, 60_000));
  });`;

async function withDirectory(run) {
  const directory = await mkdtemp(join(tmpdir(), "x402-lock-"));
  try { await run(directory); } finally { await rm(directory, { recursive: true, force: true }); }
}

test("file records serialize updates from several processes", () => withDirectory(async (directory) => {
  const source = `
    const { JsonFileStore } = await import(process.argv[1]);
    const store = new JsonFileStore(process.argv[2], { busyCode: "busy" });
    for (let i = 0; i < 15; i++) await store.update("counter", (record) => ({ record: { value: (record?.value ?? 0) + 1 }, result: undefined }));`;
  const workers = Array.from({ length: 3 }, () => child(source, directory));
  workers.forEach((worker) => { worker.ready.catch(() => {}); });
  assert.deepEqual(await Promise.all(workers.map(async (worker) => (await worker.exit)[0])), [0, 0, 0]);
  const store = new JsonFileStore(directory, { busyCode: "busy" });
  assert.equal(await store.update("counter", (record) => ({ record, result: record.value })), 45);
  assert.equal((await readdir(directory)).length, 1);
}));

test("the lock of a killed process is taken over by exactly one waiter at a time", () => withDirectory(async (directory) => {
  const path = join(directory, "account.lock");
  const holder = child(holdLock, path);
  await holder.ready;
  await assert.rejects(withDirectoryLock(path, { timeoutMs: 700, busyCode: "submission_lock_busy" }, async () => {}),
    (error) => error.code === "submission_lock_busy" && error.message.includes(path));
  holder.process.kill("SIGKILL");
  await holder.exit;
  let active = 0, peak = 0, completed = 0;
  await Promise.all(Array.from({ length: 8 }, () => withDirectoryLock(path, { timeoutMs: 10_000, busyCode: "busy" }, async () => {
    peak = Math.max(peak, ++active);
    await new Promise((resolve) => setTimeout(resolve, 5));
    active--; completed++;
  })));
  assert.deepEqual([peak, completed], [1, 8]);
  assert.deepEqual(await readdir(directory), []);
}));

test("a lock held on another host is never taken over", () => withDirectory(async (directory) => {
  const path = join(directory, "account.lock");
  await mkdir(path);
  await writeFile(join(path, "owner"), JSON.stringify({ host: "another-host", pid: 1 }));
  await assert.rejects(withDirectoryLock(path, { timeoutMs: 600, busyCode: "busy" }, async () => {}), (error) => error.code === "busy");
  assert.deepEqual(await readdir(path), ["owner"]);
}));

test("a sent transaction is looked up by any process and reported to one request", async () => {
  const directory = await mkdtemp(join(tmpdir(), "x402-sent-")), now = () => 1000;
  try {
    const [first, second] = [1, 2].map(() => new SentTransactions(new FileSettlementStore(directory), now)), send = (value) => async () => value;
    assert.equal(await first.find("a"), undefined);
    assert.equal(await first.send("a", 2000, send("tx1")), "tx1");
    assert.equal(await second.send("a", 2000, () => assert.fail("sent twice")), undefined);
    assert.equal(await second.find("a"), "tx1");
    assert.deepEqual((await Promise.all([first, second, first].map((sent) => sent.collect("a", "tx1", false)))).sort(), [false, false, true]);
    assert.equal(await second.find("a"), undefined);
    assert.equal(await second.send("a", 2000, send("tx2")), undefined, "a key that is not reusable stays taken");

    await first.send("b", 2000, send("tx1"));
    assert.equal(await first.collect("b", "tx1", true), true);
    assert.equal(await second.send("b", 2000, send("tx2")), "tx2", "a reusable key is free again");
    assert.equal(await first.collect("b", "tx1", true), false, "a late request does not take the next outcome");
    assert.equal(await first.find("b"), "tx2");

    await assert.rejects(first.send("c", 2000, async () => { throw new Error("refused"); }), /refused/);
    assert.equal(await first.send("c", 2000, send("tx3")), "tx3", "a refused submission frees the key");
    await assert.rejects(first.send("d", 2000, async () => { throw new PaymentError("settlement_outcome_unknown"); }), { code: "settlement_outcome_unknown" });
    assert.equal(await first.send("d", 2000, send("tx4")), undefined, "an unknown outcome keeps it");
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("a store that fails after a submission does not lose its outcome", async () => {
  const store = new MemorySettlementStore(), sent = new SentTransactions(store, () => 1000);
  store.markPending = async () => { throw new Error("disk full"); };
  assert.equal(await sent.send("a", 2000, async () => "tx1"), "tx1");
  assert.equal(await sent.find("a"), "tx1", "a repeated request finds it although the store does not");
  assert.deepEqual([await sent.collect("a", "tx1", false), await sent.collect("a", "tx1", false)], [true, false]);
  let clock = 1000; const recovering = new MemorySettlementStore(), later = new SentTransactions(recovering, () => clock), { markPending } = recovering;
  recovering.markPending = async () => { throw new Error("disk full"); };
  await later.send("b", 2000, async () => "tx1");
  recovering.markPending = markPending;
  assert.equal(await later.find("b"), "tx1");
  assert.equal(await recovering.reference("b"), "tx1", "it is recorded as soon as the store works again");
  recovering.markPending = async () => { throw new Error("disk full"); };
  await later.send("c", 2000, async () => "tx1");
  recovering.markPending = markPending; clock = 3000;
  assert.equal(await later.send("c", 4000, async () => "tx2"), "tx2");
  assert.deepEqual([await later.collect("c", "tx2", false), await later.collect("c", "tx2", false)], [true, false], "an old claim is not used for a new transaction");
});
