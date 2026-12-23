import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Keypair, PublicKey, SendTransactionError, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import { TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner } from "@x402-typescript/solana";
import {
  CHANNEL_PROGRAM, ChannelRecovery, MemoryRecoveryStore, channelAddress, discoverChannels, distributionHash, recordUptoDeadline,
} from "@x402-typescript/solana-channels";
import { FileBatchChannelStore, FileIdentityStore, FileRecoveryStore } from "@x402-typescript/solana-channels/file-store";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(31), sponsor = key(32), auth = key(33).publicKey, receiver = key(34).publicKey;
const mint = key(35).publicKey, treasury = key(36).publicKey;
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);
async function fixture() {
  const id = channelAddress(payer.publicKey, sponsor.publicKey, mint, auth, 10n, 100n);
  const data = Buffer.alloc(256); data[0] = 1; data[1] = 1; data.writeBigUInt64LE(10n, 4);
  data.writeBigUInt64LE(100n, 12); data.writeUInt32LE(900, 52); data.writeBigUInt64LE(100n, 248);
  (await distributionHash(receiver)).copy(data, 56); payer.publicKey.toBuffer().copy(data, 88);
  sponsor.publicKey.toBuffer().copy(data, 120); auth.toBuffer().copy(data, 152); mint.toBuffer().copy(data, 184);
  sponsor.publicKey.toBuffer().copy(data, 216);
  const mintData = Buffer.alloc(82); mintData[45] = 1;
  const atas = new Map();
  for (const owner of [payer.publicKey, sponsor.publicKey, receiver, treasury]) {
    const d = Buffer.alloc(165); mint.toBuffer().copy(d); owner.toBuffer().copy(d, 32); d[108] = 1;
    atas.set(associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID).toBase58(), { owner: TOKEN_PROGRAM_ID, data: d });
  }
  let time = 1000, slot = 100, sent = [], filter;
  const transactions = new Map();
  const connection = {
    async getGenesisHash() { return genesis; }, async getSlot() { return slot; }, async getBlockTime() { return time; },
    async getProgramAccounts(program, config) {
      assert.ok(program.equals(CHANNEL_PROGRAM)); filter = config.filters;
      return [{ pubkey: id, account: { owner: CHANNEL_PROGRAM, data } }];
    },
    async getAccountInfo(address) {
      if (address.equals(id)) return { owner: CHANNEL_PROGRAM, data };
      if (address.equals(mint)) return { owner: TOKEN_PROGRAM_ID, data: mintData };
      return atas.get(address.toBase58()) ?? null;
    },
    async getMultipleAccountsInfo(addresses) { return Promise.all(addresses.map((a) => this.getAccountInfo(a))); },
    async getLatestBlockhash() { return { blockhash: key(37).publicKey.toBase58(), lastValidBlockHeight: 2000 }; },
    async simulateTransaction() { return { value: { err: null } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes), signature = bs58.encode(tx.signatures[0]);
      sent.push(tx); transactions.set(signature, tx); return signature;
    },
    async confirmTransaction() { return { value: { err: null } }; },
    async getTransaction(signature) { return { transaction: transactions.get(signature), meta: { err: null } }; },
  };
  return { id, data, connection, sent, getFilter: () => filter, setTime(v) { time = v; }, setSlot(v) { slot = v; } };
}
test("channel discovery verifies program ownership, layout and PDA", async () => {
  const f = await fixture();
  const found = await discoverChannels({ network, connection: f.connection }, "rentPayer", sponsor.publicKey);
  assert.equal(found.length, 1); assert.ok(found[0].address.equals(f.id));
  assert.deepEqual(f.getFilter(), [{ dataSize: 256 }, { memcmp: { offset: 216, bytes: sponsor.publicKey.toBase58() } }]);
  f.data[1] = 2;
  await assert.rejects(discoverChannels({ network, connection: f.connection }, "rentPayer", sponsor.publicKey));
});
test("recovery waits for the recorded deadline and validates the payout preimage", async () => {
  const f = await fixture(), store = new MemoryRecoveryStore();
  await recordUptoDeadline(store, network, f.id, 1100, 1000);
  const worker = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "upto", maxChannelLifetimeSecs: 3600, now: () => clock,
    resolve: async () => ({ kind: "upto", receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  let clock = 1000;
  assert.equal((await worker.run(f.id)).status, "waiting");
  clock = 1100; f.setTime(1099);
  assert.equal((await worker.run(f.id)).status, "waiting");
  f.setTime(1100);
  assert.equal((await worker.run(f.id)).status, "submitted");
  const data = f.sent[0].message.compiledInstructions.map((ix) => Buffer.from(ix.data)[0]);
  assert.deepEqual(data, [4, 7]);
  const wrong = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "batch", maxIdleSecs: 1, now: () => clock,
    resolve: async () => ({ kind: "upto", receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  assert.equal((await wrong.run(f.id)).status, "unresolved");
  assert.equal(f.sent.length, 1);
});
test("lost recovery state starts a full safety window and close waits for grace", async () => {
  const f = await fixture(), store = new MemoryRecoveryStore(); let now = 1000;
  const worker = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "upto", maxChannelLifetimeSecs: 100, now: () => now,
    resolve: async () => ({ kind: "upto", receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  assert.equal((await worker.run(f.id)).status, "waiting");
  now = 1099; f.setTime(now); assert.equal((await worker.run(f.id)).status, "waiting");
  f.data[3] = 2; f.data.writeBigInt64LE(1000n, 36);
  now = 1899; f.setTime(now); assert.equal((await worker.run(f.id)).status, "waiting");
  now = 1900; f.setTime(now); assert.equal((await worker.run(f.id)).status, "submitted");
  assert.deepEqual(f.sent[0].message.compiledInstructions.map((ix) => Buffer.from(ix.data)[0]), [6, 7]);
});
test("recovery closes a channel whose payer closed its token account", async () => {
  const f = await fixture(), store = new MemoryRecoveryStore(), read = f.connection.getAccountInfo;
  const closed = associatedTokenAddress(mint, payer.publicKey, TOKEN_PROGRAM_ID);
  f.connection.getAccountInfo = async function (address) { return address.equals(closed) ? null : read.call(this, address); };
  await recordUptoDeadline(store, network, f.id, 1100, 1000); f.setTime(1100);
  const worker = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "upto", maxChannelLifetimeSecs: 3600, now: () => 1100,
    resolve: async () => ({ kind: "upto", receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  assert.equal((await worker.run(f.id)).status, "submitted");
});
test("one unrecoverable channel does not stop the others", async () => {
  const f = await fixture(), store = new MemoryRecoveryStore();
  const other = Buffer.from(f.data); other.writeBigUInt64LE(11n, 4);
  const id = channelAddress(payer.publicKey, sponsor.publicKey, mint, auth, 11n, 100n), read = f.connection.getAccountInfo;
  f.connection.getProgramAccounts = async () => [[id, other], [f.id, f.data]].map(([pubkey, data]) => ({ pubkey, account: { owner: CHANNEL_PROGRAM, data } }));
  f.connection.getAccountInfo = async function (address) { return address.equals(id) ? { owner: CHANNEL_PROGRAM, data: other } : read.call(this, address); };
  for (const channel of [id, f.id]) await recordUptoDeadline(store, network, channel, 1100, 1000);
  f.setTime(1100);
  const worker = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "upto", maxChannelLifetimeSecs: 3600, now: () => 1100,
    resolve: async ({ address }) => ({ kind: "upto", receiver: address.equals(id) ? treasury : receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  assert.deepEqual((await worker.runAll()).map(({ channelId, status, reason }) => [channelId, status, reason]), [
    [id.toBase58(), "failed", "invalid_svm_channel_state_binding"], [f.id.toBase58(), "submitted", undefined]]);
});
test("recovery reports a refused transaction as failed", async () => {
  const f = await fixture(), store = new MemoryRecoveryStore();
  await recordUptoDeadline(store, network, f.id, 1100, 1000); f.setTime(1100);
  f.connection.sendRawTransaction = async () => { throw new SendTransactionError({ action: "send", signature: "", transactionMessage: "Blockhash not found" }); };
  const worker = new ChannelRecovery({ network, connection: f.connection, sponsor: keypairSigner(sponsor), store,
    kind: "upto", maxChannelLifetimeSecs: 3600, now: () => 1100,
    resolve: async () => ({ kind: "upto", receiver, tokenProgram: TOKEN_PROGRAM_ID, treasury }) });
  await assert.rejects(worker.run(f.id), { code: "invalid_svm_channel_recovery_failed" });
});
test("file stores preserve identities and serialize concurrent updates", async () => {
  const dir = await mkdtemp(join(tmpdir(), "x402-channels-"));
  try {
    const identity = new FileIdentityStore(join(dir, "identity"));
    assert.deepEqual(await Promise.all([identity.bind("channel", "a"), identity.bind("channel", "b")]).then((r) => r.sort()), [false, true]);
    const winner = await identity.get("channel");
    assert.equal(await new FileIdentityStore(join(dir, "identity")).bind("channel", winner), true);
    const store = new FileBatchChannelStore(join(dir, "batch"));
    await store.update("channel", async () => ({ record: { config: {}, charged: "0", count: 0, reservations: {}, operations: {} }, result: 0 }));
    await Promise.all(Array.from({ length: 8 }, () => store.update("channel", async (record) => {
      record.count++; return { record, result: record.count };
    })));
    assert.equal(await new FileBatchChannelStore(join(dir, "batch")).update("channel", async (record) => ({ record, result: record.count })), 8);
    const recovery = new FileRecoveryStore(join(dir, "recovery"));
    await recordUptoDeadline(recovery, network, key(38).publicKey, 1200, 1000);
    await assert.rejects(recordUptoDeadline(recovery, network, key(38).publicKey, 1300, 1000));
  } finally { await rm(dir, { recursive: true, force: true }); }
});
