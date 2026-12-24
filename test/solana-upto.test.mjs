import test from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SendTransactionError, TransactionInstruction, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner } from "x402-typescript/solana";
import {
  CHANNEL_PROGRAM, MemoryIdentityStore, distributionHash, messageKeypairSigner, solanaUpto,
} from "x402-typescript/solana-channels";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(41), sponsor = key(42), receiver = key(43), authorizer = key(44), mint = key(45).publicKey, treasury = key(46).publicKey;
const lighthouse = new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95");
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);

function setup({ delegated = false, clientNow = 1000, extra = {}, seconds = 60 } = {}) {
  const channels = new Map(), transactions = new Map(), claims = new Set(), atas = new Map(), sent = [];
  const chain = { now: 1000, slot: 1000, simulation: null, hidden: false, failed: false, refuse: false, channels, atas, sent };
  const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
  for (const owner of [payer.publicKey, sponsor.publicKey, receiver.publicKey, treasury]) {
    const data = Buffer.alloc(165); mint.toBuffer().copy(data, 0); owner.toBuffer().copy(data, 32); data[108] = 1;
    atas.set(associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID).toBase58(), { owner: TOKEN_PROGRAM_ID, data });
  }
  async function apply(message) {
    const keys = message.staticAccountKeys;
    for (const ix of message.compiledInstructions) {
      const data = Buffer.from(ix.data), at = ix.accountKeyIndexes.map((i) => keys[i]);
      if (!keys[ix.programIdIndex].equals(CHANNEL_PROGRAM)) continue;
      if (data[0] === 1) {
        const state = Buffer.alloc(256);
        state[0] = 1; state[1] = 1;
        data.copy(state, 4, 1, 17); data.copy(state, 52, 17, 21); data.copy(state, 248, 21, 29);
        (await distributionHash(new PublicKey(data.subarray(33, 65)))).copy(state, 56);
        [[0, 88], [2, 120], [4, 152], [3, 184], [1, 216]].forEach(([i, offset]) => at[i].toBuffer().copy(state, offset));
        channels.set(at[5].toBase58(), { owner: CHANNEL_PROGRAM, data: state });
      } else if (data[0] === 4) channels.get(at[1].toBase58()).data[3] = 1;
      else if (data[0] === 7) channels.get(at[0].toBase58()).data[3] = 3;
    }
  }
  const connection = {
    async getGenesisHash() { return genesis; },
    async getSlot(commitment) { return commitment === "finalized" ? chain.slot - 32 : chain.slot; },
    async getAccountInfo(address) {
      if (address.equals(mint)) return { owner: TOKEN_PROGRAM_ID, data: mintData };
      return channels.get(address.toBase58()) ?? atas.get(address.toBase58()) ?? null;
    },
    async getMultipleAccountsInfo(addresses) { return Promise.all(addresses.map((address) => this.getAccountInfo(address))); },
    async getLatestBlockhash() { return { blockhash: Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 2000 }; },
    async simulateTransaction() { return { value: { err: chain.simulation } }; },
    async sendRawTransaction(bytes) {
      if (chain.refuse) throw new SendTransactionError({ action: "send", signature: "", transactionMessage: "Blockhash not found" });
      const tx = VersionedTransaction.deserialize(bytes), signature = bs58.encode(tx.signatures[0]);
      sent.push(signature); transactions.set(signature, tx);
      if (!chain.failed) await apply(tx.message);
      return signature;
    },
    async confirmTransaction() { if (chain.hidden) throw new Error("block height exceeded"); return { value: { err: chain.failed ? {} : null } }; },
    async getTransaction(signature) { return chain.hidden ? null : { transaction: transactions.get(signature), meta: { err: chain.failed ? {} : null } }; },
  };
  const store = { async claim(k) { if (claims.has(k)) return false; claims.add(k); return true; } };
  chain.caller = "resource-a";
  const identities = new MemoryIdentityStore();
  const sponsorMechanism = solanaUpto({ network, connection, sponsor: keypairSigner(sponsor), treasury, store, now: () => chain.now,
    ...(delegated ? { delegatedSigner: messageKeypairSigner(authorizer), identities, authenticatedCaller: async () => chain.caller } : {}) });
  const resourceMechanism = solanaUpto({ network, connection, now: () => chain.now, ...(delegated ? {} : { receiverSigner: messageKeypairSigner(authorizer) }) });
  const terms = { scheme: "upto", network, asset: mint.toBase58(), payTo: receiver.publicKey.toBase58(), amount: "100", maxTimeoutSeconds: seconds,
    extra: { feePayer: sponsor.publicKey.toBase58(), receiverAuthorizer: authorizer.publicKey.toBase58(), withdrawDelay: 3600,
      tokenProgram: TOKEN_PROGRAM_ID.toBase58(), ...extra } };
  const required = { x402Version: 2, resource: { url: "https://example.test/meter" }, accepts: [terms] };
  const facilitator = new PaymentFacilitator().register(sponsorMechanism, [network]);
  const client = new PaymentClient({ policy: () => true }).register(solanaUpto({ network, connection, wallet: keypairSigner(payer), now: () => clientNow }));
  const deposit = (payment, fields = {}) => facilitator.settle({ ...payment, payload: { ...payment.payload, type: "deposit", ...fields } }, terms);
  const claim = async (payment, amount, fields = {}) => facilitator.settle({ ...(await resourceMechanism.prepareSettlement({ requirements: terms,
    method: "channel", flow: "escrow", payment, phase: "charge", amount })), ...fields }, { ...terms, amount });
  return { chain, client, facilitator, required, terms, deposit, claim, identities, connection,
    server: new ResourceServer(facilitator).register(resourceMechanism), create: () => client.create(required) };
}
function reopen(payment, add) {
  const message = TransactionMessage.decompile(VersionedTransaction.deserialize(Buffer.from(payment.payload.openTransaction, "base64")).message);
  message.instructions = add(message.instructions);
  const tx = new VersionedTransaction(message.compileToV0Message());
  tx.sign([payer]);
  return { ...payment, payload: { ...payment.payload, openTransaction: Buffer.from(tx.serialize()).toString("base64") } };
}

test("Solana upto claims a channel the payer has started to close", async () => {
  const { chain, create, deposit, claim } = setup();
  const payment = await create();
  assert.equal((await deposit(payment)).success, true);
  chain.channels.get(payment.payload.channelId).data[3] = 2;
  const settled = await claim(payment, "40");
  assert.equal(settled.success, true, settled.errorReason);
});

test("Solana upto claims after the payer closes its token account", async () => {
  const { chain, create, deposit, claim } = setup();
  const payment = await create();
  assert.equal((await deposit(payment)).success, true);
  chain.atas.delete(associatedTokenAddress(mint, payer.publicKey, TOKEN_PROGRAM_ID).toBase58());
  const settled = await claim(payment, "40");
  assert.equal(settled.success, true, settled.errorReason);
  const next = await create();
  assert.equal((await deposit(next)).success, false);
});

test("Solana upto retries a claim whose simulation failed", async () => {
  const { chain, create, deposit, claim } = setup();
  const payment = await create();
  chain.simulation = { InstructionError: [0, "Custom"] };
  assert.equal((await deposit(payment)).errorReason, "invalid_upto_svm_settlement_simulation");
  chain.simulation = null;
  assert.equal((await deposit(payment)).success, true);
  chain.simulation = { InstructionError: [0, "Custom"] };
  assert.equal((await claim(payment, "40")).errorReason, "invalid_upto_svm_settlement_simulation");
  chain.simulation = null;
  assert.equal((await claim(payment, "40")).success, true);
});

test("Solana upto reconciles pending deposits and claims exactly once", async () => {
  const { chain, create, deposit, claim } = setup();
  const payment = await create();
  chain.hidden = true;
  const opening = await deposit(payment);
  assert.equal(opening.errorReason, "settlement_pending");
  assert.ok(opening.transaction);
  chain.hidden = false;
  const opened = await Promise.all([deposit(payment), deposit(payment)]);
  assert.deepEqual(opened.map((result) => result.success).sort(), [false, true]);
  assert.equal(opened.find((result) => result.success).transaction, opening.transaction);
  chain.hidden = true;
  const claiming = await claim(payment, "40");
  assert.equal(claiming.errorReason, "settlement_pending");
  chain.hidden = false; chain.now = 1100;
  assert.equal((await claim(payment, "41")).errorReason, "duplicate_settlement");
  const claimed = await claim(payment, "40");
  assert.deepEqual([claimed.success, claimed.transaction, claimed.amount], [true, claiming.transaction, "40"]);
  assert.equal((await claim(payment, "40")).success, false);
  assert.equal(chain.sent.length, 2);
});

test("Solana upto waits for the opened channel to become readable", async () => {
  const { chain, connection, create, deposit } = setup();
  const payment = await create(), read = connection.getAccountInfo;
  let misses = 0;
  connection.getAccountInfo = async function (address) {
    return address.toBase58() === payment.payload.channelId && chain.sent.length && misses++ < 2 ? null : read.call(this, address);
  };
  const opened = await deposit(payment);
  assert.equal(opened.success, true, opened.errorReason);
});

test("Solana upto separates failed transactions from pending ones", async () => {
  const { chain, create, deposit, claim } = setup();
  chain.refuse = true;
  let payment = await create();
  assert.equal((await deposit(payment)).errorReason, "invalid_upto_svm_channel_broadcast");
  chain.refuse = false; chain.failed = true;
  payment = await create();
  assert.equal((await deposit(payment)).errorReason, "invalid_upto_svm_channel_broadcast");
  chain.failed = false;
  payment = await create();
  assert.equal((await deposit(payment)).success, true);
  chain.failed = true;
  assert.equal((await claim(payment, "40")).errorReason, "transaction_failed");
  chain.failed = false;
  assert.equal((await claim(payment, "40")).success, true);
});

test("Solana upto accepts a decimal string open slot and a slightly fast client clock", async () => {
  const { create, deposit, terms, facilitator } = setup({ clientNow: 1000 });
  const payment = await create();
  const text = { ...payment, payload: { ...payment.payload, openSlot: String(payment.payload.openSlot) } };
  assert.equal((await facilitator.verify(text, terms)).isValid, true);
  assert.equal((await deposit({ ...text, payload: { ...text.payload, expiresAt: 1100 } })).success, true);
});

test("Solana upto reports the reason a payment window is unacceptable", async () => {
  const { create, facilitator, terms, chain } = setup();
  const payment = await create();
  const reason = async (fields) => (await facilitator.verify({ ...payment, payload: { ...payment.payload, ...fields } }, terms)).invalidReason;
  assert.equal(await reason({ expiresAt: 1121 }), "invalid_upto_svm_payload_expires_at_mismatch");
  assert.equal(await reason({ expiresAt: 9000 }), "invalid_upto_svm_payload_channel_lifetime_exceeded");
  assert.equal(await reason({ validAfter: 1001 }), "invalid_upto_svm_payload_not_yet_active");
  chain.now = 1060;
  assert.equal(await reason({}), "invalid_upto_svm_payload_expired");
  const long = setup({ seconds: 3601 });
  const unlimited = { ...payment, accepted: long.terms };
  assert.equal((await long.facilitator.verify(unlimited, long.terms)).invalidReason, "invalid_upto_svm_payload_channel_lifetime_exceeded");
});

test("Solana upto uses the specified reasons for settle-only fields", async () => {
  const { create, facilitator, terms, deposit } = setup();
  const payment = await create();
  const verify = async (fields) => (await facilitator.verify({ ...payment, payload: { ...payment.payload, ...fields } }, terms)).invalidReason;
  assert.equal(await verify({ voucherSignature: "" }), "invalid_upto_svm_payload_unexpected_voucher");
  assert.equal(await verify({ type: "deposit" }), "invalid_upto_svm_payload_type");
  assert.equal((await deposit(payment, { voucherSignature: "" })).errorReason, "invalid_upto_svm_payload_unexpected_voucher");
  const v1 = Buffer.from(payment.payload.openTransaction, "base64"); v1[129] = 0x81;
  assert.equal(await verify({ openTransaction: v1.toString("base64") }), "unsupported_transaction_version");
});

test("Solana upto authenticates delegated deposits and claims with the specified reasons", async () => {
  const { chain, create, deposit, claim, facilitator, terms } = setup({ delegated: true });
  let payment = await create();
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "invalid_upto_svm_payload_type");
  chain.caller = undefined;
  assert.equal((await deposit(payment)).errorReason, "invalid_upto_svm_delegated_settle_unauthenticated");
  chain.caller = "resource-a"; chain.hidden = true;
  assert.equal((await deposit(payment)).errorReason, "settlement_pending");
  chain.hidden = false; chain.caller = "resource-b";
  assert.equal((await deposit(payment)).errorReason, "invalid_upto_svm_delegated_settle_unauthenticated");
  chain.caller = "resource-a";
  assert.equal((await deposit(payment)).success, true);
  chain.caller = "resource-b";
  assert.equal((await claim(payment, "10")).errorReason, "invalid_upto_svm_delegated_settle_unauthenticated");
  chain.caller = "resource-a"; chain.hidden = true;
  assert.equal((await claim(payment, "10")).errorReason, "settlement_pending");
  chain.hidden = false; chain.caller = "resource-b";
  assert.equal((await claim(payment, "10")).errorReason, "invalid_upto_svm_delegated_settle_unauthenticated");
  chain.caller = "resource-a";
  assert.equal((await claim(payment, "10")).success, true);
  const other = setup();
  payment = await other.create();
  assert.equal((await other.deposit(payment)).success, true);
  const bare = { ...payment, payload: { ...payment.payload, type: "claim" } };
  assert.equal((await other.facilitator.settle(bare, { ...other.terms, amount: "10" })).errorReason, "invalid_upto_svm_authorizer_not_configured");
});

test("Solana upto uses the challenge's slot, blockhash and activation time", async () => {
  const blockhash = key(47).publicKey.toBase58();
  const hinted = setup({ extra: { recentSlot: 900, recentBlockhash: blockhash, lastValidBlockHeight: "1200", validAfter: 990, transactionVersions: [0, 1] } });
  const payment = await hinted.create();
  assert.equal(payment.payload.openSlot, 900);
  assert.equal(payment.payload.validAfter, 990);
  assert.equal(VersionedTransaction.deserialize(Buffer.from(payment.payload.openTransaction, "base64")).message.recentBlockhash, blockhash);
  const { recentSlot, recentBlockhash, lastValidBlockHeight, ...stable } = hinted.terms.extra;
  const current = { ...hinted.required, accepts: [{ ...hinted.terms, extra: { ...stable, recentSlot: 950, recentBlockhash: key(48).publicKey.toBase58(), lastValidBlockHeight: "1300" } }] };
  const fresh = { ...hinted.terms, extra: { ...hinted.terms.extra, recentSlot: 950 } };
  assert.equal((await hinted.facilitator.verify(payment, fresh)).isValid, true);
  const result = await hinted.server.execute(current, payment, () => "ok", { amount: () => "10" });
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal((await setup().create()).payload.openSlot, 968);
});

test("Solana upto accepts wallet guard instructions after the open", async () => {
  const { create, facilitator, terms } = setup();
  const payment = await create();
  const guard = (pubkey) => new TransactionInstruction({ programId: lighthouse, data: Buffer.from([6]),
    keys: [{ pubkey, isSigner: false, isWritable: false }] });
  const reason = async (add) => (await facilitator.verify(reopen(payment, add), terms)).invalidReason;
  const other = guard(key(49).publicKey), wallet = guard(associatedTokenAddress(mint, payer.publicKey, TOKEN_PROGRAM_ID));
  assert.equal(await reason((ix) => [ix[0], wallet, ix[1], other, other]), undefined);
  assert.equal(await reason((ix) => [...ix, other, other, other, other]), "invalid_svm_channel_instruction");
  assert.equal(await reason((ix) => [other, ...ix]), "invalid_svm_channel_instruction");
  assert.equal(await reason((ix) => [...ix, guard(sponsor.publicKey)]), "invalid_svm_channel_instruction");
  assert.equal(await reason((ix) => [...ix, new TransactionInstruction({ programId: lighthouse, data: Buffer.from([6]),
    keys: [{ pubkey: key(49).publicKey, isSigner: false, isWritable: true }] })]), "invalid_svm_channel_privileges");
});

test("Solana upto accepts only transaction versions 0 and 1 in an offer", async () => {
  for (const [versions, accepted] of [[[0], true], [[0, 1], true], [[0, 2], false], [[0, "1"], false]]) {
    const created = await setup({ extra: { transactionVersions: versions } }).create().then(() => true, (error) => error.code);
    assert.equal(created, accepted || "unsupported_transaction_version", JSON.stringify(versions));
  }
});
