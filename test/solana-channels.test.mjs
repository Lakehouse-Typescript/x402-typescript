import test from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, TransactionInstruction, TransactionMessage, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner } from "@x402-typescript/solana";
import {
  CHANNEL_PROGRAM, ED25519_PROGRAM, MemoryIdentityStore, channelAddress, decodeChannel, distributionHash,
  messageKeypairSigner, openInstruction, solanaUpto, voucherMessage,
} from "@x402-typescript/solana-channels";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(11), sponsor = key(12), receiver = key(13), authorizer = key(14), mint = key(15).publicKey, treasury = key(16).publicKey;
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);

function setup(delegated = false) {
  const channels = new Map(), transactions = new Map(), claims = new Set(), sent = [];
  const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
  const atas = new Map();
  for (const owner of [payer.publicKey, sponsor.publicKey, receiver.publicKey, treasury]) {
    const data = Buffer.alloc(165); mint.toBuffer().copy(data, 0); owner.toBuffer().copy(data, 32); data[108] = 1;
    atas.set(associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID).toBase58(), { owner: TOKEN_PROGRAM_ID, data });
  }
  const connection = {
    async getGenesisHash() { return genesis; },
    async getSlot() { return 1000; },
    async getAccountInfo(address) {
      if (address.equals(mint)) return { owner: TOKEN_PROGRAM_ID, data: mintData };
      return channels.get(address.toBase58()) ?? atas.get(address.toBase58()) ?? null;
    },
    async getMultipleAccountsInfo(addresses) { return Promise.all(addresses.map((address) => this.getAccountInfo(address))); },
    async getLatestBlockhash() { return { blockhash: key(17).publicKey.toBase58(), lastValidBlockHeight: 2000 }; },
    async simulateTransaction() { return { value: { err: null } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes), msg = tx.message, keys = msg.staticAccountKeys;
      for (let i = 0; i < tx.signatures.length; i++) {
        assert.ok(nacl.sign.detached.verify(msg.serialize(), tx.signatures[i], keys[i].toBytes()));
      }
      let voucher;
      for (const ix of msg.compiledInstructions) {
        const program = keys[ix.programIdIndex], data = Buffer.from(ix.data), accts = ix.accountKeyIndexes.map((i) => keys[i]);
        if (program.equals(ED25519_PROGRAM)) {
          assert.equal(data.length, 162);
          assert.ok(nacl.sign.detached.verify(data.subarray(112), data.subarray(48, 112), data.subarray(16, 48)));
          voucher = data.subarray(112);
        }
        if (!program.equals(CHANNEL_PROGRAM)) continue;
        if (data[0] === 1) {
          const state = Buffer.alloc(256);
          state[0] = 1; state[1] = 1;
          data.copy(state, 4, 1, 9); data.copy(state, 12, 9, 17);
          data.copy(state, 52, 17, 21); data.copy(state, 248, 21, 29);
          const hash = await distributionHash(new PublicKey(data.subarray(33, 65))); hash.copy(state, 56);
          accts[0].toBuffer().copy(state, 88); accts[2].toBuffer().copy(state, 120);
          accts[4].toBuffer().copy(state, 152); accts[3].toBuffer().copy(state, 184); accts[1].toBuffer().copy(state, 216);
          channels.set(accts[5].toBase58(), { owner: CHANNEL_PROGRAM, data: state });
        } else if (data[0] === 4) {
          const state = channels.get(accts[1].toBase58()); assert.ok(state);
          if (data[1]) {
            assert.ok(voucher);
            assert.ok(voucher.subarray(2, 34).equals(accts[1].toBuffer()));
            voucher.copy(state.data, 20, 34, 42);
          }
          state.data[3] = 1;
        } else if (data[0] === 7) {
          const state = channels.get(accts[0].toBase58()); assert.equal(state.data[3], 1);
          sent.push({ paid: decodeChannel(state.data).settled, destination: new PublicKey(data.subarray(5, 37)).toBase58() });
          state.data[3] = 3;
        }
      }
      const signature = bs58.encode(tx.signatures[0]); transactions.set(signature, tx); return signature;
    },
    async confirmTransaction() { return { value: { err: null } }; },
    async getTransaction(signature) { return { transaction: transactions.get(signature), meta: { err: null } }; },
  };
  const store = { async claim(k) { if (claims.has(k)) return false; claims.add(k); return true; } };
  const identities = new MemoryIdentityStore();
  let caller = "resource-a";
  const clientMechanism = solanaUpto({ network, connection, wallet: keypairSigner(payer), now: () => 1000 });
  const resourceMechanism = solanaUpto({ network, connection, ...(delegated ? {} : { receiverSigner: messageKeypairSigner(authorizer) }), now: () => 1000 });
  const sponsorMechanism = solanaUpto({ network, connection, sponsor: keypairSigner(sponsor), treasury, store,
    ...(delegated ? { delegatedSigner: messageKeypairSigner(authorizer), identities, authenticatedCaller: async () => caller } : {}), now: () => 1000 });
  const terms = { scheme: "upto", network, asset: mint.toBase58(), payTo: receiver.publicKey.toBase58(), amount: "100",
    maxTimeoutSeconds: 60, extra: { feePayer: sponsor.publicKey.toBase58(), receiverAuthorizer: authorizer.publicKey.toBase58(),
      withdrawDelay: 3600, tokenProgram: TOKEN_PROGRAM_ID.toBase58() } };
  const required = { x402Version: 2, resource: { url: "https://example.test/meter" }, accepts: [terms] };
  const facilitator = new PaymentFacilitator().register(sponsorMechanism, [network]);
  return { connection, sent, terms, required, facilitator, identities, resourceMechanism,
    setCaller(value) { caller = value; },
    client: new PaymentClient({ policy: () => true }).register(clientMechanism),
    server: new ResourceServer(facilitator).register(resourceMechanism) };
}

test("Solana channel settles a metered amount and authenticates zero-charge refunds", async () => {
  const { client, server, required, sent } = setup();
  const payment = await client.create(required);
  const result = await server.execute(required, payment, () => "ok", { amount: () => "37" });
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(result.settlement.amount, "37");
  assert.deepEqual(sent, [{ paid: 37n, destination: receiver.publicKey.toBase58() }]);
  const next = await client.create(required);
  const refunded = await server.execute(required, next, () => "failed", { shouldSettle: () => false });
  assert.equal(refunded.status, "unsettled");
  assert.equal(sent.at(-1).paid, 0n);
});

test("Solana channel rejects tampered openings, replay and incorrect vouchers", async () => {
  const { client, facilitator, required, terms, resourceMechanism } = setup();
  const payment = await client.create(required);
  const prepare = (phase, p = payment, amount) => resourceMechanism.prepareSettlement({
    requirements: terms, method: "channel", flow: "escrow", payment: p, phase, ...(amount ? { amount } : {}),
  });
  const deposit = await prepare("deposit");
  const bad = structuredClone(deposit);
  bad.payload.maxAmount = "101";
  assert.equal((await facilitator.settle(bad, terms)).success, false);
  const tx = VersionedTransaction.deserialize(Buffer.from(payment.payload.openTransaction, "base64"));
  tx.message.compiledInstructions[0].data[1] ^= 1;
  tx.sign([payer]);
  const modified = { ...deposit, payload: { ...deposit.payload, openTransaction: Buffer.from(tx.serialize()).toString("base64") } };
  assert.equal((await facilitator.settle(modified, terms)).success, false);
  const extra = new TransactionInstruction({ programId: key(20).publicKey, keys: [], data: Buffer.from([1]) });
  const message = new TransactionMessage({ payerKey: sponsor.publicKey, recentBlockhash: key(17).publicKey.toBase58(),
    instructions: [openInstruction({ payer: payer.publicKey, feePayer: sponsor.publicKey, mint, authorizer: authorizer.publicKey,
      receiver: receiver.publicKey, tokenProgram: TOKEN_PROGRAM_ID, salt: BigInt(payment.payload.nonce), slot: 1000n, grace: 3600 }, 100n), extra] }).compileToV0Message();
  const malicious = new VersionedTransaction(message); malicious.sign([payer]);
  const injected = { ...deposit, payload: { ...deposit.payload, openTransaction: Buffer.from(malicious.serialize()).toString("base64") } };
  assert.equal((await facilitator.settle(injected, terms)).success, false);
  assert.equal((await facilitator.settle(deposit, terms)).success, true);
  assert.equal((await facilitator.settle(deposit, terms)).success, false);
  const claim = await prepare("charge", payment, "42");
  const altered = { ...claim, payload: { ...claim.payload, voucherSignature: bs58.encode(new Uint8Array(64)) } };
  assert.equal((await facilitator.settle(altered, { ...terms, amount: "42" })).success, false);
  assert.equal((await facilitator.settle(claim, { ...terms, amount: "42" })).success, true);
  assert.equal((await facilitator.settle(claim, { ...terms, amount: "42" })).success, false);
});

test("Solana delegated claims bind the authenticated caller", async () => {
  const { client, facilitator, required, terms, resourceMechanism, setCaller } = setup(true);
  const payment = await client.create(required);
  const prepare = (phase, amount) => resourceMechanism.prepareSettlement({
    requirements: terms, method: "channel", flow: "escrow", payment, phase, ...(amount ? { amount } : {}),
  });
  assert.equal((await facilitator.settle(await prepare("deposit"), terms)).success, true);
  const claim = await prepare("charge", "10");
  setCaller("resource-b");
  assert.equal((await facilitator.settle(claim, { ...terms, amount: "10" })).success, false);
  setCaller("resource-a");
  assert.equal((await facilitator.settle(claim, { ...terms, amount: "10" })).success, true);
});

test("channel and voucher encodings bind the incarnation and exact amount", async () => {
  const id = channelAddress(payer.publicKey, sponsor.publicKey, mint, authorizer.publicKey, 42n, 1000n);
  assert.notEqual(id.toBase58(), channelAddress(payer.publicKey, sponsor.publicKey, mint, authorizer.publicKey, 42n, 1001n).toBase58());
  const message = voucherMessage(id, 257n, 1001);
  assert.equal(message.length, 50); assert.deepEqual([...message.subarray(0, 2)], [0x56, 1]);
  assert.equal(message.readBigUInt64LE(34), 257n); assert.equal(message.readBigInt64LE(42), 1001n);
  assert.equal((await distributionHash(receiver.publicKey)).length, 32);
});
