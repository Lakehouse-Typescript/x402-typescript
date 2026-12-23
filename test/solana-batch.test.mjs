import test from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner } from "@x402-typescript/solana";
import {
  CHANNEL_PROGRAM, ED25519_PROGRAM, MemoryBatchChannelStore, MemoryIdentityStore, SolanaBatchResourceServer,
  batchId, createBatchRefund, decodeChannel, messageKeypairSigner, solanaBatch,
} from "@x402-typescript/solana-channels";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(21), sponsor = key(22), receiver = key(23), closeSigner = key(24), operator = key(25);
const mint = key(26).publicKey, treasury = key(27).publicKey;
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);

function setup(serverMode = false) {
  const channels = new Map(), transactions = new Map(), claims = new Set(), payouts = [];
  const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
  const atas = new Map();
  for (const owner of [payer.publicKey, sponsor.publicKey, receiver.publicKey, treasury]) {
    const data = Buffer.alloc(165); mint.toBuffer().copy(data, 0); owner.toBuffer().copy(data, 32); data[108] = 1;
    data.writeBigUInt64LE(1_000_000n, 64);
    atas.set(associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID).toBase58(), { owner: TOKEN_PROGRAM_ID, data });
  }
  const credit = (account, amount) => {
    const { data } = atas.get(account.toBase58()); data.writeBigUInt64LE(data.readBigUInt64LE(64) + amount, 64);
  };
  const tokenBalances = (keys) => keys.flatMap((item, accountIndex) => {
    const account = atas.get(item.toBase58());
    return account ? [{ accountIndex, mint: mint.toBase58(), uiTokenAmount: { amount: account.data.readBigUInt64LE(64).toString() } }] : [];
  });
  const connection = {
    async getGenesisHash() { return genesis; }, async getSlot() { return 1000; },
    async getAccountInfo(address) {
      if (address.equals(mint)) return { owner: TOKEN_PROGRAM_ID, data: mintData };
      return channels.get(address.toBase58()) ?? atas.get(address.toBase58()) ?? null;
    },
    async getMultipleAccountsInfo(addresses) { return Promise.all(addresses.map((a) => this.getAccountInfo(a))); },
    async getLatestBlockhash() { return { blockhash: key(28).publicKey.toBase58(), lastValidBlockHeight: 2000 }; },
    async isBlockhashValid() { return { value: true }; },
    async getFeeForMessage() { return { value: 5000 }; },
    async getMinimumBalanceForRentExemption() { return 10000; }, async getBalance() { return 1_000_000; },
    async simulateTransaction() { return { value: { err: null } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes), msg = tx.message, keys = msg.staticAccountKeys;
      for (let i = 0; i < tx.signatures.length; i++) {
        assert.ok(nacl.sign.detached.verify(msg.serialize(), tx.signatures[i], keys[i].toBytes()));
      }
      const preTokenBalances = tokenBalances(keys);
      let voucher;
      for (const ix of msg.compiledInstructions) {
        const program = keys[ix.programIdIndex], data = Buffer.from(ix.data), accts = ix.accountKeyIndexes.map((i) => keys[i]);
        if (program.equals(ED25519_PROGRAM)) {
          assert.ok(nacl.sign.detached.verify(data.subarray(112), data.subarray(48, 112), data.subarray(16, 48)));
          voucher = data.subarray(112); continue;
        }
        if (!program.equals(CHANNEL_PROGRAM)) continue;
        if (data[0] === 1) {
          const state = Buffer.alloc(256); state[0] = 1; state[1] = 1;
          data.copy(state, 4, 1, 9); data.copy(state, 12, 9, 17); data.copy(state, 52, 17, 21); data.copy(state, 248, 21, 29);
          const { createHash } = await import("node:crypto");
          createHash("sha256").update(data.subarray(29)).digest().copy(state, 56);
          accts[0].toBuffer().copy(state, 88); accts[2].toBuffer().copy(state, 120);
          accts[4].toBuffer().copy(state, 152); accts[3].toBuffer().copy(state, 184); accts[1].toBuffer().copy(state, 216);
          channels.set(accts[5].toBase58(), { owner: CHANNEL_PROGRAM, data: state });
        } else if (data[0] === 3) {
          const state = channels.get(accts[1].toBase58()).data;
          state.writeBigUInt64LE(state.readBigUInt64LE(12) + data.readBigUInt64LE(1), 12);
        } else if (data[0] === 2 || data[0] === 4) {
          const state = channels.get(accts[data[0] === 2 ? 0 : 1].toBase58()).data;
          if (data[0] === 2 || data[1]) {
            assert.ok(voucher); voucher.copy(state, 20, 34, 42);
          }
          if (data[0] === 4) state[3] = 1;
        } else if (data[0] === 5) {
          const state = channels.get(accts[1].toBase58()).data; state[3] = 2; state.writeBigInt64LE(1000n, 36);
        } else if (data[0] === 7) {
          const state = channels.get(accts[0].toBase58()).data;
          const before = decodeChannel(state);
          payouts.push(before.settled - before.payout); credit(accts[11], before.settled - before.payout);
          if (before.status === 1) credit(accts[4], before.deposit - before.settled);
          state.writeBigUInt64LE(before.settled, 28);
          if (before.status === 1) state[3] = 3;
        }
      }
      const signature = bs58.encode(tx.signatures[0]);
      transactions.set(signature, { transaction: tx, meta: { err: null, preTokenBalances, postTokenBalances: tokenBalances(keys) } });
      return signature;
    },
    async confirmTransaction() { return { value: { err: null } }; },
    async getTransaction(signature) { return transactions.get(signature) ?? null; },
  };
  const store = { async claim(k) { if (claims.has(k)) return false; claims.add(k); return true; } };
  const identities = new MemoryIdentityStore(), channelStore = new MemoryBatchChannelStore();
  const terms = { scheme: "batch-settlement", network, asset: mint.toBase58(), payTo: receiver.publicKey.toBase58(),
    amount: "100", maxTimeoutSeconds: 60, extra: { feePayer: sponsor.publicKey.toBase58(),
      receiverAuthorizer: closeSigner.publicKey.toBase58(), withdrawDelay: 3600, tokenProgram: TOKEN_PROGRAM_ID.toBase58(),
      minDeposit: "1000", ...(serverMode ? { voucherSigner: "server", operator: operator.publicKey.toBase58() } : {}) } };
  const required = { x402Version: 2, resource: { url: "https://example.test/batch" }, accepts: [terms] };
  let state, received;
  const clientOptions = { network, connection, wallet: keypairSigner(payer), payerSigner: messageKeypairSigner(payer),
    maxDeposit: "1000", now: () => 1000, trustedOperators: [operator.publicKey.toBase58()],
    clientChannel: async () => state, async onVoucher(config, voucher) {
      received = voucher; state = { config, charged: voucher.maxClaimableAmount };
    } };
  const clientMechanism = solanaBatch(clientOptions);
  const resourceMechanism = solanaBatch({ network, connection, receiverSigner: messageKeypairSigner(closeSigner), now: () => 1000 });
  const sponsorMechanism = solanaBatch({ network, connection, sponsor: keypairSigner(sponsor), treasury, store, identities,
    authorizeOperation: async () => true, now: () => 1000 });
  const facilitator = new PaymentFacilitator().register(sponsorMechanism, [network]);
  const server = new SolanaBatchResourceServer(facilitator, { network, store: channelStore,
    receiverSigner: messageKeypairSigner(closeSigner), ...(serverMode ? { operatorSigner: messageKeypairSigner(operator) } : {}),
    now: () => 1000 }).register(resourceMechanism);
  return { terms, required, connection, identities, payouts, facilitator, server, clientOptions,
    clientMechanism, client: new PaymentClient({ policy: () => true }).register(clientMechanism),
    getState: () => state, getReceived: () => received, setState: (value) => { state = value; } };
}

test("batch client opens, vouchers, claims, distributes and cooperatively refunds", async () => {
  const s = setup(); let calls = 0;
  const first = await s.client.create(s.required);
  const opened = await s.server.execute(s.required, first, () => ++calls);
  assert.equal(opened.status, "ok", JSON.stringify(opened));
  assert.equal(first.payload.type, "deposit");
  s.setState({ config: first.payload.channelConfig, charged: "100" });
  const second = await s.client.create(s.required);
  assert.equal(second.payload.type, "voucher");
  const used = await s.server.execute(s.required, second, () => ++calls);
  assert.equal(used.status, "ok", JSON.stringify(used));
  assert.equal(used.settlement.extra.chargedAmount, "100");
  assert.notEqual((await s.server.execute(s.required, second, () => ++calls)).status, "ok");
  assert.equal(calls, 2);
  const config = second.payload.channelConfig, id = batchId(config, s.terms, network).toBase58();
  const operation = (payload) => ({ x402Version: 2, accepted: s.terms, payload });
  const claim = await s.facilitator.settle(operation({ type: "claim", claims: [{ channelId: id, channelConfig: config, voucher: second.payload.voucher }] }), s.terms);
  assert.equal(claim.success, true, JSON.stringify(claim));
  const payout = await s.facilitator.settle(operation({ type: "settle", channels: [{ channelId: id, channelConfig: config }] }), s.terms);
  assert.equal(payout.success, true, JSON.stringify(payout)); assert.equal(payout.amount, "200");
  s.setState({ config, charged: "200" });
  const refund = await createBatchRefund(s.clientOptions, s.terms, s.getState());
  const closed = await s.server.execute(s.required, refund, () => ++calls);
  assert.equal(closed.status, "operation", JSON.stringify(closed)); assert.equal(closed.settlement.amount, "800");
  assert.equal(calls, 2); assert.deepEqual(s.payouts, [200n, 0n]);
});

test("server-mode batch meters, signs receipts, and rejects proof replay", async () => {
  const s = setup(true); let calls = 0;
  const first = await s.client.create(s.required);
  const opened = await s.server.execute(s.required, first, () => ++calls, { amount: () => "37" });
  assert.equal(opened.status, "ok", JSON.stringify(opened));
  assert.equal(opened.settlement.extra.chargedAmount, "37");
  assert.equal(await s.client.acceptSettlement(first, opened.settlement), true);
  assert.equal(s.getReceived().maxClaimableAmount, "37");
  const second = await s.client.create(s.required);
  const used = await s.server.execute(s.required, second, () => ++calls, { amount: () => "20" });
  assert.equal(used.status, "ok", JSON.stringify(used));
  assert.equal(await s.client.acceptSettlement(second, used.settlement), true);
  assert.equal(s.getReceived().maxClaimableAmount, "57");
  assert.notEqual((await s.server.execute(s.required, second, () => ++calls)).status, "ok");
  assert.equal(calls, 2);
  const forged = structuredClone(used.settlement);
  forged.extra.voucher.maxClaimableAmount = "99";
  assert.equal(await s.client.acceptSettlement(second, forged), false);
  const refund = await createBatchRefund(s.clientOptions, s.terms, s.getState());
  const closed = await s.server.execute(s.required, refund, () => ++calls);
  assert.equal(closed.status, "operation", JSON.stringify(closed)); assert.equal(closed.settlement.amount, "943");
});

test("batch rejects missing binding memos and excessive sponsor instructions", async () => {
  const s = setup(), payment = await s.client.create(s.required);
  const tx = VersionedTransaction.deserialize(Buffer.from(payment.payload.deposit.transaction, "base64"));
  tx.message.compiledInstructions.at(-1).data[0] ^= 1; tx.sign([payer]);
  payment.payload.deposit.transaction = Buffer.from(tx.serialize()).toString("base64");
  assert.equal((await s.facilitator.verify(payment, s.terms)).isValid, false);
  assert.equal((await s.facilitator.settle(payment, s.terms)).success, false);
});

test("client can request a forced close after binding loss", async () => {
  const s = setup(), payment = await s.client.create(s.required);
  assert.equal((await s.server.execute(s.required, payment, () => "ok")).status, "ok");
  s.setState({ config: payment.payload.channelConfig, charged: "100" });
  const refund = await createBatchRefund(s.clientOptions, s.terms, s.getState(), true);
  const fresh = new PaymentFacilitator().register(solanaBatch({ network, connection: s.connection,
    sponsor: keypairSigner(sponsor), treasury, identities: new MemoryIdentityStore(),
    store: { async claim() { return true; } }, now: () => 1000 }), [network]);
  assert.equal((await fresh.verify(refund, s.terms)).isValid, true);
  const result = await fresh.settle(refund, s.terms);
  assert.equal(result.success, true, JSON.stringify(result)); assert.equal(result.extra.channelState.status, "closing");
});
