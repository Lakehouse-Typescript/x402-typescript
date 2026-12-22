import test from "node:test";
import assert from "node:assert/strict";
import { Keypair, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { ASSOCIATED_TOKEN_PROGRAM_ID, TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner, solanaExact } from "@x402-typescript/solana";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(1), sponsor = key(2), seller = key(3).publicKey, split = key(4).publicKey, mint = key(5).publicKey;
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);
function setup() {
  const claimed = new Set(), sent = [];
  const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
  const connection = {
    async getGenesisHash() { return genesis; },
    async getAccountInfo(address) { return address.equals(mint) ? { owner: TOKEN_PROGRAM_ID, data: mintData } : null; },
    async getLatestBlockhash() { return { blockhash: key(6).publicKey.toBase58(), lastValidBlockHeight: 999 }; },
    async simulateTransaction() { return { value: { err: null } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes); sent.push(tx); return bs58.encode(tx.signatures[0]);
    },
    async confirmTransaction() { return { value: { err: null } }; },
    async getTransaction() {
      const tx = sent.at(-1), keys = tx.message.getAccountKeys(), postTokenBalances = [];
      for (const [owner, amount] of [[seller, "75"], [split, "25"]]) {
        const dest = associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID);
        let accountIndex = -1;
        for (let i = 0; i < keys.length; i++) if (keys.get(i).equals(dest)) accountIndex = i;
        postTokenBalances.push({ accountIndex, mint: mint.toBase58(), uiTokenAmount: { amount } });
      }
      return { transaction: tx, meta: { err: null, preTokenBalances: [], postTokenBalances } };
    },
  };
  const store = { async claim(k) { if (claimed.has(k)) return false; claimed.add(k); return true; } };
  const mechanism = solanaExact({ network, connection, wallet: keypairSigner(payer), sponsor: keypairSigner(sponsor),
    store, maxSplits: 1, ataCreationSponsored: true, authorizeAtaCreation: async () => true });
  const terms = { scheme: "exact", network, asset: mint.toBase58(), payTo: seller.toBase58(), amount: "100",
    maxTimeoutSeconds: 60, extra: { feePayer: sponsor.publicKey.toBase58(), ataCreationRequired: true,
      splits: [{ payTo: split.toBase58(), amount: "25", ataCreationRequired: true }] } };
  const required = { x402Version: 2, resource: { url: "https://example.test/report" }, accepts: [terms] };
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  return { mechanism, facilitator, terms, required, sent,
    client: new PaymentClient({ policy: () => true }).register(mechanism),
    server: new ResourceServer(facilitator).register(mechanism) };
}

test("Solana signs, verifies, sponsors ATA creation, and rejects replay", async () => {
  const { client, server, facilitator, terms, required, sent } = setup();
  const payment = await client.create(required);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await server.execute(required, payment, () => "ok");
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(sent.length, 1);
  assert.equal(sent[0].message.compiledInstructions.filter((ix) =>
    sent[0].message.getAccountKeys().get(ix.programIdIndex).equals(ASSOCIATED_TOKEN_PROGRAM_ID)).length, 2);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
});

test("Solana rejects modified messages and unapproved rent spending", async () => {
  const { client, facilitator, terms, required } = setup();
  const payment = await client.create(required);
  const tx = VersionedTransaction.deserialize(Buffer.from(payment.payload.transaction, "base64"));
  tx.message.compiledInstructions.at(-1).data[0] ^= 1;
  const altered = { ...payment, payload: { transaction: Buffer.from(tx.serialize()).toString("base64") } };
  assert.equal((await facilitator.verify(altered, terms)).isValid, false);
  const restricted = solanaExact({ network, connection: {
    async getGenesisHash() { return genesis; },
    async getAccountInfo(address) { const data = Buffer.alloc(82); data[44] = 6; data[45] = 1;
      return address.equals(mint) ? { owner: TOKEN_PROGRAM_ID, data } : null; },
    async simulateTransaction() { return { value: { err: null } }; },
  }, sponsor: keypairSigner(sponsor), store: { async claim() { return true; } }, maxSplits: 1,
  ataCreationSponsored: true, authorizeAtaCreation: async () => false });
  assert.equal((await new PaymentFacilitator().register(restricted, [network]).verify(payment, terms)).isValid, false);
});
