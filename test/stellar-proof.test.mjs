import test from "node:test";
import assert from "node:assert/strict";
import { Account, Asset, Keypair, Memo, Networks, Operation, TransactionBuilder } from "@stellar/stellar-sdk";
import { stellarInstrumentNetwork, stellarKeypairInstrumentSigner } from "@x402-typescript/stellar";

const key = (n) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, n));
const payer = key(11), recipient = key(12).publicKey(), issuer = key(13).publicKey();
const network = "stellar:testnet";
const terms = { network, scheme: "exact", asset: "native", payTo: recipient, amount: "12345678", maxTimeoutSeconds: 60,
  extra: { depositMemo: "order-42" } };
function setup(memoType = "text", status = "PENDING") {
  const sent = new Map();
  const rpc = {
    async getNetwork() { return { passphrase: Networks.TESTNET }; },
    async getAccount(address) { return new Account(address, "42"); },
    async sendTransaction(tx) {
      assert.equal(payer.verify(tx.hash(), tx.signatures[0].signature), true);
      const hash = Buffer.from(tx.hash()).toString("hex");
      sent.set(hash, tx.toXDR());
      return { hash, status };
    },
    async getTransaction(hash) {
      if (!sent.has(hash)) return { status: "NOT_FOUND", txHash: hash };
      return { status: "SUCCESS", txHash: hash, createdAt: 1700000000,
        envelopeXdr: TransactionBuilder.fromXDR(sent.get(hash), Networks.TESTNET).toEnvelope() };
    },
  };
  return { proof: stellarInstrumentNetwork({ network, rpc, wallet: stellarKeypairInstrumentSigner(payer), memoType }), sent };
}
test("Stellar classic deposits bind the amount, asset, recipient and memo", async () => {
  const { proof, sent } = setup();
  const { transactionId, payer: address } = await proof.submit(terms);
  assert.equal(address, payer.publicKey());
  assert.equal(sent.size, 1);
  assert.deepEqual((await proof.transaction(transactionId, terms)).transfers, [
    { asset: "native", from: payer.publicKey(), to: recipient, amount: "12345678", memo: "order-42" },
  ]);
  for (const changed of [{ payTo: issuer }, { amount: "12345679" }, { asset: `USD:${issuer}` },
    { extra: { depositMemo: "order-43" } }]) {
    assert.deepEqual((await proof.transaction(transactionId, { ...terms, ...changed })).transfers, []);
  }
  await assert.rejects(() => proof.submit({ ...terms, extra: {} }));
  assert.equal(await proof.transaction("0".repeat(64), terms), undefined);
});
test("Stellar issued assets and numeric memos use canonical values", async () => {
  const { proof } = setup("id");
  const req = { ...terms, asset: `USD:${issuer}`, extra: { depositMemo: "123" } };
  const { transactionId } = await proof.submit(req);
  assert.equal((await proof.transaction(transactionId, req)).transfers[0].memo, "123");
  assert.equal(proof.canonicalAsset(`USD:${issuer}`), new Asset("USD", issuer).toString());
  assert.throws(() => proof.canonicalMemo("00123"));
  assert.throws(() => proof.canonicalMemo("18446744073709551616"));
});
test("Stellar rejects a transaction with extra operations", async () => {
  const { proof, sent } = setup();
  const tx = new TransactionBuilder(new Account(payer.publicKey(), "42"), { fee: "200", networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.payment({ destination: recipient, asset: Asset.native(), amount: "1.2345678" }))
    .addOperation(Operation.payment({ destination: issuer, asset: Asset.native(), amount: "1" }))
    .addMemo(Memo.text("order-42")).setTimeout(60).build();
  const hash = Buffer.from(tx.hash()).toString("hex");
  sent.set(hash, tx.toXDR());
  assert.deepEqual((await proof.transaction(hash, terms)).transfers, []);
});
test("Stellar does not report a deposit the network refused", async () => {
  for (const status of ["ERROR", "TRY_AGAIN_LATER"]) await assert.rejects(setup("text", status).proof.submit(terms));
  assert.match((await setup("text", "DUPLICATE").proof.submit(terms)).transactionId, /^[0-9a-f]{64}$/);
});
