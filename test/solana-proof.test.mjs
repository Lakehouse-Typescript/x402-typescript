import test from "node:test";
import assert from "node:assert/strict";
import { Keypair, PublicKey, SendTransactionError, SystemProgram } from "@solana/web3.js";
import bs58 from "bs58";
import { transactionProof } from "@x402-typescript/core";
import { solanaInstrumentNetwork, TOKEN_PROGRAM_ID } from "@x402-typescript/solana";

const payer = Keypair.fromSeed(Buffer.alloc(32, 21)), recipient = Keypair.fromSeed(Buffer.alloc(32, 22)).publicKey;
const mint = Keypair.fromSeed(Buffer.alloc(32, 23)).publicKey;
const genesis = new PublicKey(Buffer.alloc(32, 24)).toBase58(), network = `solana:${genesis.slice(0, 32)}`;
const req = { scheme: "exact", network, asset: "native", payTo: recipient.toBase58(), amount: "100", maxTimeoutSeconds: 60 };
const sig = bs58.encode(Buffer.alloc(64, 25));
function setup() {
  let parsed;
  const connection = {
    async getGenesisHash() { return genesis; },
    async getLatestBlockhash() { return { blockhash: genesis, lastValidBlockHeight: 100 }; },
    async sendRawTransaction(bytes) { return bs58.encode(bytes.slice(1, 65)); },
    async getParsedTransaction() { return parsed; },
    async getSignatureStatuses() { return { value: [null] }; },
  };
  const wallet = { address: payer.publicKey, async sign(tx) { tx.sign([payer]); return tx; } };
  return { connection, proof: solanaInstrumentNetwork({ network, connection, wallet }), setParsed: (value) => { parsed = value; } };
}
test("Solana deposits require signed transfers and matching balance changes", async () => {
  const { proof, setParsed } = setup();
  const submitted = await proof.submit(req);
  assert.equal(submitted.payer, payer.publicKey.toBase58());
  assert.equal(bs58.decode(submitted.transactionId).length, 64);
  const transaction = {
    blockTime: 1700000000,
    transaction: { message: {
      accountKeys: [{ pubkey: payer.publicKey, signer: true }, { pubkey: recipient, signer: false }],
      instructions: [{ programId: SystemProgram.programId, parsed: { type: "transfer", info: {
        source: payer.publicKey.toBase58(), destination: recipient.toBase58(), lamports: 100,
      } } }],
    } },
    meta: { err: null, preBalances: [1000, 0], postBalances: [890, 100], innerInstructions: [] },
  };
  setParsed(transaction);
  assert.equal((await proof.transaction(sig, req)).transfers[0].amount, "100");
  transaction.meta.postBalances[1] = 99;
  assert.deepEqual((await proof.transaction(sig, req)).transfers, []);
  transaction.meta.postBalances[1] = 100;
  transaction.transaction.message.accountKeys[0].signer = false;
  assert.deepEqual((await proof.transaction(sig, req)).transfers, []);
});
test("Solana SPL deposits check mint, authority and token balance changes", async () => {
  const { proof, setParsed } = setup();
  const source = Keypair.fromSeed(Buffer.alloc(32, 26)).publicKey;
  const destination = Keypair.fromSeed(Buffer.alloc(32, 27)).publicKey;
  const balance = (accountIndex, owner, amount) => ({ accountIndex, owner, mint: mint.toBase58(),
    programId: TOKEN_PROGRAM_ID.toBase58(), uiTokenAmount: { amount } });
  const meta = { err: null, preBalances: [], postBalances: [], innerInstructions: [],
    preTokenBalances: [balance(2, payer.publicKey.toBase58(), "1000"), balance(3, recipient.toBase58(), "20")],
    postTokenBalances: [balance(2, payer.publicKey.toBase58(), "900"), balance(3, recipient.toBase58(), "120")] };
  const info = { source: source.toBase58(), destination: destination.toBase58(), authority: payer.publicKey.toBase58(), amount: "100" };
  setParsed({ blockTime: 1700000000, meta, transaction: { message: {
    accountKeys: [payer.publicKey, recipient, source, destination].map((pubkey, i) => ({ pubkey, signer: i === 0 })),
    instructions: [{ programId: TOKEN_PROGRAM_ID, parsed: { type: "transfer", info } }],
  } } });
  const terms = { ...req, asset: mint.toBase58() };
  assert.equal((await proof.transaction(sig, terms)).transfers[0].amount, "100");
  meta.postTokenBalances[1].uiTokenAmount.amount = "119";
  assert.deepEqual((await proof.transaction(sig, terms)).transfers, []);
});

test("Solana deposit memos are unique and matched onchain", async () => {
  const { proof, setParsed } = setup();
  const memoProgram = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
  const terms = { ...req, extra: { depositMemo: "order-1" } };
  const instructions = [
    { programId: SystemProgram.programId, parsed: { type: "transfer", info: {
      source: payer.publicKey.toBase58(), destination: recipient.toBase58(), lamports: 100 } } },
    { programId: memoProgram, parsed: "order-1" },
  ];
  setParsed({ blockTime: 1700000000, meta: { err: null, preBalances: [1000, 0], postBalances: [890, 100] },
    transaction: { message: { accountKeys: [{ pubkey: payer.publicKey, signer: true }, { pubkey: recipient }], instructions } } });
  assert.equal((await proof.transaction(sig, terms)).transfers[0].memo, "order-1");
  instructions.push({ programId: memoProgram, parsed: "order-1" });
  assert.deepEqual((await proof.transaction(sig, terms)).transfers, []);
});

test("Solana deposits report the specified reasons for underpayments and malformed identifiers", async () => {
  const { proof, setParsed } = setup();
  const mechanism = transactionProof({ network: { ...proof, instrumentExpiry: async () => 1700000100 },
    store: { claim: async () => true }, maxTimeoutSeconds: 60, now: () => 1700000010 });
  const terms = { ...req, extra: { assetTransferMethod: "transaction-proof", paymentFlow: "upfront", bindingMode: "instrument" } };
  const settle = (transactionId) => mechanism.settle({ requirements: terms, payment: { x402Version: 2, accepted: terms, payload: { transactionId } } });
  setParsed({ blockTime: 1700000000, meta: { err: null, preBalances: [1000, 0], postBalances: [896, 99] },
    transaction: { message: { accountKeys: [{ pubkey: payer.publicKey, signer: true }, { pubkey: recipient }],
      instructions: [{ programId: SystemProgram.programId, parsed: { type: "transfer", info: {
        source: payer.publicKey.toBase58(), destination: recipient.toBase58(), lamports: 99 } } }] } } });
  await assert.rejects(settle(sig), { code: "invalid_exact_transaction_proof_insufficient_amount" });
  await assert.rejects(settle("not-a-signature"), { code: "invalid_exact_transaction_proof_payload" });
});

test("a Solana deposit the node refused is not presented as paid", async () => {
  const { proof, connection } = setup();
  connection.sendRawTransaction = async () => { throw new SendTransactionError({ action: "send", signature: "", transactionMessage: "insufficient funds", logs: [] }); };
  await assert.rejects(proof.submit(req));
  connection.sendRawTransaction = async () => { throw new Error("socket closed"); };
  assert.equal(bs58.decode((await proof.submit(req)).transactionId).length, 64);
});
