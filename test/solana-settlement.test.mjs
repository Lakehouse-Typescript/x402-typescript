import test from "node:test";
import assert from "node:assert/strict";
import {
  ComputeBudgetProgram, Keypair, PublicKey, SendTransactionError, SystemProgram, TransactionInstruction, TransactionMessage, VersionedTransaction,
} from "@solana/web3.js";
import bs58 from "bs58";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner, solanaExact } from "@x402-typescript/solana";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(1), sponsor = key(2), seller = key(3).publicKey, split = key(4).publicKey, mint = key(5).publicKey;
const memoProgram = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32);
const proofStore = () => { const seen = new Set(); return { async claim(k) { if (seen.has(k)) return false; seen.add(k); return true; } }; };
const rejection = (message) => new SendTransactionError({ action: "simulate", signature: "", transactionMessage: message, logs: [] });

function setup({ store = proofStore(), extra = {}, program = TOKEN_PROGRAM_ID, mintData, options = {} } = {}) {
  const sent = [], accounts = new Map();
  const data = mintData ?? Buffer.alloc(82); data[44] = 6; data[45] = 1;
  const connection = {
    async getGenesisHash() { return genesis; },
    async getAccountInfo(address) { return address.equals(mint) ? { owner: program, data } : accounts.get(address.toBase58()) ?? null; },
    async getLatestBlockhash() { return { blockhash: key(6).publicKey.toBase58(), lastValidBlockHeight: 999 }; },
    async simulateTransaction() { return { value: { err: null } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes); sent.push(tx); return bs58.encode(tx.signatures[0]);
    },
    async confirmTransaction() { return { value: { err: null } }; },
    async getTransaction() {
      const tx = sent.at(-1), keys = tx.message.staticAccountKeys, dest = associatedTokenAddress(mint, seller, program);
      return { transaction: tx, meta: { err: null, preTokenBalances: [], postTokenBalances: [{
        accountIndex: keys.findIndex((k) => k.equals(dest)), mint: mint.toBase58(), uiTokenAmount: { amount: "100" } }] } };
    },
  };
  const terms = { scheme: "exact", network, asset: mint.toBase58(), payTo: seller.toBase58(), amount: "100",
    maxTimeoutSeconds: 60, extra: { feePayer: sponsor.publicKey.toBase58(), ...extra } };
  const mechanism = solanaExact({ network, connection, wallet: keypairSigner(payer), sponsor: keypairSigner(sponsor), store, ...options });
  const required = { x402Version: 2, resource: { url: "https://example.test/report" }, accepts: [terms] };
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  return { connection, sent, accounts, terms, required, facilitator, mechanism,
    client: new PaymentClient({ policy: () => true }).register(mechanism), server: new ResourceServer(facilitator).register(mechanism) };
}
const decode = (payment) => VersionedTransaction.deserialize(Buffer.from(payment.payload.transaction, "base64"));
const encode = (payment, tx) => ({ ...payment, payload: { transaction: Buffer.from(tx.serialize()).toString("base64") } });
function rebuild(payment, change) {
  const message = TransactionMessage.decompile(decode(payment).message);
  message.instructions = change(message.instructions);
  const tx = new VersionedTransaction(message.compileToV0Message()); tx.sign([payer]);
  return encode(payment, tx);
}

for (const [name, store] of [["claim", proofStore], ["settlement", () => new MemorySettlementStore()]]) {
  test(`Solana reconciles a pending payment once with a ${name} store`, async () => {
    const { client, facilitator, connection, required, terms, sent } = setup({ store: store() });
    const payment = await client.create(required), { confirmTransaction, getTransaction } = connection;
    connection.confirmTransaction = async () => { throw new Error("timeout"); };
    connection.getTransaction = async () => null;
    const first = await facilitator.settle(payment, terms);
    assert.equal(first.errorReason, "settlement_pending");
    const { simulateTransaction } = connection;
    connection.simulateTransaction = async () => ({ value: { err: "AlreadyProcessed" } });
    assert.equal((await facilitator.verify(payment, terms)).isValid, true, "a payment that may have landed is not refused before it is looked up");
    Object.assign(connection, { confirmTransaction, getTransaction, simulateTransaction });
    const retries = await Promise.all([facilitator.settle(payment, terms), facilitator.settle(payment, terms)]);
    assert.deepEqual(retries.map((r) => r.success).sort(), [false, true], JSON.stringify(retries));
    assert.equal(retries.find((r) => r.success).transaction, first.transaction);
    assert.equal(retries.find((r) => !r.success).errorReason, "duplicate_settlement");
    assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
    assert.equal(sent.length, 1);
  });
}

test("Solana tolerates a node that has confirmed but not yet indexed the payment", async () => {
  const { client, facilitator, connection, required, terms } = setup(), payment = await client.create(required);
  const read = connection.getTransaction; let calls = 0;
  connection.getTransaction = async () => ++calls < 3 ? null : read();
  assert.equal((await facilitator.settle(payment, terms)).success, true);
});

test("Solana keeps a payment usable after a failure that happened before broadcast", async () => {
  const { client, facilitator, connection, required, terms, sent } = setup(), payment = await client.create(required);
  const { simulateTransaction, sendRawTransaction } = connection;
  connection.simulateTransaction = async () => { throw new Error("node down"); };
  assert.equal((await facilitator.settle(payment, terms)).success, false);
  connection.simulateTransaction = simulateTransaction;
  connection.sendRawTransaction = async () => { throw rejection("Transaction simulation failed: Blockhash not found"); };
  const refused = await facilitator.settle(payment, terms);
  assert.equal(refused.errorReason, "invalid_exact_svm_transaction_failed"); assert.equal(refused.transaction, "");
  connection.sendRawTransaction = sendRawTransaction;
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal(sent.length, 1);
});

test("Solana reads the ledger when the node says the payment was already processed", async () => {
  const { client, facilitator, connection, required, terms } = setup(), payment = await client.create(required), send = connection.sendRawTransaction;
  connection.sendRawTransaction = async (bytes) => { await send(bytes); throw rejection("This transaction has already been processed"); };
  assert.equal((await facilitator.settle(payment, terms)).success, true);
});

test("Solana reports an on-chain failure as final", async () => {
  const { client, facilitator, connection, required, terms } = setup(), payment = await client.create(required);
  connection.confirmTransaction = async () => ({ value: { err: { InstructionError: [2, "Custom"] } } });
  const failed = await facilitator.settle(payment, terms);
  assert.equal(failed.errorReason, "invalid_exact_svm_transaction_failed"); assert.notEqual(failed.transaction, "");
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
});

test("Solana client bids a small compute budget from the sponsor's funds", async () => {
  const { client, required, terms } = setup();
  const budget = async (extra = {}) => {
    const payment = await client.create({ ...required, accepts: [{ ...terms, extra: { ...terms.extra, ...extra } }] });
    const [limit, price] = decode(payment).message.compiledInstructions.map((ix) => Buffer.from(ix.data));
    return [limit.readUInt32LE(1), Number(price.readBigUInt64LE(1))];
  };
  assert.deepEqual(await budget(), [20_000, 1]);
  assert.deepEqual(await budget({ ataCreationRequired: true, splits: [{ payTo: split.toBase58(), amount: "25" }] }), [75_000, 1]);
  assert.ok((await budget({ memo: "x".repeat(256) }))[0] > 100_000);
});

test("Solana accepts payments without a Memo or with a signed Memo unless the seller asked for one", async () => {
  const memo = (keys, text = "note") => new TransactionInstruction({ programId: memoProgram, keys, data: Buffer.from(text) });
  const signer = [{ pubkey: payer.publicKey, isSigner: true, isWritable: false }];
  const { client, facilitator, required, terms } = setup(), payment = await client.create(required);
  assert.equal((await facilitator.verify(rebuild(payment, (ix) => ix.slice(0, 3)), terms)).isValid, true);
  assert.equal((await facilitator.verify(rebuild(payment, (ix) => [...ix.slice(0, 3), memo(signer)]), terms)).isValid, true);
  const sponsored = [{ pubkey: sponsor.publicKey, isSigner: true, isWritable: false }];
  assert.equal((await facilitator.verify(rebuild(payment, (ix) => [...ix.slice(0, 3), memo(sponsored)]), terms)).isValid, false);
  const s = setup({ extra: { memo: "invoice" } }), bound = await s.client.create(s.required);
  assert.equal((await s.facilitator.verify(bound, s.terms)).isValid, true);
  assert.equal((await s.facilitator.verify(rebuild(bound, (ix) => ix.slice(0, 3)), s.terms)).invalidReason, "invalid_exact_svm_payload_memo_count");
  assert.equal((await s.facilitator.verify(rebuild(bound, (ix) => [...ix.slice(0, 3), memo([])]), s.terms)).invalidReason,
    "invalid_exact_svm_payload_memo_mismatch");
});

test("Solana blockhash hints do not bind the payment to one challenge", async () => {
  const hint = (n) => ({ recentBlockhash: key(n).publicKey.toBase58(), lastValidBlockHeight: String(n) });
  const { client, server, required, terms } = setup();
  const offer = (extra) => ({ ...required, accepts: [{ ...terms, extra: { ...terms.extra, ...extra } }] });
  const payment = await client.create(offer(hint(7)));
  assert.equal(decode(payment).message.recentBlockhash, hint(7).recentBlockhash);
  const result = await server.execute(offer(hint(8)), payment, () => "ok");
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal((await server.execute(offer({ ...hint(8), memo: "other" }), payment, () => "ok")).status, "required");
});

test("Solana uses the shared reasons for malformed payments", async () => {
  const { client, facilitator, required, terms } = setup({ options: { maxSplits: 2 } }), payment = await client.create(required);
  const reason = async (candidate, requirements = terms) =>
    (await facilitator.verify({ ...candidate, accepted: requirements }, requirements)).invalidReason;
  const transfer = (ix, change) => new TransactionInstruction({ programId: ix.programId, keys: ix.keys.map((k) => ({ ...k })), data: Buffer.from(ix.data), ...change });
  assert.equal(await reason({ ...payment, payload: { transaction: Buffer.concat([Buffer.from([0x81]), Buffer.alloc(2000, 1)]).toString("base64") } }), "unsupported_transaction_version");
  const v0 = decode(payment).serialize(), v1 = Buffer.from(v0); v1[1 + 2 * 64] = 0x81;
  assert.equal(await reason({ ...payment, payload: { transaction: v1.toString("base64") } }), "unsupported_transaction_version");
  const guard = new TransactionInstruction({ programId: new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95"),
    keys: [{ pubkey: payer.publicKey, isSigner: true, isWritable: false }], data: Buffer.from([2]) });
  assert.equal(await reason(rebuild(payment, (ix) => [guard, ...ix, guard])), undefined);
  assert.equal(await reason(rebuild(payment, (ix) => [ix[0], ix[1], guard])), "invalid_exact_svm_payload_no_transfer_instruction");
  assert.equal(await reason(rebuild(payment, (ix) => [ix[1], ix[0], ix[2]])), "invalid_exact_svm_payload_transaction_instructions_order");
  assert.equal(await reason(rebuild(payment, (ix) => [ix[0], ix[1], ix[2], ix[2]])), "invalid_exact_svm_payload_transaction_instructions_order");
  assert.equal(await reason(rebuild(payment, (ix) => [...ix, SystemProgram.transfer({ fromPubkey: payer.publicKey, toPubkey: seller, lamports: 1 })])),
    "invalid_exact_svm_payload_unknown_instruction");
  assert.equal(await reason(rebuild(payment, (ix) => [ComputeBudgetProgram.setComputeUnitLimit({ units: 400_001 }), ...ix.slice(1)])),
    "invalid_exact_svm_payload_transaction_instructions_compute_limit_instruction_too_high");
  assert.equal(await reason(rebuild(payment, (ix) => [ix[0], ComputeBudgetProgram.setComputeUnitPrice({ microLamports: 5_000_001 }), ...ix.slice(2)])),
    "invalid_exact_svm_payload_transaction_instructions_compute_price_instruction_too_high");
  const low = Buffer.from(TransactionMessage.decompile(decode(payment).message).instructions[2].data); low.writeBigUInt64LE(99n, 1);
  assert.equal(await reason(rebuild(payment, (ix) => [ix[0], ix[1], transfer(ix[2], { data: low })])), "invalid_exact_svm_payload_amount_mismatch");
  assert.equal(await reason(rebuild(payment, (ix) => { const t = transfer(ix[2]); t.keys[2].pubkey = associatedTokenAddress(mint, split, TOKEN_PROGRAM_ID); return [ix[0], ix[1], t]; })),
    "invalid_exact_svm_payload_recipient_mismatch");
  assert.equal(await reason(rebuild(payment, (ix) => { const t = transfer(ix[2]); t.keys[1].pubkey = seller; return [ix[0], ix[1], t]; })),
    "invalid_exact_svm_payload_mint_mismatch");
  const unsigned = decode(payment); unsigned.signatures[1] = new Uint8Array(64);
  assert.equal(await reason(encode(payment, unsigned)), "invalid_exact_svm_payload_signature_invalid");
  const splitTerms = (splits) => ({ ...terms, extra: { ...terms.extra, splits } });
  assert.equal(await reason(payment, splitTerms([{ payTo: "nope", amount: "1" }])), "invalid_exact_svm_splits_invalid");
  const one = splitTerms([{ payTo: split.toBase58(), amount: "25" }]), charged = await client.create({ ...required, accepts: [one] });
  assert.equal(await reason(charged, one), undefined);
  assert.equal(await reason(rebuild(charged, (ix) => ix.filter((_, i) => i !== 3)), one), "split_leg_unmatched");
  assert.equal(await reason(rebuild(charged, (ix) => [...ix.slice(0, 4), ix[3], ix[4]]), one), "split_unexpected_transfer");
  assert.equal(await reason(payment, { ...terms, extra: {} }), "invalid_exact_svm_payload_missing_fee_payer");
  assert.equal(await reason(payment, { ...terms, extra: { feePayer: seller.toBase58() } }), "invalid_exact_svm_fee_payer_not_managed_by_facilitator");
});

test("Solana sponsor applies its own version set while the client reads the advertised one", async () => {
  const { client, facilitator, required, terms } = setup(), payment = await client.create(required);
  const offer = (transactionVersions) => ({ ...terms, extra: { ...terms.extra, transactionVersions } });
  assert.equal((await facilitator.verify({ ...payment, accepted: offer([1]) }, offer([1]))).isValid, true);
  for (const versions of [[1], [], ["0"], null]) await assert.rejects(client.create({ ...required, accepts: [offer(versions)] }), JSON.stringify(versions));
});

test("Solana client creates a requested token account over a plain account at its address", async () => {
  const { client, required, terms, accounts } = setup({ extra: { ataCreationRequired: true } });
  accounts.set(associatedTokenAddress(mint, seller, TOKEN_PROGRAM_ID).toBase58(), { owner: SystemProgram.programId, data: Buffer.alloc(0) });
  assert.equal(decode(await client.create({ ...required, accepts: [terms] })).message.compiledInstructions.length, 5);
  accounts.set(associatedTokenAddress(mint, seller, TOKEN_PROGRAM_ID).toBase58(), { owner: TOKEN_PROGRAM_ID, data: Buffer.alloc(165) });
  assert.equal(decode(await client.create({ ...required, accepts: [terms] })).message.compiledInstructions.length, 4);
});

test("Solana refuses mints that withhold a fee from the exact amount before money moves", async () => {
  const feeMint = (bps) => {
    const data = Buffer.alloc(166 + 4 + 108); data[165] = 1; data.writeUInt16LE(1, 166); data.writeUInt16LE(108, 168);
    data.writeBigUInt64LE(1000n, 170 + 90 + 8); data.writeUInt16LE(bps, 170 + 106);
    return data;
  };
  const free = setup({ program: TOKEN_2022_PROGRAM_ID, mintData: feeMint(0) });
  const payment = await free.client.create(free.required);
  assert.equal((await free.facilitator.verify(payment, free.terms)).isValid, true);
  const charged = setup({ program: TOKEN_2022_PROGRAM_ID, mintData: feeMint(100) });
  assert.equal((await charged.facilitator.verify(payment, charged.terms)).invalidReason, "invalid_solana_mint");
  await assert.rejects(charged.client.create(charged.required));
});

test("Solana does not accept a sent payment again once it can no longer land", async () => {
  const { client, facilitator, connection, required, terms } = setup({ store: new MemorySettlementStore() }), payment = await client.create(required);
  connection.confirmTransaction = async () => { throw new Error("timeout"); };
  connection.getTransaction = async () => null;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  connection.simulateTransaction = async () => ({ value: { err: "BlockhashNotFound" } });
  let valid = true, status = null;
  connection.isBlockhashValid = async () => ({ value: valid });
  connection.getSignatureStatus = async () => ({ value: status });
  assert.equal((await facilitator.verify(payment, terms)).isValid, true, "it can still land");
  valid = false;
  assert.equal((await facilitator.verify(payment, terms)).isValid, false, "it was dropped");
  status = { err: null };
  assert.equal((await facilitator.verify(payment, terms)).isValid, true, "it landed");
});
