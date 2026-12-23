import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TransactionError } from "@mysten/sui/client";
import { Ed25519Keypair } from "@mysten/sui/keypairs/ed25519";
import { Transaction, TransactionDataBuilder } from "@mysten/sui/transactions";
import { normalizeStructTag, normalizeSuiAddress, toBase58 } from "@mysten/sui/utils";
import { isValidTransactionSignature } from "@mysten/sui/verify";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { MemorySuiSettlementStore, suiExact } from "@x402-typescript/sui";
import { FileSuiSettlementStore } from "@x402-typescript/sui/file-store";

const payer = Ed25519Keypair.fromSecretKey(new Uint8Array(32).fill(1));
const sponsor = Ed25519Keypair.fromSecretKey(new Uint8Array(32).fill(2));
const recipient = normalizeSuiAddress("0x123");
const chain = toBase58(new Uint8Array(32).fill(4));
const network = "sui:testnet";
const sui = "0x2::sui::SUI";
const token = "0xabc::usd::USD";
const digest = toBase58(new Uint8Array(32).fill(9));
const base = { scheme: "exact", network, asset: sui, payTo: recipient, amount: "1000", maxTimeoutSeconds: 60 };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });

function setup(terms = base, overrides = {}) {
  const records = new Map(), calls = { submit: 0, simulate: 0, mocked: false, failSubmit: false, epoch: 10, chain };
  const change = () => [{ coinType: terms.asset, address: recipient, amount: terms.amount }];
  const result = (id) => ({ $kind: "Transaction", Transaction: { digest: id, status: { success: true, error: null }, balanceChanges: change() } });
  const core = {
    async getChainIdentifier() { return { chainIdentifier: calls.chain }; },
    async getCurrentSystemState() { return { systemState: { epoch: String(calls.epoch) } }; },
    async getReferenceGasPrice() { return { referenceGasPrice: "1000" }; },
    async listCoins({ owner, coinType }) {
      return { objects: [{ objectId: normalizeSuiAddress(coinType === normalizeStructTag(sui) ? "0x11" : "0x12"),
        version: "1", digest, owner: { $kind: "AddressOwner", AddressOwner: owner }, type: `0x2::coin::Coin<${coinType}>`,
        balance: "1000000000" }], hasNextPage: false, cursor: null };
    },
    async verifySignature({ transaction, signature, address }) {
      try { return { valid: await isValidTransactionSignature(transaction, signature, { offline: true, address }) }; }
      catch { return { valid: false }; }
    },
    async getTransaction({ digest: id }) {
      if (!records.has(id)) throw new TransactionError("notFound", id);
      return records.get(id);
    },
    async simulateTransaction({ transaction, checksEnabled, doGasSelection }) {
      assert.equal(checksEnabled, true);
      assert.equal(doGasSelection, false);
      calls.simulate++;
      return { ...result(TransactionDataBuilder.getDigestFromBytes(transaction)), gasPaymentMocked: calls.mocked };
    },
    async executeTransaction({ transaction, signatures }) {
      calls.submit++;
      const id = TransactionDataBuilder.getDigestFromBytes(transaction);
      const data = Transaction.from(transaction).getData();
      assert.equal(await isValidTransactionSignature(transaction, signatures[0], { offline: true, address: data.sender }), true);
      if (data.sender !== data.gasData.owner) {
        assert.equal(await isValidTransactionSignature(transaction, signatures[1], { offline: true, address: data.gasData.owner }), true);
      }
      records.set(id, result(id));
      if (calls.failSubmit) throw new Error("Connection closed");
      return result(id);
    },
    async waitForTransaction({ digest: id }) { return records.get(id); },
  };
  const client = { core };
  const store = overrides.store ?? new MemorySuiSettlementStore();
  const options = { network, chainIdentifier: chain, client, store, ...overrides };
  const buyer = new PaymentClient({ policy: () => true }).register(suiExact({ ...options, signer: payer }));
  const facilitator = new PaymentFacilitator().register(suiExact(options), [network]);
  return { buyer, facilitator, options, calls, records, result };
}

test("Sui exact transfers native and typed coins with real signatures", async () => {
  for (const terms of [base, { ...base, asset: token, extra: { nonce: "aGVsbG8=" } }]) {
    const { buyer, facilitator, calls } = setup(terms);
    const payment = await buyer.create(challenge(terms));
    assert.equal((await facilitator.verify(payment, terms)).isValid, true);
    const results = await Promise.all([facilitator.settle(payment, terms), facilitator.settle(payment, terms)]);
    assert.equal(results.filter((item) => item.success).length, 1);
    assert.equal(results.find((item) => !item.success).errorReason, "duplicate_settlement");
    assert.equal(calls.submit, 1);
    assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  }
});

test("Sui sponsored transfers are checked and co-signed within the gas ceiling", async () => {
  const terms = { ...base, asset: token, extra: { feePayer: sponsor.toSuiAddress(), maxGasBudget: "50000000" } };
  const { buyer, options, calls } = setup(terms);
  const facilitator = new PaymentFacilitator().register(suiExact({ ...options, sponsor }), [network]);
  const payment = await buyer.create(challenge(terms));
  const data = Transaction.from(Buffer.from(payment.payload.transaction, "base64")).getData();
  assert.deepEqual(data.gasData.payment, []);
  assert.equal(data.gasData.owner, sponsor.toSuiAddress());
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal(calls.submit, 1);
});

test("Sui rejects altered signatures, missing nonce, mocked gas and wrong chains", async () => {
  const terms = { ...base, extra: { nonce: "aGVsbG8=" } };
  const { buyer, facilitator, calls } = setup(terms);
  const payment = await buyer.create(challenge(terms));
  const invalid = structuredClone(payment);
  invalid.payload.signature = await sponsor.signTransaction(Buffer.from(payment.payload.transaction, "base64")).then((value) => value.signature);
  assert.equal((await facilitator.verify(invalid, terms)).isValid, false);
  const tx = Transaction.from(Buffer.from(payment.payload.transaction, "base64"));
  tx.setExpiration({ $kind: "ValidDuring", ValidDuring: { minEpoch: "10", maxEpoch: "15", minTimestamp: null,
    maxTimestamp: null, chain, nonce: 1 } });
  const bytes = await tx.build();
  invalid.payload = { transaction: Buffer.from(bytes).toString("base64"), signature: (await payer.signTransaction(bytes)).signature };
  assert.equal((await facilitator.verify(invalid, terms)).isValid, false);
  calls.mocked = true;
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  calls.mocked = false;
  calls.chain = toBase58(new Uint8Array(32).fill(5));
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
});

test("Sui pending submissions reconcile once through a shared file store", async () => {
  const directory = await mkdtemp(join(tmpdir(), "sui-settlement-"));
  try {
    const store = new FileSuiSettlementStore(directory);
    const { buyer, facilitator, calls, options } = setup(base, { store });
    const payment = await buyer.create(challenge(base));
    calls.failSubmit = true;
    options.client.core.waitForTransaction = async () => { throw new Error("Timeout"); };
    const originalGet = options.client.core.getTransaction;
    let indexed = false;
    options.client.core.getTransaction = async (input) => {
      if (!indexed) throw new TransactionError("notFound", input.digest);
      return originalGet(input);
    };
    const pending = await facilitator.settle(payment, base);
    assert.equal(pending.errorReason, "settlement_pending");
    indexed = true;
    const other = new PaymentFacilitator().register(suiExact({ ...options, store: new FileSuiSettlementStore(directory) }), [network]);
    assert.equal((await other.verify(payment, base)).isValid, true);
    const results = await Promise.all([other.settle(payment, base), other.settle(payment, base)]);
    assert.equal(results.filter((item) => item.success).length, 1);
    assert.equal(calls.submit, 1);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("Sui gas station cannot change the payment transaction", async () => {
  const terms = { ...base, asset: token, extra: { gasStation: "https://station.example/pay", feePayer: sponsor.toSuiAddress() } };
  const { options } = setup(terms);
  const gasStation = async ({ transactionKind, sender, expiration }) => {
    const tx = Transaction.fromKind(Buffer.from(transactionKind, "base64"));
    tx.setSender(sender);
    tx.setExpiration(expiration);
    tx.setGasOwner(sponsor.toSuiAddress());
    tx.setGasPayment([]);
    tx.setGasPrice(1000);
    tx.setGasBudget(50_000_000);
    tx.transferObjects([], tx.pure.address("0x456"));
    return Buffer.from(await tx.build()).toString("base64");
  };
  const buyer = new PaymentClient({ policy: () => true }).register(suiExact({ ...options, signer: payer, gasStation }));
  await assert.rejects(() => buyer.create(challenge(terms)), /gas_station/);
});

test("Sui accepts reserved gas objects only with sponsor authorization", async () => {
  const terms = { ...base, asset: token, extra: { gasStation: "https://station.example/pay" } };
  const { options } = setup(terms);
  const gasStation = async ({ transactionKind, sender, expiration }) => {
    const tx = Transaction.fromKind(Buffer.from(transactionKind, "base64"));
    tx.setSender(sender);
    tx.setExpiration(expiration);
    tx.setGasOwner(sponsor.toSuiAddress());
    tx.setGasPayment([{ objectId: normalizeSuiAddress("0x99"), version: "1", digest }]);
    tx.setGasPrice(1000);
    tx.setGasBudget(50_000_000);
    return Buffer.from(await tx.build()).toString("base64");
  };
  const buyer = new PaymentClient({ policy: () => true }).register(suiExact({ ...options, signer: payer, gasStation }));
  const payment = await buyer.create(challenge(terms));
  const denied = new PaymentFacilitator().register(suiExact({ ...options, sponsor }), [network]);
  assert.equal((await denied.verify(payment, terms)).isValid, false);
  const allowed = new PaymentFacilitator().register(suiExact({ ...options, sponsor,
    authorizeSponsorGas: (_bytes, gas) => gas.payment?.[0]?.objectId === normalizeSuiAddress("0x99") }), [network]);
  assert.equal((await allowed.verify(payment, terms)).isValid, true);
  assert.equal((await allowed.settle(payment, terms)).success, true);
});

test("Sui file store claims and resumes atomically", async () => {
  const directory = await mkdtemp(join(tmpdir(), "sui-claims-"));
  try {
    const a = new FileSuiSettlementStore(directory), b = new FileSuiSettlementStore(directory);
    const claims = await Promise.all([a.claim("one", 4, 6), b.claim("one", 4, 6)]);
    assert.equal(claims.filter(Boolean).length, 1);
    await a.markPending("one", claims.find(Boolean));
    const resumed = await Promise.all([a.resume("one", 5), b.resume("one", 5)]);
    assert.equal(resumed.filter(Boolean).length, 1);
    assert.equal(await a.claim("one", 7, 8) !== undefined, true);
  } finally { await rm(directory, { recursive: true, force: true }); }
});

test("Sui accepts wallet transactions without a validity window", async () => {
  const build = async (expiration, payment = [{ objectId: normalizeSuiAddress("0x11"), version: "1", digest }]) => {
    const tx = new Transaction();
    tx.setSender(payer.toSuiAddress()); tx.setGasPrice(1000); tx.setGasBudget(5_000_000); tx.setGasPayment(payment);
    if (expiration) tx.setExpiration(expiration);
    tx.transferObjects([tx.splitCoins(tx.gas, [1000])[0]], recipient);
    const bytes = await tx.build();
    return { x402Version: 2, resource: { url: "https://example.test/item" }, accepted: base,
      payload: { transaction: Buffer.from(bytes).toString("base64"), signature: (await payer.signTransaction(bytes)).signature } };
  };
  for (const expiration of [undefined, { Epoch: "10" }, { Epoch: "500" }]) {
    const { facilitator, calls } = setup();
    const payment = await build(expiration);
    assert.equal((await facilitator.verify(payment, base)).invalidReason, undefined);
    const results = await Promise.all([facilitator.settle(payment, base), facilitator.settle(payment, base)]);
    assert.deepEqual(results.map((item) => item.success).sort(), [false, true]);
    calls.epoch = 10;
    assert.equal((await facilitator.settle(payment, base)).success, false);
    assert.equal(calls.submit, 1);
  }
  const { facilitator } = setup();
  for (const payment of [await build({ Epoch: "9" }), await build({ Epoch: "10" }, [])]) {
    assert.equal((await facilitator.verify(payment, base)).invalidReason, "invalid_exact_sui_payload_invalid_expiration");
  }
});

test("Sui rejects payment splits", async () => {
  const { buyer, facilitator } = setup();
  const payment = await buyer.create(challenge(base));
  const split = { ...base, extra: { splits: [{ payTo: recipient, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  await assert.rejects(buyer.create(challenge(split)), { code: "unsupported_payment_splits" });
});
