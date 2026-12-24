import test from "node:test";
import assert from "node:assert/strict";
import {
  AccountAddress, AccountAuthenticatorNoAccountAuthenticator, ChainId, Ed25519Account, Ed25519PrivateKey,
  EntryFunction, RawTransaction, SimpleTransaction, TransactionPayloadEntryFunction, U64,
  generateSignedTransaction, parseTypeTag,
} from "@aptos-labs/ts-sdk";
import { PaymentClient, PaymentFacilitator, MemorySettlementStore } from "x402-typescript/core";
import {
  AptosRestTransport, aptosAccountSigner, aptosExact, primaryStore, readSigned, transactionHash,
} from "x402-typescript/aptos";

const account = (n) => new Ed25519Account({ privateKey: new Ed25519PrivateKey(new Uint8Array(32).fill(n)) });
const payer = account(1), sponsor = account(2);
const recipient = "0x" + "33".repeat(32), asset = "0x" + "44".repeat(32);
const sender = payer.accountAddress.toStringLong(), feePayer = sponsor.accountAddress.toStringLong();
const network = "aptos:2";
const base = { scheme: "exact", network, asset, payTo: recipient, amount: "12345", maxTimeoutSeconds: 60 };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });
const makeEvent = (store, amount = base.amount) => ({ type: "0x1::fungible_asset::Deposit", data: { store, amount } });

function setup(terms = base, overrides = {}) {
  const calls = { submissions: 0, simulations: 0, timestamp: 1_800_000_000, chain: 2, price: 100n, indexed: true,
    failSubmit: false, events: [makeEvent(primaryStore(recipient, asset))] };
  const accounts = new Map([payer, sponsor].map((key) => {
    const id = key.accountAddress.toStringLong();
    return [id, { sequence: 7n, authenticationKey: id }];
  }));
  const records = new Map(), stores = new Map();
  const transport = {
    async ledger() { return { chainId: calls.chain, timestamp: calls.timestamp }; },
    async account(id) { return accounts.get(id); },
    async balance() { return 1_000_000n; },
    async gasPrice() { return calls.price; },
    async store(id) { return stores.get(id); },
    async simulate(bytes) {
      const tx = readSigned(bytes);
      assert.equal(tx.authenticator instanceof AccountAuthenticatorNoAccountAuthenticator, false);
      calls.simulations++;
      return { success: true, events: calls.events };
    },
    async submit(bytes) {
      calls.submissions++;
      const tx = readSigned(bytes), hash = transactionHash(bytes);
      accounts.get(tx.raw_txn.sender.toStringLong()).sequence++;
      records.set(hash, { hash, state: "success", events: calls.events });
      if (calls.failSubmit) throw new Error("Connection closed");
      return hash;
    },
    async transaction(hash) { return calls.indexed ? records.get(hash) : undefined; },
  };
  const options = { network, transport, store: new MemorySettlementStore(), confirmationAttempts: 1,
    confirmationIntervalMs: 0, ...overrides };
  const buyer = new PaymentClient({ policy: () => true }).register(aptosExact({ ...options, signer: aptosAccountSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(aptosExact({ ...options, sponsor: aptosAccountSigner(sponsor) }), [network]);
  return { buyer, facilitator, calls, transport, options, accounts, stores, records };
}

test("Aptos exact signs and settles BCS transfers with and without a fee payer", async () => {
  for (const terms of [base, { ...base, extra: { feePayer } }]) {
    const { buyer, facilitator, calls } = setup(terms);
    const payment = await buyer.create(challenge(terms));
    assert.equal((await facilitator.verify(payment, terms)).isValid, true);
    const results = await Promise.all([facilitator.settle(payment, terms), facilitator.settle(payment, terms)]);
    assert.equal(results.filter((item) => item.success).length, 1);
    assert.equal(calls.submissions, 1);
    assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  }
});

test("Aptos rejects invalid signatures, gas limits, chain IDs and transfer effects", async () => {
  const { buyer, facilitator, calls, transport } = setup();
  const payment = await buyer.create(challenge(base));
  transport.balance = async () => 12_344n;
  assert.equal((await facilitator.verify(payment, base)).invalidReason, "insufficient_funds");
  transport.balance = async () => 1_000_000n;
  const invalid = structuredClone(payment);
  const bytes = Buffer.from(payment.payload.transaction, "base64");
  bytes[bytes.length - 1] ^= 1;
  invalid.payload.transaction = bytes.toString("base64");
  assert.equal((await facilitator.verify(invalid, base)).isValid, false);
  calls.chain = 1;
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  calls.chain = 2;
  calls.events = [makeEvent(primaryStore(recipient, asset), "12344")];
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  calls.events = [makeEvent(primaryStore(recipient, asset))];
  const original = readSigned(Buffer.from(payment.payload.transaction, "base64")).raw_txn;
  const raw = new RawTransaction(original.sender, original.sequence_number, original.payload, original.max_gas_amount,
    101n, original.expiration_timestamp_secs, new ChainId(2));
  const transaction = new SimpleTransaction(raw);
  invalid.payload.transaction = Buffer.from(generateSignedTransaction({ transaction,
    senderAuthenticator: payer.signTransactionWithAuthenticator(transaction) })).toString("base64");
  assert.equal((await facilitator.verify(invalid, base)).isValid, false);
});

test("Aptos validates the owners and metadata of explicit fungible stores", async () => {
  const { facilitator, transport, stores, calls } = setup();
  const source = primaryStore(sender, asset), destination = primaryStore(recipient, asset);
  stores.set(source, { owner: sender, asset });
  stores.set(destination, { owner: recipient, asset });
  const payload = new TransactionPayloadEntryFunction(EntryFunction.build("0x1::fungible_asset", "transfer",
    [parseTypeTag("0x1::fungible_asset::FungibleStore")],
    [AccountAddress.from(source), AccountAddress.from(destination), new U64(12345n)]));
  const raw = new RawTransaction(AccountAddress.from(sender), 7n, payload, 20000n, 100n, 1_800_000_060n, new ChainId(2));
  const transaction = new SimpleTransaction(raw);
  const bytes = generateSignedTransaction({ transaction, senderAuthenticator: payer.signTransactionWithAuthenticator(transaction) });
  const payment = { x402Version: 2, accepted: base, payload: { transaction: Buffer.from(bytes).toString("base64") } };
  assert.equal((await facilitator.verify(payment, base)).isValid, true);
  stores.set(destination, { owner: sender, asset });
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  assert.equal(typeof transport.store, "function");
  // A store that somebody created for the recipient can carry the right to take it back.
  const planted = "0x" + "55".repeat(32);
  stores.set(planted, { owner: recipient, asset });
  calls.events = [makeEvent(planted)];
  const redirected = new SimpleTransaction(new RawTransaction(AccountAddress.from(sender), 7n, new TransactionPayloadEntryFunction(
    EntryFunction.build("0x1::fungible_asset", "transfer", [parseTypeTag("0x1::fungible_asset::FungibleStore")],
      [AccountAddress.from(source), AccountAddress.from(planted), new U64(12345n)])), 20000n, 100n, 1_800_000_060n, new ChainId(2)));
  const signed = generateSignedTransaction({ transaction: redirected, senderAuthenticator: payer.signTransactionWithAuthenticator(redirected) });
  assert.equal((await facilitator.verify({ ...payment, payload: { transaction: Buffer.from(signed).toString("base64") } }, base)).invalidReason,
    "invalid_exact_aptos_payload_transfer");
});

test("Aptos reconciles a pending sponsored transaction using its stored hash", async () => {
  const terms = { ...base, extra: { feePayer } };
  const { buyer, facilitator, calls } = setup(terms);
  const payment = await buyer.create(challenge(terms));
  calls.indexed = false;
  calls.failSubmit = true;
  const pending = await facilitator.settle(payment, terms);
  assert.equal(pending.errorReason, "settlement_pending");
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  calls.indexed = true;
  const [a, b] = await Promise.all([facilitator.settle(payment, terms), facilitator.settle(payment, terms)]);
  assert.equal([a, b].filter((item) => item.success).length, 1);
  assert.equal(calls.submissions, 1);
});

test("Aptos REST transport uses BCS submission and validates responses", async () => {
  const requests = [];
  const fetcher = async (url, init) => {
    requests.push({ url, init });
    const path = new URL(url).pathname;
    const data = path.endsWith("/estimate_gas_price") ? { gas_estimate: 100 } :
      path.endsWith("/view") ? ["500"] :
      path.endsWith("/transactions/simulate") ? [{ success: true, events: [] }] :
      path.endsWith("/transactions") ? { hash: "0x" + "ab".repeat(32) } :
      path.includes("/accounts/") ? { sequence_number: "7", authentication_key: sender } :
      { chain_id: 2, ledger_timestamp: "1800000000000000" };
    return Response.json(data);
  };
  const transport = new AptosRestTransport("https://aptos.example/v1", fetcher);
  assert.deepEqual(await transport.ledger(), { chainId: 2, timestamp: 1_800_000_000 });
  assert.equal((await transport.account(sender)).sequence, 7n);
  assert.equal(await transport.balance(sender, asset), 500n);
  assert.equal(await transport.gasPrice(), 100n);
  await transport.simulate(new Uint8Array([1]));
  await transport.submit(new Uint8Array([2]));
  assert.equal(requests.at(-1).init.headers["content-type"], "application/x.aptos.signed_transaction+bcs");
});

test("Aptos accepts wallet gas limits and node clock differences", async () => {
  const sign = (terms, gas) => {
    const payload = new TransactionPayloadEntryFunction(EntryFunction.build("0x1::primary_fungible_store", "transfer",
      [parseTypeTag("0x1::fungible_asset::Metadata")], [AccountAddress.from(asset), AccountAddress.from(recipient), new U64(12345n)]));
    const raw = new RawTransaction(AccountAddress.from(sender), 7n, payload, gas, 100n, 1_800_000_060n, new ChainId(2));
    const transaction = new SimpleTransaction(raw, terms.extra ? AccountAddress.from(feePayer) : undefined);
    const bytes = generateSignedTransaction({ transaction, senderAuthenticator: payer.signTransactionWithAuthenticator(transaction),
      ...(terms.extra ? { feePayerAuthenticator: new AccountAuthenticatorNoAccountAuthenticator() } : {}) });
    return { x402Version: 2, accepted: terms, payload: { transaction: Buffer.from(bytes).toString("base64") } };
  };
  const { buyer, facilitator, calls } = setup(), sponsored = { ...base, extra: { feePayer } };
  assert.equal((await facilitator.verify(sign(base, 200_000n), base)).invalidReason, undefined);
  assert.equal((await facilitator.verify(sign(sponsored, 200_000n), sponsored)).invalidReason, "invalid_exact_aptos_payload_transaction");
  const payment = await buyer.create(challenge(base));
  calls.timestamp -= 3;
  assert.equal((await facilitator.verify(payment, base)).invalidReason, undefined);
  calls.timestamp -= 60;
  assert.equal((await facilitator.verify(payment, base)).invalidReason, "invalid_exact_aptos_payload_expiration");
});

test("Aptos rejects payment splits", async () => {
  const { buyer, facilitator } = setup();
  const payment = await buyer.create(challenge(base));
  const split = { ...base, extra: { splits: [{ payTo: recipient, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  await assert.rejects(buyer.create(challenge(split)), { code: "unsupported_payment_splits" });
});

test("Aptos reads node addresses that leave out leading zeros", async () => {
  const short = (value) => "0x" + value.slice(2).replace(/^0+/, "");
  let merchant = 1n, payTo;
  do { payTo = "0x" + (merchant++).toString(16).padStart(64, "0"); } while (!primaryStore(payTo, asset).startsWith("0x0"));
  const terms = { ...base, payTo }, { buyer, facilitator, calls } = setup(terms);
  calls.events = [makeEvent("0xa", "7"), makeEvent(short(primaryStore(payTo, asset)))];
  const payment = await buyer.create(challenge(terms));
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, undefined);
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  const transport = new AptosRestTransport("https://aptos.example/v1", async (url) => Response.json({
    data: url.endsWith("ObjectCore") ? { owner: "0x1f" } : { metadata: { inner: "0xa" } } }));
  assert.deepEqual(await transport.store(payTo), { owner: "0x" + "1f".padStart(64, "0"), asset: "0x" + "a".padStart(64, "0") });
});
