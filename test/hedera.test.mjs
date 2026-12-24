import test from "node:test";
import assert from "node:assert/strict";
import { AccountId, AccountInfoQuery, Client, Hbar, KeyList, PrivateKey, Transaction, TransactionId, TransactionRecordQuery, TransferTransaction } from "@hiero-ledger/sdk";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { HederaSdkTransport, hederaExact, hederaKeySigner, parseTransaction, verifySignatures } from "x402-typescript/hedera";

const network = "hedera:testnet", payer = "0.0.1001", receiver = "0.0.1002", fee = "0.0.1003", executor = "0.0.1004";
const key = PrivateKey.generateED25519(), feeKey = PrivateKey.generateED25519(), other = PrivateKey.generateECDSA();
const base = { scheme: "exact", network, asset: "0.0.0", amount: "10000", payTo: receiver,
  maxTimeoutSeconds: 180, extra: { feePayer: fee } };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });
function setup() {
  const state = { sends: 0, confirmed: true, balance: 100000n, simulation: true, recordOverride: undefined,
    signer: key.publicKey, last: undefined };
  const transport = {
    network, nodes: ["0.0.3"], operator: fee,
    async account(id) { return { key: id === fee ? feeKey.publicKey : state.signer, balance: state.balance,
      tokenBalance: state.balance, associated: true, kyc: true }; },
    async token() { return { fungible: true, decimals: 2, customFees: false }; },
    async resolve(id) { return "0x" + AccountId.fromString(id).toEvmAddress(); },
    async simulate() { return state.simulation; },
    async signFee(bytes) { const tx = Transaction.fromBytes(bytes); await tx.sign(feeKey); return tx.toBytes(); },
    async prepareContract() { return { id: fee + "@123.000000001", bytes: "contract" }; },
    async broadcast(submission) { state.sends++; state.last = submission; },
    async record(id) {
      if (!state.confirmed) return undefined;
      const parsed = state.last?.bytes === "contract" ? undefined : parseTransaction(state.last.bytes);
      const changes = parsed?.bodies[0].changes ?? [{ asset: "0.0.0", account: payer, amount: "-10000" },
        { asset: "0.0.0", account: receiver, amount: "10000" }];
      const record = { id, success: true, fee: "10", changes: [...changes,
        { asset: "0.0.0", account: fee, amount: "-10" }, { asset: "0.0.0", account: "0.0.98", amount: "10" }],
        nfts: false, logs: [] };
      return state.recordOverride ? state.recordOverride(record) : record;
    },
  };
  const common = { network, feePayer: fee, transport, store: new MemorySettlementStore(), confirmationTimeoutMs: 2,
    pollIntervalMs: 1, maxFeeTinybars: 100000000n };
  return { state, transport, client: new PaymentClient({ policy: () => true }).register(hederaExact({
    ...common, signer: hederaKeySigner(payer, key), nodeAccountId: "0.0.3",
    authorize: async () => ({ payer, executor, authorization: "0x1234" }),
  })), facilitator: new PaymentFacilitator().register(hederaExact({ ...common, executors: [executor] }), [network]) };
}
for (const asset of ["0.0.0", "0.0.1234"]) test("Hedera exact signs and sponsors " + asset, async () => {
  const { client, facilitator, state } = setup(), terms = { ...base, asset };
  const payment = await client.create(challenge(terms));
  const parsed = parseTransaction(payment.payload.transaction);
  verifySignatures(parsed.bodies[0], [key.publicKey]);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await facilitator.settle(payment, terms);
  assert.equal(result.success, true);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
  assert.equal(state.sends, 1);
});
test("Hedera rejects unauthorized keys, insufficient funds and unexpected consensus changes", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge(base));
  state.signer = new KeyList([key.publicKey, other.publicKey], 2);
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  state.signer = key.publicKey; state.balance = 0n;
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  state.balance = 100000n;
  state.recordOverride = (r) => ({ ...r, changes: [...r.changes, { asset: "0.0.1234", account: payer, amount: "-1" }] });
  assert.equal((await facilitator.settle(payment, base)).errorReason, "settlement_unexpected_transfer");
});
test("Hedera contract execution is admitted, simulated and resumed without rebroadcast", async () => {
  const { client, facilitator, state } = setup();
  const terms = { ...base, extra: { assetTransferMethod: "transferExecutor", executors: [executor] } };
  const payment = await client.create(challenge(terms));
  state.simulation = false;
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  state.simulation = true; state.confirmed = false;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.confirmed = true;
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal(state.sends, 1);
  const bad = structuredClone(payment); bad.payload.executor = "0.0.999";
  assert.equal((await facilitator.verify(bad, terms)).isValid, false);
});
function sdkPayment(terms, { nodes = ["0.0.3"], seconds = 120, from = payer, signer = key } = {}) {
  const tx = new TransferTransaction().addHbarTransfer(from, Hbar.fromTinybars(-Number(terms.amount)))
    .addHbarTransfer(terms.payTo, Hbar.fromTinybars(Number(terms.amount))).setTransactionId(TransactionId.generate(fee))
    .setNodeAccountIds(nodes.map((id) => AccountId.fromString(id))).setTransactionValidDuration(seconds).freeze();
  return tx.sign(signer).then((signed) => ({ ...challenge(terms), accepts: undefined, accepted: terms,
    payload: { transaction: Buffer.from(signed.toBytes()).toString("base64") } }));
}
test("Hedera accepts transactions frozen for every mainnet node and the SDK default duration", async () => {
  const { facilitator, transport } = setup(), nodes = Array.from({ length: 30 }, (_, i) => "0.0." + (i + 3));
  transport.nodes = nodes;
  assert.equal((await facilitator.verify(await sdkPayment(base, { nodes }), base)).invalidReason, undefined);
  const short = { ...base, maxTimeoutSeconds: 60 };
  assert.equal((await facilitator.verify(await sdkPayment(short, { nodes }), short)).invalidReason, undefined);
  assert.equal((await facilitator.verify(await sdkPayment(base, { nodes, seconds: 181 }), base)).isValid, false);
});
test("Hedera settles when the fee payer is also the recipient", async () => {
  for (const asset of ["0.0.0", "0.0.1234"]) {
    const { client, facilitator } = setup(), terms = { ...base, asset, payTo: fee };
    const payment = await client.create(challenge(terms));
    assert.equal((await facilitator.verify(payment, terms)).invalidReason, undefined);
    assert.equal((await facilitator.settle(payment, terms)).success, true);
  }
});
test("Hedera ignores staking reward payouts when judging a signed transfer", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge(base));
  state.recordOverride = (r) => ({ ...r, changes: [...r.changes, { asset: "0.0.0", account: "0.0.800", amount: "-75" },
    { asset: "0.0.0", account: payer, amount: "50" }, { asset: "0.0.0", account: fee, amount: "25" }],
    rewards: [{ account: payer, amount: "50" }, { account: fee, amount: "25" }] });
  assert.equal((await facilitator.settle(payment, base)).success, true);
});
test("Hedera reports the submitted transaction when a check fails after broadcast", async () => {
  const { client, facilitator, state, transport } = setup(), payment = await client.create(challenge(base));
  transport.resolve = async () => { throw new Error("no mirror"); };
  const settled = await facilitator.settle(payment, base);
  assert.equal(settled.success, true);
  const executorTerms = { ...base, extra: { assetTransferMethod: "transferExecutor", executors: [executor] } };
  assert.equal((await facilitator.settle(await client.create(challenge(executorTerms)), executorTerms)).success, false);
  assert.equal(state.sends, 1);
  const second = setup(), later = await second.client.create(challenge(base));
  second.transport.record = async () => { throw new Error("node unavailable"); };
  const pending = await second.facilitator.settle(later, base);
  assert.equal(pending.errorReason, "settlement_pending");
  assert.equal(pending.transaction, parseTransaction(later.payload.transaction).bodies[0].id);
});
test("Hedera executor settlements report the specified failure codes", async () => {
  const terms = { ...base, extra: { assetTransferMethod: "transferExecutor", executors: [executor] } };
  const topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
  const single = "c3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
  const word = (id) => AccountId.fromString(id).toEvmAddress().padStart(64, "0"), hb = "0.0.0";
  for (const [expected, change] of [
    ["settlement_payee_credit_mismatch", (r) => ({ changes: r.changes.map((c) => c.account === receiver ? { ...c, amount: "9999" } : c) })],
    ["settlement_payer_debit_mismatch", (r) => ({ changes: r.changes.map((c) => c.account === payer ? { ...c, amount: "-10001" } : c) })],
    ["settlement_fee_payer_debit_mismatch", (r) => ({ changes: r.changes.map((c) => c.account === fee ? { ...c, amount: "-9" } : c) })],
    ["settlement_unexpected_transfer", (r) => ({ changes: r.changes.map((c) => c.account === fee ? { ...c, amount: "-11" } : c) })],
    ["settlement_unexpected_debit", (r) => ({ changes: [...r.changes, { asset: hb, account: "0.0.77", amount: "-1" }] })],
    ["settlement_unexpected_transfer", (r) => ({ changes: [...r.changes, { asset: hb, account: "0.0.77", amount: "1" }] })],
    ["settlement_unexpected_transfer", () => ({ nfts: true })],
    ["settlement_unexpected_transfer", () => ({ logs: [{ topics: [topic, word(fee), word(payer)] }] })],
    ["settlement_unexpected_transfer", () => ({ logs: [{ topics: [single, word(executor), word(fee), word(payer)] }] })],
    ["settlement_check_failed", () => ({ logs: [{ topics: [topic] }] })],
    ["settlement_check_failed", () => ({ fee: "x" })],
    ["settlement_status_not_success", () => ({ success: false })],
  ]) {
    const { client, facilitator, state } = setup(), payment = await client.create(challenge(terms));
    state.recordOverride = (r) => ({ ...r, ...change(r) });
    assert.equal((await facilitator.settle(payment, terms)).errorReason, expected);
  }
  const { client, facilitator } = setup(), payment = await client.create(challenge(terms));
  for (const [field, value, code] of [["payer", "bad", "payer"], ["executor", undefined, "executor"], ["authorization", "0x1", "authorization"]]) {
    const bad = { ...payment, payload: { ...payment.payload, [field]: value } };
    assert.equal((await facilitator.verify(bad, terms)).invalidReason, "invalid_exact_hedera_payload_" + code);
  }
});
test("Hedera refuses payment splits and executors spending a controlled account", async () => {
  const { client, facilitator, transport } = setup(), extra = { ...base.extra, splits: [{ recipient: payer, amount: "1" }] };
  const payment = await client.create(challenge(base)), split = { ...base, extra };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).isValid, false);
  await assert.rejects(client.create(challenge(split)));
  const terms = { ...base, extra: { assetTransferMethod: "transferExecutor", executors: [executor] } };
  const guarded = new PaymentFacilitator().register(hederaExact({ network, feePayer: fee, transport, executors: [executor],
    controlledAccounts: [payer] }), [network]);
  assert.equal((await guarded.verify(await client.create(challenge(terms)), terms)).isValid, false);
});
test("Hedera transport reads token relationships from the mirror node", async (t) => {
  const urls = [], sdk = Client.forNetwork({ "127.0.0.1:50211": "0.0.3" }).setLedgerId("testnet");
  t.after(() => sdk.close());
  const info = { accountId: AccountId.fromString(payer), key: key.publicKey, balance: Hbar.fromTinybars(5),
    tokenRelationships: new Map(), maxAutomaticTokenAssociations: 0 };
  t.mock.method(AccountInfoQuery.prototype, "execute", async () => info);
  const page = { tokens: [{ token_id: "0.0.1234", automatic_association: true, balance: 77, freeze_status: "UNFROZEN", kyc_status: "REVOKED" }], links: { next: null } };
  const transport = new HederaSdkTransport({ network, client: sdk, mirrorUrl: "https://mirror.test",
    fetcher: async (url) => { urls.push(String(url)); return Response.json(page); } });
  const { key: _key, ...account } = await transport.account(payer, "0.0.1234");
  assert.deepEqual(account, { balance: 5n, associated: true, freeAssociation: false, tokenBalance: 77n, frozen: false, kyc: false });
  assert.deepEqual(urls, ["https://mirror.test/api/v1/accounts/0.0.1001/tokens?token.id=0.0.1234"]);
  page.tokens = [];
  for (const [slots, free] of [[0, false], [-1, true], [1, true]]) {
    info.maxAutomaticTokenAssociations = slots;
    const found = await transport.account(payer, "0.0.1234");
    assert.equal(found.associated, false);
    assert.equal(found.freeAssociation, free);
  }
});

test("Hedera completes a pending purchase when the buyer sends the payment again", async () => {
  for (const extra of [base.extra, { assetTransferMethod: "transferExecutor", executors: [executor] }]) {
    const { client, facilitator, state, transport } = setup(), terms = { ...base, extra };
    const server = new ResourceServer(facilitator).register(hederaExact({ network, feePayer: fee, transport, executors: [executor] }));
    const payment = await client.create(challenge(terms)), buy = () => server.execute(challenge(terms), payment, () => "goods");
    state.confirmed = false;
    assert.equal((await buy()).settlement.errorReason, "settlement_pending");
    state.confirmed = true;
    assert.deepEqual([(await buy()).value, (await buy()).status, state.sends], ["goods", "required", 1]);
  }
});
test("Hedera transport reads records from the mirror node once the consensus nodes have dropped them", async (t) => {
  const urls = [], sdk = Client.forNetwork({ "127.0.0.1:50211": "0.0.3" }).setLedgerId("testnet");
  t.after(() => sdk.close());
  let queries = 0, status = 200;
  t.mock.method(TransactionRecordQuery.prototype, "execute", async () => { queries++; throw new Error("RECORD_NOT_FOUND"); });
  const transfer = { name: "CRYPTOTRANSFER", nonce: 0, scheduled: false, result: "SUCCESS", charged_tx_fee: 10, nft_transfers: [],
    transfers: [{ account: fee, amount: -10, is_approval: false }, { account: "0.0.98", amount: 10, is_approval: false }],
    token_transfers: [{ token_id: "0.0.1234", account: payer, amount: -5 }, { token_id: "0.0.1234", account: receiver, amount: 5 }],
    staking_reward_transfers: [{ account: payer, amount: 3 }] };
  const page = { transactions: [{ ...transfer, result: "DUPLICATE_TRANSACTION", transfers: [] }, transfer] };
  const transport = new HederaSdkTransport({ network, client: sdk, mirrorUrl: "https://mirror.test",
    fetcher: async (url) => { urls.push(String(url)); return Response.json(page, { status }); } });
  const id = (seconds) => fee + "@" + seconds + ".000000001", now = Math.floor(Date.now() / 1000), old = id(now - 600);
  assert.deepEqual(await transport.record(old), { id: old, success: true, fee: "10", nfts: false, logs: [], rewards: [{ account: payer, amount: "3" }],
    changes: [{ asset: "0.0.0", account: fee, amount: "-10" }, { asset: "0.0.0", account: "0.0.98", amount: "10" },
      { asset: "0.0.1234", account: payer, amount: "-5" }, { asset: "0.0.1234", account: receiver, amount: "5" }] });
  assert.deepEqual([urls, queries], [["https://mirror.test/api/v1/transactions/0.0.1003-" + (now - 600) + "-000000001"], 0]);
  assert.equal((await transport.record(id(now))).success, true);
  assert.equal(queries, 1);
  page.transactions = [{ ...transfer, name: "CONTRACTCALL" }];
  assert.equal(await transport.record(old), undefined);
  page.transactions = [{ ...transfer, charged_tx_fee: 2 ** 60 }];
  assert.equal(await transport.record(old), undefined);
  status = 404;
  assert.equal(await transport.record(old), undefined);
});
