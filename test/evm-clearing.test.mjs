import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex } from "viem";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { viemSigner } from "@x402-typescript/evm";
import {
  MemoryClearingStore, account32, acknowledgementDigest, be, clearingMechanism, creditsRoot, emptyRoot,
  hash, merkleRoot, nextState, raw, requestDigest, typedState,
} from "@x402-typescript/clearing";

const key = (n) => privateKeyToAccount("0x" + n.repeat(64));
const payer = key("1"), operator = key("2"), seller = key("3"), fee = key("4");
const network = "eip155:84532", salt = "0x" + "55".repeat(32), asset = "0x0000000000000000000000000000000000000002";
const settlement = "0x0000000000000000000000000000000000000001";
const deployment = { chainId: "84532", settlement, asset, salt, operator: operator.address, feeAccount: fee.address,
  deploymentId: hash(Buffer.concat([be(84532, 8), raw(settlement), raw(salt)])) };
const terms = { scheme: "clearing", network, asset, payTo: seller.address, amount: "100", maxTimeoutSeconds: 60,
  extra: { operator: operator.address, feeAccount: fee.address, paymentFlow: "upfront" } };
const required = { x402Version: 2, resource: { url: "https://example.test/report" }, accepts: [terms] };
const reply = (data, init) => new Response(JSON.stringify(data, (_, v) => typeof v === "bigint" ? v.toString() : v), init);

function operatorApi() {
  const book = { epoch: 10n, previous: emptyRoot, entries: [], signature: null, spendable: "10000" };
  const total = () => book.entries.reduce((sum, e) => sum + BigInt(e.cumulative), 0n).toString();
  async function land(request, next = false) {
    const state = next ? nextState(request) : request.payerState, signature = next ? request.nextSignature : request.signature;
    const cumulative = next ? request.credits[0].amount : String(BigInt(book.entries[0]?.cumulative ?? 0) + BigInt(request.credits[0].amount));
    book.entries = [{ recipient: seller.address, cumulative }]; book.signature = signature;
    const operatorSignature = await operator.sign({ hash: acknowledgementDigest(deployment, state) });
    const entryReceipt = bytesToHex(Buffer.concat([be(state.epoch, 8), account32(state.account), raw(state.payments), raw(state.previous),
      raw(signature), raw(operatorSignature), account32(seller.address), be(cumulative, 8), be(0, 4), be(1, 4), be(0, 1)]));
    return { requestDigest: requestDigest(request), ack: { ...state, cumulativeDebit: total(), payerSignature: signature, operatorSignature },
      receipts: [{ recipient: seller.address, cumulative, opening: { position: 0, leafCount: 1, siblings: [] }, entryReceipt }] };
  }
  return { book, land, payments: async (request) => reply(await land(request)),
    advance() { book.previous = merkleRoot(book.entries); book.epoch++; book.entries = []; book.signature = null; },
    async fetch(url, init) {
      if (url.endsWith("/v1/payments")) return this.payments(JSON.parse(init.body), init);
      const [credit] = JSON.parse(init.body).credits;
      const entries = [{ recipient: credit.recipient, cumulative: String(BigInt(book.entries[0]?.cumulative ?? 0) + BigInt(credit.amount)) }];
      const latest = book.entries.length ? merkleRoot(book.entries) : emptyRoot;
      const state = { epoch: String(book.epoch), account: payer.address, payments: merkleRoot(entries), previous: book.previous };
      const next = { epoch: String(book.epoch + 1n), account: payer.address, payments: creditsRoot([credit]), previous: latest };
      return reply({ typedData: typedState(deployment, state), next: { typedData: typedState(deployment, next) }, credits: [credit], fee: null,
        previous: { payments: book.entries.length ? latest : null, payerSignature: book.signature, cumulativeDebit: total(), entries: book.entries },
        entries, spendable: book.spendable });
    } };
}
async function setup(extra = {}) {
  const api = operatorApi(), store = new MemoryClearingStore();
  const mechanism = await clearingMechanism({ network, deployment, fetch: (...a) => api.fetch(...a), store, signer: viemSigner(payer), maxSpend: "1000",
    operatorUrl: "https://operator.test", timeoutMs: 400, ...extra });
  return { api, store, mechanism, client: new PaymentClient({ policy: () => true }).register(mechanism),
    facilitator: new PaymentFacilitator().register(mechanism, [network]) };
}

test("the specification's settlement vector verifies end to end", async () => {
  const vectorSettlement = "0xEE75f520740B0B309ed0209Dbd22e3d0D2C9EEC3", vectorSalt = "0x57b84cad38550c6ff7fd383749859aadb9708006cbb8f521d6e546466f98a26d";
  const pinned = { chainId: "84532", settlement: vectorSettlement, salt: vectorSalt, asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    operator: "0x036C6Bd4e3BAAE7EEA47a3A9c45D9836518c237F", feeAccount: "0x23Cb0c6505C00954B61c0C4D139Ed08b7Cc549B9", genesisEpoch: "1",
    deploymentId: hash(Buffer.concat([be(84532, 8), raw(vectorSettlement), raw(vectorSalt)])) };
  const accepted = { scheme: "clearing", network, asset: pinned.asset, amount: "1000", payTo: "0x9016f819dB4A918024fa45Cebaa6BbF2D3A5493c", maxTimeoutSeconds: 300,
    extra: { operator: pinned.operator, feeAccount: pinned.feeAccount, paymentFlow: "upfront" } };
  const signature = "0xef8a656af0e02a705fd51610e4c3d1c694264089d579764be02f04906fb1bb9d65ad42d411cc9ceeaa5fe59d5b833bae35b25dc7657db26715a3bf547411a3a31c";
  const payerState = { epoch: "31", account: "0xC2551BD4CB9c9fc78F4cCC8eF2C8f33E9Ea044a7",
    payments: "0x03baf2086695be73528c5c2b1e76725f6246a86b6feada60d11098df9fe326f7", previous: emptyRoot };
  const payRequest = { payerState, signature, credits: [{ recipient: pinned.feeAccount, amount: "10" }, { recipient: accepted.payTo, amount: "1000" }],
    nextSignature: "0x269e0f95fd510a32eb38b13c0e857945b563586b50a6850f54a1916df2b174e37bba16e367276c36769ef637907c67f70d94c2b40120ce5534763196b546bd891b",
    latest: "0xe0586e892c8128930879792dfa62441112168372e1efa18b13e1a3e13677f3cc" };
  const receipt = { recipient: accepted.payTo, cumulative: "4000", opening: { position: 1, leafCount: 2,
    siblings: ["0x8219787718d4e84b8105635fed3b5e8274a19d8f7cca755e51fc2be73a93b356"] }, entryReceipt: "0x000000000000001f000000000000000000000000c2551bd4cb9c9fc78f4ccc8ef2c8f33e9ea044a703baf2086695be73528c5c2b1e76725f6246a86b6feada60d11098df9fe326f7d4f280154cb1f1ecee668774e73759cdff911f869b36bb77a89b2e1d91166e63ef8a656af0e02a705fd51610e4c3d1c694264089d579764be02f04906fb1bb9d65ad42d411cc9ceeaa5fe59d5b833bae35b25dc7657db26715a3bf547411a3a31c49750fd22bf79fbf2c95bd912265b8a0708ffe5b6824cf9272b33987527523294f5fecdf66c324bc852eb2946cadcf8f6417d585190881fd79f39c89733716b81b0000000000000000000000009016f819db4a918024fa45cebaa6bbf2d3a5493c0000000000000fa00000000100000002018219787718d4e84b8105635fed3b5e8274a19d8f7cca755e51fc2be73a93b356" };
  const digest = "0x0946938d7c6ec70a2e6d4bbb740c17eb71762994e5a9eddd5f87f6e9806bf78d";
  assert.equal(requestDigest(payRequest), digest);
  const operatorSignature = "0x" + receipt.entryReceipt.slice(2 + 169 * 2, 2 + 234 * 2);
  const mechanism = await clearingMechanism({ network, deployment: pinned, store: new MemoryClearingStore(), maxFee: "10", operatorUrl: "https://operator.test",
    fetch: async () => reply({ requestDigest: digest, ack: { ...payerState, cumulativeDebit: "4040", payerSignature: signature, operatorSignature }, receipts: [receipt] }) });
  const result = await new PaymentFacilitator().register(mechanism, [network]).settle({ x402Version: 2, accepted, payload: { payRequest } }, accepted);
  assert.equal(result.success, true, JSON.stringify(result));
  assert.equal(result.transaction, digest);
  assert.equal(result.payer, payerState.account);
  assert.deepEqual(result.extra.receipt, receipt);
});

test("wire values follow the strict JSON encoding rules", async () => {
  const { client, facilitator, api } = await setup(), payment = await client.create(required);
  const upper = structuredClone(payment), state = upper.payload.payRequest.payerState;
  state.account = "0x" + state.account.slice(2).toUpperCase();
  assert.equal((await facilitator.verify(upper, terms)).isValid, true, "an all-uppercase address is valid");
  const mixed = structuredClone(payment); mixed.payload.payRequest.payerState.account = "0x" + state.account.slice(2, -1) + state.account.slice(-1).toLowerCase();
  assert.equal((await facilitator.verify(mixed, terms)).isValid, false);
  await assert.rejects(setup({ deployment: { ...deployment, genesisEpoch: 1 } }), /clearing_operator_error/);
  api.payments = async (request) => { const body = await api.land(request); body.receipts[0].cumulative = Number(body.receipts[0].cumulative); return reply(body); };
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "clearing_invalid_receipt");
});

test("an interrupted operator answer is retried with the same key", async () => {
  const { client, facilitator, api } = await setup(), payment = await client.create(required), keys = [];
  api.payments = async (request, init) => {
    keys.push(init.headers["idempotency-key"]);
    if (keys.length > 1) return reply(await api.land(request));
    return new Response(new ReadableStream({ start(controller) { controller.enqueue(new Uint8Array([123])); controller.error(new Error("socket closed")); } }));
  };
  const result = await facilitator.settle(payment, terms);
  assert.equal(result.success, true, JSON.stringify(result));
  assert.equal(keys.length, 2);
  assert.equal(keys[0], keys[1]);
});

test("a settled payment that cannot be recorded stays indeterminate", async () => {
  const { client, facilitator, store } = await setup(), payment = await client.create(required), digest = requestDigest(payment.payload.payRequest);
  const update = store.update.bind(store); let count = 0;
  store.update = async (...a) => { if (++count > 1) throw new Error("disk full"); return update(...a); };
  const lost = await facilitator.settle(payment, terms);
  assert.equal(lost.errorReason, "settlement_pending");
  assert.equal(lost.transaction, digest);
  assert.equal(lost.payer, payer.address);
  const second = await setup(), other = await second.client.create(required), send = second.api.payments;
  second.api.payments = async (...a) => {
    await second.store.update(deployment.deploymentId + ":" + requestDigest(other.payload.payRequest),
      (record) => ({ record: { ...record, owner: "another worker", status: "settled" }, result: undefined }));
    return send(...a);
  };
  assert.equal((await second.facilitator.settle(other, terms)).errorReason, "duplicate_settlement");
});

test("Retry-After is respected until the deadline", async () => {
  const { client, facilitator, api } = await setup({ timeoutMs: 3000 }), payment = await client.create(required), times = [];
  api.payments = async (request) => {
    times.push(Date.now());
    return times.length > 1 ? reply(await api.land(request))
      : reply({ error: { code: "busy" } }, { status: 503, headers: { "x-micropayments-refusal": "true", "retry-after": "1.5" } });
  };
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.ok(times[1] - times[0] >= 1450, String(times[1] - times[0]));
});

test("a facilitator without a usable operator URL fails before it claims the payment", async () => {
  const { client } = await setup(), payment = await client.create(required), store = new MemoryClearingStore();
  let claims = 0; const update = store.update.bind(store); store.update = (...a) => { claims++; return update(...a); };
  const mechanism = await clearingMechanism({ network, deployment, store, operatorUrl: "http://operator.test", timeoutMs: 400, fetch: () => assert.fail() });
  const result = await new PaymentFacilitator().register(mechanism, [network]).settle(payment, terms);
  assert.equal(result.errorReason, "clearing_operator_error");
  assert.equal(claims, 0);
});

test("reconciliation recognises a settled payment after it emptied the balance", async () => {
  const { client, mechanism, api } = await setup(), payment = await client.create(required);
  await api.land(payment.payload.payRequest);
  api.book.spendable = "0";
  assert.equal(await mechanism.reconcile(), "settled");
  await assert.rejects(client.create(required), /clearing_spend_limit/);
});

test("reconciliation follows an unresolved payment across the epoch cut", async () => {
  const { client, mechanism, facilitator, api } = await setup();
  const first = await client.create(required), settled = await facilitator.settle(first, terms);
  assert.equal(await client.acceptSettlement(first, settled), true);
  const second = await client.create(required);
  await api.land(second.payload.payRequest);
  api.advance();
  assert.equal(await mechanism.reconcile(), "settled");
  await client.create(required);
  const other = await setup(), paid = await other.client.create(required);
  await other.client.acceptSettlement(paid, await other.facilitator.settle(paid, terms));
  other.api.advance(); other.api.book.previous = "0x" + "77".repeat(32);
  await assert.rejects(other.client.create(required), /clearing_state_mismatch/, "an unknown final root is still refused");
});

test("a resource server fails closed on any receipt problem", async () => {
  const { client, mechanism } = await setup(), payment = await client.create(required);
  const context = { requirements: { ...terms, amount: "101" }, payment: { ...payment, accepted: { ...terms, amount: "101" } }, method: "default", flow: "upfront", phase: "charge" };
  await assert.rejects(mechanism.validateSettlement(context, { success: true, transaction: "0x", network }), /clearing_invalid_receipt/);
});
