import test from "node:test";
import assert from "node:assert/strict";
import { PaymentClient, PaymentFacilitator, ResourceServer, spendLimits } from "@x402-typescript/core";
import { paymentHandler, wrapFetch, readRequired } from "@x402-typescript/http";
import { nearIntents, OneClickHttp } from "@x402-typescript/near-intents";

const networkId = "eip155:8453", destination = { network: "eip155:1", asset: "USD", amount: "100", recipient: "merchant" };
const terms = { scheme: "exact", network: networkId, asset: "USDC", amount: "100", payTo: "x402:unresolved",
  maxTimeoutSeconds: 300, extra: { assetTransferMethod: "transaction-proof", bindingMode: "instrument",
    assetDeliveryMethod: "near-intents", paymentFlow: "upfront", destination } };
const resource = { url: "https://example.test/data" };
const challenge = { x402Version: 2, resource, accepts: [terms] };
const address = (value) => {
  if (!/^(buyer|deposit|merchant|refund)$/.test(value)) throw new Error("invalid address");
  return value;
};

function setup(policy = () => true) {
  const state = { submits: 0, quotes: 0, status: "SUCCESS", request: null, quote: null, txState: "final",
    amount: "110", now: 1_800_000_000, before: 0, after: 0, claims: new Set() };
  const proof = { network: networkId, modes: ["instrument"], canonicalAddress: address,
    canonicalAsset: (value) => { if (value !== "USDC") throw new Error("asset"); return value; },
    canonicalTransaction: (value) => { if (value !== "tx1") throw new Error("hash"); return value; },
    async submit(req) { state.submits++; assert.equal(req.payTo, "deposit"); return { transactionId: "tx1", payer: "buyer" }; },
    async transaction() { return { state: state.txState, blockTime: state.now - 1,
      transfers: [{ asset: "USDC", from: "buyer", to: "deposit", amount: state.amount }] }; },
  };
  const api = {
    async tokens() { return ["origin-id", "destination-id"]; },
    async quote(request) {
      state.quotes++; state.request = request;
      state.quote = { amountIn: "110", minAmountIn: "105", amountOut: "100", depositAddress: "deposit" };
      return { quoteRequest: request, quote: state.quote };
    },
    async status() { return { status: state.status, quoteResponse: { quoteRequest: state.request, quote: state.quote },
      swapDetails: { amountOut: "100", destinationChainTxHashes: [{ hash: "destination-tx" }] } }; },
    async notify() {},
  };
  const facilitator = new PaymentFacilitator().register(nearIntents({ network: proof, now: () => state.now, facilitator: {
    api, keys: [{ id: "key1", secret: new Uint8Array(32).fill(42) }],
    assets: [{ network: networkId, asset: "USDC", oneClickId: "origin-id", canonicalAddress: address },
      { network: destination.network, asset: destination.asset, oneClickId: "destination-id", canonicalAddress: address }],
    store: { async claim(key) { if (state.claims.has(key)) return false; state.claims.add(key); return true; } },
  } }), [networkId]);
  const client = new PaymentClient({ policy }).register(nearIntents({ network: proof, now: () => state.now,
    client: { refundTo: "refund", beforeDeposit: async () => { state.before++; },
      afterDeposit: async () => { state.after++; } } }));
  const server = new ResourceServer(facilitator).register(nearIntents({ network: proof, now: () => state.now }));
  return { state, api, facilitator, client, server };
}

async function quote(client, facilitator) {
  const payment = await client.create(challenge);
  const result = await facilitator.settle(payment, terms);
  assert.equal(result.errorReason, "requirements_unresolved");
  return { payment, result };
}

test("NEAR Intents quotes, delivers and atomically consumes the instrument", async () => {
  const { state, client, facilitator, server } = setup();
  const first = await client.create(challenge);
  const quoted = await server.execute(challenge, first, () => { throw new Error("early execution"); });
  assert.equal(quoted.status, "required");
  const resolved = quoted.required.accepts[0];
  assert.equal(resolved.payTo, "deposit"); assert.equal(resolved.extra.operationToken.startsWith("key1."), true);
  assert.equal(state.request.swapType, "EXACT_OUTPUT"); assert.equal(state.request.dry, false);
  const payment = await client.create({ ...challenge, accepts: [resolved] });
  assert.equal(state.before, 1); assert.equal(state.after, 1); assert.equal(state.submits, 1);
  state.status = "PROCESSING";
  const pending = await server.execute(challenge, payment, () => "secret");
  assert.equal(pending.status, "required"); assert.equal(pending.settlement.errorReason, "settlement_pending");
  state.status = "SUCCESS";
  const complete = await server.execute(challenge, payment, () => "secret");
  assert.equal(complete.status, "ok"); assert.equal(complete.value, "secret");
  assert.equal(complete.settlement.extra.destinationTxHash, "destination-tx");
  const duplicate = await facilitator.settle(payment, terms);
  assert.equal(duplicate.errorReason, "duplicate_settlement");
  assert.equal(state.claims.size, 1);
});

test("NEAR Intents rejects altered credentials, destination, amount and insufficient deposits", async () => {
  const { state, client, facilitator } = setup();
  const { result } = await quote(client, facilitator);
  const x = result.extra;
  const quoted = { ...terms, payTo: x.depositAddress, amount: x.amountIn,
    extra: { ...terms.extra, operationToken: x.operationToken, refundDeadline: x.refundDeadline } };
  const payment = await client.create({ ...challenge, accepts: [quoted] });
  for (const accepted of [
    { ...quoted, amount: "111" }, { ...quoted, payTo: "buyer" },
    { ...quoted, extra: { ...quoted.extra, operationToken: x.operationToken.slice(0, -1) + "A" } },
    { ...quoted, extra: { ...quoted.extra, refundDeadline: "2030-01-01T00:00:00.000Z" } },
  ]) assert.equal((await facilitator.settle({ ...payment, accepted }, terms)).success, false);
  assert.equal((await facilitator.settle({ ...payment, resource: { url: "https://other.test/data" } }, terms)).errorReason,
    "invalid_exact_transaction_proof_credential");
  state.amount = "109";
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "invalid_exact_transaction_proof_insufficient_amount");
  state.amount = "110"; state.status = "REFUNDED";
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "invalid_exact_near_intents_payment_failed");
  assert.equal(state.claims.size, 0);
  state.status = "SUCCESS"; state.request = { ...state.request, recipient: "buyer" };
  assert.equal((await facilitator.settle(payment, terms)).success, false);
});

test("HTTP rechecks spending limits before funding a quote", async () => {
  const { state, client, server } = setup(spendLimits([{ network: networkId, asset: "USDC", maximum: "105" }]));
  const handler = paymentHandler(server, () => challenge, () => new Response("secret"));
  const fetcher = wrapFetch(client, { fetch: handler });
  await assert.rejects(fetcher(resource.url));
  assert.equal(state.submits, 0);
  assert.equal(state.quotes, 1);
  const good = setup(spendLimits([{ network: networkId, asset: "USDC", maximum: "120" }]));
  const goodHandler = paymentHandler(good.server, () => challenge, () => new Response("secret"));
  const response = await wrapFetch(good.client, { fetch: goodHandler })(resource.url);
  assert.equal(await response.text(), "secret");
  assert.equal(good.state.submits, 1); assert.equal(good.state.quotes, 1);
});

test("1Click HTTP uses authenticated endpoints and caches token metadata", async () => {
  const calls = [];
  const api = new OneClickHttp("https://api.example.test", "test-key", async (url, init) => {
    calls.push([url, init]);
    assert.equal(init.headers.get("x-api-key"), "test-key");
    return new Response(JSON.stringify(url.endsWith("/tokens") ? [{ assetId: "asset" }] : { status: "SUCCESS" }));
  });
  assert.deepEqual(await api.tokens(), ["asset"]);
  assert.deepEqual(await api.tokens(), ["asset"]);
  await api.status("deposit", "memo");
  assert.equal(calls.length, 2);
  assert.match(calls[1][0], /depositMemo=memo/);
});
