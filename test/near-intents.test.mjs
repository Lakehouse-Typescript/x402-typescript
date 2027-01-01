import test from "node:test";
import assert from "node:assert/strict";
import { PaymentClient, PaymentFacilitator, ResourceServer, SpendBudget, spendLimits } from "x402-typescript/core";
import { paymentHandler, wrapFetch, readRequired } from "x402-typescript/http";
import { nearIntents, OneClickHttp } from "x402-typescript/near-intents";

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

function setup(policy = () => true, budget) {
  const state = { submits: 0, quotes: 0, status: "SUCCESS", request: null, quote: null, txState: "final", amountOut: "100",
    amount: "110", now: 1_800_000_000, before: 0, after: 0, claims: new Set(), retained: 0, down: false };
  const proof = { network: networkId, modes: ["instrument"], canonicalAddress: address,
    canonicalAsset: (value) => { if (value !== "USDC") throw new Error("asset"); return value; },
    canonicalTransaction: (value) => { if (value !== "tx1") throw new Error("hash"); return value; },
    async submit(req) { state.submits++; assert.equal(req.payTo, "deposit"); return { transactionId: "tx1", payer: "buyer" }; },
    async transaction() { return { state: state.txState, blockTime: state.blockTime ?? state.now - 1,
      transfers: [{ asset: "USDC", from: "buyer", to: "deposit", amount: state.amount }] }; },
  };
  const api = {
    async tokens() { if (state.down) throw new TypeError("fetch failed"); return ["origin-id", "destination-id"]; },
    async quote(request) {
      if (state.quoteError) throw state.quoteError;
      state.quotes++; state.request = request;
      state.quote = { amountIn: "110", minAmountIn: "105", amountOut: "100", depositAddress: "deposit" };
      return { quoteRequest: request, quote: state.badQuote ?? state.quote };
    },
    async status() {
      if (state.down) throw new TypeError("fetch failed");
      return { status: state.status, quoteResponse: { quoteRequest: state.request, quote: state.quote },
        swapDetails: { amountOut: state.amountOut, destinationChainTxHashes: [{ hash: "destination-tx" }] } };
    },
    async notify() {},
  };
  const serve = (config = {}) => new PaymentFacilitator().register(nearIntents({ network: proof, now: () => state.now, facilitator: {
    api, keys: [{ id: "key1", secret: new Uint8Array(32).fill(42) }],
    assets: [{ network: networkId, asset: "USDC", oneClickId: "origin-id", canonicalAddress: address },
      { network: destination.network, asset: destination.asset, oneClickId: "destination-id", canonicalAddress: address }],
    store: { async claim(key, until) {
      if (state.claims.has(key)) return false;
      state.claims.add(key); state.retained = until; return true;
    } },
    ...config,
  } }), [networkId]);
  const facilitator = serve();
  const client = new PaymentClient({ policy, budget }).register(nearIntents({ network: proof, now: () => state.now,
    client: { refundTo: "refund", beforeDeposit: async () => { state.before++; },
      afterDeposit: async () => { state.after++; } } }));
  const server = new ResourceServer(facilitator).register(nearIntents({ network: proof, now: () => state.now }));
  return { state, api, facilitator, client, server, serve };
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
  const challenges = [];
  const fetcher = wrapFetch(client, { fetch: async (request) => {
    const response = await handler(request);
    if (response.status === 402) challenges.push(response);
    return response;
  } });
  await assert.rejects(fetcher(resource.url));
  assert.deepEqual(challenges.map((response) => response.bodyUsed), [true, true]);
  assert.equal(state.submits, 0);
  assert.equal(state.quotes, 1);
  const budget = new SpendBudget([{ network: networkId, asset: "USDC", maximum: "110" }]);
  const good = setup(spendLimits([{ network: networkId, asset: "USDC", maximum: "120" }]), budget);
  const goodHandler = paymentHandler(good.server, () => challenge, () => new Response("secret"));
  const response = await wrapFetch(good.client, { fetch: goodHandler })(resource.url);
  assert.equal(await response.text(), "secret");
  assert.equal(good.state.submits, 1); assert.equal(good.state.quotes, 1);
  assert.deepEqual(budget.balance(networkId, "USDC"), { available: "0", reserved: "0", committed: "110" });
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

async function deposit(context) {
  const { result: { extra: x } } = await quote(context.client, context.facilitator);
  const quoted = { ...terms, payTo: x.depositAddress, amount: x.amountIn,
    extra: { ...terms.extra, operationToken: x.operationToken, refundDeadline: x.refundDeadline } };
  return { payment: await context.client.create({ ...challenge, accepts: [quoted] }), expiry: Number(x.operationToken.split(".")[1]) };
}

test("NEAR Intents advertises its binding mode and slippage limits", async () => {
  const { facilitator } = setup();
  assert.deepEqual((await facilitator.supported()).kinds[0].extra, {
    "transaction-proof": { bindingModes: ["instrument"] }, "near-intents": { slippageTolerance: { min: 10, max: 300, default: 50 } } });
});

test("NEAR Intents follows the delivery status of a deposit confirmed after the refund deadline", async () => {
  const context = setup(), { state, facilitator } = context;
  const { payment, expiry } = await deposit(context);
  state.now += 600; state.blockTime = state.now - 100;
  state.status = "REFUNDED";
  const refunded = await facilitator.settle(payment, terms);
  assert.deepEqual([refunded.errorReason, refunded.extra?.status], ["invalid_exact_near_intents_payment_failed", "REFUNDED"]);
  state.status = "SUCCESS";
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.ok(state.retained >= expiry + 60, "The consumed key outlives the credential and the clock skew");
});

test("NEAR Intents settles delivered payments after an outage or a configuration change", async () => {
  const context = setup(), { state, facilitator, serve } = context;
  const { payment } = await deposit(context);
  state.down = true;
  const pending = await facilitator.settle(payment, terms);
  assert.deepEqual([pending.errorReason, pending.transaction], ["settlement_pending", "tx1"]);
  state.down = false; state.amountOut = "99";
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "invalid_exact_near_intents_quote_mismatch");
  state.amountOut = "100";
  const changed = serve({ slippage: { min: 100, max: 200, default: 100 }, appFees: [{ recipient: "fees", fee: 5 }], referral: "partner" });
  const settled = await changed.settle(payment, terms);
  assert.equal(settled.success, true, JSON.stringify(settled));
  const surplus = setup(), delivered = await deposit(surplus);
  surplus.state.amountOut = "101";
  assert.equal((await surplus.facilitator.settle(delivered.payment, terms)).errorReason, undefined);
});

test("NEAR Intents reports invalid quote requests and missing quotes", async () => {
  const { state, client, facilitator } = setup();
  const payment = await client.create(challenge);
  const reason = async (input = payment, req = terms) => (await facilitator.settle(input, req)).errorReason;
  assert.equal(await reason({ ...payment, payload: { ...payment.payload, refundTo: "nowhere" } }), "invalid_exact_near_intents_quote_request");
  const split = { ...terms, extra: { ...terms.extra, splits: [{ payTo: "buyer", amount: "1" }] } };
  assert.equal(await reason({ ...payment, accepted: split }, split), "unsupported_payment_splits");
  state.badQuote = { amountOut: "100" };
  assert.equal(await reason(), "invalid_exact_near_intents_quote_unavailable");
  state.quoteError = new TypeError("fetch failed");
  assert.equal(await reason(), "invalid_exact_near_intents_quote_unavailable");
  state.down = true;
  assert.equal(await reason(), "invalid_exact_near_intents_quote_unavailable");
});

test("NEAR Intents accepts a successful swap whose delivered amount is not reported", async () => {
  for (const [amountOut, success] of [[null, true], [undefined, true], ["100", true], ["99", false], ["", false]]) {
    const { state, client, facilitator } = setup(), { result: { extra } } = await quote(client, facilitator);
    const quoted = { ...terms, payTo: extra.depositAddress, amount: extra.amountIn,
      extra: { ...terms.extra, operationToken: extra.operationToken, refundDeadline: extra.refundDeadline } };
    const payment = await client.create({ ...challenge, accepts: [quoted] });
    state.amountOut = amountOut;
    assert.equal((await facilitator.settle(payment, terms)).success, success, String(amountOut));
  }
});
