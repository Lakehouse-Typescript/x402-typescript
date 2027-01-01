import assert from "node:assert/strict";
import test from "node:test";
import { PaymentClient, SpendBudget, spendLimits, toLegacyRequired } from "x402-typescript/core";
import { encodeHeader, wrapFetch } from "x402-typescript/http";

const network = "eip155:8453", asset = "token", url = "https://example.test/order";
const terms = { scheme: "exact", network, asset, amount: "1000", payTo: "shop", maxTimeoutSeconds: 60 };
const required = { x402Version: 2, resource: { url }, accepts: [terms] };
const challenge = () => new Response(null, { status: 402, headers: { "payment-required": encodeHeader(required) } });
const receipt = { success: true, network, transaction: "tx" };
const limit = { network, asset, maximum: "1000" };
const make = (budget, mechanism = {}, options = {}) => new PaymentClient({
  policy: spendLimits([limit]), budget, ...options,
}).register({
  scheme: "exact", network, defaultMethod: "test",
  methods: { test: { defaultFlow: "authorization", flows: ["authorization"] } },
  tracksSubmission: true, async create() { return { payload: { proof: "signed" } }; }, ...mechanism,
});

test("two clients share a budget across simultaneous HTTP requests even with one dispatch slot", async () => {
  const budget = new SpendBudget([{ ...limit, maximum: "3000" }]);
  const release = Promise.withResolvers(), signing = Promise.withResolvers();
  let created = 0, sent = 0;
  const clients = [0, 1].map(() => wrapFetch(make(budget, {
    async create() {
      if (++created === 3) { signing.resolve(); }
      await release.promise;
      return { payload: {} };
    },
  }, { policy: async () => true }), {
    maxConcurrency: 1,
    fetch: async (request) => {
      if (!request.headers.has("payment-signature")) { return challenge(); }
      sent++;
      return new Response("paid", { headers: { "payment-response": encodeHeader(receipt) } });
    },
  }));
  const results = Promise.allSettled(Array.from({ length: 20 }, (_, i) => clients[i % 2](url)));
  await signing.promise;
  assert.deepEqual(budget.balance(network, asset), { available: "0", reserved: "3000", committed: "0" });
  release.resolve();
  const outcomes = await results;
  assert.equal(outcomes.filter((r) => r.reason?.code === "no_acceptable_payment").length, 17);
  assert.deepEqual([created, sent], [3, 3]);
  assert.deepEqual(budget.balance(network, asset), { available: "0", reserved: "0", committed: "3000" });
  assert.deepEqual(budget.unresolved, []);
});

test("known creation and signing failures restore the budget before a retry", async () => {
  const budget = new SpendBudget([limit]);
  const fail = async () => { throw new Error("declined"); };
  for (const client of [make(budget, { create: fail }), make(budget, {}, { enrichExtensions: fail }), make(budget)]) {
    const fetch = wrapFetch(client, { fetch: async () => challenge(), signRequest: fail });
    await assert.rejects(fetch(url), /declined/);
    assert.deepEqual(budget.balance(network, asset), { available: "1000", reserved: "0", committed: "0" });
  }
});

test("a submission, an untracked creator and a published payload stay held when creation throws", async () => {
  const fail = () => { throw new Error("outcome unknown"); };
  for (const [mechanism, options] of [
    [{ async create(context) { context.reportSubmission("pending"); fail(); } }],
    [{ tracksSubmission: undefined, create: fail }],
    [{}, { onCreated: fail }],
  ]) {
    const budget = new SpendBudget([limit]);
    await assert.rejects(make(budget, mechanism, options).create(required), /outcome unknown/);
    const [hold] = budget.unresolved;
    assert.equal(hold.state, "unresolved");
    assert.equal(hold.resource, url);
    await assert.rejects(make(budget).create(required), { code: "no_acceptable_payment" });
    hold.release();
    hold.release();
    hold.commit();
    assert.equal(hold.state, "released");
    assert.equal(budget.balance(network, asset).available, "1000");
    assert.deepEqual(budget.unresolved, []);
  }
});

test("a lost HTTP response or missing receipt leaves the payment available for reconciliation", async () => {
  for (const outcome of ["lost", "missing", "malformed"]) {
    const budget = new SpendBudget([limit]);
    const fetch = wrapFetch(make(budget), { fetch: async (request) => {
      if (!request.headers.has("payment-signature")) { return challenge(); }
      if (outcome === "lost") { throw new Error("disconnected"); }
      return new Response(null, { headers: outcome === "missing" ? {} : { "payment-response": "?" } });
    } });
    if (outcome === "lost") { await assert.rejects(fetch(url), /disconnected/); }
    else { await fetch(url); }
    assert.equal(budget.balance(network, asset).available, "0");
    const [hold] = budget.unresolved;
    hold.commit();
    hold.release();
    assert.deepEqual(budget.balance(network, asset), { available: "0", reserved: "0", committed: "1000" });
  }
});

test("v1 and v2 keep reservations off the wire and resolve matching receipts once", async () => {
  for (const input of [required, toLegacyRequired(required)]) {
    const budget = new SpendBudget([limit]), client = make(budget);
    const payment = await client.create(input);
    assert.deepEqual(payment, await make().create(input));
    const hold = client.reservationFor(payment);
    await client.acceptSettlement(payment, { ...receipt, success: false, errorReason: "settlement_pending" });
    await client.acceptSettlement(payment, { ...receipt, network: "eip155:1" });
    assert.equal(hold.state, "unresolved");
    await client.acceptSettlement(payment, receipt);
    await client.acceptSettlement(payment, receipt);
    assert.equal(hold.state, "committed");
    assert.equal(budget.balance(network, asset).committed, "1000");
  }
});

test("budgets keep exact asset balances, including large integers and XRPL decimals", () => {
  const issued = { ...terms, network: "xrpl:1", asset: "USD" };
  const budget = new SpendBudget([{ ...limit, maximum: "9007199254740993" }, { ...issued, maximum: "0.3" }]);
  budget.reserve({ ...terms, amount: "9007199254740992" }, url).commit();
  assert.equal(budget.balance(network, asset).available, "1");
  budget.reserve({ ...issued, amount: "0.10" }, url).commit();
  const second = budget.reserve({ ...issued, amount: "0.2" }, url);
  assert.equal(budget.reserve({ ...issued, amount: "0.001" }, url), undefined);
  second.release();
  assert.deepEqual(budget.balance(issued.network, issued.asset), { available: "0.2", reserved: "0", committed: "0.1" });
  assert.throws(() => new SpendBudget([limit, limit]), { code: "invalid_spend_limit" });
});
