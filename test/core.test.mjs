import test from "node:test";
import assert from "node:assert/strict";
import {
  LegacyNetworks, MechanismRegistry, PaymentClient, PaymentError, PaymentFacilitator, ResourceServer,
  canonical, equalRequirements, parsePayment, parseRequired, parseRequirements, spendLimits, toLegacyRequired,
} from "x402-typescript/core";
import { facilitatorHandler, HttpFacilitator, paymentHandler, wrapFetch } from "x402-typescript/http";
import { mcpTool, wrapMcpClient } from "x402-typescript/mcp";
import { a2aClient, a2aTask, readA2aReceipts } from "x402-typescript/a2a";

const terms = {
  scheme: "exact", network: "eip155:8453", asset: "token", payTo: "merchant",
  amount: "100", maxTimeoutSeconds: 60, extra: {},
};
const required = { x402Version: 2, resource: { url: "https://example.test/report" }, accepts: [terms] };

function setup(scheme = "exact", flow = "authorization") {
  const events = [];
  const mechanism = {
    scheme, network: "eip155:*", defaultMethod: "test",
    methods: { test: { defaultFlow: flow, flows: [flow] } },
    async create() { events.push("create"); return { payload: { proof: "test" } }; },
    async verify({ payment }) {
      events.push("verify");
      return payment.payload.proof === "test" ? { isValid: true, payer: "payer" } : { isValid: false, invalidReason: "bad_proof" };
    },
    async settle({ phase, amount }) {
      events.push(phase ?? "settle");
      return { success: true, transaction: "tx", network: terms.network, ...(amount ? { amount } : {}) };
    },
  };
  const facilitator = new PaymentFacilitator().register(mechanism, [terms.network]);
  const server = new ResourceServer(facilitator).register(mechanism);
  const client = new PaymentClient({ policy: spendLimits([{ network: terms.network, asset: terms.asset, maximum: "100" }]) })
    .register(mechanism);
  return { events, mechanism, facilitator, server, client, required: { ...required, accepts: [{ ...terms, scheme, extra: flow === "authorization" ? {} : { paymentFlow: flow } }] } };
}

test("validates and compares wire messages", () => {
  assert.equal(canonical({ b: 1, a: ["é", true] }), '{"a":["é",true],"b":1}');
  assert.equal(equalRequirements(terms, { ...terms, extra: {} }), true);
  assert.throws(() => canonical({ a: undefined }), PaymentError);
  assert.throws(() => parseRequired({ ...required, accepts: [{ ...terms, amount: "-1" }] }), PaymentError);
  assert.throws(() => parsePayment({ x402Version: 3, payload: {} }), PaymentError);
  assert.equal(new LegacyNetworks().normalize("base"), terms.network);
  assert.equal(toLegacyRequired(required).accepts[0].maxAmountRequired, "100");
});

test("authorization verifies before execution and settles before delivery", async () => {
  const { events, server, client } = setup();
  const payment = await client.create(required);
  const result = await server.execute(required, payment, () => { events.push("run"); return "data"; });
  assert.equal(result.status, "ok");
  assert.deepEqual(events, ["create", "verify", "run", "charge"]);
  const altered = { ...payment, accepted: { ...terms, payTo: "other" } };
  assert.equal((await server.execute(required, altered, () => assert.fail())).status, "required");
});

test("failed verification and failed handlers do not settle", async () => {
  const { events, server, client } = setup();
  const payment = await client.create(required);
  assert.equal((await server.execute(required, { ...payment, payload: { proof: "other" } }, () => assert.fail())).status, "required");
  await assert.rejects(server.execute(required, payment, () => { throw new Error("handler"); }));
  assert.deepEqual(events, ["create", "verify", "verify"]);
});

test("upfront and escrow flows settle in the advertised order", async () => {
  for (const flow of ["upfront", "escrow"]) {
    const { events, server, client, required: message } = setup("exact", flow);
    const payment = await client.create(message);
    assert.equal((await server.execute(message, payment, () => { events.push("run"); return 1; })).status, "ok");
    assert.deepEqual(events, flow === "upfront" ? ["create", "charge", "run"] : ["create", "deposit", "run", "charge"]);
  }
});

test("upto enforces the authorized ceiling", async () => {
  const { server, client, required: message } = setup("upto");
  const payment = await client.create(message);
  const result = await server.execute(message, payment, () => 25, { amount: (value) => String(value) });
  assert.equal(result.settlement.amount, "25");
  await assert.rejects(server.execute(message, payment, () => 101, { amount: (value) => String(value) }), /invalid_settlement_amount/);
});

test("policy and registry reject unsupported selections", async () => {
  const { mechanism } = setup();
  const registry = new MechanismRegistry().register(mechanism);
  assert.throws(() => registry.register(mechanism), PaymentError);
  assert.throws(() => registry.resolve({ ...terms, extra: { assetTransferMethod: "unknown" } }), PaymentError);
  const client = new PaymentClient({ policy: () => false }).register(mechanism);
  await assert.rejects(client.create(required), /no_acceptable_payment/);
});

test("HTTP facilitator and resource interoperate in v2 and v1", async () => {
  const { facilitator, mechanism, client } = setup();
  const endpoint = facilitatorHandler(facilitator);
  const remote = new HttpFacilitator("https://facilitator.test", { fetch: async (url, init) => endpoint(new Request(url, init)) });
  assert.equal((await remote.supported()).kinds[0].network, terms.network);
  const server = new ResourceServer(remote).register(mechanism);
  for (const version of [1, 2]) {
    const handler = paymentHandler(server, () => required, () => new Response("report"), { version });
    const fetch = wrapFetch(client, { fetch: async (request) => handler(new Request(request)) });
    const response = await fetch(required.resource.url);
    assert.equal(response.status, 200);
    assert.equal(await response.text(), "report");
    assert.ok(response.headers.has(version === 1 ? "x-payment-response" : "payment-response"));
  }
});

test("MCP tool and A2A task complete their payment cycles", async () => {
  const { server, client } = setup();
  const tool = mcpTool(server, () => required, () => ({ content: [{ type: "text", text: "report" }] }));
  const result = await wrapMcpClient(client, tool)({ name: "report" });
  assert.equal(result.content[0].text, "report");
  assert.equal(result._meta["x402/payment-response"].success, true);
  const send = async (message) => a2aTask(server, "task-1", message, required,
    () => ({ kind: "task", id: "task-1", status: { state: "completed" } }));
  const task = await a2aClient(client, send)({ role: "user", parts: [{ kind: "text", text: "report" }] });
  assert.equal(task.status.state, "completed");
  assert.equal(readA2aReceipts(task)[0].success, true);
});

test("completion windows accept only the documented zero and omission cases", () => {
  const cloud = { ...terms, network: "cloudflare:402", asset: "USD" };
  const { maxTimeoutSeconds, ...omitted } = cloud;
  assert.equal(parseRequirements(omitted).maxTimeoutSeconds, undefined);
  assert.equal(parseRequirements({ ...cloud, maxTimeoutSeconds: 0 }).maxTimeoutSeconds, 0);
  assert.equal(parseRequirements(terms).maxTimeoutSeconds, maxTimeoutSeconds);
  assert.throws(() => parseRequirements({ ...terms, maxTimeoutSeconds: 0 }), PaymentError);
  for (const value of [false, "", null, NaN, Infinity, -1, 0.1, Number.MAX_SAFE_INTEGER + 1]) {
    assert.throws(() => parseRequirements({ ...cloud, maxTimeoutSeconds: value }), PaymentError);
  }
});
