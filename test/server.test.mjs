import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect } from "node:net";
import { once } from "node:events";
import { PaymentClient, PaymentError, PaymentFacilitator, ResourceServer, parsePayment, parseRequired, parseSettlement } from "x402-typescript/core";
import {
  HttpFacilitator, encodeHeader, expressMiddleware, nodeRoute, paymentHandler, readSettlement, wrapFetch,
} from "x402-typescript/http";
import { mcpTool } from "x402-typescript/mcp";
import { a2aClient, a2aTask } from "x402-typescript/a2a";
import { MemoryIdempotencyStore, paymentIdentifier, validateExtensions, withPaymentIdempotency } from "x402-typescript/extensions";

const network = "eip155:84532", url = "https://example.test/report";
const terms = { scheme: "exact", network, asset: "token", payTo: "merchant", amount: "100", maxTimeoutSeconds: 60 };
const requiredFor = (target, extra = {}) => ({ x402Version: 2, resource: { url: target }, accepts: [terms], ...extra });
const payment = { x402Version: 2, accepted: terms, payload: {} };

function setup(overrides = {}, flow = "authorization") {
  const events = [];
  const mechanism = {
    scheme: "exact", network: "eip155:*", defaultMethod: "test", methods: { test: { defaultFlow: flow, flows: [flow] } }, implicitFlow: true,
    create: async () => ({ payload: { proof: "test" } }),
    verify: async () => { events.push("verify"); return { isValid: true }; },
    settle: async ({ phase }) => { events.push(flow === "escrow" ? phase : "settle"); return { success: true, transaction: "0xabc", network }; },
    ...overrides,
  };
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  return { events, mechanism, facilitator, client, server: new ResourceServer(facilitator).register(mechanism) };
}

/** Serves a middleware and its handler the way Express does: an error from either goes to one error handler. */
async function serve(server, handler, options = {}) {
  const http = createServer((request, response) => {
    const failed = (error) => {
      if (response.headersSent) return request.socket.destroy();
      response.statusCode = error.statusCode ?? 500;
      response.end("error");
    };
    const next = (error) => {
      if (error) return failed(error);
      try { Promise.resolve(handler(request, response)).catch(failed); } catch (cause) { failed(cause); }
    };
    options.before?.(request, response);
    expressMiddleware(server, options.resolve ?? ((web) => requiredFor(web.url)), { origin: http.origin, ...options.middleware })(request, response, next);
  });
  http.listen(0, "127.0.0.1");
  await once(http, "listening");
  http.origin = `http://127.0.0.1:${http.address().port}`;
  return { origin: http.origin, close: () => { http.closeAllConnections(); http.close(); } };
}

/** Sends a request line as it is. `fetch` would rewrite the path first. */
async function raw(origin, target) {
  const { hostname, port, host } = new URL(origin), socket = connect(Number(port), hostname);
  socket.write(`GET ${target} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
  let text = "";
  for await (const chunk of socket) text += chunk;
  return { status: Number(text.split(" ")[1]), text };
}

test("paths that a URL parser would rewrite never reach the handler", async () => {
  const { server, events } = setup();
  const resolve = (request) => new URL(request.url).pathname.startsWith("/paid") ? requiredFor(request.url) : undefined;
  const http = await serve(server, (request, response) => response.end("secret"), { resolve });
  const node = createServer((request, response) => nodeRoute(async () => new Response("secret"), `http://127.0.0.1:${node.address().port}`)(request, response));
  node.listen(0, "127.0.0.1");
  await once(node, "listening");
  try {
    for (const target of ["/paid/../free", "/paid/%2e%2E/x", "/paid/.%2e/free", "/paid/a\\..\\..\\free", "/paid/./x", "//paid/x"]) {
      for (const origin of [http.origin, `http://127.0.0.1:${node.address().port}`]) {
        const reply = await raw(origin, target);
        assert.equal(reply.status, 400, target);
        assert.ok(!reply.text.includes("secret"), target);
      }
    }
    assert.equal((await raw(http.origin, "/paid/x?next=../y")).status, 402);
    assert.equal((await raw(http.origin, "/free/..x/...")).status, 200);
    assert.deepEqual(events, []);
  } finally { http.close(); node.close(); }
});

test("a mounted Express router charges for the full URL", async () => {
  const { server, client } = setup(), seen = [];
  const http = await serve(server, (request, response) => response.end("report"), {
    before: (request) => { request.originalUrl = request.url; request.url = request.url.slice("/api".length); },
    resolve: (web) => { seen.push(new URL(web.url).pathname); return requiredFor(web.url); },
  });
  try {
    assert.equal((await wrapFetch(client)(http.origin + "/api/report")).status, 200);
    assert.deepEqual(seen, ["/api/report", "/api/report"]);
  } finally { http.close(); }
});

test("Express handlers that end twice or fail late still deliver the paid response", async () => {
  const handlers = {
    "ends twice": (request, response) => { response.end("report"); response.end(); },
    "writes after the end": (request, response) => { response.end("report"); response.write("more"); },
    "throws after the end": (request, response) => { response.end("report"); throw new Error("late"); },
    "rejects after the end": async (request, response) => { response.end("report"); await Promise.resolve(); throw new Error("late"); },
  };
  for (const [name, handler] of Object.entries(handlers)) {
    const { server, client, events } = setup(), http = await serve(server, handler);
    try {
      const reply = await wrapFetch(client)(http.origin + "/report");
      assert.equal(reply.status, 200, name);
      assert.equal(await reply.text(), "report", name);
      assert.equal(readSettlement(reply).transaction, "0xabc", name);
      assert.deepEqual(events, ["verify", "settle"], name);
    } finally { http.close(); }
  }
});

test("Express withholds a response that is too large to buffer", async () => {
  const { server, client, events } = setup();
  const http = await serve(server, async (request, response) => {
    for (let i = 0; i < 20; i++) { response.write("secret".repeat(100)); if (i % 5 === 0) await new Promise((r) => setTimeout(r, 2)); }
    response.end();
  }, { middleware: { maxResponseBytes: 4096 } });
  try {
    const reply = await wrapFetch(client)(http.origin + "/report");
    assert.equal(reply.status, 500);
    assert.equal(await reply.text(), "error");
    assert.deepEqual(events, ["verify"]);
  } finally { http.close(); }
});

test("Express drops the unpaid handler's headers when settlement throws", async () => {
  const { mechanism, client } = setup();
  const server = new ResourceServer({ verify: async () => ({ isValid: true }), settle: async () => { throw new Error("timeout"); } }).register(mechanism);
  const http = await serve(server, (request, response) => {
    response.writeHead(201, { "set-cookie": "session=1", "x-secret": "1", "content-length": "6" }); response.end("report");
  }, { before: (request, response) => response.setHeader("x-cors", "yes") });
  try {
    const reply = await wrapFetch(client)(http.origin + "/report");
    assert.equal(reply.status, 500);
    assert.deepEqual([reply.headers.get("set-cookie"), reply.headers.get("x-secret"), reply.headers.get("x-cors")], [null, null, "yes"]);
    assert.equal(await reply.text(), "error");
  } finally { http.close(); }
});

test("fetch returns a paid redirect with its receipt and never waits for an oversized foreign 402", { timeout: 5_000 }, async () => {
  const { server, client } = setup();
  const redirect = paymentHandler(server, () => requiredFor(url), () => new Response(null, { status: 302, headers: { location: "https://files.test/report" } }));
  const reply = await wrapFetch(client, { fetch: async (request) => redirect(request) })(url);
  assert.equal(reply.status, 302);
  assert.equal(reply.headers.get("location"), "https://files.test/report");
  assert.equal(readSettlement(reply).success, true);
  const large = () => new ReadableStream({ pull: (controller) => controller.enqueue(new Uint8Array(400_000)) });
  const foreign = await wrapFetch(client, { fetch: async () => new Response(large(), { status: 402 }) })(url);
  assert.equal(foreign.status, 402);
  await foreign.body.cancel();
});

test("an unreadable optional field does not turn a settled payment into a failure", async () => {
  assert.deepEqual(parseSettlement({ success: true, transaction: "0x1", network, amount: "0.01", payer: 7, extra: [] }), { success: true, transaction: "0x1", network });
  assert.throws(() => parseSettlement({ success: false, transaction: "0x1", network, amount: "0.01" }), PaymentError);
  for (const odd of [{ amount: "0.01" }, { amount: 100 }, { network: "base-sepolia" }, { network: "Base Sepolia" }, { payer: undefined }]) {
    const { mechanism, client } = setup();
    const facilitator = new HttpFacilitator("https://facilitator.test", { fetch: async (target) => Response.json(target.endsWith("/verify")
      ? { isValid: true } : { success: true, transaction: "0x1", network, ...odd }) });
    const handler = paymentHandler(new ResourceServer(facilitator).register(mechanism), () => requiredFor(url), () => new Response("report"));
    const reply = await wrapFetch(client, { fetch: async (request) => handler(request) })(url);
    assert.equal(await reply.text(), "report");
    assert.deepEqual(readSettlement(reply), { success: true, transaction: "0x1", network });
  }
});

test("a buyer who was charged up front gets the receipt when the operation fails", async () => {
  const { server, client } = setup({}, "upfront"), failure = new Error("db down");
  const seen = [], fail = () => { throw failure; };
  const handler = paymentHandler(server, () => requiredFor(url), fail, { onChargedError: (error) => { seen.push(error); return new Response("sorry", { status: 503 }); } });
  const reply = await wrapFetch(client, { fetch: async (request) => handler(request) })(url);
  assert.equal(reply.status, 503);
  assert.equal(readSettlement(reply).transaction, "0xabc");
  const result = await mcpTool(server, () => requiredFor("mcp://tool/report"), fail)({ name: "report", _meta: { "x402/payment": payment } });
  assert.deepEqual([result.isError, result.content[0].text, result._meta["x402/payment-response"].transaction], [true, "db down", "0xabc"]);
  const task = await a2aClient(client, (message) => a2aTask(server, "t", message, requiredFor("https://agent.test/a"), fail,
    { onChargedError: (error) => { seen.push(error); return { kind: "task", id: "t", status: { state: "failed" } }; } }))({ role: "user", parts: [] });
  assert.equal(task.status.state, "failed");
  assert.equal(task.status.message.metadata["x402.payment.receipts"][0].success, true);
  assert.deepEqual(seen, [failure, failure]);
  const http = await serve(server, fail);
  try {
    const express = await wrapFetch(client)(http.origin + "/report");
    assert.equal(express.status, 500);
    assert.equal(readSettlement(express).transaction, "0xabc");
  } finally { http.close(); }
});

test("shared caches never keep a paid response", async () => {
  for (const [sent, expected] of [["public, max-age=60, s-maxage=600", "max-age=60, private"], ["no-store", "no-store"], [undefined, "private"], ["Private, max-age=1", "Private, max-age=1"]]) {
    const { server, client } = setup();
    const handler = paymentHandler(server, () => requiredFor(url), () => new Response("report", { headers: { "cdn-cache-control": "max-age=60", ...(sent ? { "cache-control": sent } : {}) } }));
    const reply = await wrapFetch(client, { fetch: async (request) => handler(request) })(url);
    assert.equal(reply.headers.get("cache-control"), expected);
    assert.equal(reply.headers.get("cdn-cache-control"), null);
    const http = await serve(server, (request, response) => { if (sent) response.setHeader("Cache-Control", sent); response.end("report"); });
    try { assert.equal((await wrapFetch(client)(http.origin + "/report")).headers.get("cache-control"), expected); }
    finally { http.close(); }
  }
});

test("payments that spell empty optional fields differently are accepted", async () => {
  const pay = async (declared, sent) => {
    const { server } = setup();
    const handler = paymentHandler(server, () => ({ ...requiredFor(url), accepts: [declared] }), () => new Response("report"));
    return (await handler(new Request(url, { headers: { "payment-signature": Buffer.from(JSON.stringify(sent)).toString("base64") } }))).status;
  };
  const nulls = { ...payment, resource: { url, description: null, mimeType: null }, extensions: null, accepted: { ...terms, extra: null } };
  assert.equal(await pay(terms, nulls), 200);
  assert.equal(await pay(terms, { ...payment, resource: null }), 200);
  assert.equal(await pay(terms, { ...payment, accepted: { ...terms, extra: {} } }), 200);
  assert.equal(await pay({ ...terms, extra: {} }, payment), 200);
  assert.equal(await pay(terms, { ...payment, accepted: { ...terms, extra: { note: "x" } } }), 402);
  assert.equal(parsePayment(nulls).extensions, undefined);
});

test("clients skip payment options they cannot read, and servers do not", async () => {
  const { client } = setup(), odd = { ...terms, scheme: "card", amount: "1.50" };
  assert.deepEqual((await client.create({ ...requiredFor(url), accepts: [odd, terms] })).accepted, terms);
  const reply = await wrapFetch(client, { fetch: async (request) => request.headers.has("payment-signature") ? new Response("report")
    : new Response(null, { status: 402, headers: { "payment-required": encodeHeader({ ...requiredFor(url), accepts: [odd, terms] }) } }) })(url);
  assert.equal(await reply.text(), "report");
  await assert.rejects(client.create({ ...requiredFor(url), accepts: [odd] }), { code: "invalid_payment_requirements" });
  assert.throws(() => parseRequired({ ...requiredFor(url), accepts: [odd, terms] }), { code: "invalid_payment_requirements" });
});

test("version 1 payments select the first match and still need a required identifier", async () => {
  const { server } = setup(), legacy = encodeHeader({ x402Version: 1, scheme: "exact", network: "base-sepolia", payload: {} });
  const send = (required) => paymentHandler(server, () => required, () => new Response("report"))(new Request(url, { headers: { "x-payment": legacy } }));
  assert.equal((await send({ ...requiredFor(url), accepts: [terms, { ...terms, asset: "other" }] })).status, 200);
  server.useExtension(validateExtensions);
  assert.equal((await send(requiredFor(url, { extensions: { "payment-identifier": paymentIdentifier(true) } }))).status, 400);
  assert.equal((await send(requiredFor(url, { extensions: { "payment-identifier": paymentIdentifier(false) } }))).status, 200);
});

test("requests that cannot be bound are bad requests, and browsers may send listed headers", async () => {
  const { server } = setup();
  const bound = { ...requiredFor(url), accepts: [{ ...terms, extra: { requestBindingProfile: "http:1", requestBindingParams: { headers: ["x-note"] } } }] };
  const handler = paymentHandler(server, () => bound, () => new Response("report"), { cors: () => true, allowHeaders: ["Authorization"] });
  const reply = await handler(new Request(url, { headers: { "x-note": "caf\u00e9", origin: "https://app.test" } }));
  assert.equal(reply.status, 400);
  assert.equal(reply.headers.get("access-control-allow-origin"), "https://app.test");
  assert.equal((await handler(new Request(url, { method: "POST", body: new Uint8Array(9 * 1024 * 1024) }))).status, 400);
  const preflight = await handler(new Request(url, { method: "OPTIONS", headers: { origin: "https://app.test", "access-control-request-method": "GET" } }));
  assert.match(preflight.headers.get("access-control-allow-headers"), /Authorization/);
});

test("custom per-request extension fields add to the built-in ones", async () => {
  const { mechanism, facilitator } = setup();
  const server = new ResourceServer(facilitator, undefined, { dynamicExtensionFields: { "sign-in-with-x": ["round"] } }).register(mechanism);
  const siwx = (nonce, round) => ({ "sign-in-with-x": { info: { domain: "example.test", nonce, round } } });
  const result = await server.execute(requiredFor(url, { extensions: siwx("new", 2) }), { ...payment, extensions: siwx("old", 1) }, () => "report");
  assert.equal(result.status, "ok");
});

test("a refused receipt still names its transaction, and a failed preparation is a refusal", async () => {
  const refusal = async (overrides) => (await setup(overrides).server.execute(requiredFor(url), payment, () => "report")).settlement;
  const mismatch = await refusal({ validateSettlement: async () => { throw new PaymentError("receipt_mismatch"); } });
  assert.deepEqual([mismatch.success, mismatch.transaction, mismatch.errorReason], [false, "0xabc", "receipt_mismatch"]);
  assert.equal((await refusal({ prepareSettlement: async () => { throw new PaymentError("not_ready"); } })).errorReason, "not_ready");
});

test("a deposit is returned when its charge fails for good", async () => {
  for (const [reason, expected] of [["capture_failed", ["deposit", "charge", "cancel"]], ["settlement_pending", ["deposit", "charge", "charge"]], ["duplicate_settlement", ["deposit", "charge"]]]) {
    const { server, events } = setup({
      scheme: "auth-capture",
      settle: async ({ phase }) => { events.push(phase); return phase === "charge"
        ? { success: false, errorReason: reason, transaction: "0x2", network } : { success: true, transaction: "0x1", network }; },
    }, "escrow");
    const held = { ...terms, scheme: "auth-capture" };
    const result = await server.execute({ ...requiredFor(url), accepts: [held] }, { ...payment, accepted: held }, () => "report");
    assert.deepEqual([result.status, result.settlement.errorReason], ["required", reason]);
    assert.deepEqual(events, expected);
  }
});

test("an unknown settlement outcome is looked up once more before the buyer is refused", async () => {
  const pending = { success: false, errorReason: "settlement_pending", transaction: "0x1", network }, paid = { success: true, transaction: "0x1", network };
  for (const [answers, status, reason] of [[[pending, paid], "ok"], [[pending, pending], "required", "settlement_pending"],
    [[pending, { ...pending, errorReason: "invalid_transaction_state" }], "required", "invalid_transaction_state"],
    [[pending, { ...pending, errorReason: "authorization_used", transaction: "" }], "required", "settlement_pending"]]) {
    const queue = [...answers], { server } = setup({ settle: async () => queue.shift() });
    const result = await server.execute(requiredFor(url), payment, () => "report");
    assert.deepEqual([result.status, result.settlement.errorReason, result.settlement.transaction, queue.length], [status, reason, "0x1", 0]);
  }
});

test("a lower upto charge may come with refreshed hints", async () => {
  const metered = { ...terms, scheme: "upto", extra: { recentSlot: 1, plan: "a" } }, paid = { ...payment, accepted: metered };
  const { facilitator } = setup({ scheme: "upto", dynamicExtra: ["recentSlot"], errorCodes: { amount: "above_the_maximum" } });
  const reason = async (amount, extra) => (await facilitator.settle(paid, { ...metered, amount, extra })).errorReason;
  assert.equal(await reason("40", { recentSlot: 2, plan: "a" }), undefined);
  assert.equal(await reason("40", { recentSlot: 2, plan: "b" }), "invalid_payment_requirements");
  assert.equal(await reason("101", { recentSlot: 2, plan: "a" }), "above_the_maximum");
});

test("server-authored channel operations and upto echoes follow the spec's shape", async () => {
  const claim = { ...terms, scheme: "batch-settlement", maxTimeoutSeconds: 0 };
  assert.equal(parsePayment({ ...payment, accepted: claim }).accepted.maxTimeoutSeconds, 0);
  assert.throws(() => parsePayment({ ...payment, accepted: { ...terms, maxTimeoutSeconds: 0 } }), PaymentError);
  const { server } = setup({ scheme: "upto" }), metered = { ...terms, scheme: "upto", extra: { facilitatorAddress: "0x1" } };
  const run = async (extra) => (await server.execute({ ...requiredFor(url), accepts: [metered] }, { ...payment, accepted: { ...metered, extra } }, () => "report")).status;
  assert.deepEqual([await run({}), await run(undefined), await run({ facilitatorAddress: "0x2" })], ["ok", "ok", "required"]);
});

test("A2A keeps the paid task when a receipt is malformed and does not charge for unfinished work", async () => {
  const { server, client, events } = setup(), errors = [], ids = [];
  const required = requiredFor("https://agent.test/report"), message = { role: "user", messageId: "m1", parts: [] };
  const run = (state) => (incoming) => { ids.push(incoming.messageId); return a2aTask(server, "t", incoming, required, () => ({ kind: "task", id: "t", status: { state } })); };
  for (const state of ["input-required", "auth-required"]) assert.equal((await a2aClient(client, run(state))(message)).status.state, state);
  assert.deepEqual(events, ["verify", "verify"]);
  assert.equal(ids[0], "m1");
  assert.notEqual(ids[1], "m1");
  const broken = async (incoming) => {
    const task = await run("completed")(incoming);
    task.status.message.metadata["x402.payment.receipts"]?.unshift({ success: true });
    return task;
  };
  const settled = [];
  const paid = await a2aClient(client, broken, { onReceiptError: (error) => errors.push(error.code), onSettlement: (item) => settled.push(item.transaction) })(message);
  assert.equal(paid.status.state, "completed");
  assert.deepEqual([errors, settled], [["invalid_settle_response"], ["0xabc"]]);
});

test("idempotency keeps only charged or successful answers and never loses a paid one", async () => {
  const receipt = { "payment-response": "e30=" }, big = () => new Uint8Array(3000);
  const send = (handler, id) => handler(new Request(url, { headers: { "payment-signature": encodeHeader({
    ...payment, extensions: { "payment-identifier": { info: { id: "pay_0123456789" + String(id).padStart(6, "0") } } } }) } }));
  const build = (reply, capacity) => withPaymentIdempotency(reply, { scope: () => "m", store: new MemoryIdempotencyStore(60_000, capacity), maxBytes: 2000 });
  let calls = 0;
  const large = build(async () => { calls++; await new Promise((r) => setTimeout(r, 20)); return new Response(big(), { headers: receipt }); }, 10);
  const replies = await Promise.all([send(large, 1), send(large, 1)]);
  replies.sort((a, b) => a.status - b.status);
  assert.deepEqual(replies.map((reply) => reply.status), [200, 409]);
  assert.equal((await replies[0].arrayBuffer()).byteLength, 3000);
  assert.equal(replies[0].headers.get("payment-response"), "e30=");
  assert.equal(calls, 1);
  const refused = build(async () => new Response("bad", { status: 400 }), 2);
  for (let i = 0; i < 5; i++) assert.equal((await send(refused, i)).status, 400);
  const kept = build(async () => new Response("report"), 2);
  assert.deepEqual([(await send(kept, 1)).status, (await send(kept, 2)).status, (await send(kept, 3)).status, (await send(kept, 1)).status], [200, 200, 503, 200]);
});
