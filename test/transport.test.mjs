import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { connect, createServer as createHttp2Server } from "node:http2";
import { once } from "node:events";
import {
  LegacyNetworks, PaymentClient, PaymentError, PaymentFacilitator, ResourceServer, parseSettlement, parseSupported, parseVerify, spendLimits,
} from "x402-typescript/core";
import {
  HttpFacilitator, decodeHeader, encodeHeader, expressMiddleware, facilitatorHandler, nodeRequest, nodeRoute, paymentHandler, wrapFetch, writeNodeResponse,
} from "x402-typescript/http";
import { mcpTool, wrapMcpClient } from "x402-typescript/mcp";
import { a2aClient, a2aTask, attachPayment, readA2aReceipts } from "x402-typescript/a2a";
import {
  DiscoveryCatalog, MemoryIdempotencyStore, MemorySignInStore, bazaarExtension, offersExtension, paymentIdentifier, signInChallenge,
  signInExtension, validateExtensions, withPaymentIdempotency,
} from "x402-typescript/extensions";

const terms = { scheme: "exact", network: "eip155:84532", asset: "token", payTo: "merchant", amount: "100", maxTimeoutSeconds: 60 };
const requiredFor = (url, extra = {}) => ({ x402Version: 2, resource: { url }, accepts: [terms], ...extra });
const url = "https://example.test/report";

function setup(overrides = {}) {
  const events = [];
  const mechanism = {
    scheme: "exact", network: "eip155:*", defaultMethod: "test", methods: { test: { defaultFlow: "authorization", flows: ["authorization"] } },
    create: async () => ({ payload: { proof: "test" } }),
    verify: async () => { events.push("verify"); return { isValid: true, payer: "payer" }; },
    settle: async () => { events.push("settle"); return { success: true, transaction: "0xabc", network: terms.network, payer: "payer" }; },
    ...overrides,
  };
  const facilitator = new PaymentFacilitator().register(mechanism, [terms.network]);
  const client = new PaymentClient({ policy: spendLimits([{ network: terms.network, asset: "token", maximum: "100" }]) }).register(mechanism);
  return { events, mechanism, facilitator, client, server: new ResourceServer(facilitator).register(mechanism) };
}

async function listen(handler) {
  const server = createServer(handler);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return { origin: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}

function web(handler, origin) {
  return (request, response) => {
    handler(nodeRequest(request, origin())).then((result) => writeNodeResponse(result, response))
      .catch(() => { response.writeHead(500); response.end(); });
  };
}

test("supported responses may list v1 network names and omit optional fields", () => {
  const supported = parseSupported({
    kinds: [{ x402Version: 1, scheme: "exact", network: "base-sepolia", extra: null }, { x402Version: 2, scheme: "exact", network: "eip155:84532" }],
  });
  assert.deepEqual(supported, {
    kinds: [{ x402Version: 1, scheme: "exact", network: "base-sepolia" }, { x402Version: 2, scheme: "exact", network: "eip155:84532" }],
    extensions: [], signers: {},
  });
  assert.throws(() => parseSupported({ kinds: [{ x402Version: 2, scheme: "exact", network: "" }] }), PaymentError);
});

test("facilitator results may carry null optional fields", () => {
  assert.deepEqual(parseVerify({ isValid: true, invalidReason: null, payer: "payer", extra: null }), { isValid: true, payer: "payer" });
  assert.deepEqual(parseSettlement({ success: true, transaction: "0x1", network: terms.network, errorReason: null }),
    { success: true, transaction: "0x1", network: terms.network });
  assert.equal(parseSettlement({ success: false, errorReason: "unexpected_settle_error", transaction: "", network: "" }).success, false);
  assert.throws(() => parseSettlement({ success: true, transaction: "0x1", network: "" }), PaymentError);
});

test("v1 names cover the networks of the reference implementation", () => {
  const networks = new LegacyNetworks();
  for (const [name, id] of [["abstract", 2741], ["abstract-testnet", 11124], ["iotex", 4689], ["sei", 1329], ["sei-testnet", 1328], ["peaq", 3338], ["story", 1514], ["educhain", 41923]]) {
    assert.equal(networks.normalize(name), `eip155:${id}`);
    assert.equal(networks.name(`eip155:${id}`), name);
  }
});

test("fetch pays URLs with fragments and same-origin redirects", async () => {
  const { server, client } = setup();
  let origin;
  const handler = paymentHandler(server, (request) => requiredFor(request.url), () => new Response("report"));
  const http = await listen((request, response) => {
    if (request.url === "/old") { response.writeHead(301, { location: "/new" }); response.end(); return; }
    web(handler, () => origin)(request, response);
  });
  origin = http.origin;
  try {
    const pay = wrapFetch(client);
    for (const path of ["/report#summary", "/old"]) {
      const response = await pay(origin + path);
      assert.equal(response.status, 200);
      assert.equal(await response.text(), "report");
    }
    await assert.rejects(pay(origin + "/old", { method: "POST", body: "data" }), /redirected_payment_request/);
  } finally { http.close(); }
});

test("fetch refuses to pay after a cross-origin redirect", async () => {
  const { server, client, events } = setup();
  let target;
  const handler = paymentHandler(server, (request) => requiredFor(request.url), () => new Response("report"));
  const destination = await listen(web(handler, () => target));
  target = destination.origin;
  const source = await listen((_request, response) => { response.writeHead(302, { location: target + "/report" }); response.end(); });
  try {
    await assert.rejects(wrapFetch(client)(source.origin + "/report"), /redirected_payment_request/);
    assert.deepEqual(events, []);
  } finally { destination.close(); source.close(); }
});

test("fetch returns 402 responses that are not x402 challenges untouched", async () => {
  const { client } = setup();
  for (const [body, type] of [["<h1>Pay your bill</h1>", "text/html"], ['{"error":{"code":"card_declined"}}', "application/json"], ["", "text/plain"]]) {
    const response = await wrapFetch(client, { fetch: async () => new Response(body, { status: 402, headers: { "content-type": type } }) })(url);
    assert.equal(response.status, 402);
    assert.equal(await response.text(), body);
  }
  await assert.rejects(wrapFetch(client, { fetch: async () => Response.json({ x402Version: 2, accepts: [] }, { status: 402 }) })(url), /missing_payment_required_header/);
});

test("fetch releases the challenge before the paid retry without waiting for cancellation", { timeout: 5_000 }, async () => {
  const { client } = setup();
  const cleanup = Promise.withResolvers();
  let released = false;
  const challenge = new Response(new ReadableStream({
    cancel() { released = true; return cleanup.promise; },
  }), { status: 402, headers: { "payment-required": encodeHeader(requiredFor(url)) } });
  const pay = wrapFetch(client, { fetch: async (request) => {
    if (!request.headers.has("payment-signature")) return challenge;
    assert.equal(released, true, "the previous response still holds the connection");
    return new Response("report");
  } });
  try { assert.equal(await (await pay(url)).text(), "report"); }
  finally { cleanup.resolve(); }
});

test("fetch discards an invalid challenge and preserves the original error if cleanup fails", async () => {
  const { client } = setup();
  const challenge = new Response(new ReadableStream({
    cancel() { throw new Error("stream closed"); },
  }), { status: 402, headers: { "payment-required": "%%%" } });
  await assert.rejects(wrapFetch(client, { fetch: async () => challenge })(url), { code: "invalid_header" });
  assert.equal(challenge.bodyUsed, true);
});

test("an oversized foreign 402 leaves only the caller's stream open", { timeout: 5_000 }, async () => {
  const { client } = setup();
  let cancelled = false;
  const foreign = new Response(new ReadableStream({
    cancel() { cancelled = true; },
  }), { status: 402, headers: { "content-length": "1048577" } });
  const response = await wrapFetch(client, { fetch: async () => foreign })(url);
  assert.equal(response, foreign);
  assert.equal(response.bodyUsed, false);
  await response.body.cancel();
  assert.equal(cancelled, true);
});

test("a malformed receipt does not discard the paid response", async () => {
  const { client } = setup();
  const errors = [];
  const pay = wrapFetch(client, {
    fetch: async (request) => request.headers.has("payment-signature")
      ? new Response("report", { headers: { "payment-response": "%%%" } })
      : new Response("{}", { status: 402, headers: { "payment-required": encodeHeader(requiredFor(url)) } }),
    onReceiptError: (error) => { errors.push(error.code); },
  });
  assert.equal(await (await pay(url)).text(), "report");
  assert.deepEqual(errors, ["invalid_header"]);
});

test("payment is accepted when per-request extension fields changed or the echo is absent", async () => {
  const { server, client } = setup();
  const store = new MemorySignInStore();
  let count = 0;
  const handler = paymentHandler(server, async () => requiredFor(url, { extensions: {
    "sign-in-with-x": signInExtension(await signInChallenge("https://example.test", url, [{ chainId: "eip155:1", type: "eip191" }], store)),
    ...offersExtension([{ format: "jws", signature: `a.b.${count++}` }]),
    bazaar: bazaarExtension({ input: { type: "http", method: "GET" } }),
  } }), () => new Response("report"));
  const fetcher = async (request) => handler(new Request(request));
  assert.equal((await wrapFetch(client, { fetch: fetcher })(url)).status, 200);
  const challenge = decodeHeader((await handler(new Request(url))).headers.get("payment-required"));
  assert.ok(challenge.extensions["sign-in-with-x"].schema.required.includes("signature"));
  const payment = await client.create(challenge);
  const send = async (extensions) => {
    const { extensions: _, ...rest } = payment;
    return handler(new Request(url, { headers: { "payment-signature": encodeHeader({ ...rest, ...(extensions ? { extensions } : {}) }) } }));
  };
  assert.equal((await send()).status, 200);
  const altered = structuredClone(payment.extensions);
  altered.bazaar.info.input.method = "HEAD";
  const refused = await send(altered);
  assert.equal(refused.status, 402);
  assert.equal(decodeHeader(refused.headers.get("payment-required")).error, "extension_echo_mismatch");
});

test("a required payment identifier that is missing is a bad request", async () => {
  const { server, client } = setup();
  server.useExtension(validateExtensions);
  const handler = paymentHandler(server, () => requiredFor(url, { extensions: { "payment-identifier": paymentIdentifier(true) } }), () => new Response("report"));
  const response = await wrapFetch(client, { fetch: async (request) => handler(new Request(request)) })(url);
  assert.equal(response.status, 400);
  assert.equal(decodeHeader(response.headers.get("payment-required")).error, "payment_identifier_required");
});

test("HTTP facilitator reads structured failures and refuses success on an error status", async () => {
  const payment = { x402Version: 2, accepted: terms, payload: {} };
  const remote = (body, status) => new HttpFacilitator("https://facilitator.test", { fetch: async () => Response.json(body, { status }) });
  assert.deepEqual(await remote({ isValid: false, invalidReason: "insufficient_funds" }, 400).verify(payment, terms), { isValid: false, invalidReason: "insufficient_funds" });
  assert.equal((await remote({ success: false, errorReason: "insufficient_funds", transaction: "", network: terms.network }, 500).settle(payment, terms)).errorReason, "insufficient_funds");
  await assert.rejects(remote({ isValid: true }, 500).verify(payment, terms), /HTTP 500/);
  await assert.rejects(remote({ success: true, transaction: "0x1", network: terms.network }, 502).settle(payment, terms), /HTTP 502/);
  await assert.rejects(remote({ error: "down" }, 503).verify(payment, terms), /HTTP 503/);
});

test("facilitator endpoint answers malformed payments with typed failures and lists v1 kinds", async () => {
  const { facilitator } = setup();
  const endpoint = facilitatorHandler(facilitator);
  const post = async (path, body) => {
    const response = await endpoint(new Request("https://facilitator.test" + path, { method: "POST", body: JSON.stringify(body) }));
    return [response.status, await response.json()];
  };
  assert.deepEqual(await post("/verify", { x402Version: 2, paymentPayload: {}, paymentRequirements: terms }), [400, { error: "invalid_payload", isValid: false, invalidReason: "invalid_payload" }]);
  assert.deepEqual(await post("/settle", { x402Version: 2, paymentPayload: {}, paymentRequirements: terms }),
    [400, { error: "invalid_payload", success: false, errorReason: "invalid_payload", transaction: "", network: terms.network }]);
  const { kinds } = await (await endpoint(new Request("https://facilitator.test/supported"))).json();
  assert.deepEqual(kinds.map((kind) => [kind.x402Version, kind.network]), [[2, "eip155:84532"], [1, "base-sepolia"]]);
});

test("facilitator reports unexpected errors and explains typed ones", async () => {
  const seen = [];
  const mechanism = {
    scheme: "exact", network: terms.network, defaultMethod: "test", methods: { test: { defaultFlow: "authorization", flows: ["authorization"] } },
    verify: async () => { throw new PaymentError("insufficient_funds", "Balance is 3, 100 required"); },
    settle: async () => { throw new TypeError("secret RPC URL"); },
  };
  const facilitator = new PaymentFacilitator({ onError: (error, operation) => { seen.push([operation, error.message]); } }).register(mechanism, [terms.network]);
  const payment = { x402Version: 2, accepted: terms, payload: {} };
  assert.deepEqual(await facilitator.verify(payment, terms), { isValid: false, invalidReason: "insufficient_funds", invalidMessage: "Balance is 3, 100 required" });
  assert.deepEqual(await facilitator.settle(payment, terms), { success: false, errorReason: "unexpected_settle_error", transaction: "", network: terms.network });
  assert.deepEqual(seen, [["verify", "Balance is 3, 100 required"], ["settle", "secret RPC URL"]]);
});

test("extension outcomes travel in the facilitator sidechannel and never reach the buyer", async () => {
  const { mechanism, client } = setup();
  const catalog = new DiscoveryCatalog();
  const facilitator = new PaymentFacilitator().register(mechanism, [terms.network])
    .advertiseExtension("bazaar", (payment) => payment.extensions?.bazaar ? catalog.ingest(payment) : undefined);
  const endpoint = facilitatorHandler(facilitator);
  let raw;
  const outcomes = [];
  const remote = new HttpFacilitator("https://facilitator.test", { fetch: async (input, init) => { raw = await endpoint(new Request(input, init)); return raw.clone(); } });
  const server = new ResourceServer(remote, undefined, { onExtensionResponses: (responses) => { outcomes.push(responses); } }).register(mechanism);
  const handler = paymentHandler(server, () => requiredFor(url, { extensions: { bazaar: bazaarExtension({ input: { type: "http", method: "GET" } }) } }), () => new Response("report"));
  const response = await wrapFetch(client, { fetch: async (request) => handler(new Request(request)) })(url);
  assert.equal(response.status, 200);
  assert.deepEqual(decodeHeader(raw.headers.get("extension-responses")), { bazaar: { status: "success" } });
  assert.equal("extensionResponses" in await raw.json(), false);
  assert.deepEqual(outcomes, [{ bazaar: { status: "success" } }, { bazaar: { status: "success" } }]);
  assert.equal("extensionResponses" in decodeHeader(response.headers.get("payment-response")), false);
  const listed = await catalog.handle(new Request("https://facilitator.test/discovery/resources?limit=5")).json();
  assert.equal(listed.x402Version, 2);
  assert.deepEqual(listed.pagination, { limit: 5, offset: 0, total: 1 });
  assert.equal(listed.items[0].resource, url);
  assert.equal(listed.items[0].x402Version, 2);
  assert.deepEqual(listed.items[0].accepts, [terms]);
  assert.ok(Number.isFinite(Date.parse(listed.items[0].lastUpdated)));
  const found = await catalog.handle(new Request("https://facilitator.test/discovery/search?query=report")).json();
  assert.equal(found.resources[0].resource, url);
  assert.deepEqual(found.pagination, { limit: 20, cursor: null });
});

test("idempotency keeps completed responses but lets failed attempts be retried", async () => {
  const id = "pay_0123456789abcdef";
  const payment = { x402Version: 2, accepted: terms, payload: {}, extensions: { "payment-identifier": { info: { required: false, id } } } };
  const replies = [() => { throw new Error("facilitator offline"); }, () => new Response("{}", { status: 402 }), () => new Response("busy", { status: 503 }), () => new Response("report")];
  let calls = 0;
  const handler = withPaymentIdempotency(async () => replies[Math.min(calls++, 3)](), { scope: () => "merchant", store: new MemoryIdempotencyStore() });
  const send = () => handler(new Request(url, { headers: { "payment-signature": encodeHeader(payment) } }));
  await assert.rejects(send(), /offline/);
  assert.equal((await send()).status, 402);
  assert.equal((await send()).status, 503);
  assert.equal(await (await send()).text(), "report");
  assert.equal(await (await send()).text(), "report");
  assert.equal(calls, 4);
});

test("Express middleware meters usage and keeps earlier headers when settlement fails", async () => {
  const amounts = [];
  let succeed = true;
  const mechanism = {
    scheme: "upto", network: "eip155:*", defaultMethod: "test", methods: { test: { defaultFlow: "authorization", flows: ["authorization"] } },
    create: async () => ({ payload: {} }), verify: async () => ({ isValid: true }),
    settle: async ({ amount }) => { amounts.push(amount); return succeed ? { success: true, transaction: "0x1", network: terms.network, amount } : { success: false, errorReason: "insufficient_funds", transaction: "", network: terms.network }; },
  };
  const server = new ResourceServer(new PaymentFacilitator().register(mechanism, [terms.network])).register(mechanism);
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  let origin;
  const http = await listen((request, response) => {
    response.setHeader("access-control-allow-origin", "*");
    expressMiddleware(server, (web) => ({ ...requiredFor(web.url), accepts: [{ ...terms, scheme: "upto" }] }), {
      origin, amount: async (reply) => String((await reply.json()).units),
    })(request, response, () => {
      response.writeHead(200, ["content-type", "application/json", "x-handler", "yes"]);
      response.end(JSON.stringify({ units: 42 }));
    });
  });
  origin = http.origin;
  try {
    const paid = await wrapFetch(client)(origin + "/report");
    assert.equal(paid.status, 200);
    assert.equal(paid.headers.get("x-handler"), "yes");
    assert.deepEqual(await paid.json(), { units: 42 });
    assert.deepEqual(amounts, ["42"]);
    succeed = false;
    const failed = await wrapFetch(client)(origin + "/report");
    assert.equal(failed.status, 402);
    assert.equal(failed.headers.get("access-control-allow-origin"), "*");
    assert.equal(failed.headers.get("x-handler"), null);
  } finally { http.close(); }
});

test("MCP tools can bind payments to the call and ignore malformed receipts", async () => {
  const { mechanism, facilitator, client } = setup();
  const server = new ResourceServer(facilitator).register({ ...mechanism, requiresResourceBinding: ["test"] });
  const result = { content: [{ type: "text", text: "report" }] };
  const bound = [];
  const tool = mcpTool(server, () => requiredFor("mcp://tool/report"), () => result, { bindPayment: (call, payment) => { bound.push([call.name, payment.accepted.amount]); } });
  assert.equal((await wrapMcpClient(client, tool)({ name: "report" }))._meta["x402/payment-response"].success, true);
  assert.deepEqual(bound, [["report", "100"]]);
  const settlements = [];
  const broken = async (call) => call._meta?.["x402/payment"] ? { ...result, _meta: { "x402/payment-response": { success: "yes" } } }
    : { isError: true, structuredContent: requiredFor("mcp://tool/report"), content: [] };
  assert.equal((await wrapMcpClient(client, broken, (item) => { settlements.push(item); })({ name: "report" })).content[0].text, "report");
  assert.deepEqual(settlements, []);
});

test("A2A reports failed payments and never charges for a failed task", async () => {
  const { server, client, events } = setup();
  const required = requiredFor("https://agent.test/report");
  const task = (state) => ({ kind: "task", id: "task-1", status: { state } });
  const message = { role: "user", parts: [] };
  const run = (state) => (incoming) => a2aTask(server, "task-1", incoming, required, () => task(state));
  assert.equal((await a2aClient(client, run("failed"))(message)).status.state, "failed");
  assert.deepEqual(events, ["verify"]);
  const refusing = setup({ verify: async () => ({ isValid: false, invalidReason: "insufficient_funds" }) });
  const failed = await a2aClient(refusing.client, (incoming) => a2aTask(refusing.server, "task-1", incoming, required, () => assert.fail()))(message);
  assert.equal(failed.status.state, "failed");
  assert.equal(failed.status.message.metadata["x402.payment.status"], "payment-failed");
  assert.equal(failed.status.message.metadata["x402.payment.error"], "insufficient_funds");
  assert.deepEqual(readA2aReceipts(failed), [{ success: false, errorReason: "insufficient_funds", network: terms.network, transaction: "" }]);
  const malformed = await a2aTask(server, "task-1", attachPayment(message, { x402Version: 9, payload: {} }, "task-1"), required, () => assert.fail());
  assert.equal(malformed.status.state, "failed");
  assert.equal(malformed.status.message.metadata["x402.payment.error"], "invalid_x402_version");
});

function correctable({ proof = "valid", amount = "100" } = {}) {
  const channelTerms = { ...terms, scheme: "batch-settlement" };
  const seen = [];
  const mechanism = {
    scheme: "batch-settlement", network: "eip155:*", defaultMethod: "test",
    methods: { test: { defaultFlow: "authorization", flows: ["authorization"] } },
    create: async ({ requirements }) => {
      const state = requirements.extra?.channelState;
      if (state && requirements.extra.voucherState.signature !== "valid") throw new PaymentError("invalid_correction");
      return { payload: { type: "voucher", total: String(Number(state?.chargedCumulativeAmount ?? 0) + 100) } };
    },
    verify: async ({ payment }) => {
      seen.push(payment.payload.total);
      return payment.payload.total === "350" ? { isValid: true } : { isValid: false, invalidReason: "cumulative_amount_mismatch", extra: {
        channelState: { chargedCumulativeAmount: "250" }, voucherState: { signature: proof } } };
    },
    settle: async () => ({ success: true, transaction: "", network: terms.network }),
  };
  const server = new ResourceServer(new PaymentFacilitator().register(mechanism, [terms.network])).register(mechanism);
  const client = new PaymentClient({ policy: spendLimits([{ network: terms.network, asset: "token", maximum: "100" }]) }).register(mechanism);
  let asked = 0;
  const required = (resource) => ({ x402Version: 2, resource: { url: resource }, accepts: [{ ...channelTerms, amount: asked++ < 2 ? "100" : amount }] });
  return { seen, server, client, required };
}

test("HTTP, MCP and A2A clients answer a verified channel correction once", async () => {
  const web = correctable();
  const handler = paymentHandler(web.server, () => web.required(url), () => new Response("ok"));
  const challenges = [];
  const paid = await wrapFetch(web.client, { fetch: async (request) => {
    const response = await handler(request);
    if (response.status === 402) challenges.push(response);
    return response;
  } })(url);
  assert.deepEqual(challenges.map((response) => response.bodyUsed), [true, true]);
  assert.equal(paid.status, 200);
  assert.deepEqual(web.seen, ["100", "350"]);

  const tool = correctable();
  const result = await wrapMcpClient(tool.client, mcpTool(tool.server, () => tool.required("mcp://tool/report"),
    () => ({ content: [{ type: "text", text: "ok" }] })))({ name: "report" });
  assert.equal(result.content[0].text, "ok");
  assert.deepEqual(tool.seen, ["100", "350"]);

  const agent = correctable();
  const task = await a2aClient(agent.client, (message) => a2aTask(agent.server, "task", message, agent.required(url),
    () => ({ kind: "task", id: "task", status: { state: "completed" } })))({ messageId: "1", role: "user", parts: [] });
  assert.equal(task.status.state, "completed");
  assert.deepEqual(agent.seen, ["100", "350"]);
});

test("clients return the refusal when a channel correction is unproven or changes the price", async () => {
  const forged = correctable({ proof: "forged" });
  const handler = paymentHandler(forged.server, () => forged.required(url), () => new Response("ok"));
  const refused = await wrapFetch(forged.client, { fetch: handler })(url);
  assert.equal(refused.status, 402);
  assert.equal((await refused.json()).error, "cumulative_amount_mismatch");
  assert.deepEqual(forged.seen, ["100"]);

  const repeated = correctable();
  let calls = 0;
  const stuck = await wrapFetch(repeated.client, { fetch: async (request) => {
    const response = await paymentHandler(repeated.server, () => repeated.required(url), () => new Response("ok"))(request);
    if (!request.headers.has("payment-signature")) return response;
    calls++;
    const body = decodeHeader(encodeHeader({ ...repeated.required(url), error: "cumulative_amount_mismatch" }));
    body.accepts[0].extra = { channelState: { chargedCumulativeAmount: "500" }, voucherState: { signature: "valid" } };
    return new Response(null, { status: 402, headers: { "payment-required": encodeHeader(body) } });
  } })(url);
  assert.equal(stuck.status, 402);
  assert.equal(calls, 2);

  const unreadable = correctable();
  const broken = await wrapFetch(unreadable.client, { fetch: async (request) => new Response("sorry", { status: 402, headers: {
    "payment-required": request.headers.has("payment-signature") ? "%%%" : encodeHeader(unreadable.required(url)) } }) })(url);
  assert.equal(await broken.text(), "sorry");

  const dearer = correctable();
  let sent = 0;
  const raised = await wrapFetch(dearer.client, { fetch: async (request) => {
    const body = { ...requiredFor(url), accepts: [{ ...terms, scheme: "batch-settlement" }] };
    if (request.headers.has("payment-signature")) {
      sent++;
      body.accepts[0] = { ...body.accepts[0], amount: "99", extra: { channelState: { chargedCumulativeAmount: "250" }, voucherState: { signature: "valid" } } };
    }
    return new Response(null, { status: 402, headers: { "payment-required": encodeHeader(body) } });
  } })(url);
  assert.equal(raised.status, 402);
  assert.equal(sent, 1);
});

test("an omitted transfer method or payment flow means the default on both sides", async () => {
  const cases = [[undefined, { assetTransferMethod: "test" }], [{ assetTransferMethod: "test" }, undefined], [{ name: "x" }, { name: "x", assetTransferMethod: "test" }],
    [undefined, { paymentFlow: "authorization" }], [{ paymentFlow: "authorization", assetTransferMethod: "test" }, undefined]];
  for (const dynamicExtra of [undefined, ["quote"]]) for (const [sent, declared] of cases) {
    const state = setup(dynamicExtra ? { dynamicExtra } : {});
    const accepts = { ...terms, ...(declared ? { extra: declared } : {}) };
    const payment = { x402Version: 2, resource: { url }, accepted: { ...terms, ...(sent ? { extra: sent } : {}) }, payload: { proof: "test" } };
    assert.equal((await state.facilitator.verify(payment, accepts)).isValid, true);
    assert.equal((await state.facilitator.settle(payment, accepts)).success, true);
    assert.equal((await state.server.execute({ ...requiredFor(url), accepts: [accepts] }, payment, () => "ok")).status, "ok");
  }
  const state = setup();
  const other = { x402Version: 2, resource: { url }, accepted: { ...terms, extra: { assetTransferMethod: "other" } }, payload: { proof: "test" } };
  assert.equal((await state.facilitator.verify(other, terms)).invalidReason, "invalid_payment_requirements");
});

test("mechanisms may name their own errors for unsupported methods and flows", async () => {
  const { facilitator } = setup({ errorCodes: { method: "invalid_exact_test_method", flow: "invalid_exact_test_flow" } });
  const reason = async (extra) => {
    const requirements = { ...terms, extra };
    return (await facilitator.verify({ x402Version: 2, accepted: requirements, payload: {} }, requirements)).invalidReason;
  };
  assert.equal(await reason({ assetTransferMethod: "other" }), "invalid_exact_test_method");
  assert.equal(await reason({ paymentFlow: "upfront" }), "invalid_exact_test_flow");
  const named = setup({ errorCodes: { method: (method) => "refused_" + method, amount: "exceeds_signed_amount" } }).facilitator;
  const payment = { x402Version: 2, accepted: terms, payload: {} };
  const other = { ...terms, extra: { assetTransferMethod: "other" } };
  assert.equal((await named.verify({ ...payment, accepted: other }, other)).invalidReason, "refused_other");
  assert.equal((await named.settle(payment, { ...terms, amount: "101" })).errorReason, "exceeds_signed_amount");
});

test("payment splits are refused unless the mechanism advertises them", async () => {
  const splits = [{ payTo: "partner", amount: "10" }];
  const verify = async (overrides, extra) => {
    const requirements = { ...terms, extra };
    return setup(overrides).facilitator.verify({ x402Version: 2, accepted: requirements, payload: { proof: "test" } }, requirements);
  };
  assert.equal((await verify({}, { splits })).invalidReason, "unsupported_payment_splits");
  assert.equal((await verify({}, { splits: "10" })).invalidReason, "unsupported_payment_splits");
  assert.equal((await verify({}, { splits: [] })).isValid, true);
  assert.equal((await verify({ supportedExtra: { test: { maxSplits: 2 } } }, { splits })).isValid, true);
  await assert.rejects(setup().client.create({ ...requiredFor(url), accepts: [{ ...terms, extra: { splits } }] }), { code: "unsupported_payment_splits" });
});

test("Node routes serve HTTP/2 requests, whose raw headers include pseudo-headers", async () => {
  const seen = [];
  const server = createHttp2Server(nodeRoute(async (request) => {
    seen.push([request.url, request.headers.get("x-test"), [...request.headers.keys()].some((name) => name.startsWith(":"))]);
    return new Response("hello");
  }, "http://agent.test"));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const session = connect(`http://127.0.0.1:${server.address().port}`);
  try {
    const stream = session.request({ ":path": "/report?a=1", "x-test": "yes" });
    let status, body = "";
    stream.on("response", (headers) => { status = headers[":status"]; });
    stream.setEncoding("utf8").on("data", (chunk) => { body += chunk; });
    stream.end();
    await once(stream, "close");
    assert.deepEqual([status, body], [200, "hello"]);
    assert.deepEqual(seen, [["http://agent.test/report?a=1", "yes", false]]);
  } finally {
    session.close();
    server.close();
  }
});

test("A2A answers a version 1 payment in version 1 terms", async () => {
  const { facilitator, mechanism } = setup(), versions = [];
  const port = {
    supported: () => facilitator.supported(),
    verify: (payment, requirements, version, evidence) => { versions.push(version); return facilitator.verify(payment, requirements, version, evidence); },
    settle: (payment, requirements, options) => { versions.push(options.version); return facilitator.settle(payment, requirements, options); },
  };
  const server = new ResourceServer(port).register(mechanism);
  const pay = (network, options) => a2aTask(server, "t", attachPayment({ role: "user", parts: [] },
    { x402Version: 1, scheme: "exact", network, payload: { proof: "test" } }, "t"), requiredFor(url),
    () => ({ kind: "task", id: "t", status: { state: "completed" } }), options);
  const receipt = (task) => task.status.message.metadata["x402.payment.receipts"][0];
  const paid = await pay("base-sepolia");
  assert.deepEqual([paid.status.state, receipt(paid).network, versions], ["completed", "base-sepolia", [1, 1]]);
  const refused = await pay("base");
  assert.deepEqual([refused.status.state, receipt(refused).network], ["failed", "base"]);
});
