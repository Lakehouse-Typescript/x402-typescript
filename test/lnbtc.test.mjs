import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
import { PaymentClient, PaymentFacilitator, ResourceServer, SpendBudget } from "x402-typescript/core";
import { decodeBolt11, lightningExact } from "x402-typescript/lnbtc";
import { httpRequestHash, paymentHandler, wrapFetch } from "x402-typescript/http";
import { mcpRequestHash, mcpTool, wrapMcpClient } from "x402-typescript/mcp";

const require = createRequire(new URL("../packages/lnbtc/package.json", import.meta.url));
const { secp256k1 } = await import(pathToFileURL(require.resolve("@noble/curves/secp256k1.js")));
const secret = Buffer.alloc(32); secret[31] = 1;
const payee = Buffer.from(secp256k1.getPublicKey(secret, true)).toString("hex");
const network = "lnbtc:000000000019d6689c085ae165831e93", time = 1700000000;
const sha = (data) => createHash("sha256").update(data).digest();
const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
function convert(input, from, to, pad) {
  let acc = 0, bits = 0; const out = [], mask = (1 << to) - 1;
  for (const v of input) { acc = ((acc << from) | v) & 0x7fffffff; bits += from;
    while (bits >= to) { bits -= to; out.push((acc >>> bits) & mask); } }
  if (pad && bits) out.push((acc << (to - bits)) & mask);
  return out;
}
function polymod(values) {
  let chk = 1;
  for (const v of values) { const top = chk >>> 25; chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= generators[i]; }
  return chk >>> 0;
}
function expand(hrp) { return [...hrp].map(c => c.charCodeAt(0) >>> 5).concat([0], [...hrp].map(c => c.charCodeAt(0) & 31)); }
function words(n, min = 0) {
  n = BigInt(n); const a = [];
  do { a.unshift(Number(n & 31n)); n >>= 5n; } while (n);
  while (a.length < min) a.unshift(0);
  return a;
}
function tag(name, bytes, numeric = false) {
  const data = numeric ? words(bytes) : convert(bytes, 8, 5, true);
  return [alphabet.indexOf(name), data.length >>> 5, data.length & 31, ...data];
}
function invoice({ amount = "25000", descriptionHash, preimage, timestamp = time, expiry = 300, currency = "bc", key = secret, withPayee = false, tags }) {
  const hrp = "ln" + currency + (BigInt(amount) * 10n) + "p";
  const data = [...words(timestamp, 7), ...(tags ?? [tag("p", sha(preimage)), tag("s", Buffer.alloc(32, 9)),
    tag("h", Buffer.from(descriptionHash, "hex"))]).flat(), ...tag("x", expiry, true),
    ...(withPayee ? tag("n", secp256k1.getPublicKey(key, true)) : [])];
  const digest = sha(Buffer.concat([Buffer.from(hrp), Buffer.from(convert(data, 5, 8, true))]));
  const signature = secp256k1.sign(digest, key, { prehash: false, format: "recovered" });
  const compact = Buffer.concat([Buffer.from(signature.slice(1)), Buffer.from(signature.slice(0, 1))]);
  const payload = [...data, ...convert(compact, 8, 5, true)];
  const check = polymod([...expand(hrp), ...payload, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = Array.from({ length: 6 }, (_, i) => (check >>> (5 * (5 - i))) & 31);
  return hrp + "1" + [...payload, ...checksum].map(n => alphabet[n]).join("");
}
const url = "https://api.example.com/article/A";
const template = { scheme: "exact", network, asset: "BTC", amount: "25000", payTo: payee, maxTimeoutSeconds: 300,
  extra: { paymentFlow: "upfront", requestBindingProfile: "http:1", requestBindingParams: { headers: [] } } };
const resource = { url };
const required = { x402Version: 2, resource, accepts: [template] };

function setup(options = {}) {
  const invoices = new Map(), claimed = new Set();
  const state = { time, issued: 0, paid: 0, executes: 0 };
  const receiver = { publicKey: payee, async createInvoice(input) {
    state.issued++;
    const encoded = invoice({ amount: input.amountMsat, descriptionHash: input.descriptionHash,
      preimage: input.preimage, expiry: input.expirySeconds, timestamp: state.time });
    invoices.set(encoded, Buffer.from(input.preimage).toString("hex")); return encoded;
  } };
  const payer = { async pay({ invoice: encoded, amountMsat }) {
    state.paid++; const preimage = invoices.get(encoded);
    if (!preimage) return { status: "failed" };
    return { status: "paid", invoice: encoded, amountMsat, paymentHash: sha(Buffer.from(preimage, "hex")).toString("hex"), preimage, feeMsat: "5" };
  } };
  const store = { async claim(key) { if (claimed.has(key)) return false; claimed.add(key); return true; } };
  const mechanism = lightningExact({ network, receiver, payer, store, now: () => state.time, ...options });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const server = new ResourceServer(facilitator).register(mechanism);
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  return { state, invoices, facilitator, server, client };
}

test("Lightning matches published request and invoice vectors", async () => {
  const request = new Request(url);
  assert.equal(await httpRequestHash(request, { headers: [] }, undefined, "x402:exact:lnbtc:bolt11"),
    "0d6623f775e025501fa7f0a30b54da25aad62b6ccfe35c85da38016711e6c018");
  assert.equal(await mcpRequestHash({ name: "get_article", arguments: { article: "A" } },
    { server: "https://api.example.com/mcp", metadata: [] }, "https://api.example.com/mcp", "x402:exact:lnbtc:bolt11"),
  "03941bfedc6af8a09b2f459fe83470284a76a8c75801caa9e1487a9276a693f4");
  const vector = "lnbc250n1pj48ugqpp54y3u9s8ylemsv8l3ewyzzu0klhujvuvmkl6llchq23vy8rzjsf0qsp5zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygs hp5p4nz8am4uqj4q8a87z3sk4x6yk4dv2mvel34epw68qqkwy0xcqvqxqzfvcqpjr4rx6ls6j5rpwknuea64evlk7yfx56wmqcer5eerekdsn9tlv6v4ex9mlz5dtm9qapl3svwlqcf7837dmjkru9z9w4h2rvm0md52w2sqxrwu5f".replace(" ", "");
  const decoded = decodeBolt11(vector);
  assert.equal(decoded.payee, payee); assert.equal(decoded.amountMsat, 25000n);
  assert.equal(decoded.descriptionHash, "0d6623f775e025501fa7f0a30b54da25aad62b6ccfe35c85da38016711e6c018");
  assert.equal(decoded.paymentHash, "a923c2c0e4fe77061ff1cb882171f6fdf926719bb7f5ffe2e05458438c52825e");
  assert.throws(() => decodeBolt11(vector.slice(0, -1) + "q"));
});

test("Lightning issues fresh invoices and binds HTTP requests before paying", async () => {
  const { state, server, client } = setup();
  const handler = paymentHandler(server, () => required, () => { state.executes++; return new Response("paid"); });
  const first = await handler(new Request(url)), second = await handler(new Request(url));
  const a = await first.json(), b = await second.json();
  assert.notEqual(a.accepts[0].extra.invoice, b.accepts[0].extra.invoice);
  const paid = await wrapFetch(client, { fetch: handler })(url);
  assert.equal(await paid.text(), "paid"); assert.equal(state.paid, 1); assert.equal(state.executes, 1);
  const badFetch = async () => new Response(null, { status: 402, headers: {
    "payment-required": Buffer.from(JSON.stringify(a)).toString("base64") } });
  await assert.rejects(() => wrapFetch(client, { fetch: badFetch })("https://api.example.com/article/B"));
  assert.equal(state.paid, 1);
});

test("Lightning accepts a paid invoice against a fresh challenge and claims once", async () => {
  const { state, server, client, facilitator } = setup();
  const bound = await (await import("x402-typescript/http")).bindHttpRequirements(new Request(url), required);
  const first = await server.prepareRequired(server.required(bound)), second = await server.prepareRequired(server.required(bound));
  const hash = first.accepts[0].extra.requestHash;
  const payment = await client.create(first, [{ profile: "http:1", hash }]);
  const expected = second.accepts[0];
  const results = await Promise.all([facilitator.settle(payment, expected), facilitator.settle(payment, expected)]);
  assert.equal(results.filter(r => r.success).length, 1);
  assert.equal(results.find(r => !r.success).errorReason, "duplicate_settlement");
  assert.equal(results.find(r => r.success).payer, undefined);
  state.time = time + 360;
  assert.equal((await facilitator.settle(payment, expected)).errorReason, "duplicate_settlement");
  state.time++;
  assert.equal((await facilitator.settle(payment, expected)).errorReason, "invalid_exact_lnbtc_invoice_expired");
});

test("Lightning validates proof, terms and invoice signatures", async () => {
  const { server, client, facilitator } = setup();
  const bound = await (await import("x402-typescript/http")).bindHttpRequirements(new Request(url), required);
  const challenge = await server.prepareRequired(server.required(bound)), req = challenge.accepts[0];
  await assert.rejects(() => client.create(challenge), /request_binding/);
  const payment = await client.create(challenge, [{ profile: "http:1", hash: req.extra.requestHash }]);
  for (const [alter, reason] of [
    [p => { p.payload.preimage = "00".repeat(32); }, "invalid_exact_lnbtc_preimage_hash_mismatch"],
    [p => { p.payload.preimage = "AA"; }, "invalid_exact_lnbtc_preimage_malformed"],
    [p => { p.accepted.extra.requestHash = "00".repeat(32); }, "invalid_exact_lnbtc_request_mismatch"],
    [p => { p.accepted.extra.paymentFlow = "authorization"; }, "invalid_exact_lnbtc_payment_flow"],
    [p => {
      const encoded = p.accepted.extra.invoice, last = encoded.at(-1);
      p.accepted.extra.invoice = encoded.slice(0, -1) + (last === "q" ? "p" : "q");
    }, "invalid_exact_lnbtc_invoice_decode_failed"],
  ]) {
    const bad = structuredClone(payment); alter(bad);
    assert.equal((await facilitator.settle(bad, req)).errorReason, reason);
  }
  const withPayee = invoice({ descriptionHash: req.extra.requestHash, preimage: Buffer.alloc(32, 1), withPayee: true });
  assert.equal(decodeBolt11(withPayee).payee, payee);
});

test("Lightning binds MCP server identity, arguments and metadata", async () => {
  const { state, server, client } = setup(), serverUrl = "https://api.example.com/mcp";
  const req = { ...template, extra: { paymentFlow: "upfront", requestBindingProfile: "mcp:1",
    requestBindingParams: { server: serverUrl, metadata: ["account"] } } };
  const toolRequired = () => ({ ...required, resource: { url: serverUrl }, accepts: [req] });
  const tool = mcpTool(server, toolRequired, () => ({ content: [{ type: "text", text: "paid" }] }), { serverUrl });
  const wrapped = wrapMcpClient(client, tool, undefined, serverUrl);
  const result = await wrapped({ name: "get_article", arguments: { article: "A" }, _meta: { account: null } });
  assert.equal(result.content[0].text, "paid"); assert.equal(state.paid, 1);
  assert.notEqual(await mcpRequestHash({ name: "get_article" }, req.extra.requestBindingParams, serverUrl, "x402:exact:lnbtc:bolt11"),
    await mcpRequestHash({ name: "get_article", _meta: { account: null } }, req.extra.requestBindingParams, serverUrl, "x402:exact:lnbtc:bolt11"));
});

async function challenged(state) {
  const bound = await (await import("x402-typescript/http")).bindHttpRequirements(new Request(url), required);
  const challenge = await state.server.prepareRequired(state.server.required(bound)), req = challenge.accepts[0];
  return { challenge, req, bindings: [{ profile: "http:1", hash: req.extra.requestHash }] };
}
test("Lightning budgets follow the payer outcome even when creation throws", async () => {
  const { challenge, bindings } = await challenged(setup());
  for (const [status, available, reserved, committed] of [
    ["failed", "25000", "0", "0"], ["in_flight", "0", "25000", "0"], ["paid", "0", "0", "25000"],
  ]) {
    const budget = new SpendBudget([{ network, asset: "BTC", maximum: "25000" }]);
    const client = new PaymentClient({ policy: () => true, budget }).register(lightningExact({
      network, now: () => time, payer: { async pay({ invoice, amountMsat }) {
        return { status, invoice, amountMsat, paymentHash: decodeBolt11(invoice).paymentHash };
      } },
    }));
    await assert.rejects(client.create(challenge, bindings), /payment_not_paid|payment_in_flight|preimage_required/);
    assert.deepEqual(budget.balance(network, "BTC"), { available, reserved, committed });
  }
});

test("Lightning verifies signatures before descriptions and names each failure", async () => {
  const state = setup(), { challenge, req, bindings } = await challenged(state), payment = await state.client.create(challenge, bindings);
  const preimage = Buffer.alloc(32, 1), p = tag("p", sha(preimage)), secretTag = tag("s", Buffer.alloc(32, 9));
  const h = tag("h", Buffer.from(req.extra.requestHash, "hex")), d = tag("d", Buffer.from("article"));
  const reason = async (encoded) => {
    const bad = structuredClone(payment); bad.accepted.extra.invoice = encoded; bad.payload.preimage = preimage.toString("hex");
    return (await state.facilitator.settle(bad, req)).errorReason;
  };
  for (const tags of [[p, secretTag, d], [p, secretTag, h, d], [p, secretTag], [p, secretTag, h, h]])
    assert.equal(await reason(invoice({ tags })), "invalid_exact_lnbtc_invoice_description");
  for (const tags of [[secretTag, h], [p, h], [p, p, secretTag, h]])
    assert.equal(await reason(invoice({ tags })), "invalid_exact_lnbtc_invoice_decode_failed");
  const forged = tag("n", secp256k1.getPublicKey(Buffer.alloc(32, 2), true));
  assert.equal(await reason(invoice({ tags: [p, secretTag, h, d, forged] })), "invalid_exact_lnbtc_invoice_decode_failed");
  assert.equal(await reason(invoice({ tags: [p, secretTag, h] })), undefined);
});
test("Lightning checks the preimage before the settlement expiry", async () => {
  const state = setup(), { challenge, req, bindings } = await challenged(state), payment = await state.client.create(challenge, bindings);
  state.state.time = time + 361;
  payment.payload.preimage = "00".repeat(32);
  assert.equal((await state.facilitator.settle(payment, req)).errorReason, "invalid_exact_lnbtc_preimage_hash_mismatch");
});
test("Lightning clients tell missing payer preimages from malformed ones", async () => {
  for (const [preimage, code] of [[undefined, "required"], ["AA".repeat(32), "malformed"], ["00", "malformed"], ["00".repeat(32), "hash_mismatch"]]) {
    const paid = setup({ payer: { async pay({ invoice: encoded, amountMsat }) {
      return { status: "paid", invoice: encoded, amountMsat, paymentHash: decodeBolt11(encoded).paymentHash, preimage };
    } } }), { challenge, bindings } = await challenged(paid);
    await assert.rejects(() => paid.client.create(challenge, bindings), { code: "invalid_exact_lnbtc_payer_preimage_" + code });
  }
});
test("Lightning rejects payment splits and leaves issuance limits to an authorizer", async () => {
  const state = setup(), { challenge, req, bindings } = await challenged(state), payment = await state.client.create(challenge, bindings);
  const split = { ...req, extra: { ...req.extra, splits: [{ payTo: payee, amount: "1" }] } };
  assert.equal((await state.facilitator.settle({ ...payment, accepted: split }, split)).errorReason, "unsupported_payment_splits");
  await assert.rejects(() => state.client.create({ ...challenge, accepts: [split] }, bindings));
  assert.equal(state.state.paid, 1);
  const issue = async (options) => { const s = setup(options); for (let i = 0; i < 61; i++) await challenged(s); return s.state.issued; };
  await assert.rejects(() => issue({}), { code: "exact_lnbtc_invoice_issuance_denied" });
  await assert.rejects(() => issue({ allowInvoice: () => false }), { code: "exact_lnbtc_invoice_issuance_denied" });
  assert.equal(await issue({ allowInvoice: () => true }), 61);
});
