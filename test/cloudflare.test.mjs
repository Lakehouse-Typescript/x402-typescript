import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import dns from "node:dns/promises";
import { EventEmitter } from "node:events";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { signHttpMessage } from "x402-typescript/extensions";
import { HttpFacilitator, facilitatorHandler, httpRequestEvidence, paymentHandler, wrapFetch } from "x402-typescript/http";
import {
  cloudflareBatch, cloudflareDirectory, cloudflareDirectoryRegistry, cloudflareHints, cloudflareKeyId, cloudflareRequestSigner,
} from "x402-typescript/cloudflare";

const { privateKey } = generateKeyPairSync("ed25519"), other = generateKeyPairSync("ed25519").privateKey;
const origin = "https://crawler.example", url = "https://publisher.example/article?q=1";
const terms = { scheme: "batch-settlement", network: "cloudflare:402", amount: "5", asset: "USD",
  payTo: "merchant", maxTimeoutSeconds: 60, extra: { version: "1.0.0" } };
const required = { x402Version: 2, resource: { url }, accepts: [terms], extensions: cloudflareHints() };

function setup(remote = false) {
  const records = new Map(); let loads = 0;
  const registry = cloudflareDirectoryRegistry([{ origin, billingIdentifier: "billing-1" }], async (base) => {
    assert.equal(base, origin); loads++; return cloudflareDirectory(origin, [other, privateKey]);
  });
  const mechanism = cloudflareBatch({ registry, store: new MemorySettlementStore(),
    async record(item) { if (!records.has(item.id)) records.set(item.id, item); } });
  const facilitator = new PaymentFacilitator().register(mechanism, ["cloudflare:402"]);
  const service = facilitatorHandler(facilitator);
  const port = remote ? new HttpFacilitator("https://facilitator.example", { fetch: (input, init) => service(new Request(input, init)) }) : facilitator;
  const server = new ResourceServer(port).register(cloudflareBatch());
  const handler = paymentHandler(server, () => required, () => new Response("article"), { amount: () => "3" });
  const client = new PaymentClient({ policy: () => true }).register(cloudflareBatch());
  const signRequest = cloudflareRequestSigner({ origin, key: privateKey });
  return { records, facilitator, client, handler, signRequest, get loads() { return loads; } };
}

test("Cloudflare signs, verifies and records the actual charge locally and remotely", async () => {
  for (const remote of [false, true]) {
    const state = setup(remote);
    const fetcher = wrapFetch(state.client, { fetch: (input, init) => state.handler(new Request(input, init)), signRequest: state.signRequest });
    const response = await fetcher(url);
    assert.equal(response.status, 200); assert.equal(await response.text(), "article");
    const settlement = JSON.parse(Buffer.from(response.headers.get("payment-response"), "base64"));
    assert.equal(settlement.success, true); assert.equal(settlement.amount, "3");
    assert.match(settlement.extra.commitmentId, /^[0-9a-f]{64}$/);
    assert.equal(state.records.size, 1);
    const entry = [...state.records.values()][0]; assert.equal(entry.billingIdentifier, "billing-1"); assert.equal(entry.url, url);
  }
});

test("Cloudflare verifies the signed request and rejects unknown agents and replay", async () => {
  const state = setup(), payment = await state.client.create(required);
  const raw = Buffer.from(JSON.stringify(payment)).toString("base64");
  const signed = await state.signRequest(new Request(url, { headers: { "payment-signature": raw } }), payment);
  const evidence = httpRequestEvidence(signed);
  assert.equal((await state.facilitator.verify(payment, terms)).isValid, false);
  assert.equal((await state.facilitator.verify(payment, terms, 2, evidence)).isValid, true);
  for (const altered of [
    { ...evidence, url: "https://publisher.example/other" }, { ...evidence, method: "POST" },
    { ...evidence, headers: { ...evidence.headers, "signature-agent": '"https://other.example"' } },
    { ...evidence, headers: { ...evidence.headers, "payment-signature": Buffer.from("{}").toString("base64") } },
  ]) assert.equal((await state.facilitator.verify(payment, terms, 2, altered)).isValid, false);
  assert.equal((await state.facilitator.settle(payment, terms, { requestEvidence: evidence })).success, true);
  assert.equal((await state.facilitator.verify(payment, terms, 2, evidence)).invalidReason, "duplicate_settlement");
  assert.equal((await state.facilitator.settle(payment, terms, { requestEvidence: evidence })).errorReason, "duplicate_settlement");
  assert.equal(state.records.size, 1);
});

test("Cloudflare directories bind keys to the registered HTTPS origin", async () => {
  const registry = cloudflareDirectoryRegistry([{ origin, billingIdentifier: "billing-1" }], async () => cloudflareDirectory(origin, [privateKey]));
  assert.ok(await registry.resolve(origin, cloudflareKeyId(privateKey)));
  assert.equal(await registry.resolve(origin, cloudflareKeyId(other)), undefined);
  assert.equal(await registry.resolve("https://unregistered.example", cloudflareKeyId(privateKey)), undefined);
  const wrong = cloudflareDirectoryRegistry([{ origin, billingIdentifier: "billing-1" }], async () =>
    cloudflareDirectory("https://other.example", [privateKey]));
  assert.equal(await wrong.resolve(origin, cloudflareKeyId(privateKey)), undefined);
  assert.throws(() => cloudflareDirectory("http://127.0.0.1", [privateKey]));
});

async function signedPayment(state, sign = state.signRequest) {
  const payment = await state.client.create(required), raw = Buffer.from(JSON.stringify(payment)).toString("base64");
  return { payment, evidence: httpRequestEvidence(await sign(new Request(url, { headers: { "payment-signature": raw } }), payment)) };
}
test("Cloudflare accepts one signed commitment once, whatever its label or timing", async () => {
  const state = setup(), { payment, evidence } = await signedPayment(state);
  const settle = (e) => state.facilitator.settle(payment, terms, { requestEvidence: e });
  const relabelled = { ...evidence, headers: { ...evidence.headers,
    "signature-input": evidence.headers["signature-input"].replace(/^sig=/, "other="), signature: evidence.headers.signature.replace(/^sig=/, "other=") } };
  const results = await Promise.all([settle(evidence), settle(evidence), settle(relabelled)]);
  assert.equal(results.filter((x) => x.success).length, 1);
  assert.equal((await settle(relabelled)).errorReason, "duplicate_settlement");
  assert.equal(state.records.size, 1);
});
test("Cloudflare records the charged amount and lets a failed record be retried", async () => {
  const state = setup(), store = new MemorySettlementStore(), recorded = []; let failing = true;
  const facilitator = new PaymentFacilitator().register(cloudflareBatch({ store,
    registry: { async resolve() { return { billingIdentifier: "billing-1", key: privateKey }; } },
    async record(item) { await new Promise((r) => setTimeout(r, 2)); if (failing) throw Error("offline"); recorded.push(item); } }), ["cloudflare:402"]);
  const { payment, evidence } = await signedPayment(state);
  const settle = () => facilitator.settle(payment, terms, { requestEvidence: evidence, amount: "2" });
  assert.equal((await settle()).errorReason, "settlement_pending");
  failing = false;
  assert.equal((await facilitator.verify(payment, terms, 2, evidence)).isValid, true);
  const results = await Promise.all([settle(), settle()]);
  assert.equal(results.filter((x) => x.success).length, 1);
  assert.equal(results.find((x) => x.success).amount, "2");
  assert.deepEqual(recorded.map((x) => x.amount), ["2"]);
  assert.equal((await facilitator.verify(payment, terms, 2, evidence)).invalidReason, "duplicate_settlement");
});
test("Cloudflare accepts the specified bare-domain agent header and long signature lifetimes", async () => {
  const state = setup(), specified = (agent, created) => async (request) => {
    const headers = new Headers(request.headers); headers.set("signature-agent", agent);
    const unsigned = new Request(request, { headers });
    return new Request(unsigned, { headers: signHttpMessage(unsigned, { key: privateKey, keyId: cloudflareKeyId(privateKey), algorithm: "ed25519", label: "sig",
      components: [{ name: "@authority" }, { name: "signature-agent" }, { name: "payment-signature" }], tag: "web-bot-auth", created, expires: created + 11111 }) });
  };
  const facilitator = new PaymentFacilitator().register(cloudflareBatch({ store: new MemorySettlementStore(), async record() {}, allowAuthorityOnly: true,
    registry: { async resolve(o) { return o === origin ? { billingIdentifier: "billing-1", key: privateKey } : o === "https://unbilled.example" ? { billingIdentifier: "", key: privateKey } : undefined; } } }), ["cloudflare:402"]);
  const now = Math.floor(Date.now() / 1000), check = async (agent, created = now) => {
    const { payment, evidence } = await signedPayment(state, specified(agent, created));
    return facilitator.verify(payment, terms, 2, evidence);
  };
  assert.equal((await check("crawler.example")).isValid, true);
  assert.equal((await check('"https://crawler.example"')).isValid, true);
  assert.equal((await check("crawler.example", now - 100)).invalidReason, "invalid_signature");
  assert.equal((await check("other.example")).invalidReason, "signature_agent_unknown");
  assert.equal((await check("unbilled.example")).invalidReason, "payment_failed");
  for (const agent of ["127.0.0.1", "localhost", "crawler.example/x", "crawler.example:8443", "a@crawler.example"])
    assert.equal((await check(agent)).invalidReason, "signature_agent_unknown", agent);
  const { payment, evidence } = await signedPayment(state);
  payment.payload.asset = "EUR";
  assert.equal((await facilitator.verify(payment, terms, 2, evidence)).invalidReason, "price_not_acceptable");
});
test("Cloudflare fetches directories through the address it validated", async (t) => {
  const real = { lookup: dns.lookup, request: https.request };
  t.after(() => { dns.lookup = real.lookup; https.request = real.request; syncBuiltinESMExports(); });
  const answers = [];
  dns.lookup = async () => [{ address: "104.16.1.1", family: 4 }];
  https.request = (_url, options, respond) => {
    const request = new EventEmitter();
    request.setTimeout = () => {}; request.destroy = () => {};
    request.end = async () => {
      options.lookup("crawler.example", { all: true }, (error, found) => answers.push([error, found]));
      options.lookup("crawler.example", {}, (error, address, family) => answers.push([error, address, family]));
      const directory = cloudflareDirectory(origin, [privateKey]), response = new EventEmitter();
      Object.assign(response, { statusCode: 200, headers: Object.fromEntries(directory.headers), resume() {} });
      respond(response); response.emit("data", Buffer.from(await directory.arrayBuffer())); response.emit("end");
    };
    return request;
  };
  syncBuiltinESMExports();
  assert.ok(await cloudflareDirectoryRegistry([{ origin, billingIdentifier: "billing-1" }]).resolve(origin, cloudflareKeyId(privateKey)));
  assert.deepEqual(answers, [[null, [{ address: "104.16.1.1", family: 4 }]], [null, "104.16.1.1", 4]]);
});

test("Cloudflare reads one agent signature among several and ignores unsigned spacing", async () => {
  const state = setup(), payment = await state.client.create(required);
  const signed = await state.signRequest(new Request(url, { headers: { "payment-signature": Buffer.from(JSON.stringify(payment)).toString("base64") } }), payment);
  const evidence = httpRequestEvidence(signed), input = evidence.headers["signature-input"], signature = evidence.headers.signature;
  const variant = (inputs, signatures = signature) => ({ ...evidence, headers: { ...evidence.headers, "signature-input": inputs, signature: signatures } });
  const proxied = variant(`proxy=("@method");created=1;keyid="p", ${input.replaceAll(";", "; ")}`, `proxy=:AAAA:, ${signature}`);
  assert.equal((await state.facilitator.verify(payment, terms, 2, proxied)).isValid, true);
  assert.equal((await state.facilitator.settle(payment, terms, { requestEvidence: proxied })).success, true);
  for (const replay of [evidence, variant(input.replaceAll(";", " ;")), variant(input.replace("sig=", "again="), signature.replace("sig=", "again="))]) {
    assert.equal((await state.facilitator.settle(payment, terms, { requestEvidence: replay })).errorReason, "duplicate_settlement");
  }
  const twice = variant(`${input}, ${input.replace("sig=", "two=")}`, `${signature}, ${signature.replace("sig=", "two=")}`);
  assert.equal((await state.facilitator.verify(payment, terms, 2, twice)).invalidReason, "invalid_signature");
});

test("Cloudflare terms may leave out the timeout", async () => {
  const { maxTimeoutSeconds: _timeout, ...untimed } = terms;
  for (const accepts of [untimed, { ...terms, maxTimeoutSeconds: 0 }]) {
    const state = setup(), payment = await state.client.create({ ...required, accepts: [accepts] });
    const signed = await state.signRequest(new Request(url, { headers: { "payment-signature": Buffer.from(JSON.stringify(payment)).toString("base64") } }), payment);
    assert.equal((await state.facilitator.verify(payment, accepts, 2, httpRequestEvidence(signed))).isValid, true);
  }
  await assert.rejects(new PaymentClient({ policy: () => true }).create({ ...required, accepts: [{ ...untimed, network: "eip155:1" }] }), /invalid_payment_requirements/);
});

test("Cloudflare accepts payments that restate the challenge in another permitted way", async () => {
  const { client, facilitator, signRequest } = setup(), server = new ResourceServer(facilitator).register(cloudflareBatch());
  const flow = (payment) => { payment.accepted.extra = { ...payment.accepted.extra, paymentFlow: "authorization" }; };
  for (const [resource, restate] of [[{ url, description: "x" }, (payment) => { payment.resource = { url }; }],
    [{ url, serviceName: "x".repeat(40), tags: ["a", "b", "c", "d", "e", "f"] }], [{ url, description: undefined }], [{ url }, flow]]) {
    const handler = paymentHandler(server, () => ({ ...required, resource }), () => new Response("article"));
    const challenge = JSON.parse(Buffer.from((await handler(new Request(url))).headers.get("payment-required"), "base64"));
    const payment = await client.create(challenge); restate?.(payment);
    const headers = { "payment-signature": Buffer.from(JSON.stringify(payment)).toString("base64") };
    assert.equal((await handler(await signRequest(new Request(url, { headers }), payment))).status, 200, JSON.stringify(resource));
  }
});

test("Cloudflare directories may leave out the signature algorithm, which the key implies", async () => {
  const keyId = cloudflareKeyId(privateKey), created = Math.floor(Date.now() / 1000);
  const resolve = (key) => {
    const directory = cloudflareDirectory(origin, [privateKey]);
    const params = `("@authority";req);created=${created};expires=${created + 300};keyid="${keyId}";tag="http-message-signatures-directory"`;
    const signature = sign(null, Buffer.from(`"@authority";req: crawler.example\n"@signature-params": ${params}`), key).toString("base64");
    directory.headers.set("signature-input", "sig0=" + params); directory.headers.set("signature", `sig0=:${signature}:`);
    return cloudflareDirectoryRegistry([{ origin, billingIdentifier: "billing-1" }], async () => directory).resolve(origin, keyId);
  };
  assert.ok(await resolve(privateKey));
  assert.equal(await resolve(other).catch(() => undefined), undefined);
});
