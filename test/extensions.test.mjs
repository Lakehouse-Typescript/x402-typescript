import test from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import bs58 from "bs58";
import { privateKeyToAccount } from "viem/accounts";
import { createSiweMessage } from "viem/siwe";
import { PaymentClient, PaymentError, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { encodeHeader, httpRequestHash, verifyHttpChallenge } from "@x402-typescript/http";
import { mcpRequestHash } from "@x402-typescript/mcp";
import {
  DiscoveryCatalog, MemoryIdempotencyStore, MemorySignInStore, appendBuilderCode, authHints, authMethodsFor,
  bazaarExtension, builderClient, builderCode, builderSuffix, contentDigest, identifierClient, isValidIconUrl,
  isValidRouteTemplate, mergeBuilderCodes, offerReceipt, parseBuilderSuffix, paymentIdentifier, readHttpSignatures, sanitizeTags,
  signEip712Artifact, signHttpMessage, signInChallenge, signInMessage, signInProof, signJwsArtifact, validateDiscovery,
  validateExtensions, verifyArtifact, verifyHttpMessage, verifySignIn, withPaymentIdempotency,
} from "@x402-typescript/extensions";

const terms = { scheme: "exact", network: "eip155:1", asset: "token", payTo: "merchant", amount: "10", maxTimeoutSeconds: 60 };
const required = { x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [terms] };
const payment = { x402Version: 2, resource: required.resource, accepted: terms, payload: { signature: "test" } };

test("payment identifiers bind concurrent retries to the same operation", async () => {
  const store = new MemoryIdempotencyStore();
  const id = "pay_0123456789abcdef";
  const extensions = { "payment-identifier": paymentIdentifier(true) };
  const signed = { ...payment, extensions: { "payment-identifier": { ...extensions["payment-identifier"], info: { required: true, id } } } };
  assert.throws(() => validateExtensions({ ...required, extensions }, payment));
  validateExtensions({ ...required, extensions }, signed);
  assert.equal(identifierClient(extensions, id)["payment-identifier"].info.id, id);
  let calls = 0;
  const handler = withPaymentIdempotency(async () => { calls++; await new Promise((r) => setTimeout(r, 10)); return new Response("ok"); }, {
    scope: () => "merchant", store,
  });
  const request = (body) => new Request(required.resource.url, { method: "POST", body, headers: { "payment-signature": encodeHeader(signed) } });
  const responses = await Promise.all([handler(request("one")), handler(request("one"))]);
  assert.equal(calls, 1);
  assert.deepEqual(await Promise.all(responses.map((r) => r.text())), ["ok", "ok"]);
  assert.equal((await handler(request("two"))).status, 409);
});

test("builder codes merge, validate and round-trip the calldata suffix", () => {
  const original = { "builder-code": builderCode("app", ["server_a", "server_b"]) };
  const additions = builderClient("client")(original);
  const merged = mergeBuilderCodes(original, additions);
  assert.deepEqual(merged["builder-code"].info.s, ["client", "server_a", "server_b"]);
  validateExtensions({ ...required, extensions: original }, { ...payment, extensions: merged });
  assert.throws(() => validateExtensions({ ...required, extensions: original }, { ...payment, extensions: { "builder-code": { info: { a: "other", s: ["server_a", "server_b"] } } } }));
  const fields = { a: "app", w: "wallet", s: ["client"], m: { x402ChargeCounts: [0, 24, 300] } };
  const encoded = appendBuilderCode("0x12345678", fields);
  const parsed = parseBuilderSuffix(encoded);
  assert.equal(parsed.calldata, "0x12345678");
  assert.equal(builderSuffix(parsed.fields), builderSuffix(fields));
  assert.throws(() => builderCode("Invalid"));
});

test("discovery validates schemas, sanitizes metadata, and groups routes", () => {
  assert.equal(isValidIconUrl("http://127.0.0.1/a"), false);
  assert.equal(isValidIconUrl("https://2130706433/a"), false);
  assert.equal(isValidIconUrl("https://example.com/icon"), true);
  assert.deepEqual(sanitizeTags(["News", "news", "\n", "Data"]), ["News", "Data"]);
  assert.equal(isValidRouteTemplate("/users/%2e%2e/admin"), false);
  const extension = bazaarExtension({ input: { type: "http", method: "GET", pathParams: { id: "1" } } }, "/users/:id");
  assert.throws(() => validateDiscovery(extension.info, { ...extension.schema, $ref: "https://example.test/schema" }));
  const catalog = new DiscoveryCatalog();
  const result = catalog.ingest({ ...payment, resource: { url: "https://example.test/users/1", tags: ["Data", "data"] }, extensions: { bazaar: extension } });
  assert.equal(result.status, "success");
  assert.equal(catalog.list({ query: "Data" }).resources[0].resource.url, "https://example.test/users/:id");
  assert.equal(catalog.handle(new Request("https://example.test/discovery/search")).status, 400);
});

test("auth hints map only the chosen acceptance", () => {
  const extension = authHints([{ acceptIndexes: [0, 99], methods: [{ type: "oauth2", tokenType: "DPoP", authorizationServer: "https://auth.test", tokenEndpoint: "https://auth.test/token" }] }]);
  const message = { ...required, extensions: { "auth-hints": extension } };
  assert.equal(authMethodsFor(message, 0)[0].tokenType, "DPoP");
  assert.deepEqual(authMethodsFor(message, 1), []);
});

test("wallet sign-in verifies EVM signatures and consumes challenges once", async () => {
  const account = privateKeyToAccount("0x" + "01".padStart(64, "0"));
  const store = new MemorySignInStore();
  const challenge = await signInChallenge("https://example.test", required.resource.url, [{ chainId: "eip155:1", type: "eip191" }], store, { statement: "Access report" });
  const proof = await signInProof(challenge, required.resource.url, account.address, "eip155:1", (message) => account.signMessage({ message }));
  await assert.rejects(verifySignIn(proof, "https://other.test", required.resource.url, store));
  assert.equal((await verifySignIn(proof, "https://example.test", required.resource.url, store)).address, account.address);
  await assert.rejects(verifySignIn(proof, "https://example.test", required.resource.url, store), /invalid_siwx_nonce/);
});

test("wallet sign-in verifies Solana signatures", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const bs58 = (await import("bs58")).default;
  const address = bs58.encode(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const network = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
  const store = new MemorySignInStore();
  const challenge = await signInChallenge("https://example.test", required.resource.url, [{ chainId: network, type: "ed25519" }], store);
  const proof = await signInProof(challenge, required.resource.url, address, network, async (message) => bs58.encode(sign(null, Buffer.from(message), privateKey)));
  assert.equal((await verifySignIn(proof, "https://example.test", required.resource.url, store)).address, address);
});

test("wallet sign-in signs the challenge exactly as other servers sent it", async () => {
  const account = privateKeyToAccount("0x" + "22".repeat(32)), url = "https://example.test/a";
  const supportedChains = [{ chainId: "eip155:8453", type: "eip191" }];
  for (const issuedAt of ["2026-12-23T10:00:37Z", "2026-12-23T10:00:37.123456+00:00", "2026-12-23T10:00:37.000Z"]) {
    const info = { domain: "example.test", uri: url, version: "1", nonce: "ab".repeat(16), issuedAt };
    let signed;
    const proof = await signInProof({ info, supportedChains }, url, account.address.toLowerCase(), "eip155:8453", (message) => { signed = message; return account.signMessage({ message }); });
    assert.equal(signed, `example.test wants you to sign in with your Ethereum account:\n${account.address}\n\n\nURI: ${url}\nVersion: 1\nChain ID: 8453\nNonce: ${info.nonce}\nIssued At: ${issuedAt}`);
    assert.equal(proof.address, account.address);
  }
  const at = new Date("2026-12-23T10:00:37.000Z"), full = { domain: "example.test", uri: url, version: "1", nonce: "ab".repeat(16), statement: "Hello" };
  assert.equal(signInMessage({ ...full, issuedAt: at.toISOString(), expirationTime: at.toISOString(), requestId: "7", resources: [url] }, account.address, supportedChains[0]),
    createSiweMessage({ ...full, issuedAt: at, expirationTime: at, requestId: "7", resources: [url], address: account.address, chainId: 8453 }));
});

test("wallet sign-in refuses Ed25519 keys that nobody owns", async () => {
  const store = new MemorySignInStore(), url = "https://example.test/a", chain = { chainId: "solana:mainnet", type: "ed25519" };
  for (const first of [0, 1]) {
    const address = bs58.encode(Uint8Array.from({ length: 32 }, (_, i) => i ? 0 : first));
    const signature = bs58.encode(Uint8Array.from({ length: 64 }, (_, i) => i ? 0 : 1));
    const challenge = await signInChallenge("https://example.test", url, [chain], store);
    const proof = await signInProof(challenge, url, address, chain.chainId, async () => signature);
    await assert.rejects(verifySignIn(proof, "https://example.test", url, store), { code: "invalid_siwx_signature" });
  }
});

test("discovery accepts tool parameters that share a name with a schema keyword", () => {
  const schema = { $schema: "https://json-schema.org/draft/2020-12/schema", type: "object" };
  const info = (inputSchema) => ({ input: { type: "mcp", toolName: "grep", inputSchema } });
  validateDiscovery(info({ type: "object", properties: { pattern: { type: "string" }, $ref: { type: "string" } } }), schema);
  for (const property of [{ pattern: "(a+)+$" }, { $ref: "https://evil.test" }, { properties: { a: { pattern: "x" } } }]) {
    assert.throws(() => validateDiscovery(info({ type: "object", properties: { pattern: property } }), schema), { code: "invalid_bazaar_schema" });
  }
});

test("signed artifacts require trusted signer authorization", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const offer = { version: 1, resourceUrl: required.resource.url, scheme: "exact", network: "eip155:1", asset: "token", payTo: "merchant", amount: "10" };
  const signed = signJwsArtifact("offer", offer, "EdDSA", "key-1", privateKey, true);
  const trust = { resolveKey: async () => publicKey, authorize: async (url, key) => url === required.resource.url && key.kid === "key-1" };
  assert.deepEqual(await verifyArtifact("offer", signed, trust), offer);
  await assert.rejects(verifyArtifact("offer", signed, { ...trust, authorize: async () => false }), /unauthorized_artifact_signer/);
  assert.equal(offerReceipt([signed]).info.offers.length, 1);
  const account = privateKeyToAccount("0x" + "02".padStart(64, "0"));
  const evmOffer = { ...offer, payTo: account.address };
  const eip = await signEip712Artifact("offer", evmOffer, (data) => account.signTypedData(data));
  assert.deepEqual(await verifyArtifact("offer", eip, { resolveKey: async () => undefined, authorize: async (_, key) => key.address === account.address }), evmOffer);
});

test("HTTP signatures bind response and request components", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const request = new Request("https://example.test/a?b=1");
  const response = new Response("ok", { status: 200, headers: { "payment-response": "receipt" } });
  const components = [{ name: "@status" }, { name: "payment-response" }, { name: "@authority", request: true }, { name: "@path", request: true }];
  const headers = signHttpMessage(response, { key: privateKey, keyId: "key", algorithm: "ed25519", components, tag: "x402-response" }, request);
  const signed = new Response("ok", { headers });
  const trust = { resolve: async () => ({ key: publicKey, algorithm: "ed25519" }), components, tag: "x402-response" };
  assert.equal(await verifyHttpMessage(signed, trust, request), true);
  assert.equal(await verifyHttpMessage(signed, trust, new Request("https://example.test/other")), false);
  const body = new Request("https://example.test/a", { method: "POST", body: "data" });
  assert.match(await contentDigest(body), /^sha-256=:/);
});

test("HTTP signatures are found among several and read in any valid spacing", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const request = new Request("https://example.test/a?b=1", { headers: { "x-note": "hello" } });
  const components = [{ name: "@authority" }, { name: "x-note" }];
  const signed = signHttpMessage(request, { key: privateKey, keyId: 'a", b', algorithm: "ed25519", components, tag: "mine", label: "sig2" });
  const input = signed.get("signature-input"), signature = signed.get("signature");
  const trust = { resolve: async (id) => id === 'a", b' ? { key: publicKey, algorithm: "ed25519" } : undefined, components, label: "sig2" };
  const check = (inputs, signatures = signature) =>
    verifyHttpMessage(new Request(request, { headers: { "x-note": "hello", "signature-input": inputs, signature: signatures } }), trust);
  const foreign = 'other=("@query-param";name="q" "x";sf);created=1;keyid="x,sig2=y"';
  assert.equal(await check(input), true);
  assert.equal(await check(input.replaceAll(";", " ; ").replace('" "', '"   "')), true);
  assert.equal(await check(`${foreign}, ${input}`, `other=:AAAA:, ${signature}`), true);
  assert.equal(await check(`${input} ,${foreign}`, `${signature},other=:AAAA:`), true);
  assert.equal(await check(foreign, "other=:AAAA:"), false);
  assert.equal(await check(`${input}, ${input}`), false);
  assert.equal(await check(input + '"'), false);
  const [found] = readHttpSignatures(new Headers({ "signature-input": `${foreign}, ${input.replaceAll(";", "; ")}`, signature: `other=:AAAA:, ${signature}` }));
  assert.equal(found.label, "sig2");
  assert.equal("sig2=" + found.params, input);
  assert.equal(found.values.tag, "mine");
});

test("HTTP signatures sign inner spaces, and a malformed one is only invalid", async () => {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519"), components = [{ name: "@method" }, { name: "x-note" }];
  const trust = { components, resolve: async () => ({ key: publicKey, algorithm: "ed25519" }) };
  const request = new Request("https://example.test/a", { headers: { "x-note": "a  b" } });
  const created = Math.floor(Date.now() / 1000), params = `("@method" "x-note");created=${created};keyid="k";alg="ed25519"`;
  const signature = sign(null, Buffer.from(`"@method": GET\n"x-note": a  b\n"@signature-params": ${params}`), privateKey).toString("base64");
  const send = (input, headers = {}) => verifyHttpMessage(new Request(request, { headers: { "x-note": "a  b", ...headers, "signature-input": input, signature: `sig1=:${signature}:` } }), trust);
  assert.equal(await send("sig1=" + params), true);
  assert.equal(await send("sig1=" + params, { "x-note": "a b" }), false);
  for (const input of ['sig1=("@method', "sig1", 'sig1=("@query-param";name="a");created=1', `sig1=("@method" "x-note" "x-missing");created=${created};keyid="k";alg="ed25519"`]) assert.equal(await send(input), false);
  assert.deepEqual(readHttpSignatures(new Headers({ "signature-input": 'sig1=("@method', signature: "sig1=:AA==:" })), []);
});

test("request binding covers bodies and selected headers", async () => {
  const params = { headers: ["content-type", "x-account"] };
  const make = (body, account = "one") => new Request("https://example.test/a?x=1", { method: "POST", body, headers: { "x-account": account } });
  const hash = await httpRequestHash(make("hello"), params);
  assert.notEqual(hash, await httpRequestHash(make("other"), params));
  assert.notEqual(hash, await httpRequestHash(make("hello", "two"), params));
  const bound = { ...required, resource: { url: "https://example.test/a?x=1" }, accepts: [{ ...terms, extra: { requestBindingProfile: "http:1", requestBindingParams: params, requestHash: hash } }] };
  await verifyHttpChallenge(make("hello"), bound);
  await assert.rejects(verifyHttpChallenge(make("other"), bound));
  const mcp = { server: "https://example.test/mcp", metadata: ["account"] };
  const call = { name: "report", arguments: { id: 1 }, _meta: { account: "one", progressToken: "a" } };
  assert.notEqual(await mcpRequestHash(call, mcp, mcp.server), await mcpRequestHash({ ...call, arguments: { id: 2 } }, mcp, mcp.server));
  assert.equal(await mcpRequestHash(call, mcp, mcp.server), await mcpRequestHash({ ...call, _meta: { ...call._meta, progressToken: "b" } }, mcp, mcp.server));
});
