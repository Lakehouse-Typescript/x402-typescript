import assert from "node:assert/strict";
import test from "node:test";
import { bindHttpRequirements, httpRequestHash, verifyHttpChallenge } from "x402-typescript/http";

const url = "https://example.test/orders";
const terms = { scheme: "exact", network: "test:123", asset: "coin", payTo: "merchant", amount: "100", maxTimeoutSeconds: 60 };
const request = (body = "order") => new Request(url, { method: "POST", headers: { "x-order": "42" }, body });

function offer(headers, network = terms.network) {
  return { ...terms, network, extra: { requestBindingProfile: "http:1", requestBindingParams: { headers } } };
}

test("binding and verification each read one body across offers with different headers and domains", async (t) => {
  const variants = [offer([]), offer(["x-order"]), offer([], "lnbtc:mainnet")];
  const expected = await Promise.all([
    httpRequestHash(request(), { headers: [] }),
    httpRequestHash(request(), { headers: ["x-order"] }),
    httpRequestHash(request(), { headers: [] }, undefined, "x402:exact:lnbtc:bolt11"),
  ]);
  assert.equal(new Set(expected).size, 3);
  const accepts = Array.from({ length: 64 }, (_, i) => variants[i % variants.length]);
  const server = request(), client = request();
  const serverClone = t.mock.method(server, "clone"), clientClone = t.mock.method(client, "clone");
  const bound = await bindHttpRequirements(server, { x402Version: 2, resource: { url }, accepts });
  assert.equal(serverClone.mock.callCount(), 1);
  bound.accepts.forEach((item, i) => assert.equal(item.extra.requestHash, expected[i % variants.length]));
  await verifyHttpChallenge(client, bound);
  assert.equal(clientClone.mock.callCount(), 1);
  assert.equal(await server.text(), "order");
  assert.equal(await client.text(), "order");

  const mismatch = { code: "invalid_exact_transaction_proof_request_mismatch" };
  await assert.rejects(verifyHttpChallenge(request("another order"), bound), mismatch);
  bound.accepts.at(-1).extra.requestHash = "0".repeat(64);
  await assert.rejects(verifyHttpChallenge(request(), bound), mismatch);
});

test("unbound offers skip the body and standalone hashes still enforce their own limit", async (t) => {
  const input = request();
  const clone = t.mock.method(input, "clone");
  const bound = await bindHttpRequirements(input, { x402Version: 2, resource: { url }, accepts: [terms] });
  await verifyHttpChallenge(input, bound);
  assert.equal(clone.mock.callCount(), 0);
  await httpRequestHash(input, { headers: [] }, 5);
  await assert.rejects(httpRequestHash(input, { headers: [] }, 4), { code: "request_too_large" });
  assert.equal(await input.text(), "order");
});
