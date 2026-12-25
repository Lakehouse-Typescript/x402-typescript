import assert from "node:assert/strict";
import test from "node:test";
import { MemoryIdempotencyStore, withPaymentIdempotency } from "x402-typescript/extensions/identifier";
import { encodeHeader } from "x402-typescript/http";

const id = "pay_0123456789abcdef";
function request(body, identifier = id) {
  const payment = { x402Version: 2, extensions: { "payment-identifier": { info: { id: identifier } } } };
  return new Request("https://merchant.test/report", {
    method: "POST", body, headers: { "payment-signature": encodeHeader(payment) },
  });
}

function wrap(handler, options = {}) {
  return withPaymentIdempotency(handler, { scope: () => "merchant", store: new MemoryIdempotencyStore(), ...options });
}

test("a response at the byte limit replays, a larger one reaches just the first caller", async () => {
  for (const [limit, size] of [[1024, 1023], [1024, 1024], [1024, 1025], [undefined, 8 * 1024 * 1024 + 1]]) {
    let calls = 0;
    const handler = wrap(() => { calls++; return new Response(new Uint8Array(size)); }, { maxBytes: limit });
    for (let i = 0; i < 3; i++) {
      const reply = await handler(request());
      if (i === 0 || size <= limit) {
        assert.equal(reply.status, 200);
        assert.equal((await reply.arrayBuffer()).byteLength, size);
      } else {
        assert.equal(reply.status, 409);
        assert.deepEqual(await reply.json(), { error: "idempotency_response_too_large" });
      }
    }
    assert.equal(calls, 1);
  }
});

test("an oversized stream keeps its prefix and continues after the duplicate is refused", { timeout: 5000 }, async () => {
  let controller, calls = 0;
  const handler = wrap(() => {
    calls++;
    return new Response(new ReadableStream({
      start(stream) {
        controller = stream;
        stream.enqueue(new Uint8Array([1, 2]));
        stream.enqueue(new Uint8Array([3]));
      },
    }), { status: 201, statusText: "Created", headers: { "payment-response": "receipt" } });
  }, { maxBytes: 2 });
  const replies = await Promise.all(Array.from({ length: 10 }, () => handler(request())));
  assert.equal(calls, 1);
  assert.equal(replies.filter((r) => r.status === 409).length, 9);
  const first = replies.find((r) => r.status === 201);
  assert.equal(first.statusText, "Created");
  assert.equal(first.headers.get("payment-response"), "receipt");
  controller.enqueue(new Uint8Array([4]));
  controller.close();
  assert.deepEqual(new Uint8Array(await first.arrayBuffer()), new Uint8Array([1, 2, 3, 4]));
  assert.equal((await handler(request())).status, 409);
});

test("oversized unpaid failures release the identifier, charged errors retain it until expiry", async (t) => {
  let now = 0, calls = 0;
  t.mock.method(performance, "now", () => now);
  const handler = wrap(() => {
    calls++;
    const status = calls === 1 ? 402 : 503;
    return new Response("busy", { status, headers: calls >= 3 ? { "payment-response": "receipt" } : {} });
  }, { maxBytes: 3, store: new MemoryIdempotencyStore(10, 1) });
  assert.equal((await handler(request("abcd"))).status, 413);
  for (const status of [402, 503, 503]) {
    const reply = await handler(request("abc"));
    assert.equal(reply.status, status);
    assert.equal(await reply.text(), "busy");
  }
  now = 9;
  assert.equal((await handler(request("abc"))).status, 409);
  assert.deepEqual(await (await handler(request("xyz"))).json(), { error: "idempotency_conflict" });
  assert.equal((await handler(request("abc", id + "2"))).headers.get("retry-after"), "5");
  assert.equal(calls, 3);
  now = 10;
  assert.equal((await handler(request("abc"))).status, 503);
  assert.equal(calls, 4);
});

test("expiry follows completion order and pending work keeps its slot", async (t) => {
  let now = 0;
  t.mock.method(performance, "now", () => now);
  const store = new MemoryIdempotencyStore(10, 2);
  const run = (suffix, operation = async () => suffix) => store.run("m", id + suffix, "fp", operation);
  const gate = Promise.withResolvers();
  const slow = run("a", () => gate.promise);
  await run("b");
  now = 10;
  assert.equal(await run("c"), "c");
  await assert.rejects(run("d"), { code: "idempotency_capacity_exceeded" });
  const repeat = run("a");
  now = 15;
  gate.resolve("original");
  assert.deepEqual(await Promise.all([slow, repeat]), ["original", "original"]);
  now = 20;
  await assert.rejects(run("c", () => { throw new Error("retry"); }), /retry/);
  assert.equal(await run("c"), "c");
  assert.equal(await run("a"), "original");
  now = 25;
  assert.equal(await run("a"), "a");
  now = 40;
  assert.equal(await run("a", async () => "new"), "new");
  assert.equal(await run("b"), "b");
});

test("a broken stream preserves a charge and leaves unpaid work retryable", async () => {
  let calls = 0;
  const handler = wrap(() => {
    calls++;
    const body = new ReadableStream({ start(controller) { controller.error(new Error("stream failed")); } });
    return new Response(body, { headers: calls === 1 ? {} : { "payment-response": "receipt" } });
  });
  await assert.rejects(handler(request()), /stream failed/);
  const charged = await handler(request());
  assert.equal(charged.headers.get("payment-response"), "receipt");
  await assert.rejects(charged.text(), /stream failed/);
  const repeat = await handler(request());
  assert.equal(repeat.status, 409);
  assert.deepEqual(await repeat.json(), { error: "idempotency_response_unavailable" });
  assert.equal(calls, 2);
});
