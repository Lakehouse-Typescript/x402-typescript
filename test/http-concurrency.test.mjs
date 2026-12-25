import assert from "node:assert/strict";
import test from "node:test";
import { PaymentClient } from "x402-typescript/core";
import { HttpFacilitator, wrapFetch } from "x402-typescript/http";

const base = "https://facilitator.test";
const client = new PaymentClient({ policy: () => false });

test("HTTP limits validate configuration and leave concurrency unrestricted by default", async () => {
  for (const limits of [{ maxQueueSize: 1 }, { maxConcurrency: 0 }, { maxConcurrency: 1.5 }, { maxConcurrency: 1, maxQueueSize: -1 }]) {
    assert.throws(() => new HttpFacilitator(base, limits), { code: "invalid_http_concurrency" });
    assert.throws(() => wrapFetch(client, limits), { code: "invalid_http_concurrency" });
  }
  const gate = Promise.withResolvers();
  let started = 0;
  const fetch = wrapFetch(client, { fetch: async () => { started++; await gate.promise; return new Response(); } });
  const requests = Array.from({ length: 30 }, () => fetch(base));
  assert.equal(started, requests.length);
  gate.resolve();
  await Promise.all(requests);
});

test("facilitator holds a slot through the response body and releases it on errors", async () => {
  const started = Promise.withResolvers();
  let count = 0;
  const remote = new HttpFacilitator(base, {
    maxConcurrency: 1, maxQueueSize: 2,
    fetch: async () => {
      count++;
      if (count === 1) return new Response(new ReadableStream({ start(controller) { started.resolve(controller); } }));
      if (count === 2) throw new Error("offline");
      return Response.json({ kinds: [] });
    },
  });
  const first = remote.supported();
  const controller = await started.promise;
  const second = assert.rejects(remote.supported(), /offline/);
  const third = remote.supported();
  await assert.rejects(remote.supported(), { code: "http_queue_full" });
  assert.equal(count, 1);
  controller.enqueue(new TextEncoder().encode('{"kinds":[]}'));
  controller.close();
  await Promise.all([first, second, third]);
  assert.equal(count, 3);
});

test("queued facilitator requests time out before dispatch", async (t) => {
  const signals = [new AbortController(), new AbortController(), new AbortController()];
  let count = 0, index = 0;
  t.mock.method(AbortSignal, "timeout", () => signals[index++].signal);
  const gate = Promise.withResolvers();
  const remote = new HttpFacilitator(base, {
    maxConcurrency: 1, maxQueueSize: 1,
    fetch: async () => { count++; await gate.promise; return Response.json({ kinds: [] }); },
  });
  const first = remote.supported();
  const expired = remote.supported();
  signals[1].abort(new DOMException("deadline", "TimeoutError"));
  await assert.rejects(expired, { name: "TimeoutError" });
  const next = remote.supported();
  gate.resolve();
  await Promise.all([first, next]);
  assert.equal(count, 2);
});

test("wrapFetch queues per origin in order, drops aborted waiters and enforces the active limit", async () => {
  const gate = Promise.withResolvers(), seen = [];
  let active = 0, peak = 0;
  const fetch = wrapFetch(client, { maxConcurrency: 2, maxQueueSize: 2, fetch: async (request) => {
    const { origin, pathname } = new URL(request.url);
    if (origin !== base) return new Response("independent");
    seen.push(pathname);
    peak = Math.max(++active, peak);
    await gate.promise;
    active--;
    return new Response();
  } });
  const controller = new AbortController();
  const requests = [fetch(base + "/1"), fetch(base + "/2"), fetch(base + "/3")];
  const aborted = fetch(base + "/4", { signal: controller.signal });
  await assert.rejects(fetch(base + "/5"), { code: "http_queue_full" });
  controller.abort();
  await assert.rejects(aborted, { name: "AbortError" });
  requests.push(fetch(base + "/6"));
  assert.equal(await (await fetch("https://other.test")).text(), "independent");
  assert.deepEqual(seen, ["/1", "/2"]);
  gate.resolve();
  await Promise.all(requests);
  assert.deepEqual(seen, ["/1", "/2", "/3", "/6"]);
  assert.equal(peak, 2);
});
