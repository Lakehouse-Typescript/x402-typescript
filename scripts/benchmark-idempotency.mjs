// Run locally after npm run build. Report timings separately from the correctness suite.
import assert from "node:assert/strict";
import { MemoryIdempotencyStore } from "x402-typescript/extensions/identifier";

const iterations = 20_000;
const miss = () => assert.fail("A completed payment ran twice");
async function measure(capacity) {
  const store = new MemoryIdempotencyStore(300_000, capacity);
  const ids = Array.from({ length: capacity }, (_, i) => "pay_" + String(i).padStart(16, "0"));
  for (const [i, id] of ids.entries()) await store.run("merchant", id, "fingerprint", async () => i);
  const samples = new Float64Array(iterations);
  const runs = [];
  for (let round = 0; round <= 5; round++) {
    const start = performance.now();
    for (let i = 0; i < iterations; i++) {
      const index = (round * iterations + i) % capacity;
      const before = performance.now();
      const result = await store.run("merchant", ids[index], "fingerprint", miss);
      samples[i] = (performance.now() - before) * 1000;
      assert.equal(result, index);
    }
    const elapsed = performance.now() - start;
    if (round === 0) continue;
    samples.sort();
    runs.push({ hitsPerSecond: Math.round(iterations * 1000 / elapsed), p99Microseconds: +samples[Math.ceil(iterations * .99) - 1].toFixed(2) });
  }
  const median = (field) => runs.map((run) => run[field]).sort((a, b) => a - b)[2];
  return { capacity, hitsPerSecond: median("hitsPerSecond"), p99Microseconds: median("p99Microseconds") };
}

const results = [];
for (const capacity of [100, 1000, 10_000, 100_000]) results.push(await measure(capacity));
console.table(results);
