// Two loopback servers, real local signatures, simulated EVM reads and submissions.
import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { toHex, verifyTypedData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { PaymentClient, PaymentFacilitator, ResourceServer, spendLimits } from "x402-typescript/core";
import { evmMechanism, viemSigner } from "x402-typescript/evm";
import { HttpFacilitator, facilitatorHandler, nodeRoute, paymentHandler, wrapFetch } from "x402-typescript/http";

const account = privateKeyToAccount("0x" + "11".repeat(32));
const network = "eip155:1", asset = "0x" + "01".repeat(20);
const terms = { scheme: "exact", network, asset, payTo: "0x" + "02".repeat(20), amount: "1000",
  maxTimeoutSeconds: 120, extra: { name: "Token", version: "2" } };

async function listen(handler) {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const url = "http://127.0.0.1:" + server.address().port;
  server.on("request", nodeRoute(handler, url));
  return { url, close() { server.closeAllConnections(); server.close(); } };
}

async function measure(orders, maxConcurrency) {
  const limits = maxConcurrency ? { maxConcurrency, maxQueueSize: 1000 } : {};
  const receipts = new Set(), delayed = new Set(), nonces = new Set();
  let submissions = 0, executions = 0, received = 0;
  const transport = {
    sender: "0x" + "03".repeat(20),
    async chainId() { return 1; },
    async read({ functionName }) { return functionName === "authorizationState" ? false : 1_000_000_000n; },
    async simulate() {},
    async send(call) {
      nonces.add(call.args[5]);
      return toHex(++submissions, { size: 32 });
    },
    async confirm(tx) {
      if (BigInt(tx) % 13n === 0n && !delayed.has(tx)) {
        delayed.add(tx);
        throw new Error("pending");
      }
      return "success";
    },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }),
    async code() {},
  };
  const facilitator = new PaymentFacilitator().register(evmMechanism({ network, transport }), [network]);
  const rpc = await listen(facilitatorHandler(facilitator));
  let merchant;
  try {
    const server = new ResourceServer(new HttpFacilitator(rpc.url, limits)).register(evmMechanism({ network }));
    merchant = await listen(paymentHandler(server, (request) => ({
      x402Version: 2, resource: { url: request.url }, accepts: [terms],
    }), async (request) => {
      executions++;
      const id = Number(new URL(request.url).pathname.slice(1));
      if (request.method === "POST") assert.equal(await request.text(), "商品" + id);
      return new Response(String(id), { status: id % 17 === 0 ? 503 : 200 });
    }));
    const client = new PaymentClient({ policy: spendLimits([{ network, asset, maximum: terms.amount }]) })
      .register(evmMechanism({ network, signer: viemSigner(account) }));
    const pay = wrapFetch(client, { ...limits, onSettlement(receipt) { received++; receipts.add(receipt.transaction); } });
    const samples = [];
    let next = 0;
    const start = performance.now();
    await Promise.all(Array.from({ length: 96 }, async () => {
      while (next < orders) {
        const id = ++next, before = performance.now();
        const response = await pay(merchant.url + "/" + id, id % 2 ? { method: "POST", body: "商品" + id } : {});
        const result = await response.text();
        assert.equal(response.status, id % 17 === 0 ? 503 : 200, result);
        assert.equal(result, String(id));
        samples.push(performance.now() - before);
      }
    }));
    const elapsed = performance.now() - start;
    assert.equal(executions, orders);
    assert.equal(submissions, orders - Math.floor(orders / 17));
    assert.equal(received, submissions);
    assert.equal(receipts.size, submissions);
    assert.equal(nonces.size, submissions);
    assert.equal(delayed.size, Math.floor(submissions / 13));
    samples.sort((a, b) => a - b);
    return { maxConcurrency: maxConcurrency ?? "unlimited", orders, submissions, delayed: delayed.size,
      ordersPerSecond: Math.round(orders * 1000 / elapsed), p99Ms: Math.round(samples[Math.ceil(orders * .99) - 1]) };
  } finally {
    merchant?.close();
    rpc.close();
  }
}

await measure(96, 24);
const results = [];
for (const limit of [undefined, 24, 24, undefined]) results.push(await measure(768, limit));
console.table(results);
