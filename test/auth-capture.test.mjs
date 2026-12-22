import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { verifyTypedData } from "viem";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { viemSigner } from "@x402-typescript/evm";
import { authCaptureEvm } from "@x402-typescript/auth-capture-evm";

const payer = privateKeyToAccount("0x" + "11".repeat(32));
const operator = privateKeyToAccount("0x" + "22".repeat(32));
const authorizer = privateKeyToAccount("0x" + "33".repeat(32));
const receiver = privateKeyToAccount("0x" + "44".repeat(32));
const network = "eip155:1", now = 1800000000;
const token = "0x0000000000000000000000000000000000000001";
const terms = { scheme: "auth-capture", network, asset: token, payTo: receiver.address, amount: "1000", maxTimeoutSeconds: 60,
  extra: { name: "Token", version: "2", captureAuthorizer: operator.address, receiverAuthorizer: authorizer.address,
    captureDeadline: now + 3600, refundDeadline: now + 7200, minFeeBps: 100, maxFeeBps: 100, feeRecipient: receiver.address } };
const required = (req) => ({ x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [req] });

function setup(extra = {}) {
  const calls = [], persisted = [];
  let hold = 0n, refundable = 0n, collected = false;
  const rpc = { sender: operator.address, async chainId() { return 1; },
    async read() { return [collected, hold, refundable]; },
    async simulate() {},
    async send(call) {
      calls.push(call.functionName);
      if (call.functionName === "authorize") { collected = true; hold = call.args[1]; }
      if (call.functionName === "charge") { collected = true; refundable = call.args[1]; }
      if (call.functionName === "capture") { hold -= call.args[1]; refundable += call.args[1]; }
      if (call.functionName === "void") hold = 0n;
      return "0x" + String(calls.length).padStart(64, "0");
    },
    async confirm() { return "success"; },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }),
  };
  const mechanism = authCaptureEvm({ network, transport: rpc, payerSigner: viemSigner(payer),
    authorizerSigner: viemSigner(authorizer), now: () => now,
    persistDeferred: async (r) => { persisted.push(r); }, ...extra });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const server = new ResourceServer(facilitator).register(mechanism);
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  return { calls, persisted, facilitator, server, client };
}

test("authorization and escrow capture settle signed amounts with both token methods", async () => {
  for (const flow of ["authorization", "escrow"]) for (const method of ["eip3009", "permit2"]) {
    const { calls, server, client } = setup();
    const req = { ...terms, extra: { ...terms.extra, paymentFlow: flow, assetTransferMethod: method } };
    const challenge = required(req), payment = await client.create(challenge);
    const result = await server.execute(challenge, payment, () => "ok", { amount: () => "750" });
    assert.equal(result.status, "ok", JSON.stringify(result));
    assert.equal(result.settlement.amount, "750");
    assert.deepEqual(calls, flow === "authorization" ? ["charge"] : ["authorize", "capture", "void"]);
  }
});

test("failed escrow work voids the hold and deferred work persists its lifecycle", async () => {
  const first = setup(), challenge = required(terms), payment = await first.client.create(challenge);
  await assert.rejects(first.server.execute(challenge, payment, () => { throw new Error("failed"); }), /failed/);
  assert.deepEqual(first.calls, ["authorize", "void"]);
  const second = setup(), deferred = required({ ...terms, extra: { ...terms.extra, captureMode: "deferred" } });
  const signed = await second.client.create(deferred);
  const result = await second.server.execute(deferred, signed, () => "ok", { amount: () => "500" });
  assert.equal(result.status, "ok");
  assert.deepEqual(second.calls, ["authorize"]);
  assert.deepEqual(second.persisted.map((r) => r.stage), ["proposed", "ready"]);
  assert.equal(second.persisted[1].amount, "500");
});
