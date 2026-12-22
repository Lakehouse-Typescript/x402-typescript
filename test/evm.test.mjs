import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { verifyMessage, verifyTypedData, zeroAddress } from "viem";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { evmMechanism, viemSigner } from "@x402-typescript/evm";
import { BatchResourceServer, MemoryBatchStore, batchEvm, channelSalt } from "@x402-typescript/batch-evm";

const account = privateKeyToAccount("0x" + "11".repeat(32));
const receiver = privateKeyToAccount("0x" + "22".repeat(32));
const operator = privateKeyToAccount("0x" + "33".repeat(32));
const token = "0x0000000000000000000000000000000000000001";
const network = "eip155:1";
const base = { scheme: "exact", network, asset: token, payTo: receiver.address, amount: "100",
  maxTimeoutSeconds: 60, extra: { name: "Token", version: "2" } };
const required = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [terms] });

function transport() {
  const calls = [];
  return {
    calls, sender: operator.address,
    async chainId() { return 1; },
    async read({ functionName }) {
      if (functionName === "authorizationState") return false;
      if (functionName === "channels") return [1000n, 0n];
      if (functionName === "pendingWithdrawals") return [0n, 0];
      if (functionName === "refundNonce") return 0n;
      return 100000n;
    },
    async simulate(call) { calls.push(["simulate", call]); },
    async send(call) { calls.push(["send", call]); return "0x" + "ab".repeat(32); },
    async confirm() { return "success"; },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }),
    verifyMessage: (address, message, signature) => verifyMessage({ address, message: { raw: message }, signature }),
    async code() { return undefined; },
  };
}

test("EVM exact and upto sign, verify, and settle both transfer methods", async () => {
  for (const scheme of ["exact", "upto"]) {
    for (const method of ["eip3009", "permit2"]) {
      const rpc = transport();
      const mechanism = evmMechanism({ network, scheme, signer: viemSigner(account), transport: rpc, now: () => 1800000000 });
      const facilitator = new PaymentFacilitator().register(mechanism, [network]);
      const client = new PaymentClient({ policy: () => true }).register(mechanism);
      const server = new ResourceServer(facilitator).register(mechanism);
      const terms = { ...base, scheme, extra: { ...base.extra, assetTransferMethod: method,
        ...(scheme === "upto" ? { facilitatorAddress: operator.address } : {}) } };
      const challenge = required(terms);
      const payment = await client.create(challenge);
      assert.equal((await facilitator.verify(payment, terms)).isValid, true, scheme + ":" + method);
      const altered = structuredClone(payment);
      altered.payload.signature = "0x" + "11".repeat(65);
      assert.equal((await facilitator.verify(altered, terms)).isValid, false);
      const result = await server.execute(challenge, payment, () => "ok", scheme === "upto" ? { amount: () => "25" } : {});
      assert.equal(result.status, "ok", JSON.stringify(result));
      assert.equal(result.settlement.amount, scheme === "upto" ? "25" : "100");
      assert.equal(rpc.calls.filter(([kind]) => kind === "send").length, 1);
    }
  }
});

test("EVM rejects a mismatched chain and expired authorization", async () => {
  const rpc = transport();
  const mechanism = evmMechanism({ network, signer: viemSigner(account), transport: rpc, now: () => 1800000000 });
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const payment = await client.create(required(base));
  rpc.chainId = async () => 2;
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  rpc.chainId = async () => 1;
  const expired = new PaymentFacilitator().register(evmMechanism({ network, transport: rpc, now: () => 1800000061 }), [network]);
  assert.equal((await expired.verify(payment, base)).isValid, false);
});

function batchSetup(managed = false) {
  const rpc = transport();
  const terms = { ...base, scheme: "batch-settlement", extra: { ...base.extra,
    receiverAuthorizer: receiver.address, withdrawDelay: 900, ...(managed ? { voucherManager: "facilitator", refundAuthorizer: receiver.address } : {}) } };
  const config = { payer: account.address, payerAuthorizer: zeroAddress, receiver: receiver.address,
    receiverAuthorizer: receiver.address, token, withdrawDelay: 900, salt: channelSalt(terms) };
  const store = new MemoryBatchStore();
  const mechanism = batchEvm({ network, transport: rpc, payerSigner: viemSigner(account),
    clientChannel: async () => ({ config, charged: "0" }), maxDeposit: "1000",
    ...(managed ? { store, managed: { receiverAuthorizer: receiver.address, withdrawDelay: 900 } } : {}) });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const server = managed ? new ResourceServer(facilitator).register(mechanism)
    : new BatchResourceServer(facilitator, new MemoryBatchStore()).register(mechanism);
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  return { terms, challenge: required(terms), facilitator, server, client };
}

test("EVM batch serializes charges and verifies corrective vouchers", async () => {
  const { challenge, server, client } = batchSetup();
  const payment = await client.create(challenge);
  const results = await Promise.all([server.execute(challenge, payment, () => "first", { amount: () => "40" }),
    server.execute(challenge, payment, () => "second")]);
  assert.equal(results[0].status, "ok", JSON.stringify(results[0]));
  assert.equal(results[1].status, "required");
  const correction = results[1].required;
  assert.equal(correction.accepts[0].extra.channelState.chargedCumulativeAmount, "40");
  const next = await client.create(correction);
  assert.equal(next.payload.voucher.maxClaimableAmount, "140");
  assert.equal((await server.execute(challenge, next, () => "third")).status, "ok");
  const forged = structuredClone(correction);
  forged.accepts[0].extra.channelState.chargedCumulativeAmount = "101";
  await assert.rejects(client.create(forged));
});

test("facilitator-managed batch reserves, commits, rejects replay, and releases on failure", async () => {
  const { terms, challenge, server, client, facilitator } = batchSetup(true);
  const payment = await client.create(challenge);
  const result = await server.execute(challenge, payment, () => "ok", { amount: () => "40" });
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(result.settlement.extra.chargedAmount, "40");
  assert.equal((await facilitator.settle(payment, terms)).success, false);
  const correction = await facilitator.verify(payment, terms);
  assert.equal(correction.isValid, false);
  const next = await client.create({ ...challenge, accepts: [{ ...terms, extra: { ...terms.extra,
    ...correction.extra } }] });
  await assert.rejects(server.execute(challenge, next, () => { throw new Error("handler"); }), /handler/);
  assert.equal((await server.execute(challenge, next, () => "retry")).status, "ok");
});
