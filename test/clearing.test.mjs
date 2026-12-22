import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { bytesToHex } from "viem";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { viemSigner } from "@x402-typescript/evm";
import {
  MemoryClearingStore, account32, acknowledgementDigest, be, clearingMechanism, creditsRoot, emptyRoot,
  hash, merkleRoot, nextState, operatorBase, raw, requestDigest, typedState, verifyOpening,
} from "@x402-typescript/clearing";

const payer = privateKeyToAccount("0x" + "11".repeat(32));
const operator = privateKeyToAccount("0x" + "22".repeat(32));
const seller = privateKeyToAccount("0x" + "33".repeat(32));
const fee = privateKeyToAccount("0x" + "44".repeat(32));
const settlement = "0x0000000000000000000000000000000000000001";
const asset = "0x0000000000000000000000000000000000000002";
const salt = "0x" + "55".repeat(32);
const network = "eip155:84532";
const deployment = { chainId: "84532", settlement, asset, salt, operator: operator.address, feeAccount: fee.address,
  deploymentId: hash(Buffer.concat([be(84532, 8), raw(settlement), raw(salt)])) };
const terms = { scheme: "clearing", network, asset, payTo: seller.address, amount: "100", maxTimeoutSeconds: 60,
  extra: { operator: operator.address, feeAccount: fee.address, paymentFlow: "upfront" } };
const required = { x402Version: 2, resource: { url: "https://example.test/report" }, accepts: [terms] };
const response = (data, headers) => new Response(JSON.stringify(data, (_, v) => typeof v === "bigint" ? v.toString() : v), { headers });

function operatorApi() {
  let entries = [], previousSignature = null;
  const calls = [];
  return { calls, async fetch(url, init) {
    calls.push([url, init]);
    assert.equal(init.redirect, "error");
    if (url.endsWith("/v1/payments:prepare")) {
      const input = JSON.parse(init.body), credit = input.credits[0];
      const nextEntries = [{ recipient: credit.recipient, cumulative: String(BigInt(entries[0]?.cumulative ?? 0) + BigInt(credit.amount)) }];
      const latest = entries.length ? merkleRoot(entries) : emptyRoot;
      const state = { epoch: "10", account: payer.address, payments: merkleRoot(nextEntries), previous: emptyRoot };
      const next = { epoch: "11", account: payer.address, payments: creditsRoot([{ recipient: credit.recipient, amount: credit.amount }]), previous: latest };
      return response({ typedData: typedState(deployment, state), next: { typedData: typedState(deployment, next) },
        credits: [credit], fee: null, previous: { payments: entries.length ? latest : null, payerSignature: previousSignature,
          cumulativeDebit: entries[0]?.cumulative ?? "0", entries }, entries: nextEntries, spendable: "10000" });
    }
    if (url.endsWith("/v1/payments")) {
      const request = JSON.parse(init.body), s = request.payerState;
      const operatorSignature = await operator.sign({ hash: acknowledgementDigest(deployment, s) });
      const cumulative = entries.length ? String(BigInt(entries[0].cumulative) + BigInt(request.credits[0].amount)) : request.credits[0].amount;
      const opening = { position: 0, leafCount: 1, siblings: [] };
      const entryReceipt = bytesToHex(Buffer.concat([
        be(s.epoch, 8), account32(s.account), raw(s.payments), raw(s.previous), raw(request.signature), raw(operatorSignature),
        account32(seller.address), be(cumulative, 8), be(0, 4), be(1, 4), be(0, 1),
      ]));
      entries = [{ recipient: seller.address, cumulative }]; previousSignature = request.signature;
      return response({ requestDigest: requestDigest(request), ack: { ...s, cumulativeDebit: cumulative,
        payerSignature: request.signature, operatorSignature }, receipts: [{ recipient: seller.address, cumulative, opening, entryReceipt }] });
    }
    throw new Error("Unexpected operator endpoint");
  } };
}

test("Base clearing verifies dual signatures, receipts, and single-use settlement", async () => {
  const api = operatorApi(), store = new MemoryClearingStore();
  const mechanism = await clearingMechanism({ network, deployment, fetch: api.fetch, store,
    signer: viemSigner(payer), maxSpend: "1000", operatorUrl: "https://operator.test" });
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const server = new ResourceServer(facilitator).register(mechanism);
  const payment = await client.create(required);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await server.execute(required, payment, () => "report");
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(await client.acceptSettlement(payment, result.settlement), true);
  assert.equal(await mechanism.reconcile(), "idle");
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
  const next = await client.create(required);
  assert.notEqual(requestDigest(next.payload.payRequest), requestDigest(payment.payload.payRequest));
  assert.equal((await server.execute(required, next, () => "next")).status, "ok");
});

test("Base clearing rejects forged receipts and unsafe operator endpoints", async () => {
  assert.throws(() => operatorBase(network, "http://example.test"));
  assert.throws(() => operatorBase(network, "https://example.test/?redirect=1"));
  assert.equal(operatorBase(network, "http://localhost:1234"), "http://localhost:1234");
  assert.equal(verifyOpening({ recipient: seller.address, cumulative: "1" }, { position: 0, leafCount: 1, siblings: [] }, emptyRoot), false);
  const api = operatorApi();
  const mechanism = await clearingMechanism({ network, deployment, store: new MemoryClearingStore(),
    fetch: async (url, init) => url.endsWith("/v1/payments") ? response({ requestDigest: "0x" + "00".repeat(32) }) : api.fetch(url, init),
    signer: viemSigner(payer), maxSpend: "1000", operatorUrl: "https://operator.test" });
  const client = new PaymentClient({ policy: () => true }).register(mechanism);
  const payment = await client.create(required);
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const result = await new ResourceServer(facilitator).register(mechanism).execute(required, payment, () => assert.fail());
  assert.equal(result.status, "required");
  assert.equal(result.settlement.errorReason, "clearing_invalid_receipt");
  await assert.rejects(client.create(required), /clearing_payment_unresolved/);
});
