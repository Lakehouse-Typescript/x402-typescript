import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { verifyMessage } from "viem";
import { PaymentClient, PaymentFacilitator, transactionProof } from "@x402-typescript/core";

const signer = privateKeyToAccount("0x" + "11".repeat(32));
const network = "test:123", now = 1800000000;
const base = { scheme: "exact", network, asset: "coin", payTo: "merchant", amount: "100", maxTimeoutSeconds: 60,
  extra: { assetTransferMethod: "transaction-proof", paymentFlow: "upfront" } };
function setup() {
  const transactions = new Map(), consumed = new Set(), retained = [];
  let reads = 0, serial = 0;
  const adapter = {
    network, modes: ["signature", "commitment", "instrument"],
    canonicalAddress: (v) => v.toLowerCase(), canonicalAsset: (v) => v.toLowerCase(), canonicalTransaction: (v) => v.toLowerCase(),
    canonicalMemo: (v) => v, requiresMemo: true,
    async sign(bytes) { return signer.signMessage({ message: { raw: bytes } }); },
    async verifySignature(payer, bytes, signature) { return verifyMessage({ address: payer, message: { raw: bytes }, signature }); },
    async instrumentExpiry() { return now + 60; },
    async submit(req, commitment) {
      const id = String(++serial);
      transactions.set(id, { state: "final", blockTime: now, transfers: [{ asset: req.asset, from: signer.address, to: req.payTo,
        amount: req.amount, ...(req.extra.depositMemo ? { memo: req.extra.depositMemo } : {}) }], ...(commitment ? { commitment } : {}) });
      return { transactionId: id, payer: signer.address };
    },
    async transaction(id) { reads++; return transactions.get(id); },
  };
  const store = { async claim(key, until) { if (consumed.has(key)) return false; consumed.add(key); retained.push(until); return true; } };
  const mechanism = transactionProof({ network: adapter, store, maxTimeoutSeconds: 60, now: () => now });
  return { client: new PaymentClient({ policy: () => true }).register(mechanism),
    facilitator: new PaymentFacilitator().register(mechanism, [network]), transactions, reads: () => reads, consumed, retained };
}
function challenge(req) { return { x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [req] }; }
test("signature and commitment proofs verify before claiming and reject replay", async () => {
  for (const bindingMode of ["signature", "commitment"]) {
    const { client, facilitator, consumed, reads } = setup();
    const req = { ...base, extra: { ...base.extra, bindingMode } };
    const payment = await client.create(challenge(req));
    const before = reads();
    if (bindingMode === "signature") {
      const bad = { ...payment, payload: { ...payment.payload, signature: "0x" + "00".repeat(65) } };
      assert.equal((await facilitator.verify(bad, req)).isValid, false);
      assert.equal(reads(), before);
    }
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    assert.equal(consumed.size, 0);
    assert.equal((await facilitator.settle(payment, req)).success, true);
    assert.equal((await facilitator.settle(payment, req)).errorReason, "duplicate_settlement");
  }
});
test("instrument proofs require the configured memo and preserve pending claims", async () => {
  const { client, facilitator, transactions, consumed, retained } = setup();
  const req = { ...base, extra: { ...base.extra, bindingMode: "instrument", depositMemo: "order-1" } };
  const payment = await client.create(challenge(req));
  const tx = transactions.get(payment.payload.transactionId);
  tx.state = "pending";
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
  assert.equal(consumed.size, 0);
  tx.state = "final";
  tx.transfers[0].memo = "order-2";
  assert.equal((await facilitator.settle(payment, req)).errorReason, "invalid_exact_transaction_proof_transfer_mismatch");
  tx.transfers[0].memo = "order-1";
  assert.equal((await facilitator.settle(payment, req)).success, true);
  assert.ok(retained[0] > now + 60 + 60, "keys outlive the credential by the clock skew allowance");
});
