import test from "node:test";
import assert from "node:assert/strict";
import { createPublicKey, verify as verifySignature } from "node:crypto";
import { generateAccount, decodeSignedTransaction, encodeMsgpack,
  makePaymentTxnWithSuggestedParamsFromObject, assignGroupID, SignedTransaction } from "algosdk";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { algorandExact, algorandSecretKeySigner } from "@x402-typescript/algorand";

const payer = generateAccount(), recipient = generateAccount(), sponsor = generateAccount();
const genesisHash = "wGHE2Pwdvd7S12BL5FaOP20EGYesN73ktiC1qzkkit8=";
const genesis = Uint8Array.from(Buffer.from(genesisHash, "base64"));
const network = "algorand:wGHE2Pwdvd7S12BL5FaOP20EGYesN73k";
const base = { scheme: "exact", network, asset: "31566704", amount: "123",
  payTo: recipient.addr.toString(), maxTimeoutSeconds: 60 };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });
const b64 = (bytes) => Buffer.from(bytes).toString("base64");

function setup() {
  const state = { round: 100n, status: "confirmed", submits: 0, signs: 0, simulations: 0, hash: genesis };
  const transport = {
    async params() { return { fee: 1n, minFee: 1000n, firstValid: state.round, lastValid: state.round + 1000n,
      genesisHash: state.hash, genesisID: "mainnet-v1.0" }; },
    async round() { return state.round; },
    async simulate(group) {
      state.simulations++;
      for (const tx of group) {
        if (!tx.sig || tx.sgnr || tx.msig || tx.lsig) throw new Error("invalid signature");
        const key = createPublicKey({ key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"),
          Buffer.from(tx.txn.sender.publicKey)]), format: "der", type: "spki" });
        if (!verifySignature(null, tx.txn.bytesToSign(), key, tx.sig)) throw new Error("invalid signature");
      }
    },
    async submit() { state.submits++; },
    async status() { return state.status; },
  };
  const signer = algorandSecretKeySigner(sponsor.sk);
  const feeSigner = { address: signer.address, async sign(tx) { state.signs++; return signer.sign(tx); } };
  const common = { network, genesisHash, transport, feeSigner, confirmationTimeoutMs: 2, pollIntervalMs: 1 };
  const buyer = new PaymentClient({ policy: () => true }).register(algorandExact({
    ...common, signer: algorandSecretKeySigner(payer.sk),
  }));
  const facilitator = new PaymentFacilitator().register(algorandExact(common), [network]);
  return { state, transport, buyer, facilitator };
}

test("Algorand exact signs and settles sponsored and standalone ASA transfers", async () => {
  for (const sponsored of [false, true]) {
    const { buyer, facilitator, state } = setup();
    const terms = sponsored ? { ...base, extra: { feePayer: sponsor.addr.toString() } } : base;
    const payment = await buyer.create(challenge(terms));
    assert.equal(payment.payload.paymentIndex, sponsored ? 1 : 0);
    const transaction = decodeSignedTransaction(Buffer.from(payment.payload.paymentGroup[payment.payload.paymentIndex], "base64"));
    assert.equal(transaction.txn.assetTransfer.amount, 123n);
    assert.equal((await facilitator.verify(payment, terms)).isValid, true);
    const result = await facilitator.settle(payment, terms);
    assert.equal(result.success, true);
    assert.equal(result.transaction, transaction.txn.txID());
    assert.equal(result.payer, payer.addr.toString());
    assert.equal((await facilitator.settle(payment, terms)).success, false);
    assert.equal(state.submits, 1);
  }
});

test("Algorand rejects altered signatures, terms, network and malformed groups", async () => {
  const { buyer, facilitator, state } = setup();
  const terms = { ...base, extra: { feePayer: sponsor.addr.toString() } };
  const payment = await buyer.create(challenge(terms));
  for (const update of [
    { paymentIndex: 0 }, { paymentIndex: 9 }, { paymentGroup: [] },
    { paymentGroup: Array(17).fill(payment.payload.paymentGroup[1]) },
    { paymentGroup: ["AAAA", payment.payload.paymentGroup[1]] },
  ]) assert.equal((await facilitator.verify({ ...payment, payload: { ...payment.payload, ...update } }, terms)).isValid, false);
  const bytes = Buffer.from(payment.payload.paymentGroup[1], "base64");
  bytes[10] ^= 1;
  assert.equal((await facilitator.verify({ ...payment, payload: { ...payment.payload,
    paymentGroup: [payment.payload.paymentGroup[0], b64(bytes)] } }, terms)).isValid, false);
  assert.equal((await facilitator.verify(payment, { ...terms, amount: "124" })).isValid, false);
  state.hash = new Uint8Array(32);
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
});

test("Algorand checks the entire group and fee cap before requesting a sponsor signature", async () => {
  const { buyer, facilitator, state } = setup();
  const terms = { ...base, extra: { feePayer: sponsor.addr.toString() } };
  const payment = await buyer.create(challenge(terms));
  const broken = decodeSignedTransaction(Buffer.from(payment.payload.paymentGroup[1], "base64"));
  broken.txn.group = new Uint8Array(32);
  const group = [payment.payload.paymentGroup[0], b64(encodeMsgpack(broken))];
  assert.equal((await facilitator.verify({ ...payment, payload: { ...payment.payload, paymentGroup: group } }, terms)).isValid, false);
  assert.equal(state.signs, 0);
  const params = { fee: 20000n, minFee: 1000n, flatFee: true, firstValid: 100n, lastValid: 120n, genesisHash: genesis };
  const fee = makePaymentTxnWithSuggestedParamsFromObject({ sender: sponsor.addr, receiver: sponsor.addr,
    amount: 0n, suggestedParams: params });
  const transfer = decodeSignedTransaction(Buffer.from(payment.payload.paymentGroup[1], "base64")).txn;
  delete transfer.group;
  assignGroupID([fee, transfer]);
  const oversized = { ...payment, payload: { paymentIndex: 1, paymentGroup: [
    b64(encodeMsgpack(new SignedTransaction({ txn: fee }))), "pending",
  ] } };
  function payerSigner(tx) { return algorandSecretKeySigner(payer.sk).sign(tx); }
  oversized.payload.paymentGroup[1] = b64(await payerSigner(transfer));
  assert.equal((await facilitator.verify(oversized, terms)).isValid, false);
  assert.equal(state.signs, 0);
});

test("Algorand reconciles a pending submission after the validity window", async () => {
  const { buyer, facilitator, state } = setup();
  const payment = await buyer.create(challenge(base));
  state.status = "pending";
  assert.equal((await facilitator.settle(payment, base)).errorReason, "settlement_pending");
  state.round = 1000n;
  state.status = "confirmed";
  assert.equal((await facilitator.settle(payment, base)).success, true);
  assert.equal(state.submits, 1);
});

test("Algorand rejects a signer that changes the transaction in place", async () => {
  const { transport } = setup();
  const signer = { address: payer.addr.toString(), async sign(tx) {
    tx.fee += 1n;
    return algorandSecretKeySigner(payer.sk).sign(tx);
  } };
  const buyer = new PaymentClient({ policy: () => true }).register(algorandExact({ network, genesisHash, transport, signer }));
  await assert.rejects(buyer.create(challenge(base)));
});
