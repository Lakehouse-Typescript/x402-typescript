import test from "node:test";
import assert from "node:assert/strict";
import { PaymentClient, PaymentFacilitator, MemorySettlementStore } from "@x402-typescript/core";
import {
  AttoNode, attoAddress, attoBlockHash, attoKeySigner, attoNativeJson, attoPublicKey, attoValidWork,
  attoExact, generateAttoWork, inspectAttoTransaction, parseAttoJson,
} from "@x402-typescript/atto";

const fixture = {
  block: { type: "SEND", network: "LOCAL", version: 0, algorithm: "V1",
    address: "atto://aab2cb576phbbpq5odorrz2lycmwpzgwgcn2kdk7dxoimzaskuy3rg4s6qz6c",
    height: "2", balance: "9500000000", timestamp: "1789732800000",
    previous: "A0A1A2A3A4A5A6A7A8A9AAABACADAEAFB0B1B2B3B4B5B6B7B8B9BABBBCBDBEBF",
    receiverAddress: "atto://aaqccirdeqssmjzifevcwlbnfyxtamjsgm2dknrxha4tuoz4hu7d76lv23r6q", amount: "500000000" },
  signature: "0859A4636878EC4A6D43F9198F6A49E09773122BBE7797F71866DCC965C602E5EC5598347729945455E840EC484DB88ECE606CA4E985C56AF2D7C1B6FBB6540D",
  work: "ABCF000000000000",
};
const hash = "DEDCDD3B58E06441BD653FA01B917A943C05EAFAABF140B24BADB07B2BD2EEE0";
const signer = attoKeySigner(Buffer.alloc(32, 1)), receiver = attoKeySigner(Buffer.alloc(32, 2)).address;
const previous = "00".repeat(32);
const work = await generateAttoWork("LOCAL", BigInt(Date.now()), previous);
const terms = { scheme: "exact", network: "atto:local", asset: "ATTO", amount: "500000000",
  payTo: receiver, maxTimeoutSeconds: 60 };
const challenge = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };

function setup() {
  const state = { balance: "18000000000000000000", height: "1", timestamp: "1700000000000",
    network: "LOCAL", previous, sent: 0, confirmed: true, transaction: undefined };
  const node = {
    async account(key) {
      assert.equal(key, Buffer.from(attoPublicKey(signer.address)).toString("hex").toUpperCase());
      return { network: state.network, publicKey: key, algorithm: "V1", version: 0, height: state.height,
        balance: state.balance, lastTransactionHash: state.previous, lastTransactionTimestamp: state.timestamp };
    },
    async submit(tx) { state.sent++; state.transaction = structuredClone(tx); },
    async transaction(id) {
      if (!state.confirmed || !state.transaction) return undefined;
      assert.equal(attoBlockHash(state.transaction.block), id);
      return state.transaction;
    },
  };
  const payer = new PaymentClient({ policy: () => true }).register(attoExact({ network: "atto:local", node, signer, work: async () => work }));
  const facilitator = new PaymentFacilitator().register(attoExact({ network: "atto:local", node,
    store: new MemorySettlementStore(), confirmationTimeoutMs: 3, pollIntervalMs: 1 }), ["atto:local"]);
  return { state, node, payer, facilitator };
}

test("Atto matches the published native hash, signature, address and work vector", () => {
  assert.equal(attoBlockHash(fixture.block), hash);
  assert.equal(inspectAttoTransaction(fixture, "atto:local").hash, hash);
  assert.equal(attoAddress(attoPublicKey(fixture.block.address)), fixture.block.address);
  assert.equal(attoValidWork("LIVE", 1704067200000n, previous, "576887B000000000"), true);
  assert.equal(attoValidWork("LIVE", 1830297600000n, previous, "0582489800000000"), true);
  const raw = attoNativeJson(fixture), parsed = parseAttoJson(raw);
  assert.equal(parsed.block.balance, fixture.block.balance);
  assert.equal(parsed.block.publicKey, Buffer.from(attoPublicKey(fixture.block.address)).toString("hex").toUpperCase());
  assert.equal(parseAttoJson('{"value":18000000000000000000,"text":"a 12"}').value, "18000000000000000000");
});

test("Atto verifies and settles an exact send once", async () => {
  const { state, payer, facilitator } = setup(), payment = await payer.create(challenge);
  assert.equal(payment.payload.transaction.block.balance, "17999999999500000000");
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await facilitator.settle(payment, terms);
  assert.equal(result.success, true);
  assert.equal(result.payer, signer.address);
  assert.equal(state.sent, 1);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "invalid_exact_atto_chain_state");
});

test("Atto rejects malformed profiles and stale or inconsistent frontiers", async () => {
  const { state, payer, facilitator } = setup(), payment = await payer.create(challenge);
  for (const alter of [
    (tx) => { tx.block.amount = "0500000000"; }, (tx) => { tx.block.height = "1"; },
    (tx) => { tx.block.publicKey = "00".repeat(32); }, (tx) => { tx.block.receiverAlgorithm = "V2"; },
    (tx) => { tx.block.address = tx.block.address.slice(0, -1) + "a"; },
    (tx) => { tx.signature = "00".repeat(64); }, (tx) => { tx.work = "00".repeat(8); },
    (tx) => { tx.block.extra = true; }, (tx) => { tx.block.network = "LIVE"; },
  ]) {
    const bad = structuredClone(payment); alter(bad.payload.transaction);
    assert.equal((await facilitator.verify(bad, terms)).isValid, false);
  }
  for (const [field, value] of [["height", "2"], ["balance", "1"], ["previous", "11".repeat(32)],
    ["timestamp", String(Date.now() + 1000)], ["network", "LIVE"]]) {
    const old = state[field]; state[field] = value;
    assert.equal((await facilitator.verify(payment, terms)).isValid, false, field); state[field] = old;
  }
  assert.equal(state.sent, 0);
});

test("Atto observes a pending send after the admission deadline without rebroadcast", async () => {
  const { state, payer, facilitator } = setup(), payment = await payer.create(challenge);
  state.confirmed = false;
  const first = await facilitator.settle(payment, terms);
  assert.equal(first.errorReason, "settlement_pending");
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "unexpected_verify_error");
  state.height = "2"; state.confirmed = true;
  const second = await facilitator.settle(payment, terms);
  assert.equal(second.success, true); assert.equal(second.transaction, first.transaction); assert.equal(state.sent, 1);
});

test("Atto node preserves native integer tokens and checks endpoint responses", async () => {
  const requests = [];
  const node = new AttoNode("https://node.example.test", async (url, init) => {
    requests.push({ url, init });
    if (init.method === "POST") return new Response(init.body);
    return new Response('{"network":"LOCAL","version":0,"algorithm":"V1","publicKey":"' +
      Buffer.from(attoPublicKey(signer.address)).toString("hex") + '","height":1,"balance":18000000000000000000,"lastTransactionHash":"' +
      previous + '","lastTransactionTimestamp":1700000000000}');
  });
  const account = await node.account(Buffer.from(attoPublicKey(signer.address)).toString("hex"));
  assert.equal(account.balance, "18000000000000000000");
  await node.submit(fixture);
  assert.match(requests[1].url, /transactions\?deduplicate=true$/);
  assert.match(requests[1].init.body, /"balance":9500000000/);
  assert.throws(() => new AttoNode("http://remote.example.test"));
});

test("Atto failures use the reasons the scheme specifies", async () => {
  const { state, node, payer, facilitator } = setup(), payment = await payer.create(challenge);
  const reason = async (update, req = terms) => {
    const bad = structuredClone({ ...payment, accepted: req }); update(bad.payload.transaction);
    const verified = await facilitator.verify(bad, req), settled = await facilitator.settle(bad, req);
    assert.equal(settled.success, false);
    return [verified.invalidReason, settled.errorReason];
  };
  const both = (code) => [code, code], keep = () => {};
  for (const update of [
    (tx) => { tx.block.amount = "0500000000"; }, (tx) => { tx.block.address = tx.block.address.slice(0, -1) + "a"; },
    (tx) => { tx.block.version = 1; }, (tx) => { tx.signature = "zz"; }, (tx) => { delete tx.work; }, (tx) => { tx.block.receiverAddress = tx.block.address; },
  ]) assert.deepEqual(await reason(update), both("invalid_payload"));
  for (const change of [{ asset: "XNO" }, { payTo: receiver.toUpperCase() }, { amount: "0" }, { amount: "18000000000000000001" }]) {
    assert.deepEqual(await reason(keep, { ...terms, ...change }), both("invalid_payment_requirements"));
  }
  const split = { ...terms, extra: { splits: [{ recipient: signer.address, amount: "1" }] } };
  assert.deepEqual(await reason(keep, split), both("unsupported_payment_splits"));
  assert.deepEqual(await reason((tx) => { tx.block.network = "LIVE"; }), both("invalid_network"));
  assert.deepEqual(await reason((tx) => { tx.signature = "00".repeat(64); }), both("invalid_exact_atto_signature"));
  state.height = "2";
  assert.deepEqual(await reason(keep), both("invalid_exact_atto_chain_state"));
  node.account = async () => undefined;
  assert.deepEqual(await reason(keep), both("invalid_exact_atto_chain_state"));
  for (const broken of [new AttoNode("https://node.example.test", async () => new Response("", { status: 503 })),
    new AttoNode("https://node.example.test", async () => new Response('{"publicKey":"00"}'))]) {
    node.account = (key) => broken.account(key);
    assert.deepEqual(await reason(keep), ["unexpected_verify_error", "unexpected_settle_error"]);
  }
  assert.equal(state.sent, 0);
});

test("Atto verification fails closed while another request resumes an unresolved claim", async () => {
  const { state, node, payer, facilitator } = setup(), payment = await payer.create(challenge);
  state.confirmed = false;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  const lookup = node.transaction;
  let seen;
  node.transaction = async (id) => {
    node.transaction = lookup;
    seen = await facilitator.verify(payment, terms);
    return lookup(id);
  };
  await facilitator.settle(payment, terms);
  assert.equal(seen.invalidReason, "unexpected_verify_error");
  node.transaction = async () => { throw new Error("offline"); };
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "unexpected_verify_error");
});
