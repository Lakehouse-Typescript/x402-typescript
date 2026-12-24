import test from "node:test";
import assert from "node:assert/strict";
import { Address, beginCell, internal, loadMessage, storeMessageRelaxed } from "@ton/core";
import { keyPairFromSeed } from "@ton/crypto";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import {
  boc, cellFromBase64, internalTransferOpcode, parseSettlement, relayBody, signedParts, tonExact, tonKeySigner,
  TonCenterEmulator, TonRpc, w5CodeHash, wrapSigned,
} from "x402-typescript/ton";

const network = "tvm:-239", now = 1_700_000_000;
const key = (n) => keyPairFromSeed(Buffer.alloc(32, n)).secretKey;
const signer = tonKeySigner(key(1), network), relay = tonKeySigner(key(2), network);
const addr = (n) => Address.parseRaw("0:" + n.toString(16).padStart(64, "0"));
const asset = addr(3), recipient = addr(4), source = addr(5), destination = addr(6);
const terms = { scheme: "exact", network, asset: asset.toRawString(), payTo: recipient.toRawString(),
  amount: "12345", maxTimeoutSeconds: 120, extra: { areFeesSponsored: true, forwardTonAmount: "1000",
    responseDestination: recipient.toRawString(), forwardPayload: boc(beginCell().storeUint(123, 16).endCell()) } };
const challenge = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };
function setup(store = new MemorySettlementStore()) {
  const state = { time: now, active: false, code: true, allowed: true, balance: 20000n, seqno: 0,
    simulation: true, confirmed: true, sends: 0, traceOverride: undefined };
  const transport = {
    network,
    async walletState(owner) {
      const w = owner.equals(signer.wallet.address) ? signer.wallet : relay.wallet;
      assert(owner.equals(w.address));
      if (w === signer.wallet && !state.active) return { state: "uninitialized", balance: 0n };
      let data = w.init.data;
      if (w === signer.wallet && state.seqno) {
        data = beginCell().storeBit(true).storeUint(state.seqno, 32)
          .storeSlice(w.init.data.beginParse().skip(33)).endCell();
      }
      return { state: "active", balance: 10_000_000_000n, code: state.code ? w.init.code : beginCell().endCell(),
        data, publicKey: w.publicKey, seqno: w === signer.wallet ? state.seqno : 0, signatureAllowed: state.allowed };
    },
    async jettonWallet(master, owner) {
      assert(master.equals(asset));
      if (owner.equals(signer.wallet.address)) return source;
      if (owner.equals(recipient)) return destination;
      throw Error("unknown owner");
    },
    async jettonData() { return { balance: state.balance, owner: signer.wallet.address, master: asset }; },
    async broadcast() { state.sends++; },
    async trace(submission, path) {
      if (!state.confirmed) return undefined;
      return state.traceOverride ? state.traceOverride(makeTrace(submission, path)) : makeTrace(submission, path);
    },
  };
  function makeTrace(submission, path) {
    const rootBody = relayBody(submission), relayMessage = signedParts(rootBody, "external").message;
    const signedBody = relayMessage.body, parts = signedParts(signedBody), transfer = parts.message.body;
    const s = transfer.beginParse();
    s.loadUint(32);
    const query = s.loadUintBig(64), amount = s.loadCoins();
    s.loadAddress();
    const response = s.loadMaybeAddress();
    s.loadBoolean();
    const forward = s.loadCoins(), byRef = s.loadBoolean(), payload = byRef ? s.loadRef() : s.asCell();
    const internalTransfer = beginCell().storeUint(internalTransferOpcode, 32).storeUint(query, 64).storeCoins(amount)
      .storeAddress(path.payer).storeAddress(response).storeCoins(forward).storeBit(true).storeRef(payload).endCell();
    const msg = (from, to, body, lt, value = 0n) => ({
      ...(from ? { source: from } : {}), destination: to, body, value, bounced: false, createdLt: lt,
    });
    const m1 = msg(path.relay, path.payer, signedBody, 1n, relayMessage.info.value.coins);
    const m2 = msg(path.payer, path.source, transfer, 2n, parts.message.info.value.coins);
    const m3 = msg(path.source, path.destination, internalTransfer, 3n);
    const step = (account, incoming, outgoing, i) => ({ account, incoming, outgoing, success: true, fees: 100n,
      hash: i.toString(16).padStart(64, "0") });
    return [step(path.relay, msg(undefined, path.relay, rootBody, 0n), [m1], 1),
      step(path.payer, m1, [m2], 2), step(path.source, m2, [m3], 3), step(path.destination, m3, [], 4)];
  }
  const emulator = { network, async emulate(submission, path) {
    const trace = makeTrace(submission, path);
    if (!state.simulation) trace[3].success = false;
    return trace;
  } };
  const common = { network, assets: [asset.toRawString()], transport, relay, emulator,
    store, now: () => state.time, confirmationTimeoutMs: 2, pollIntervalMs: 1 };
  return { state, transport, client: new PaymentClient({ policy: () => true }).register(tonExact({ ...common, signer })),
    facilitator: new PaymentFacilitator().register(tonExact(common), [network]) };
}
test("TON signs a W5 internal message and confirms the recipient Jetton wallet", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge);
  assert.equal(signer.wallet.init.code.hash().toString("hex"), w5CodeHash);
  const parsed = parseSettlement(payment.payload.settlementBoc);
  assert(parsed.payer.equals(signer.wallet.address)); assert(parsed.init);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const settled = await facilitator.settle(payment, terms);
  assert.equal(settled.success, true); assert.equal(settled.transaction, "4".padStart(64, "0"));
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
  assert.equal(state.sends, 1);
});
test("TON rejects altered signatures, requirements, wallet state and incomplete traces", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge);
  const p = parseSettlement(payment.payload.settlementBoc);
  const body = p.body.beginParse();
  const corrupted = beginCell().storeBits(body.loadBits(body.remainingBits - 1)).storeBit(!body.loadBoolean());
  while (body.remainingRefs) corrupted.storeRef(body.loadRef());
  const bad = structuredClone(payment);
  const wrapper = (await import("x402-typescript/ton")).wrapSigned(p.payer, corrupted.endCell(), p.init);
  bad.payload.settlementBoc = wrapper;
  assert.equal((await facilitator.verify(bad, terms)).isValid, false);
  for (const [field, value] of [["balance", 0n], ["simulation", false], ["time", now + 121]]) {
    const old = state[field]; state[field] = value;
    assert.equal((await facilitator.verify(payment, terms)).isValid, false, field); state[field] = old;
  }
  state.active = true; state.code = false;
  const active = await client.create(challenge).catch(() => undefined);
  assert.equal(active, undefined);
  state.code = true; state.allowed = false;
  const fresh = await client.create(challenge).catch(() => undefined);
  assert.equal(fresh, undefined);
  assert.equal(state.sends, 0);
  assert.equal((await facilitator.verify(payment, { ...terms, amount: "999" })).isValid, false);
});
test("TON resumes a pending relay without signing a second payment", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge);
  state.confirmed = false;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  state.confirmed = true;
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "duplicate_settlement");
  assert.equal(state.sends, 2);
});
test("TON Center emulator sends signed BoCs and rejects incomplete responses", async () => {
  let request;
  const emulator = new TonCenterEmulator(network, "https://example.test/emulate", "key", async (_url, init) => {
    request = init; return Response.json({ is_incomplete: true });
  });
  await assert.rejects(() => emulator.emulate({ boc: "abc", id: "x" }, {}));
  assert.equal(JSON.parse(request.body).ignore_chksig, false);
  assert.equal(request.headers["x-api-key"], "key");
  assert.throws(() => new TonRpc("tvm:-1", {}));
  assert.throws(() => cellFromBase64("not a boc"));
});
const plain = { ...terms, extra: { areFeesSponsored: true } };
const plainChallenge = { ...challenge, accepts: [plain] };
async function handBuilt(req, { value = 12_100_000n, validUntil = now + 115 } = {}) {
  const body = beginCell().storeUint(0x0f8a7ea5, 32).storeUint(0, 64).storeCoins(BigInt(req.amount)).storeAddress(recipient)
    .storeAddress(null).storeBit(false).storeCoins(BigInt(req.extra.forwardTonAmount ?? 0)).storeBit(false).storeBit(false).endCell();
  const message = beginCell().store(storeMessageRelaxed(internal({ to: source, value, bounce: true, body }))).endCell();
  const actions = beginCell().storeRef(beginCell().endCell()).storeUint(0x0ec3c86d, 32).storeUint(1, 8).storeRef(message).endCell();
  const walletId = signer.wallet.init.data.beginParse().skip(33).loadUint(32);
  const unsigned = beginCell().storeUint(0x73696e74, 32).storeUint(walletId, 32).storeUint(validUntil, 32).storeUint(0, 32)
    .storeMaybeRef(actions).storeBit(false).endCell();
  const signed = beginCell().storeSlice(unsigned.beginParse()).storeBuffer(await signer.sign(unsigned), 64).endCell();
  return { x402Version: 2, resource: challenge.resource, accepted: req,
    payload: { asset: req.asset, settlementBoc: wrapSigned(signer.wallet.address, signed, signer.wallet.init) } };
}
test("TON accepts payments built like the reference SDK for as long as they are valid", async () => {
  const { facilitator, state } = setup(), payment = await handBuilt(plain);
  assert.deepEqual(await facilitator.verify(payment, plain), { isValid: true, payer: signer.wallet.address.toRawString() });
  state.time = now + 60;
  assert.equal((await facilitator.verify(payment, plain)).isValid, true);
  assert.equal((await facilitator.settle(payment, plain)).success, true);
});
test("TON client stays inside the reference facilitator's gas, payload and expiry limits", async () => {
  const { client } = setup(), payment = await client.create(plainChallenge);
  const { parts } = parseSettlement(payment.payload.settlementBoc);
  assert(parts.message.info.value.coins <= 30_000_000n);
  assert(parts.validUntil < now + plain.maxTimeoutSeconds);
  const s = parts.message.body.beginParse().skip(96);
  s.loadCoins(); s.loadAddress(); s.loadMaybeAddress(); s.loadBoolean(); s.loadCoins();
  assert.equal(s.loadBoolean(), false);
  assert(s.asCell().equals(beginCell().storeBit(false).endCell()));
});
test("TON relay attaches only the emulated cost and caps what a payer can request", async () => {
  const { client, facilitator, state, transport } = setup(), sent = [];
  transport.broadcast = async (submission) => { sent.push(submission); };
  const payment = await client.create(challenge);
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  const relayed = signedParts(relayBody(sent[0]), "external").message;
  const kept = relayed.info.value.coins - signedParts(relayed.body).message.info.value.coins;
  assert(kept >= 100n && kept <= 1_000_000n, String(kept));
  const greedy = setup().facilitator;
  assert.equal((await greedy.verify(await handBuilt(plain, { value: 31_000_000n }), plain)).isValid, false);
  const forward = { ...plain, extra: { ...plain.extra, forwardTonAmount: "900000000" } };
  assert.equal((await greedy.verify(await handBuilt(forward, { value: 930_000_000n }), forward)).isValid, false);
  const split = { ...plain, extra: { ...plain.extra, splits: [{ payTo: plain.payTo, amount: "1" }] } };
  assert.equal((await greedy.verify(await handBuilt(split), split)).invalidReason, "unsupported_payment_splits");
  assert.equal(state.sends, 0);
});
test("TON frees the payer and relay once a dropped payment has expired", async () => {
  const { client, facilitator, state } = setup(), dropped = await client.create(plainChallenge);
  state.confirmed = false;
  assert.equal((await facilitator.settle(dropped, plain)).errorReason, "settlement_pending");
  state.time += 400;
  const next = await client.create(plainChallenge);
  assert.equal((await facilitator.verify(next, plain)).isValid, true);
  state.confirmed = true;
  assert.equal((await facilitator.settle(next, plain)).success, true);
  assert.equal((await facilitator.settle(next, plain)).errorReason, "duplicate_settlement");
});
test("TON still recovers a payment that confirmed after its expiry was checked", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(plainChallenge);
  state.confirmed = false;
  assert.equal((await facilitator.settle(payment, plain)).errorReason, "settlement_pending");
  Object.assign(state, { time: now + 400, confirmed: true, active: true, seqno: 1 });
  assert.equal((await facilitator.settle(payment, plain)).success, true);
  assert.equal((await facilitator.settle(payment, plain)).errorReason, "duplicate_settlement");
});
test("TON keeps the submission id when the node fails after broadcast", async () => {
  const { client, facilitator, transport } = setup(), payment = await client.create(plainChallenge);
  const { jettonWallet } = transport;
  transport.broadcast = async () => { transport.jettonWallet = async () => { throw Error("node down"); }; };
  const result = await facilitator.settle(payment, plain);
  assert.equal(result.errorReason, "settlement_pending");
  assert.match(result.transaction, /^[0-9a-f]{64}$/);
  transport.jettonWallet = jettonWallet;
  assert.equal((await facilitator.settle(payment, plain)).success, true);
});
test("TON Center emulator reads the live response layout", async () => {
  const { client, facilitator, transport } = setup(), calls = [], trace = transport.trace;
  transport.trace = async (submission, path) => { calls.push([submission, path]); return trace(submission, path); };
  assert.equal((await facilitator.settle(await client.create(plainChallenge), plain)).success, true);
  const [submission, path] = calls[0], steps = await trace(submission, path);
  const b64 = (hex) => Buffer.from(hex, "hex").toString("base64"), account = (a) => a.toRawString().toUpperCase();
  const message = (m) => ({ source: m.source ? account(m.source) : null, destination: account(m.destination),
    value: m.source ? String(m.value) : null, fwd_fee: m.source ? "40" : null, created_lt: m.source ? String(m.createdLt) : null,
    bounced: m.source ? false : null, message_content: { hash: m.body.hash().toString("base64"), body: boc(m.body), decoded: null } });
  const transactions = Object.fromEntries(steps.map((s) => [b64(s.hash), { account: account(s.account), hash: b64(s.hash), total_fees: "100",
    description: { type: "ord", aborted: false, compute_ph: { skipped: false, success: true },
      action: { success: true, valid: true, no_funds: false, skipped_actions: 0 } },
    in_msg: message(s.incoming), out_msgs: s.outgoing.map(message) }]));
  const node = steps.reduceRight((child, s) => ({ tx_hash: b64(s.hash), in_msg_hash: "", children: child ? [child] : [] }), undefined);
  const emulator = new TonCenterEmulator(network, "https://example.test/api/emulate/v1/emulateTrace", undefined,
    async () => Response.json({ mc_block_seqno: 1, trace: node, transactions, is_incomplete: false }));
  const result = await emulator.emulate(submission, path);
  assert.deepEqual(result.map((s) => s.hash), steps.map((s) => s.hash));
  assert.equal(result[1].outgoing[0].forwardFee, 40n);
});
test("TON completes a purchase whose payment landed after the first answer", async () => {
  const { state, client, facilitator } = setup(), server = new ResourceServer(facilitator).register(tonExact({ network }));
  const payment = await client.create(challenge); let runs = 0;
  const buy = () => server.execute(challenge, payment, () => ++runs);
  state.confirmed = false;
  const first = await buy();
  assert.equal(first.settlement.errorReason, "settlement_pending");
  state.confirmed = true;
  assert.equal((await buy()).status, "ok");
  assert.equal((await buy()).required.error, "duplicate_settlement");
  assert.equal(runs, 2);
});
test("TON frees a payment that could not be recorded before the broadcast", async () => {
  for (const failing of [1, 2]) {
    let writes = 0;
    const store = new class extends MemorySettlementStore {
      async markPending(...record) { if (++writes === failing) throw new Error("store offline"); return super.markPending(...record); }
    }();
    const { state, client, facilitator } = setup(store), payment = await client.create(challenge);
    assert.equal((await facilitator.settle(payment, terms)).success, false);
    assert.equal(state.sends, 0);
    const retried = await facilitator.settle(payment, terms);
    assert.equal(retried.success, true, retried.errorReason);
  }
});
