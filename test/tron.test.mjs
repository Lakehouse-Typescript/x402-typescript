import test from "node:test";
import assert from "node:assert/strict";
import { TronWeb, utils } from "tronweb";
import { decodeFunctionData, hashTypedData } from "viem";
import { PaymentClient, PaymentError, PaymentFacilitator, MemorySettlementStore, ResourceServer } from "x402-typescript/core";
import {
  abi, authorizationData, deployments, permitData, tronAddress, tronHex, tronExact, tronPrivateKeySigner, TronRpc, tronTransferEvidence,
} from "x402-typescript/tron";

const key = (n) => "0x" + n.toString(16).padStart(64, "0");
const buyerKey = tronPrivateKeySigner(key(1)), sponsor = tronPrivateKeySigner(key(2));
const recipient = tronPrivateKeySigner(key(3)).address, asset = tronAddress("55".repeat(20));
const network = "tron:3448148188", now = 1_700_000_000;
const base = { scheme: "exact", network, asset, payTo: recipient, amount: "1234567", maxTimeoutSeconds: 120 };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });
const topic = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const word = (x) => x.replace(/^0x/, "").padStart(64, "0");
const log = (from, to, amount) => ({ address: tronHex(asset).slice(2),
  topics: [topic, word(from), word(to)], data: word(BigInt(amount).toString(16)) });

function setup() {
  const state = { time: now, block: now, chain: 3448148188, balance: 999999999n, allowance: 999999999n,
    nonce: 0n, broadcasts: 0, receipt: true, ready: true, logs: undefined, call: undefined };
  const transport = {
    async chainId() { return state.chain; }, async blockTime() { return state.block; },
    async read(call) {
      const { functionName } = decodeFunctionData({ abi, data: call.data });
      const n = ({ balanceOf: state.balance, allowance: state.allowance, authorizationState: state.nonce,
        nonceBitmap: state.nonce })[functionName];
      if (n === undefined) throw new Error("unknown read");
      return "0x" + n.toString(16).padStart(64, "0");
    },
    async simulate(call) { state.call = call; return { energy: 10 }; },
    async ready() { return state.ready; },
    async prepare(call) { state.call = call; return { id: "ab".repeat(32), transaction: call }; },
    async broadcast() { state.broadcasts++; },
    async receipt(id) {
      if (!state.receipt) return undefined;
      return { id, blockNumber: 123, receipt: { result: "SUCCESS" },
        log: state.logs ?? [log(tronHex(buyerKey.address), tronHex(recipient), base.amount)] };
    },
  };
  const opts = { network, transport, now: () => state.time, assets: [asset], store: new MemorySettlementStore(),
    confirmationTimeoutMs: 2, pollIntervalMs: 1, signer: sponsor };
  const facilitator = new PaymentFacilitator().register(tronExact(opts), [network]);
  const buyer = new PaymentClient({ policy: () => true }).register(tronExact({ ...opts, signer: buyerKey }));
  return { state, transport, facilitator, buyer };
}
const terms = (method) => ({ ...base, extra: method === "tip3009"
  ? { assetTransferMethod: method, name: "Example Token", version: "1" } : { assetTransferMethod: method } });

test("TRON addresses and TIP-712 hashes agree with TronWeb", async () => {
  assert.equal(buyerKey.address, "TMVQGm1qAQYVdetCeGRRkTWYYrLXuHK2HC");
  assert.equal(tronAddress(tronHex(buyerKey.address)), buyerKey.address);
  assert.throws(() => tronHex(buyerKey.address.slice(0, -1) + "1"));
  const { buyer } = setup();
  for (const method of ["tip3009", "permit2"]) {
    const req = terms(method), p = (await buyer.create(challenge(req))).payload;
    const data = method === "tip3009" ? authorizationData(req, p.authorization) : permitData(req, p.permit2Authorization);
    assert.equal(hashTypedData(data), utils.typedData.hashTypedData(data.domain, data.types, data.message));
    assert.equal(utils.typedData.verifyTypedData(data.domain, data.types, data.message, p.signature).toLowerCase(),
      tronHex(buyerKey.address));
  }
  assert.equal(tronHex(deployments[network].permit2).length, 42);
});

test("TRON settles exact TIP-3009 and Permit2 payments once", async () => {
  for (const method of ["tip3009", "permit2"]) {
    const { state, buyer, facilitator } = setup(), req = terms(method);
    const payment = await buyer.create(challenge(req));
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    const result = await facilitator.settle(payment, req);
    assert.equal(result.success, true);
    assert.equal(result.payer, buyerKey.address);
    assert.equal(result.transaction, "ab".repeat(32));
    assert.equal((await facilitator.settle(payment, req)).errorReason, "duplicate_settlement");
    assert.equal(state.broadcasts, 1);
    assert.equal(decodeFunctionData({ abi, data: state.call.data }).functionName,
      method === "tip3009" ? "transferWithAuthorization" : "settle");
  }
});

test("TRON checks terms, signature canonicality, chain state and time", async () => {
  const { state, buyer, facilitator } = setup(), req = terms("permit2");
  const payment = await buyer.create(challenge(req));
  for (const change of [
    (p) => { p.payload.permit2Authorization.spender = tronHex(recipient); },
    (p) => { p.payload.permit2Authorization.witness.to = tronHex(sponsor.address); },
    (p) => { p.payload.permit2Authorization.permitted.amount = "1"; },
    (p) => { p.payload.signature = p.payload.signature.slice(0, -2) + "00"; },
    (p) => {
      const sig = p.payload.signature, order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
      p.payload.signature = sig.slice(0, 66) + (order - BigInt("0x" + sig.slice(66, 130))).toString(16).padStart(64, "0") +
        (sig.endsWith("1b") ? "1c" : "1b");
    },
  ]) {
    const bad = structuredClone(payment); change(bad);
    assert.equal((await facilitator.verify(bad, req)).isValid, false);
  }
  for (const [field, value] of [["chain", 1], ["block", now - 31], ["balance", 0n], ["allowance", 0n],
    ["nonce", (1n << 256n) - 1n], ["ready", false], ["time", now + 116]]) {
    const old = state[field]; state[field] = value;
    assert.equal((await facilitator.verify(payment, req)).isValid, false, field); state[field] = old;
  }
  assert.equal(state.broadcasts, 0);
});

test("TRON reconciles pending transactions and requires exactly one matching transfer", async () => {
  const { state, buyer, facilitator } = setup(), req = terms("tip3009"), payment = await buyer.create(challenge(req));
  state.receipt = false;
  const first = await facilitator.settle(payment, req);
  assert.equal(first.errorReason, "settlement_pending"); assert.match(first.transaction, /^[0-9a-f]{64}$/);
  state.time += 500; state.receipt = true;
  assert.equal((await facilitator.settle(payment, req)).success, true); assert.equal(state.broadcasts, 1);
  const match = log(tronHex(buyerKey.address), tronHex(recipient), base.amount);
  assert.equal(tronTransferEvidence({ log: [match, match] }, asset, tronHex(buyerKey.address), recipient, BigInt(base.amount)), false);
  assert.equal(tronTransferEvidence({ log: [match, { ...match, data: word("1") }] }, asset,
    tronHex(buyerKey.address), recipient, BigInt(base.amount)), false);
});

test("TRON lets one of two concurrent settlements of a payment succeed", async () => {
  const { state, transport, buyer, facilitator } = setup(), req = terms("tip3009"), payment = await buyer.create(challenge(req));
  let sent; const broadcast = new Promise((resolve) => { sent = resolve; });
  let go; const gate = new Promise((resolve) => { go = resolve; });
  transport.broadcast = async () => { state.broadcasts++; sent(); await gate; };
  const first = facilitator.settle(payment, req);
  await broadcast;
  const second = await facilitator.settle(payment, req);
  go();
  const results = [await first, second];
  assert.equal(results.filter((r) => r.success).length, 1);
  assert.equal(results.find((r) => !r.success).errorReason, "duplicate_settlement");
  assert.equal(state.broadcasts, 1);
});

test("TRON reports the error codes of the TRON binding", async () => {
  const { state, buyer, facilitator } = setup(), reason = async (p, req) => (await facilitator.verify(p, req)).invalidReason;
  for (const [method, expired] of [["tip3009", "invalid_exact_tron_payload_authorization_valid_before"], ["permit2", "permit2_deadline_expired"]]) {
    const req = terms(method), payment = await buyer.create(challenge(req));
    state.time = state.block = now + 121;
    assert.equal(await reason(payment, req), expired);
    state.time = state.block = now + 115;
    assert.equal(await reason(payment, req), "authorization_window_insufficient");
    state.time = state.block = now;
    const short = structuredClone(payment); short.payload.signature = "0x1234";
    assert.equal(await reason(short, req), "invalid_exact_tron_payload_signature");
    state.chain = 1; assert.equal(await reason(payment, req), "chain_read_failed"); state.chain = 3448148188;
    for (const change of [{ payTo: "T" + "1".repeat(33) }, { amount: "0x1" }, { extra: { ...req.extra, splits: [{ payTo: recipient, amount: "1" }] } }]) {
      const bad = { ...req, ...change };
      assert.equal(await reason({ ...payment, accepted: bad }, bad), change.extra ? "unsupported_payment_splits" : "invalid_payment_requirements");
    }
  }
});

test("TRON accepts a payer whose clock runs ahead", async () => {
  const { state, buyer, facilitator } = setup(), req = terms("tip3009");
  state.time = now + 10;
  const payment = await buyer.create(challenge(req));
  state.time = now;
  assert.equal((await facilitator.verify(payment, req)).isValid, true);
});

test("TRON frees a payment whose transaction was refused before submission", async () => {
  const { state, transport, buyer, facilitator } = setup(), req = terms("tip3009"), payment = await buyer.create(challenge(req));
  const { broadcast } = transport;
  transport.broadcast = async () => { throw new PaymentError("facilitator_unavailable"); };
  const refused = await facilitator.settle(payment, req);
  assert.equal(refused.errorReason, "facilitator_unavailable"); assert.equal(refused.transaction, "");
  transport.broadcast = broadcast;
  assert.equal((await facilitator.settle(payment, req)).success, true);
  assert.equal(state.broadcasts, 1);
});

function node(answers) {
  const tronWeb = new TronWeb({ fullHost: "http://127.0.0.1:1" });
  tronWeb.fullNode.request = async (path) => answers[path];
  tronWeb.trx.getCurrentRefBlockParams = async () => ({ ref_block_bytes: "d288", ref_block_hash: "3d967eb6815e8e04",
    expiration: Date.now() + 60_000, timestamp: Date.now() });
  return new TronRpc({ tronWeb, jsonRpcUrl: "http://127.0.0.1:1", signer: sponsor, feeLimit: 10_000_000 });
}
const transferCall = { contract: asset, selector: "transfer(address,uint256)", data: "0xa9059cbb" + word(tronHex(recipient)) + word("1") };

test("TRON RPC detects reverted calls on nodes that only report the failed status", async () => {
  const path = "wallet/triggerconstantcontract", reverted = { result: { result: true, message: "524556455254" }, energy_used: 8624, constant_result: [""] };
  for (const ret of [{ ret: "FAILED" }, { ret: "FAILED", contractRet: "REVERT" }]) {
    const rpc = node({ [path]: { ...reverted, transaction: { ret: [ret] } } });
    await assert.rejects(() => rpc.simulate(transferCall), { code: "simulation_reverted" });
    await assert.rejects(() => rpc.read(transferCall), { code: "chain_read_failed" });
  }
  const ok = node({ [path]: { result: { result: true }, energy_used: 5, constant_result: [word("7")], transaction: { ret: [{}] } } });
  assert.deepEqual(await ok.simulate(transferCall), { energy: 5 });
  assert.equal(await ok.read(transferCall), "0x" + word("7"));
});

test("TRON RPC checks the fee limit against all energy, including staked energy", async () => {
  const answers = { "wallet/getaccount": { address: "41" + tronHex(sponsor.address).slice(2), balance: 50_000_000 },
    "wallet/getaccountresource": { EnergyLimit: 1_000_000 }, "wallet/getchainparameters": { chainParameter: [{ key: "getEnergyFee", value: 100 }] } };
  assert.equal(await node(answers).ready(90_000), true);
  assert.equal(await node(answers).ready(110_000), false);
});

test("TRON RPC separates refused broadcasts from uncertain ones", async () => {
  const path = "wallet/broadcasttransaction";
  for (const [answer, refused] of [[{ code: "SERVER_BUSY", txid: "" }, true], [{ code: "SIGERROR" }, true],
    [{ code: "DUP_TRANSACTION_ERROR" }, false], [{ code: "OTHER_ERROR" }, false], [{ result: true }, false]]) {
    const rpc = node({ [path]: answer }), prepared = await rpc.prepare(transferCall);
    if (refused) await assert.rejects(() => rpc.broadcast(prepared), { code: "facilitator_unavailable" }, answer.code);
    else await rpc.broadcast(prepared);
  }
});

test("TRON completes a purchase whose payment landed after the first answer", async () => {
  const { state, buyer, facilitator } = setup(), req = terms("tip3009"), required = challenge(req);
  const server = new ResourceServer(facilitator).register(tronExact({ network })), payment = await buyer.create(required); let runs = 0;
  const buy = () => server.execute(required, payment, () => ++runs);
  state.receipt = false;
  assert.equal((await buy()).settlement.errorReason, "settlement_pending");
  state.receipt = true; state.nonce = 1n;
  assert.equal((await buy()).status, "ok");
  assert.equal((await buy()).required.error, "duplicate_settlement");
  assert.deepEqual([runs, state.broadcasts], [2, 1]);
});

test("TRON does not take a sent transaction for another payment under the same nonce", async () => {
  const { state, buyer, facilitator } = setup(), req = terms("tip3009"), payment = await buyer.create(challenge(req));
  state.receipt = false;
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
  const other = { ...req, amount: "1" }, authorization = { ...payment.payload.authorization, value: "1" };
  const second = { ...payment, accepted: other, payload: { authorization, signature: await buyerKey.signTypedData(authorizationData(other, authorization)) } };
  assert.equal((await facilitator.verify(second, other)).invalidReason, "duplicate_settlement");
  assert.equal((await facilitator.settle(second, other)).errorReason, "duplicate_settlement");
  state.receipt = true;
  assert.equal((await facilitator.settle(payment, req)).success, true);
});
