import test from "node:test";
import assert from "node:assert/strict";
import { ec, hash, transaction } from "starknet";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import {
  StarknetAccountExecutor, StarknetRpc, StarknetRpcError, chains, messageHash, parseOutside, starknetExact,
  starknetKeySigner, transferEvent, typed,
} from "x402-typescript/starknet";

const network = "starknet:SN_SEPOLIA", chain = chains[network], now = 1_700_000_000;
const payer = "0xabc", executor = "0x123", asset = "0x456", recipient = "0x789", key = "0x12345";
const signer = starknetKeySigner(payer, key), publicKey = ec.starkCurve.getPublicKey(key);
const terms = { scheme: "exact", network, asset, payTo: recipient, amount: "123456789012345678901234567890123456789",
  maxTimeoutSeconds: 120, extra: { feePayer: executor } };
const challenge = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };
const hex = (n) => "0x" + BigInt(n).toString(16);
const value = BigInt(terms.amount), low = value & ((1n << 128n) - 1n), high = value >> 128n;
const event = { keys: [hex(transferEvent), payer, recipient], data: [hex(low), hex(high)] };
function setup() {
  const state = { time: now, chain, nonce: true, balance: value, deployed: true, valid: true, events: [event],
    receipt: true, sends: 0, simulation: true, built: 0 };
  const e = { address: executor, async build(call) {
    state.built++;
    assert.equal(call.entrypoint, "execute_from_outside_v2");
    return { id: "0x999", transaction: { call } };
  } };
  const transport = {
    async chainId() { return state.chain; },
    async classHash() { if (!state.deployed) throw new StarknetRpcError(20); return "0x1234"; },
    async call(account, entrypoint, calldata) {
      if (entrypoint === "is_valid_signature") {
        const [, len, r, s] = calldata;
        const valid = Number(len) === 2 && ec.starkCurve.verify(new ec.starkCurve.Signature(BigInt(r), BigInt(s)),
          calldata[0], publicKey);
        return [state.valid && valid ? "0x56414c4944" : "0x0"];
      }
      if (entrypoint === "is_valid_outside_execution_nonce") return [state.nonce ? "0x1" : "0x0"];
      if (entrypoint === "balance_of") return [hex(state.balance & ((1n << 128n) - 1n)), hex(state.balance >> 128n)];
      throw new StarknetRpcError(21);
    },
    async simulate() {
      const trace = { contract_address: payer, calls: [{ contract_address: asset, events: state.events, calls: [] }], events: [] };
      return [{ transaction_trace: { execute_invocation: state.simulation ? trace : { revert_reason: "reverted" } } }];
    },
    async broadcast() { state.sends++; },
    async receipt(id) {
      return state.receipt ? { transaction_hash: id, block_number: 1, finality_status: "ACCEPTED_ON_L2",
        execution_status: "SUCCEEDED", events: state.events.map((e) => ({ from_address: asset, ...e })) } : undefined;
    },
  };
  const common = { network, executor: e, transport, store: new MemorySettlementStore(), now: () => state.time,
    confirmationTimeoutMs: 2, pollIntervalMs: 1 };
  const client = new PaymentClient({ policy: () => true }).register(starknetExact({ ...common, signer }));
  const facilitator = new PaymentFacilitator().register(starknetExact(common), [network]);
  return { state, client, facilitator, transport };
}

test("Starknet SNIP-9 signs canonical typed data and settles one exact transfer", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  const data = payment.payload.outsideExecution.typedData;
  assert.equal(data.domain.version, "2");
  assert.equal(data.domain.revision, "1");
  assert.equal(parseOutside(data, chain).quantity, value);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await facilitator.settle(payment, terms);
  assert.equal(result.success, true); assert.equal(result.payer, payer);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
  assert.equal(state.sends, 1);
});

test("Starknet rejects altered typed data, caller, signature, state and time", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  for (const change of [
    (d) => { d.domain.chainId = "SN_MAIN"; }, (d) => { d.domain.extra = "x"; },
    (d) => { d.message.Caller = "0x111"; }, (d) => { d.message.Calls.push(d.message.Calls[0]); },
    (d) => { d.message.Calls[0].Calldata[0] = "0x111"; }, (d) => { d.message.Calls[0].Calldata[1] = "0x1"; },
    (d) => { d.types.Call[0].type = "felt"; }, (d) => { d.message["Execute Before"] = "1"; },
  ]) {
    const bad = structuredClone(payment); change(bad.payload.outsideExecution.typedData);
    assert.equal((await facilitator.verify(bad, terms)).isValid, false);
  }
  for (const [field, bad] of [["deployed", false], ["valid", false], ["nonce", false], ["balance", 0n],
    ["chain", chains["starknet:SN_MAIN"]], ["simulation", false], ["time", now + 31]]) {
    const old = state[field]; state[field] = bad;
    assert.equal((await facilitator.verify(payment, terms)).isValid, false, field); state[field] = old;
  }
  assert.equal(state.sends, 0);
});

test("Starknet compares felts numerically and accepts legacy transfer event layout", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  const data = payment.payload.outsideExecution.typedData;
  data.domain.chainId = "SN_SEPOLIA"; data.message.Caller = "0x000123";
  data.message.Calls[0].To = "0x000456"; data.message.Calls[0].Calldata[0] = "0x000789";
  state.events = [{ keys: [hex(transferEvent)], data: [payer, recipient, hex(low), hex(high)] },
    { keys: [hex(transferEvent), "0x999", recipient], data: ["0x1", "0x0"] }];
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  state.events.push(event);
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "simulation_failed");
  state.events = [{ keys: [hex(transferEvent)], data: ["0x1"] }];
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "simulation_failed");
});

test("Starknet reconciles pending submissions without reusing the executor nonce", async () => {
  const { state, client, facilitator } = setup(), first = await client.create(challenge), second = await client.create(challenge);
  state.receipt = false;
  const result = await facilitator.settle(first, terms);
  assert.equal(result.errorReason, "settlement_pending");
  assert.equal((await facilitator.settle(second, terms)).errorReason, "facilitator_unavailable");
  state.time += 200; state.receipt = true;
  assert.equal((await facilitator.settle(first, terms)).success, true);
  state.time = now;
  assert.equal((await facilitator.settle(second, terms)).success, true);
  assert.equal(state.sends, 2);
});

test("Starknet executor caps fees and hashes the actual v3 invocation", async () => {
  const bounds = { l1_gas: { max_amount: 1n, max_price_per_unit: 2n },
    l2_gas: { max_amount: 3n, max_price_per_unit: 4n },
    l1_data_gas: { max_amount: 5n, max_price_per_unit: 6n } };
  const call = { contractAddress: payer, entrypoint: "execute_from_outside_v2", calldata: ["1", "2"] };
  const account = { address: executor, cairoVersion: "1", provider: { async getChainId() { return chain; } },
    async getSignedTransaction() {
      return { version: "0x3", sender_address: executor, type: "INVOKE", tip: "0x0", paymaster_data: [],
        account_deployment_data: [], nonce_data_availability_mode: "L1", fee_data_availability_mode: "L1",
        calldata: transaction.getExecuteCalldata([call], "1"), signature: ["0x1", "0x2"], nonce: "0x3",
        resource_bounds: Object.fromEntries(Object.entries(bounds).map(([k, v]) => [k,
          { max_amount: hex(v.max_amount), max_price_per_unit: hex(v.max_price_per_unit) }])) };
    } };
  assert.throws(() => new StarknetAccountExecutor(account, network, bounds, 1n));
  const tx = await new StarknetAccountExecutor(account, network, bounds, 44n).build(call);
  assert.match(tx.id, /^0x[0-9a-f]+$/);
  account.getSignedTransaction = async () => ({ ...(await Promise.resolve({})), version: "0x2" });
  await assert.rejects(() => new StarknetAccountExecutor(account, network, bounds, 44n).build(call));
});

test("Starknet RPC preserves structured failures and uses accepted block reads", async () => {
  const calls = [], rpc = new StarknetRpc("https://rpc.example.test", async (_url, init) => {
    const request = JSON.parse(init.body); calls.push(request);
    return Response.json({ jsonrpc: "2.0", id: 1, ...(request.method === "starknet_getTransactionReceipt"
      ? { error: { code: 29, message: "not found" } } : { result: chain }) });
  });
  assert.equal(await rpc.chainId(), chain);
  assert.equal(await rpc.receipt("0x1"), undefined);
  assert.equal(calls[0].method, "starknet_chainId");
  const d = typed(chain, executor, 1n, 1n, BigInt(now + 120), asset, recipient, value);
  assert.match(messageHash(d, payer), /^0x[0-9a-f]+$/);
  assert.equal(BigInt(hash.getSelectorFromName("transfer")), BigInt(parseOutside(d, chain).data.message.Calls[0].Selector));
});

test("Starknet lets one of two concurrent settlements of a payment succeed", async () => {
  const { state, client, facilitator, transport } = setup(), payment = await client.create(challenge);
  let second;
  transport.broadcast = async () => { state.sends++; second = facilitator.settle(payment, terms); await new Promise((r) => setTimeout(r, 20)); };
  const results = [await facilitator.settle(payment, terms), await second];
  assert.deepEqual(results.map((r) => r.success).sort(), [false, true]);
  assert.equal(results.find((r) => !r.success).errorReason, "duplicate_settlement");
  assert.equal(state.sends, 1);
  assert.equal((await facilitator.settle(await client.create(challenge), terms)).success, true);
});

test("Starknet frees the payment and executor after a rejected or expired broadcast", async () => {
  const { state, client, facilitator, transport } = setup(), first = await client.create(challenge), second = await client.create(challenge);
  const accept = transport.broadcast;
  transport.broadcast = async () => { throw new StarknetRpcError(54); };
  state.receipt = false;
  const rejected = await facilitator.settle(first, terms);
  assert.equal(rejected.errorReason, "unexpected_settle_error");
  assert.equal(rejected.transaction, "");
  transport.broadcast = async () => { throw new StarknetRpcError(-1); };
  assert.equal((await facilitator.settle(first, terms)).errorReason, "settlement_pending");
  assert.equal((await facilitator.settle(second, terms)).errorReason, "facilitator_unavailable");
  transport.broadcast = accept; state.receipt = true; state.time += 400;
  assert.equal((await facilitator.settle(await client.create(challenge), terms)).success, true);
});

test("Starknet separates unreadable simulations from failed ones and ignores reverted frames", async () => {
  const { state, client, facilitator, transport } = setup(), payment = await client.create(challenge), simulate = transport.simulate;
  for (const trace of [{}, { execute_invocation: {} }, { execute_invocation: { contract_address: payer, events: "x", calls: [] } }]) {
    transport.simulate = async () => [{ transaction_trace: trace }];
    assert.equal((await facilitator.verify(payment, terms)).invalidReason, "unexpected_verify_error");
  }
  const frame = (extra) => ({ contract_address: asset, events: [event], calls: [], ...extra });
  const run = async (calls) => {
    transport.simulate = async () => [{ transaction_trace: { execute_invocation: { contract_address: payer, events: [], calls } } }];
    return (await facilitator.verify(payment, terms)).invalidReason;
  };
  assert.equal(await run([frame({ is_reverted: true })]), "simulation_failed");
  assert.equal(await run([frame(), frame({ is_reverted: true })]), undefined);
  transport.simulate = simulate; state.simulation = false;
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "simulation_failed");
  state.simulation = true;
  const early = structuredClone(payment); early.payload.outsideExecution.typedData.message["Execute After"] = String(now);
  assert.equal((await facilitator.verify(early, terms)).invalidReason, "invalid_payload");
  const split = { ...terms, extra: { ...terms.extra, splits: [{ recipient: payer, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
});

test("Starknet completes a purchase whose payment landed after the first answer", async () => {
  const { state, client, facilitator } = setup(), server = new ResourceServer(facilitator).register(starknetExact({ network }));
  const payment = await client.create(challenge); let runs = 0;
  const buy = () => server.execute(challenge, payment, () => ++runs);
  state.receipt = false;
  assert.equal((await buy()).settlement.errorReason, "settlement_pending");
  state.receipt = true; state.nonce = false;
  assert.equal((await buy()).status, "ok");
  assert.equal((await buy()).required.error, "duplicate_settlement");
  assert.deepEqual([runs, state.sends], [2, 1]);
});

test("Starknet reports a sent payment only to the payload that was sent", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  state.receipt = false;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.receipt = true; state.nonce = false;
  const forged = structuredClone(payment), other = { ...terms, payTo: "0x666", amount: "1" };
  forged.payload.outsideExecution.signature = ["0x1", "0x2"];
  const { Nonce } = payment.payload.outsideExecution.typedData.message, changed = structuredClone(forged);
  changed.accepted = other;
  changed.payload.outsideExecution.typedData = typed(chain, executor, BigInt(Nonce), 1n, BigInt(now + 120), asset, other.payTo, 1n);
  for (const [attempt, req] of [[forged, terms], [changed, other]]) {
    assert.equal((await facilitator.verify(attempt, req)).invalidReason, "duplicate_settlement");
    assert.equal((await facilitator.settle(attempt, req)).errorReason, "duplicate_settlement");
  }
  assert.equal((await facilitator.settle(payment, terms)).success, true);
});
