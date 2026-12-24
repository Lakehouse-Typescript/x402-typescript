import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import {
  concatHex, decodeFunctionData, encodeAbiParameters, encodeEventTopics, hashTypedData, parseAbi, parseSignature, recoverTypedDataAddress,
  serializeCompactSignature, signatureToCompactSignature, toHex, verifyTypedData, zeroAddress,
} from "viem";
import { PaymentClient, PaymentError, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { evmMechanism, viemSigner } from "x402-typescript/evm";
import {
  BatchResourceServer, MemoryBatchStore, batchAbi, batchContract, batchEvm, channelId, channelSalt, claimData, refundData, voucherData,
} from "x402-typescript/batch-evm";

const key = (n) => privateKeyToAccount("0x" + n.repeat(64));
const payer = key("1"), receiver = key("2"), operator = key("3"), authorizer = key("4"), refunder = key("5");
const token = "0x0000000000000000000000000000000000000001", network = "eip155:1", now = 1800000000;
const prefix = "invalid_batch_settlement_evm_";
const events = parseAbi(["event Refunded(bytes32 indexed channelId,address indexed sender,uint128 amount)",
  "event Deposited(bytes32 indexed channelId,address indexed sender,uint128 amount,uint128 newBalance)"]);
const required = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [terms] });

function transport(state = {}) {
  const chain = { balance: 1000n, claimed: 0n, withdrawal: 0, nonce: 0n, ...state };
  const calls = [];
  const rpc = { chain, calls, sender: operator.address,
    async chainId() { return 1; },
    async read({ functionName }) {
      if (functionName === "channels") return [chain.balance, chain.claimed];
      if (functionName === "pendingWithdrawals") return [0n, chain.withdrawal];
      if (functionName === "refundNonce") return chain.nonce;
      return 100000n;
    },
    async simulate() {},
    async send(call) { calls.push(call); return "0x" + String(calls.length).padStart(64, "0"); },
    async confirm() { return "success"; },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }),
    async code() { return undefined; },
  };
  return rpc;
}
function terms(extra = {}) {
  return { scheme: "batch-settlement", network, asset: token, payTo: receiver.address, amount: "100", maxTimeoutSeconds: 60,
    extra: { name: "Token", version: "2", receiverAuthorizer: receiver.address, withdrawDelay: 900, ...extra } };
}
function channel(req, patch = {}) {
  return { payer: payer.address, payerAuthorizer: zeroAddress, receiver: receiver.address, receiverAuthorizer: req.extra.receiverAuthorizer,
    token, withdrawDelay: 900, salt: channelSalt(req), ...patch };
}
async function voucher(config, ceiling, signer = payer) {
  const id = channelId(network, config);
  return { channelId: id, maxClaimableAmount: String(ceiling), signature: await signer.signTypedData(voucherData(network, id, String(ceiling))) };
}
async function pay(req, type, config, ceiling, extra = {}) {
  return { x402Version: 2, accepted: req, payload: { type, channelConfig: config, voucher: await voucher(config, ceiling), ...extra } };
}
const deposit = (amount) => ({ amount: String(amount), authorization: { erc3009Authorization: {
  validAfter: "0", validBefore: String(now + 60), salt: "0x" + "07".repeat(32), signature: "0x" + "11".repeat(65) } } });
const facilitatorFor = (options) => new PaymentFacilitator().register(batchEvm({ network, now: () => now, ...options }), [network]);
const names = (call) => decodeFunctionData({ abi: batchAbi, data: call }).functionName;

test("unsigned self-managed refunds require an authenticated caller", async () => {
  const req = terms({ receiverAuthorizer: authorizer.address }), rpc = transport();
  const payment = await pay(req, "refund", channel(req), 0);
  const open = await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer) }).settle(payment, req);
  assert.equal(open.errorReason, prefix + "delegated_settle_unauthenticated");
  assert.equal(rpc.calls.length, 0);
  const seen = [];
  const allowed = await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer),
    authorizeOperation: async (type) => { seen.push(type); return true; } }).settle(payment, req);
  assert.equal(allowed.success, true, JSON.stringify(allowed));
  assert.deepEqual(seen, ["refund"]);
});

test("a refund that signs only the refund cannot borrow the facilitator's claim signature", async () => {
  const req = terms({ receiverAuthorizer: authorizer.address }), rpc = transport(), config = channel(req);
  const payment = await pay(req, "refund", config, 300, { amount: "700", refundNonce: "0" });
  payment.payload.refundAuthorizerSignature = await authorizer.signTypedData(refundData(network, channelId(network, config), "0", "700"));
  const result = await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer) }).settle(payment, req);
  assert.equal(result.errorReason, prefix + "delegated_settle_unauthenticated");
  assert.equal(rpc.calls.length, 0);
});

test("an in-process server signs its own refunds and sends the completed payload", async () => {
  const req = terms(), rpc = transport({ balance: 1000n, claimed: 100n }), config = channel(req);
  const mechanism = batchEvm({ network, now: () => now, transport: rpc, receiverSigner: viemSigner(receiver) });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const store = new MemoryBatchStore();
  await store.update(network + ":" + batchContract.toLowerCase() + ":" + channelId(network, config),
    async () => ({ record: { charged: "300", chargeCount: 1 }, result: undefined }));
  let settled;
  const port = { supported: () => facilitator.supported(), verify: (...a) => facilitator.verify(...a),
    settle: (...a) => { settled = a[0].payload; return facilitator.settle(...a); } };
  const result = await new BatchResourceServer(port, store).register(mechanism).execute(required(req), await pay(req, "refund", config, 300), () => assert.fail());
  assert.equal(result.status, "operation", JSON.stringify(result));
  assert.equal(result.settlement.amount, "700");
  assert.equal(settled.amount, "700");
  assert.equal(settled.refundNonce, "0");
  assert.deepEqual(settled.claims, [{ voucher: { channel: config, maxClaimableAmount: "300" }, signature: settled.voucher.signature, totalClaimed: "300" }]);
  assert.deepEqual(rpc.calls[0].args[0].map(names), ["claimWithSignature", "refundWithSignature"]);
});

const managedTerms = (extra = {}) => terms({ receiverAuthorizer: authorizer.address, voucherManager: "facilitator", refundAuthorizer: refunder.address, ...extra });
function managed(rpc, extra = {}) {
  const store = new MemoryBatchStore();
  return { store, facilitator: facilitatorFor({ transport: rpc, store, receiverSigner: viemSigner(authorizer),
    managed: { receiverAuthorizer: authorizer.address, withdrawDelay: 900 }, ...extra }) };
}

test("managed refunds require the server's refund signature even when the facilitator holds a refund signer", async () => {
  const req = managedTerms(), rpc = transport();
  const { facilitator } = managed(rpc, { refundSigner: viemSigner(refunder) });
  const result = await facilitator.settle(await pay(req, "refund", channel(req), 0), req);
  assert.equal(result.errorReason, prefix + "refund_authorizer_signature");
  assert.equal(rpc.calls.length, 0);
});

test("managed refunds settle through the resource server's reservation", async () => {
  const req = managedTerms(), rpc = transport(), config = channel(req);
  const { facilitator, store } = managed(rpc);
  const server = new ResourceServer(facilitator).register(batchEvm({ network, now: () => now, refundSigner: viemSigner(refunder) }));
  const paid = await server.execute(required(req), await pay(req, "voucher", config, 100), () => "ok", { amount: () => "40" });
  assert.equal(paid.status, "ok", JSON.stringify(paid));
  assert.equal(paid.settlement.extra.chargeCount, 1);
  const result = await server.execute(required(req), await pay(req, "refund", config, 40), () => assert.fail());
  assert.equal(result.status, "operation", JSON.stringify(result));
  assert.equal(result.settlement.amount, "960");
  assert.equal(result.settlement.extra.chargeCount, 0);
  assert.deepEqual(rpc.calls[0].args[0].map(names), ["claimWithSignature", "refundWithSignature"]);
  await store.update(network + ":" + batchContract.toLowerCase() + ":" + channelId(network, config),
    async (record) => { assert.equal(record.pending, undefined); return { record, result: undefined }; });
});

test("vouchers accept only the signature form the contract accepts", async () => {
  const req = terms(), config = channel(req), good = await pay(req, "voucher", config, 100);
  const facilitator = facilitatorFor({ transport: transport() });
  assert.equal((await facilitator.verify(good, req)).isValid, true);
  const sig = good.payload.voucher.signature, parsed = parseSignature(sig);
  const order = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
  const forms = { parity: sig.slice(0, 130) + (parsed.yParity ? "01" : "00"), compact: serializeCompactSignature(signatureToCompactSignature(parsed)),
    highS: parsed.r + toHex(order - BigInt(parsed.s), { size: 32 }).slice(2) + (parsed.yParity ? "1b" : "1c") };
  for (const [name, value] of Object.entries(forms)) {
    const id = good.payload.voucher.channelId, data = voucherData(network, id, "100");
    if (name !== "compact") assert.equal(await recoverTypedDataAddress({ ...data, signature: value }), payer.address, name + " recovers offchain");
    const altered = structuredClone(good); altered.payload.voucher.signature = value;
    assert.equal((await facilitator.verify(altered, req)).invalidReason, prefix + "voucher_signature", name);
  }
});

test("a payer with code is checked with ERC-1271 only", async () => {
  const req = terms(), good = await pay(req, "voucher", channel(req), 100), rpc = transport(), read = rpc.read;
  let magic = "0xffffffff", asked;
  rpc.code = async () => "0xef0100";
  rpc.read = async (call) => { if (call.functionName !== "isValidSignature") return read(call); asked = call; return magic; };
  const facilitator = facilitatorFor({ transport: rpc });
  assert.equal((await facilitator.verify(good, req)).invalidReason, prefix + "voucher_signature");
  magic = "0x1626ba7e";
  const contract = structuredClone(good); contract.payload.voucher.signature = "0x1234";
  assert.equal((await facilitator.verify(contract, req)).isValid, true);
  assert.deepEqual([asked.address, asked.args[0], asked.args[1]],
    [payer.address, hashTypedData(voucherData(network, good.payload.voucher.channelId, "100")), "0x1234"]);
});

test("a payer authorizer is always recovered with ECDSA", async () => {
  const req = terms(), config = channel(req, { payerAuthorizer: key("9").address }), rpc = transport();
  rpc.code = async () => "0x6000"; rpc.verifyTyped = async () => true;
  assert.equal((await facilitatorFor({ transport: rpc }).verify(await pay(req, "voucher", config, 100), req)).invalidReason, prefix + "voucher_signature");
});

test("contract receiver authorizers sign claims with ERC-1271", async () => {
  const req = terms({ receiverAuthorizer: "0x00000000000000000000000000000000000000AA" }), rpc = transport(), read = rpc.read;
  rpc.code = async (address) => address.endsWith("Aa") || address.endsWith("AA") ? "0x6000" : undefined;
  rpc.read = async (call) => call.functionName === "isValidSignature" ? (call.args[1] === "0xabcd" ? "0x1626ba7e" : "0xffffffff") : read(call);
  const config = channel(req), signed = await voucher(config, 100);
  const claims = [{ voucher: { channel: config, maxClaimableAmount: "100" }, signature: signed.signature, totalClaimed: "60" }];
  const facilitator = facilitatorFor({ transport: rpc, authorizeOperation: async () => true });
  const claim = (claimAuthorizerSignature) => facilitator.settle({ x402Version: 2, accepted: req, payload: { type: "claim", claims, claimAuthorizerSignature } }, req);
  assert.equal((await claim("0xabcd")).success, true);
  assert.equal((await claim("0xabce")).success, false);
  assert.deepEqual(rpc.calls.map((c) => c.functionName), ["claimWithSignature"]);
});

test("delegated claims are signed by the receiver authorizer", async () => {
  const req = terms({ receiverAuthorizer: authorizer.address }), rpc = transport(), config = channel(req), signed = await voucher(config, 100);
  const claims = [{ voucher: { channel: config, maxClaimableAmount: "100" }, signature: signed.signature, totalClaimed: "60" }];
  const result = await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer), authorizeOperation: async () => true })
    .settle({ x402Version: 2, accepted: req, payload: { type: "claim", claims } }, req);
  assert.equal(result.success, true, JSON.stringify(result));
  assert.equal(rpc.calls[0].functionName, "claimWithSignature");
  assert.equal(await recoverTypedDataAddress({ ...claimData(network, claims), signature: rpc.calls[0].args[1] }), authorizer.address);
});

test("a deposit that fails for good releases the managed reservation", async () => {
  const req = managedTerms(), config = channel(req);
  for (const [reason, patch] of Object.entries({ deposit_simulation_failed: (rpc) => { let n = 0; rpc.simulate = async () => { if (++n > 1) throw new Error("revert"); }; },
    deposit_transaction_failed: (rpc) => { rpc.send = async () => { throw new Error("rpc"); }; }, transaction_reverted: (rpc) => { rpc.confirm = async () => "reverted"; } })) {
    const rpc = transport({ balance: 0n }); patch(rpc);
    const { facilitator } = managed(rpc), payment = await pay(req, "deposit", config, 100, { deposit: deposit(1000) });
    const verified = await facilitator.verify(payment, req);
    assert.equal(verified.isValid, true, JSON.stringify(verified));
    const result = await facilitator.settle({ ...payment, payload: { ...payment.payload, pendingId: verified.extra.pendingId } }, req);
    assert.equal(result.errorReason, prefix + reason);
    rpc.simulate = async () => {};
    assert.equal((await facilitator.verify(payment, req)).isValid, true, reason);
  }
  const rpc = transport({ balance: 0n }); rpc.confirm = async () => { throw new Error("timeout"); };
  const { facilitator } = managed(rpc), payment = await pay(req, "deposit", config, 100, { deposit: deposit(1000) });
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
});

test("a confirmed deposit or refund stays successful when the follow-up read fails", async () => {
  const req = managedTerms(), config = channel(req), rpc = transport({ balance: 0n }), read = rpc.read;
  rpc.logs = async () => [{ address: batchContract, topics: encodeEventTopics({ abi: events, eventName: "Deposited",
    args: { channelId: channelId(network, config), sender: operator.address } }), data: encodeAbiParameters([{ type: "uint128" }, { type: "uint128" }], [1000n, 1000n]) }];
  const { facilitator } = managed(rpc);
  const payment = await pay(req, "deposit", config, 100, { deposit: deposit(1000) });
  rpc.read = async (call) => { if (rpc.calls.length) throw new Error("rpc down"); return read(call); };
  const result = await facilitator.settle(payment, { ...req, amount: "40" });
  assert.equal(result.success, true, JSON.stringify(result));
  assert.equal(result.transaction, "0x" + "1".padStart(64, "0"));
  assert.deepEqual(result.extra, { chargedAmount: "40", chargeCount: 1,
    channelState: { channelId: channelId(network, config), balance: "1000", chargedCumulativeAmount: "40" } });
  rpc.calls.length = 0; rpc.chain.balance = 1000n;
  assert.equal((await facilitator.settle(payment, { ...req, amount: "40" })).errorReason, prefix + "cumulative_amount_mismatch");
  const self = terms(), own = channel(self), refundRpc = transport(), refundRead = refundRpc.read;
  refundRpc.read = async (call) => { if (refundRpc.calls.length) throw new Error("rpc down"); return refundRead(call); };
  const refund = await pay(self, "refund", own, 0, { amount: "1000", refundNonce: "0" });
  refund.payload.refundAuthorizerSignature = await receiver.signTypedData(refundData(network, channelId(network, own), "0", "1000"));
  const refunded = await facilitatorFor({ transport: refundRpc }).settle(refund, self);
  assert.equal(refunded.success, true, JSON.stringify(refunded));
  assert.deepEqual(refunded.extra, { channelState: { channelId: channelId(network, own) } });
});

test("refunds report the amount that moved", async () => {
  const req = terms(), config = channel(req), id = channelId(network, config), rpc = transport();
  const refund = await pay(req, "refund", config, 0, { amount: "500", refundNonce: "0" });
  refund.payload.refundAuthorizerSignature = await receiver.signTypedData(refundData(network, id, "0", "500"));
  const log = (amount) => ({ address: batchContract, topics: encodeEventTopics({ abi: events, eventName: "Refunded", args: { channelId: id, sender: operator.address } }),
    data: encodeAbiParameters([{ type: "uint128" }], [amount]) });
  rpc.logs = async () => [log(200n)];
  assert.equal((await facilitatorFor({ transport: rpc }).settle(refund, req)).amount, "200");
  rpc.logs = async () => [];
  const none = await facilitatorFor({ transport: rpc }).settle(refund, req);
  assert.equal(none.success, false);
  assert.equal(none.errorReason, prefix + "refund_no_balance");
  assert.notEqual(none.transaction, "");
});

test("the self-managed server records the metered charge when the facilitator omits it", async () => {
  const req = terms(), config = channel(req), rpc = transport({ balance: 0n });
  const mechanism = batchEvm({ network, now: () => now, transport: rpc }), inner = new PaymentFacilitator().register(mechanism, [network]);
  const port = { supported: () => inner.supported(), verify: (...a) => inner.verify(...a), async settle(...a) {
    const { extra, ...result } = await inner.settle(...a);
    const { chargedAmount: _charged, ...rest } = extra ?? {};
    return { ...result, extra: rest };
  } };
  const server = new BatchResourceServer(port, new MemoryBatchStore()).register(mechanism);
  const first = await server.execute(required(req), await pay(req, "deposit", config, 100, { deposit: deposit(1000) }), () => "ok", { amount: () => "40" });
  assert.equal(first.status, "ok", JSON.stringify(first));
  assert.equal(first.settlement.extra.chargedAmount, "40");
  assert.equal(first.settlement.extra.channelState.chargedCumulativeAmount, "40");
  rpc.chain.balance = 1000n;
  const second = await server.execute(required(req), await pay(req, "voucher", config, 140), () => "ok", { amount: () => "25" });
  assert.equal(second.status, "ok", JSON.stringify(second));
  assert.equal(second.settlement.payer, payer.address);
  assert.equal(second.settlement.extra.chargedAmount, "25");
  assert.equal(second.settlement.extra.channelState.chargedCumulativeAmount, "65");
});

test("the batch server forwards request evidence and reports a busy channel as a challenge", async () => {
  const exact = { scheme: "exact", network, asset: token, payTo: receiver.address, amount: "1", maxTimeoutSeconds: 60, extra: { name: "Token", version: "2" } };
  let evidence;
  const port = { async supported() { return { kinds: [], extensions: [], signers: {} }; },
    async verify(_p, _r, _v, value) { evidence = value; return { isValid: false, invalidReason: "stop" }; }, async settle() { assert.fail(); } };
  const server = new BatchResourceServer(port, { async update() { throw new PaymentError(prefix + "channel_busy"); } })
    .register(evmMechanism({ network })).register(batchEvm({ network }));
  const payment = await new PaymentClient({ policy: () => true }).register(evmMechanism({ network, signer: viemSigner(payer) })).create(required(exact));
  const requestEvidence = { type: "http:1", method: "GET", url: "https://example.test/a", headers: {} };
  await server.execute(required(exact), payment, () => assert.fail(), { requestEvidence });
  assert.deepEqual(evidence, requestEvidence);
  const req = terms(), busy = await server.execute(required(req), await pay(req, "voucher", channel(req), 100), () => assert.fail());
  assert.equal(busy.status, "required");
  assert.equal(busy.required.error, prefix + "channel_busy");
});

test("a pending withdrawal is rejected with the channel snapshot", async () => {
  const req = managedTerms(), config = channel(req), rpc = transport({ withdrawal: now - 10 });
  const { facilitator } = managed(rpc), payment = await pay(req, "voucher", config, 100);
  const snapshot = { channelId: channelId(network, config), balance: "1000", totalClaimed: "0", withdrawRequestedAt: now - 10, refundNonce: "0" };
  const verified = await facilitator.verify(payment, req);
  assert.equal(verified.invalidReason, prefix + "withdrawal_pending");
  assert.deepEqual(verified.extra, snapshot);
  const settled = await facilitator.settle(payment, req);
  assert.equal(settled.errorReason, prefix + "withdrawal_pending");
  assert.deepEqual(settled.extra.channelState, snapshot);
});

test("rejections use the error codes of the EVM binding", async () => {
  const req = terms(), config = channel(req);
  const reason = async (payment, state, r = payment.accepted) => (await facilitatorFor({ transport: transport(state) }).verify(payment, r)).invalidReason;
  const other = key("8").address, with_ = (patch) => channel(req, patch);
  assert.equal(await reason(await pay(req, "voucher", with_({ token: other }), 100)), prefix + "token_mismatch");
  assert.equal(await reason(await pay(req, "voucher", with_({ receiver: other }), 100)), prefix + "receiver_mismatch");
  assert.equal(await reason(await pay(req, "voucher", with_({ receiverAuthorizer: other }), 100)), prefix + "receiver_authorizer_mismatch");
  assert.equal(await reason(await pay(req, "voucher", with_({ withdrawDelay: 901 }), 100)), prefix + "withdraw_delay_mismatch");
  assert.equal(await reason(await pay(req, "voucher", with_({ withdrawDelay: 60 }), 100)), prefix + "withdraw_delay_out_of_range");
  assert.equal(await reason(await pay(req, "voucher", config, 100), { balance: 0n }), prefix + "channel_not_found");
  assert.equal(await reason(await pay(req, "refund", config, 0), { balance: 0n }), prefix + "channel_not_found");
  assert.equal(await reason(await pay(req, "voucher", config, 1001)), prefix + "cumulative_exceeds_balance");
  assert.equal(await reason(await pay(req, "voucher", config, 150), { claimed: 100n }), prefix + "cumulative_below_claimed");
  assert.equal(await reason(await pay(req, "refund", config, 99), { claimed: 100n }), prefix + "cumulative_below_claimed");
  assert.equal(await reason(await pay(req, "refund", config, 100, { amount: "0" }), { claimed: 100n }), prefix + "refund_amount_invalid");
  assert.equal(await reason(await pay(req, "refund", config, 100, { amount: "x" }), { claimed: 100n }), prefix + "refund_amount_invalid");
  assert.equal(await reason(await pay(req, "refund", config, 1000)), prefix + "refund_no_balance");
  assert.equal(await reason(await pay(req, "voucher", config, 100, { pendingId: "0x" + "01".repeat(32) })), prefix + "unexpected_pending_id");
  assert.equal(await reason(await pay(req, "voucher", config, 100, { cancel: true })), prefix + "unexpected_cancel");
  assert.equal((await facilitatorFor({ transport: transport() }).settle(await pay(req, "voucher", config, 100), req)).errorReason, prefix + "payload_type");
});

test("an authenticated caller cannot adopt a channel it did not open", async () => {
  const shared = managedTerms(), config = channel(shared), rpc = transport();
  let identity = "merchant";
  const { facilitator } = managed(rpc, { managed: { receiverAuthorizer: authorizer.address, withdrawDelay: 900, delegatedRefund: true },
    authenticatedCaller: async () => identity });
  assert.equal((await facilitator.settle(await pay(shared, "voucher", config, 100), shared)).success, true);
  identity = "stranger";
  const { refundAuthorizer: _refund, ...extra } = shared.extra, delegated = { ...shared, extra };
  const hijack = await facilitator.verify(await pay(delegated, "deposit", config, 200, { deposit: deposit(100) }), delegated);
  assert.equal(hijack.invalidReason, prefix + "delegated_settle_unauthenticated");
  assert.equal((await facilitator.settle(await pay(shared, "voucher", config, 200), shared)).success, true);
});

test("an announced minimum deposit is a target, not a reason to exceed or refuse the local maximum", async () => {
  const req = terms({ minDeposit: "5000" }), config = channel(req), rpc = transport({ balance: 0n });
  const create = (maxDeposit) => new PaymentClient({ policy: () => true }).register(batchEvm({ network, now: () => now, transport: rpc,
    payerSigner: viemSigner(payer), maxDeposit, clientChannel: async () => ({ config, charged: "0" }) })).create(required(req));
  assert.equal((await create("9000")).payload.deposit.amount, "5000");
  assert.equal((await create("1000")).payload.deposit.amount, "1000");
  await assert.rejects(create("99"), /deposit_limit/);
});

test("only managed deposits report a charge in the facilitator response", async () => {
  const req = terms(), config = channel(req), rpc = transport({ balance: 0n });
  const payment = await pay(req, "deposit", config, 100, { deposit: deposit(1000) });
  const facilitator = facilitatorFor({ transport: rpc }), result = await facilitator.settle(payment, { ...req, amount: "40" });
  assert.equal(result.success, true, JSON.stringify(result));
  assert.deepEqual(Object.keys(result.extra), ["channelState"]);
  const mechanism = batchEvm({ network, now: () => now, transport: rpc }), store = new MemoryBatchStore();
  const paid = await new BatchResourceServer(facilitatorFor({ transport: rpc }), store).register(mechanism).execute(required(req), payment, () => "ok", { amount: () => "40" });
  assert.equal(paid.settlement.extra.chargedAmount, "40");
  assert.equal(paid.settlement.extra.channelState.chargedCumulativeAmount, "40");
  const shared = managedTerms(), custody = managed(transport({ balance: 0n })).facilitator;
  const kept = await custody.settle(await pay(shared, "deposit", channel(shared), 100, { deposit: deposit(1000) }), { ...shared, amount: "40" });
  assert.equal(kept.extra.chargedAmount, "40");
  assert.equal(kept.extra.chargeCount, 1);
});

test("server-initiated refunds claim what the server charged, not the voucher ceiling", async () => {
  const req = terms({ receiverAuthorizer: authorizer.address }), config = channel(req), id = channelId(network, config);
  const latest = await voucher(config, 1000), claims = [{ voucher: { channel: config, maxClaimableAmount: "1000" }, signature: latest.signature, totalClaimed: "250" }];
  const payment = { x402Version: 2, accepted: req, payload: { type: "refund", channelConfig: config, voucher: latest, amount: "750", refundNonce: "0", claims } };
  const total = (rpc) => decodeFunctionData({ abi: batchAbi, data: rpc.calls[0].args[0][0] }).args[0][0].totalClaimed;
  const delegated = transport(), signed = transport();
  const first = await facilitatorFor({ transport: delegated, receiverSigner: viemSigner(authorizer), authorizeOperation: async () => true }).settle(payment, req);
  assert.equal(first.success, true, JSON.stringify(first));
  assert.equal(total(delegated), 250n);
  const complete = { ...payment, payload: { ...payment.payload, claimAuthorizerSignature: await authorizer.signTypedData(claimData(network, claims)),
    refundAuthorizerSignature: await authorizer.signTypedData(refundData(network, id, "0", "750")) } };
  const second = await facilitatorFor({ transport: signed }).settle(complete, req);
  assert.equal(second.success, true, JSON.stringify(second));
  assert.equal(total(signed), 250n);
  const settle = async (patch, state) => {
    const rpc = transport(state), payload = { ...payment.payload, ...patch };
    const result = await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer), authorizeOperation: async () => true }).settle({ ...payment, payload }, req);
    return [result.errorReason ?? "ok", ...(rpc.calls[0]?.args[0].map(names) ?? [])];
  };
  assert.deepEqual(await settle({ claims: [] }, { claimed: 250n }), ["ok", "refundWithSignature"]);
  assert.deepEqual(await settle({ claims: [{ ...claims[0], totalClaimed: "1001" }] }), [prefix + "claim_payload"]);
  assert.deepEqual(await settle({ claims: [{ ...claims[0], signature: await payer.signMessage({ message: "x" }) }] }), [prefix + "voucher_signature"]);
  assert.deepEqual(await settle({ claims: [{ ...claims[0], voucher: { channel: { ...config, salt: "0x" + "09".repeat(32) }, maxClaimableAmount: "1000" } }] }), [prefix + "refund_payload"]);
  assert.deepEqual(await settle({ claims: [claims[0], claims[0]] }), [prefix + "refund_payload"]);
});

test("a delegated refund never claims above the server's own total", async () => {
  const req = terms({ receiverAuthorizer: authorizer.address }), config = channel(req), latest = await voucher(config, 900), rpc = transport();
  const claims = [{ voucher: { channel: config, maxClaimableAmount: "900" }, signature: latest.signature, totalClaimed: "250" }];
  await facilitatorFor({ transport: rpc, receiverSigner: viemSigner(authorizer), authorizeOperation: async () => true })
    .settle({ x402Version: 2, accepted: req, payload: { type: "refund", channelConfig: config, voucher: latest, amount: "100", refundNonce: "0", claims } }, req);
  assert.equal(decodeFunctionData({ abi: batchAbi, data: rpc.calls[0].args[0][0] }).args[0][0].totalClaimed, 250n);
});

test("server-authored operations do not need the terms of a paid request", async () => {
  const bare = { scheme: "batch-settlement", network, asset: token, amount: "0", payTo: receiver.address, maxTimeoutSeconds: 60, extra: {} };
  const config = channel(terms()), latest = await voucher(config, 1000), older = channel(terms(), { withdrawDelay: 1800 }), second = await voucher(older, 100);
  const row = (c, v, totalClaimed) => ({ voucher: { channel: c, maxClaimableAmount: v.maxClaimableAmount }, signature: v.signature, totalClaimed });
  const run = async (payload, req = bare) => {
    const rpc = transport();
    const result = await facilitatorFor({ transport: rpc, authorizeOperation: async (type) => type === "claim" }).settle({ x402Version: 2, accepted: req, payload }, req);
    return result.errorReason ?? rpc.calls[0].functionName;
  };
  const signed = async (claims, signer = receiver) => ({ type: "claim", claims, claimAuthorizerSignature: await signer.signTypedData(claimData(network, claims)) });
  assert.equal(await run(await signed([row(config, latest, "250"), row(older, second, "100")])), "claimWithSignature");
  const foreign = channel(terms(), { receiverAuthorizer: authorizer.address });
  assert.equal(await run(await signed([row(config, latest, "250"), row(foreign, await voucher(foreign, 100), "100")])), prefix + "claim_payload");
  const elsewhere = channel(terms(), { receiver: key("8").address });
  assert.equal(await run(await signed([row(elsewhere, await voucher(elsewhere, 100), "100")])), prefix + "receiver_mismatch");
  const claims = [row(config, latest, "250")], sparse = { ...bare, extra: { receiverAuthorizer: receiver.address } };
  const refund = { type: "refund", channelConfig: config, voucher: latest, amount: "750", refundNonce: "0", claims,
    claimAuthorizerSignature: await receiver.signTypedData(claimData(network, claims)),
    refundAuthorizerSignature: await receiver.signTypedData(refundData(network, channelId(network, config), "0", "750")) };
  assert.equal(await run(refund, sparse), "multicall");
  assert.equal(await run(refund, { ...bare, extra: { receiverAuthorizer: authorizer.address } }), prefix + "receiver_authorizer_mismatch");
  const paid = await facilitatorFor({ transport: transport() }).verify({ x402Version: 2, accepted: { ...sparse, amount: "100" },
    payload: { type: "voucher", channelConfig: config, voucher: await voucher(config, 100) } }, { ...sparse, amount: "100" });
  assert.equal(paid.invalidReason, prefix + "withdraw_delay_mismatch");
});

/** Both ways to run a merchant whose facilitator holds the receiver authorizer's key. */
function merchant(managedMode, rpc, clock = () => now) {
  const req = managedMode ? managedTerms() : terms({ receiverAuthorizer: authorizer.address }); let runs = 0;
  const facilitator = facilitatorFor({ transport: rpc, now: clock, receiverSigner: viemSigner(authorizer), authorizeOperation: async () => true,
    ...(managedMode ? { store: new MemoryBatchStore(), managed: { receiverAuthorizer: authorizer.address, withdrawDelay: 900 } } : {}) });
  const mechanism = batchEvm({ network, now: clock, ...(managedMode ? { refundSigner: viemSigner(refunder) } : {}) });
  const server = (managedMode ? new ResourceServer(facilitator) : new BatchResourceServer(facilitator, new MemoryBatchStore())).register(mechanism);
  return { req, config: channel(req), facilitator, server, get runs() { return runs; },
    buy: (payment) => server.execute(required(req), payment, () => ++runs) };
}

test("a buyer cannot state in a refund how much the server may claim", async () => {
  for (const mode of [false, true]) {
    const rpc = transport({ balance: 200n }), { req, config, buy } = merchant(mode, rpc);
    assert.equal((await buy(await pay(req, "voucher", config, 100))).status, "ok");
    const refund = await pay(req, "refund", config, 100), { signature } = refund.payload.voucher;
    for (const claims of [[], [{ voucher: { channel: config, maxClaimableAmount: "100" }, signature, totalClaimed: "1" }]]) {
      const result = await buy({ ...refund, payload: { ...refund.payload, claims } });
      assert.equal(result.required.error, prefix + "refund_payload");
    }
    assert.equal(rpc.calls.length, 0);
    const result = await buy(refund);
    assert.deepEqual([result.status, result.settlement.amount], ["operation", "100"]);
    const [claim] = rpc.calls[0].args[0].map((data) => decodeFunctionData({ abi: batchAbi, data }));
    assert.equal(claim.args[0][0].totalClaimed, 100n);
  }
});

test("a refund with an unknown outcome is sent once and keeps its amount out of reach", async () => {
  for (const mode of [false, true]) {
    let time = now, lost = true;
    const rpc = transport(), { req, config, buy } = merchant(mode, rpc, () => time);
    rpc.confirm = async () => { if (lost) throw new Error("timeout"); return "success"; };
    assert.equal((await buy(await pay(req, "voucher", config, 100))).status, "ok");
    const refund = await pay(req, "refund", config, 100);
    assert.equal((await buy(refund)).settlement.errorReason, "settlement_pending");
    assert.equal(rpc.calls.length, 1);
    for (const wait of [0, 61, 3000]) {
      time = now + wait;
      assert.equal((await buy(await pay(req, "voucher", config, 200))).required.error, prefix + "cumulative_exceeds_balance");
    }
    // The refund landed: its nonce is used, and what is left has been charged.
    Object.assign(rpc.chain, { balance: 100n, claimed: 100n, nonce: 1n }); lost = false;
    assert.equal((await buy(await pay(req, "voucher", config, 200))).required.error, prefix + "cumulative_exceeds_balance");
    rpc.chain.balance = 500n;
    assert.equal((await buy(await pay(req, "voucher", config, 200))).status, "ok");
    assert.equal(rpc.calls.length, 1);
  }
});

test("a batch purchase completes when its deposit landed after the first answer", async () => {
  for (const mode of [false, true]) {
    const rpc = transport({ balance: 0n }), landed = new Set(), { send } = rpc; let lost = true;
    rpc.simulate = async ({ functionName, args }) => { if (functionName === "deposit" && landed.has(args[3])) throw new Error("authorization is used"); };
    rpc.send = async (call) => { landed.add(call.args[3]); rpc.chain.balance += call.args[1]; return send(call); };
    rpc.confirm = async () => { if (lost) throw new Error("timeout"); return "success"; };
    const shop = merchant(mode, rpc), { req, config, buy } = shop;
    const payment = await pay(req, "deposit", config, 100, { deposit: deposit(1000) });
    assert.equal((await buy(payment)).settlement.errorReason, "settlement_pending");
    lost = false;
    // The balance already holds this deposit, so it cannot back a voucher for twice as much.
    const raised = await pay(req, "deposit", config, 1500, { deposit: payment.payload.deposit });
    assert.equal((await shop.facilitator.settle(raised, req)).success, false);
    const completed = await buy(payment);
    assert.equal(completed.status, "ok", completed.required?.error);
    assert.equal((await buy(payment)).status, "required");
    assert.equal((await buy(await pay(req, "voucher", config, 200))).status, "ok");
    assert.deepEqual([shop.runs, rpc.calls.length], [3, 1]);
  }
});

test("a confirmed claim restarts the count of charges, except those made after it was sent", async () => {
  const rpc = transport(), claimed = parseAbi(["event Claimed(bytes32 indexed channelId,address indexed sender,uint128 claimAmount,uint128 newTotalClaimed)"]);
  const { facilitator, req, config } = merchant(true, rpc), id = channelId(network, config);
  const charge = async (total) => (await facilitator.settle(await pay(req, "voucher", config, total), req)).extra.chargeCount;
  const claim = async (total, during) => {
    const { payload: { voucher: { signature } } } = await pay(req, "voucher", config, total);
    rpc.confirm = async () => { await during?.(); rpc.chain.claimed = BigInt(total); return "success"; };
    return facilitator.settle({ x402Version: 2, accepted: req, payload: { type: "claim", claims: [{ voucher: { channel: config, maxClaimableAmount: String(total) }, signature, totalClaimed: String(total) }] } }, req);
  };
  rpc.logs = async () => [{ address: batchContract, topics: encodeEventTopics({ abi: claimed, eventName: "Claimed", args: { channelId: id, sender: operator.address } }),
    data: encodeAbiParameters([{ type: "uint128" }, { type: "uint128" }], [rpc.chain.claimed, rpc.chain.claimed]) }];
  assert.deepEqual([await charge(100), await charge(200)], [1, 2]);
  assert.equal((await claim(200, () => charge(300))).success, true);
  assert.equal(await charge(400), 2, "one charge while the claim was on its way, one after it");
  rpc.logs = async () => [];
  assert.equal((await claim(400)).success, true);
  assert.equal(await charge(500), 3, "a claim that moved nothing");
});

test("the batch server answers a version 1 payment with a challenge", async () => {
  const rpc = transport(), { req, config, server } = merchant(false, rpc), { payload } = await pay(req, "voucher", config, 100);
  const result = await server.execute(required(req), { x402Version: 1, scheme: req.scheme, network, payload }, () => assert.fail());
  assert.deepEqual([result.status, result.required.error], ["required", prefix + "channel_state"]);
});
