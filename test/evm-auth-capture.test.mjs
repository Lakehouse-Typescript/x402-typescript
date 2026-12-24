import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { ContractFunctionExecutionError, ContractFunctionRevertedError, encodeAbiParameters, encodeErrorResult, parseAbi, verifyTypedData, zeroAddress } from "viem";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { viemSigner } from "x402-typescript/evm";
import { authCaptureEvm } from "x402-typescript/auth-capture-evm";

const key = (n) => privateKeyToAccount("0x" + n.repeat(64));
const payer = key("1"), operator = key("2"), authorizer = key("3"), receiver = key("4"), other = key("5").address;
const network = "eip155:1", now = 1800000000, token = "0x0000000000000000000000000000000000000001", prefix = "invalid_auth_capture_evm_";
const terms = { scheme: "auth-capture", network, asset: token, payTo: receiver.address, amount: "1000", maxTimeoutSeconds: 60,
  extra: { name: "Token", version: "2", captureAuthorizer: operator.address, receiverAuthorizer: authorizer.address,
    captureDeadline: now + 3600, refundDeadline: now + 7200, minFeeBps: 100, maxFeeBps: 100, feeRecipient: receiver.address } };
const bad = await key("6").signMessage({ message: "unrelated" });
const required = (req) => ({ x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [req] });
const withExtra = (extra) => ({ ...terms, extra: { ...terms.extra, ...extra } });

function setup(extra = {}, patch = {}) {
  const calls = [], hashes = {}, state = { hold: 0n, refundable: 0n, collected: false };
  const rpc = { state, calls, sender: operator.address, async chainId() { return 1; },
    async read() { return [state.collected, state.hold, state.refundable]; },
    async simulate() {},
    async send(call) {
      const hash = "0x" + String(calls.push(call.functionName)).padStart(64, "0");
      hashes[hash] = call;
      return hash;
    },
    land(hash) {
      const { functionName: name, args } = hashes[hash]; delete hashes[hash];
      if (name === "authorize") { state.collected = true; state.hold = args[1]; }
      if (name === "charge") { state.collected = true; state.refundable = args[1]; }
      if (name === "capture") { state.hold -= args[1]; state.refundable += args[1]; }
      if (name === "refund") state.refundable -= args[1];
      if (name === "void") state.hold = 0n;
    },
    async confirm(hash) { if (hashes[hash]) rpc.land(hash); return "success"; },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }), ...patch };
  const mechanism = authCaptureEvm({ network, transport: rpc, payerSigner: viemSigner(payer), authorizerSigner: viemSigner(authorizer), now: () => now, ...extra });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  return { rpc, mechanism, facilitator, server: new ResourceServer(facilitator).register(mechanism),
    client: new PaymentClient({ policy: () => true }).register(mechanism) };
}
async function held(kit, req = terms, amount = "750") {
  const payment = await kit.client.create(required(req));
  const authorized = await kit.facilitator.settle(payment, req);
  assert.equal(authorized.success, true, JSON.stringify(authorized));
  const prepare = (phase, value) => kit.mechanism.prepareSettlement({ requirements: req, payment, method: "eip3009", flow: "escrow", phase, amount: value });
  return { payment, prepare, capture: await prepare("charge", amount), release: await prepare("cancel", "0") };
}

test("a failed broadcast is a terminal failure, not an unknown outcome", async () => {
  const kit = setup(); kit.rpc.send = async () => { throw new Error("insufficient funds for gas"); };
  const result = await kit.facilitator.settle(await kit.client.create(required(terms)), terms);
  assert.equal(result.success, false);
  assert.equal(result.transaction, "");
  assert.notEqual(result.errorReason, "settlement_pending");
  assert.notEqual(result.errorReason, "invalid_settle_response");
});

test("a reverted settlement uses the binding's settlement code", async () => {
  const kit = setup({}, { confirm: async () => "reverted" });
  const result = await kit.facilitator.settle(await kit.client.create(required(terms)), terms);
  assert.equal(result.errorReason, prefix + "transaction_reverted");
  assert.notEqual(result.transaction, "");
});

test("a confirmed capture stays successful when the remainder cannot be voided", async () => {
  for (const failure of ["send", "reverted", "unknown"]) {
    const kit = setup(), { capture } = await held(kit), { send, confirm } = kit.rpc;
    let name;
    kit.rpc.send = async (call) => { name = call.functionName; if (name === "void" && failure === "send") throw new Error("rpc"); return send(call); };
    kit.rpc.confirm = async (hash) => {
      if (name === "void" && failure === "reverted") return "reverted";
      if (name === "void" && failure === "unknown") throw new Error("timeout");
      return confirm(hash);
    };
    const result = await kit.facilitator.settle(capture, terms);
    assert.equal(result.success, true, failure + " " + JSON.stringify(result));
    assert.equal(result.amount, "750");
    assert.equal(result.transaction, "0x" + "2".padStart(64, "0"));
    assert.equal(result.extra.remainderVoided, false);
    assert.equal(kit.rpc.state.hold, 250n);
  }
});

test("a capture authorization is relayed once under concurrency", async () => {
  const kit = setup(), { capture } = await held(kit, terms, "400");
  delete capture.payload.voidAuthorizerSignature;
  const results = await Promise.all([1, 2, 3].map(() => kit.facilitator.settle(capture, terms)));
  assert.equal(results.filter((r) => r.success).length, 1);
  assert.ok(results.filter((r) => !r.success).every((r) => r.errorReason === prefix + "unexpected_payment_state"));
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture"]);
  assert.equal(kit.rpc.state.hold, 600n);
});

test("a stale state read cannot replay a settled capture", async () => {
  const kit = setup(), { capture } = await held(kit, terms, "400"), stale = [true, 1000n, 0n];
  delete capture.payload.voidAuthorizerSignature;
  assert.equal((await kit.facilitator.settle(capture, terms)).success, true);
  kit.rpc.read = async () => stale;
  assert.equal((await kit.facilitator.settle(capture, terms)).errorReason, prefix + "unexpected_payment_state");
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture"]);
});

test("retrying an unresolved capture confirms the first transaction instead of sending another", async () => {
  const kit = setup(), { capture, release } = await held(kit), confirm = kit.rpc.confirm, hash = "0x" + "2".padStart(64, "0");
  kit.rpc.confirm = async () => { throw new Error("timeout"); };
  for (let i = 0; i < 2; i++) {
    const pending = await kit.facilitator.settle(capture, terms);
    assert.equal(pending.errorReason, "settlement_pending");
    assert.equal(pending.transaction, hash);
  }
  assert.equal((await kit.facilitator.settle(release, terms)).errorReason, prefix + "unexpected_payment_state");
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture"]);
  kit.rpc.confirm = confirm;
  const settled = await kit.facilitator.settle(capture, terms);
  assert.equal(settled.success, true, JSON.stringify(settled));
  assert.equal(settled.transaction, hash);
  assert.equal(settled.amount, "750");
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture", "void"]);
  const dropped = setup(), second = await held(dropped);
  dropped.rpc.confirm = async () => { throw new Error("timeout"); };
  await dropped.facilitator.settle(second.capture, terms);
  dropped.rpc.confirm = async (id) => { if (id === hash) return "reverted"; dropped.rpc.land(id); return "success"; };
  assert.equal((await dropped.facilitator.settle(second.capture, terms)).errorReason, prefix + "transaction_reverted");
  assert.equal((await dropped.facilitator.settle(second.capture, terms)).success, true, "a reverted capture may be sent again");
  assert.deepEqual(dropped.rpc.calls, ["authorize", "capture", "capture", "void"]);
});

test("delegated authorization is asked about the payment it authorizes", async () => {
  const seen = [], kit = setup({ authenticateAuthorizerRequest: async (operation, info) => { seen.push([operation, info?.payer]); return operation === "capture"; } });
  const { capture, release } = await held(kit);
  for (const payment of [capture, release]) { delete payment.payload.authorizerSignature; delete payment.payload.voidAuthorizerSignature; }
  assert.equal((await kit.facilitator.settle(release, terms)).errorReason, prefix + "unauthenticated_authorizer_request");
  const result = await kit.facilitator.settle(capture, terms);
  assert.equal(result.success, true, JSON.stringify(result));
  assert.deepEqual(seen, [["void", payer.address], ["capture", payer.address]]);
});

test("simulation reverts are decoded into the binding's codes", async () => {
  const kit = setup(), payment = await kit.client.create(required(terms));
  const abi = parseAbi(["error PaymentAlreadyCollected(bytes32)", "error TokenCollectionFailed()"]);
  const { escrowAbi } = await import("x402-typescript/auth-capture-evm");
  const reverts = (data) => async () => {
    const cause = new ContractFunctionRevertedError({ abi: escrowAbi, data, functionName: "authorize" });
    throw new ContractFunctionExecutionError(cause, { abi: escrowAbi, functionName: "authorize", args: [] });
  };
  const reason = async (data) => { kit.rpc.simulate = reverts(data); return (await kit.facilitator.verify(payment, terms)).invalidReason; };
  assert.equal(await reason(encodeErrorResult({ abi, errorName: "PaymentAlreadyCollected", args: ["0x" + "01".repeat(32)] })), prefix + "payment_already_collected");
  assert.equal(await reason(encodeErrorResult({ abi, errorName: "TokenCollectionFailed" })), prefix + "token_collection_failed");
  assert.equal(await reason("0xdeadbeef"), prefix + "simulation_failed");
  kit.rpc.simulate = async () => { throw new Error("rpc down"); };
  assert.equal((await kit.facilitator.verify(payment, terms)).invalidReason, "unexpected_verify_error");
});

test("client payload rejections use the codes of the EVM binding", async () => {
  const kit = setup(), eip = await kit.client.create(required(terms)), permitTerms = withExtra({ assetTransferMethod: "permit2" });
  const permit = await kit.client.create(required(permitTerms));
  const verify = async (payment, req, at = kit) => (await at.facilitator.verify({ ...payment, accepted: req }, req)).invalidReason;
  const auth = (patch) => ({ ...eip, payload: { ...eip.payload, authorization: { ...eip.payload.authorization, ...patch } } });
  const p2 = (patch) => ({ ...permit, payload: { ...permit.payload, permit2Authorization: { ...permit.payload.permit2Authorization, ...patch } } });
  const cases = [
    [eip, withExtra({ policy: other }), "policy"],
    [eip, withExtra({ refundDeadline: now + 3000 }), "deadline_ordering"],
    [eip, withExtra({ captureDeadline: now + 30 }), "deadline_ordering"],
    [eip, withExtra({ captureDeadline: now + 6 }), "capture_deadline_expired"],
    [eip, withExtra({ paymentFlow: "authorization", receiverAuthorizer: zeroAddress }), "missing_receiver_authorizer"],
    [eip, permitTerms, "payload_method_mismatch"],
    [permit, terms, "payload_method_mismatch"],
    [auth({ to: other }), terms, "token_collector_mismatch"],
    [auth({ value: "999" }), terms, "amount_mismatch"],
    [auth({ validAfter: String(now + 1) }), terms, "authorization_not_yet_valid"],
    [auth({ validBefore: String(now + 6) }), terms, "authorization_expired"],
    [auth({ validBefore: String(now + 3601) }), terms, "deadline_ordering"],
    [auth({ nonce: "0x" + "01".repeat(32) }), terms, "nonce_mismatch"],
    [p2({ spender: other }), permitTerms, "token_collector_mismatch"],
    [p2({ permitted: { token: other, amount: "1000" } }), permitTerms, "token_mismatch"],
    [p2({ permitted: { token, amount: "1" } }), permitTerms, "amount_mismatch"],
    [{ ...eip, payload: { ...eip.payload, saltNonce: "0x" + "02".repeat(32) } }, terms, "salt_binding_mismatch"],
    [{ ...eip, payload: { ...eip.payload, saltNonce: undefined } }, terms, "payload_format"],
    [{ ...eip, payload: { ...eip.payload, signature: bad } }, terms, "signature"],
    [{ ...eip, payload: { ...eip.payload, signature: encodeAbiParameters([{ type: "address" }, { type: "bytes" }, { type: "bytes" }], [other, "0x", "0x"]) + "6492".repeat(16) } },
      terms, "erc6492_factory_not_allowed"],
  ];
  for (const [payment, req, code] of cases) assert.equal(await verify(payment, req), prefix + code, code);
});

test("lifecycle rejections use the codes of the EVM binding", async () => {
  const kit = setup(), { capture, release, prepare } = await held(kit), full = await prepare("charge", "1000");
  const reason = async (payment, patch, info = {}, at = kit, req = terms) => {
    const payload = { ...payment.payload, ...patch, paymentInfo: { ...payment.payload.paymentInfo, ...info } };
    for (const name of Object.keys(payload)) if (payload[name] === undefined) delete payload[name];
    return (await at.facilitator.verify({ ...payment, accepted: req, payload }, req)).invalidReason;
  };
  const unsigned = { authorizerSignature: undefined, voidAuthorizerSignature: undefined };
  assert.equal(await reason(capture, { type: "reclaim" }), prefix + "payload_type");
  assert.equal(await reason(capture, {}, { operator: other }), prefix + "operator_mismatch");
  assert.equal(await reason(capture, {}, { salt: "0x" + "03".repeat(32) }), prefix + "salt_binding_mismatch");
  assert.equal(await reason(capture, {}, { receiver: other }), prefix + "payment_info_mismatch");
  assert.equal(await reason(release, { voidAuthorizerSignature: bad }), prefix + "void_authorizer_signature");
  assert.equal(await reason(release, { voidRemainder: true }), prefix + "payload_format");
  assert.equal(await reason(capture, { voidAuthorizerSignature: bad }), prefix + "void_authorizer_signature");
  assert.equal(await reason(capture, { authorizerSignature: bad }), prefix + "authorizer_signature");
  assert.equal(await reason(capture, { voidRemainder: true }), prefix + "payload_format");
  assert.equal(await reason(full, { ...unsigned, voidRemainder: true }), prefix + "void_remainder_full_capture");
  const keyless = setup({ authorizerSigner: undefined });
  Object.assign(keyless.rpc.state, { hold: 1000n, collected: true });
  assert.equal(await reason(capture, { ...unsigned, voidRemainder: true }, {}, keyless), prefix + "authorizer_signature");
  assert.equal(await reason(capture, unsigned), prefix + "unauthenticated_authorizer_request");
  const late = setup({ now: () => now + 3600 }), gone = setup({ now: () => now + 7200, authorizeRefundFunding: async () => true });
  Object.assign(late.rpc.state, { hold: 1000n, collected: true }); Object.assign(gone.rpc.state, { refundable: 750n, collected: true });
  assert.equal(await reason(capture, {}, {}, late), prefix + "capture_deadline_expired");
  const refund = { type: "refund", amount: "5", expectedCapturableAmount: "0", expectedRefundableAmount: "750", voidAuthorizerSignature: undefined };
  assert.equal(await reason(capture, refund, {}, gone), prefix + "refund_deadline_expired");
});

test("unknown transfer methods and payment flows use the scheme's error codes", async () => {
  const facilitator = new PaymentFacilitator().register(authCaptureEvm({ network, now: () => now }), [network]);
  const reason = async (extra) => {
    const req = withExtra(extra);
    return (await facilitator.verify({ x402Version: 2, accepted: req, payload: {} }, req)).invalidReason;
  };
  assert.equal(await reason({ assetTransferMethod: "erc7710" }), prefix + "unsupported_asset_transfer_method");
  assert.equal(await reason({ paymentFlow: "upfront" }), prefix + "unsupported_payment_flow");
});

test("an unresolved authorization is confirmed on a retry", async () => {
  const kit = setup(), payment = await kit.client.create(required(terms)), { confirm } = kit.rpc;
  kit.rpc.confirm = async () => { throw new Error("timeout"); };
  const first = await kit.facilitator.settle(payment, terms);
  assert.equal(first.errorReason, "settlement_pending");
  kit.rpc.confirm = confirm;
  const second = await kit.facilitator.settle(payment, terms);
  assert.equal(second.success, true, JSON.stringify(second));
  assert.equal(second.transaction, first.transaction);
  assert.deepEqual(kit.rpc.calls, ["authorize"]);
});

test("a shared store keeps a second facilitator from repeating a capture", async () => {
  const store = new MemorySettlementStore(), kit = setup({ store }), { capture } = await held(kit, terms, "400");
  delete capture.payload.voidAuthorizerSignature;
  const other = new PaymentFacilitator().register(authCaptureEvm({ network, transport: { ...kit.rpc, read: async () => [true, 1000n, 0n] },
    authorizerSigner: viemSigner(authorizer), now: () => now, store }), [network]);
  assert.equal((await kit.facilitator.settle(capture, terms)).success, true);
  assert.equal((await other.settle(capture, terms)).errorReason, prefix + "unexpected_payment_state");
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture"]);
  const failing = setup({ store: new MemorySettlementStore() }), second = await held(failing), { confirm } = failing.rpc;
  failing.rpc.confirm = async () => "reverted";
  assert.equal((await failing.facilitator.settle(second.capture, terms)).success, false);
  failing.rpc.confirm = confirm;
  assert.equal((await failing.facilitator.settle(second.capture, terms)).success, true, "a reverted capture may be sent again");
});

/** A chain on which a payment is collected once, and a transaction lands when `mine` runs. */
function pendingChain() {
  const kit = {}, unknown = new Set();
  const patch = {
    async simulate({ functionName: name, args }) {
      const { state } = kit.rpc;
      if (["authorize", "charge"].includes(name) && state.collected) throw new Error("PaymentAlreadyCollected");
      if (name === "capture" && args[1] > state.hold) throw new Error("InsufficientAuthorization");
    },
  };
  return { patch, unknown, attach(value) {
    kit.rpc = value.rpc; const { confirm } = value.rpc;
    value.rpc.confirm = async (hash) => { if (unknown.has(value.rpc.calls[Number(hash) - 1])) throw new Error("timeout"); return confirm(hash); };
    return value;
  } };
}

test("a buyer completes the purchase by sending the payment again after the charge landed", async () => {
  for (const [flow, charge, amounts] of [["authorization", "charge", ["1000", "1000"]], ["authorization", "charge", ["700", "600"]], ["escrow", "capture", ["1000", "1000"]], ["escrow", "capture", ["700", "600"]], ["escrow", "capture", ["700", "1000"]], ["escrow", "capture", ["1000", "700"]]]) {
    const chain = pendingChain(), kit = chain.attach(setup({}, chain.patch)), req = withExtra({ paymentFlow: flow }), measured = [...amounts]; let runs = 0;
    const payment = await kit.client.create(required(req)), buy = () => kit.server.execute(required(req), payment, () => { runs++; return "report"; }, { amount: () => measured.shift() ?? "1000" });
    chain.unknown.add(charge);
    const first = await buy();
    assert.equal(first.settlement.errorReason, "settlement_pending");
    chain.unknown.clear(); kit.rpc.land(first.settlement.transaction);
    const second = await buy();
    assert.equal(second.status, "ok", flow + " " + JSON.stringify(second));
    assert.deepEqual([second.settlement.transaction, second.settlement.amount], [first.settlement.transaction, amounts[0]], "the receipt names what was charged");
    assert.equal(kit.rpc.state.hold, 0n, "nothing stays on hold");
    assert.notEqual(second.settlement.extra?.remainderVoided, false);
    assert.equal((await buy()).status, "required", "the purchase completes once");
    assert.equal(runs, 2);
    assert.deepEqual(kit.rpc.calls, flow === "authorization" ? ["charge"] : amounts[0] === "1000" ? ["authorize", "capture"] : ["authorize", "capture", "void"]);
  }
});

test("another process with the same store completes an unresolved capture", async () => {
  const store = new MemorySettlementStore(), chain = pendingChain(), kit = chain.attach(setup({ store }, chain.patch)), { capture, payment } = await held(kit);
  const second = new PaymentFacilitator().register(authCaptureEvm({ network, transport: kit.rpc, now: () => now + 3700, store }), [network]);
  chain.unknown.add("capture");
  const pending = await kit.facilitator.settle(capture, terms);
  assert.equal(pending.errorReason, "settlement_pending");
  const forged = { ...capture, payload: { ...capture.payload, authorizerSignature: bad } };
  assert.equal((await second.settle(forged, terms)).errorReason, prefix + "authorizer_signature", "a public payment does not entitle others to its outcome");
  chain.unknown.clear();
  assert.equal((await second.settle(payment, terms)).success, true, "the deposit is confirmed while its capture is unresolved");
  const settled = await second.settle(capture, terms);
  assert.deepEqual([settled.success, settled.transaction, settled.amount], [true, pending.transaction, "750"], JSON.stringify(settled));
  assert.equal((await kit.facilitator.settle(capture, terms)).success, false);
  assert.equal((await second.settle(payment, terms)).success, false);
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture", "void"]);
});

test("a payment with a deferred capture buys one result, also while the merchant captures", async () => {
  const chain = pendingChain(), kit = chain.attach(setup({ persistDeferred: async () => {} }, chain.patch)), req = withExtra({ captureMode: "deferred" }); let runs = 0;
  const payment = await kit.client.create(required(req)), buy = () => kit.server.execute(required(req), payment, () => { runs++; return "report"; });
  assert.equal((await buy()).status, "ok");
  const capture = await kit.mechanism.prepareSettlement({ requirements: req, payment, method: "eip3009", flow: "escrow", phase: "charge", amount: "1000" });
  chain.unknown.add("capture");
  assert.equal((await kit.facilitator.settle(capture, req)).errorReason, "settlement_pending");
  assert.equal((await buy()).status, "required");
  chain.unknown.clear();
  assert.equal((await kit.facilitator.settle(capture, req)).success, true);
  assert.equal(runs, 1);
});

test("an expired payment runs the operation again only when it is on the chain", async () => {
  let clock = now; const chain = pendingChain(), kit = chain.attach(setup({ now: () => clock }, chain.patch)), req = withExtra({ paymentFlow: "authorization" });
  const payment = await kit.client.create(required(req)); let mined = false, runs = 0;
  kit.rpc.logs = async () => { if (!mined) throw new Error("not found"); return []; };
  const buy = () => kit.server.execute(required(req), payment, () => { runs++; return "report"; });
  chain.unknown.add("charge");
  assert.equal((await buy()).settlement.errorReason, "settlement_pending");
  clock += 120;
  assert.equal((await buy()).required.error, "settlement_pending");
  assert.equal(runs, 1);
  mined = true; chain.unknown.clear();
  assert.equal((await buy()).status, "ok");
});

test("a buyer cannot send the merchant's own operations as a payment", async () => {
  for (const paymentFlow of ["authorization", "escrow"]) {
    const kit = setup({ authenticateAuthorizerRequest: async () => true, authorizeRefundFunding: async () => true }), req = withExtra({ paymentFlow }), payment = await kit.client.create(required(req));
    assert.equal((await kit.server.execute(required(req), payment, () => "ok")).status, "ok");
    const before = { ...kit.rpc.state }, sent = kit.rpc.calls.length;
    const escrow = { requirements: withExtra({ paymentFlow: "escrow" }), payment, method: "eip3009", flow: "escrow", phase: "cancel", amount: "0" };
    const { paymentInfo, saltNonce } = (await kit.mechanism.prepareSettlement(escrow)).payload, info = { paymentInfo, ...(saltNonce ? { saltNonce } : {}) };
    for (const payload of [{ type: "refund", ...info, amount: "1000", expectedCapturableAmount: "0", expectedRefundableAmount: "1000" }, { type: "void", ...info },
      { type: "capture", ...info, amount: "1", feeAmount: "0", feeReceiver: receiver.address, expectedCapturableAmount: "0", expectedRefundableAmount: "1000" }]) {
      for (const message of [{ ...payment, payload }, { x402Version: 1, scheme: req.scheme, network, payload }]) {
        const result = await kit.server.execute(required(req), message, () => assert.fail());
        assert.deepEqual([result.status, result.required.error], ["required", prefix + "payload_type"], payload.type);
      }
    }
    assert.deepEqual([kit.rpc.state, kit.rpc.calls.length], [before, sent]);
  }
});

test("a capture can be refunded after its remainder was released separately", async () => {
  const kit = setup({ authenticateAuthorizerRequest: async () => true, authorizeRefundFunding: async () => true }), { capture, release, payment } = await held(kit, terms, "600");
  delete capture.payload.voidAuthorizerSignature;
  assert.equal((await kit.facilitator.settle(capture, terms)).success, true);
  assert.equal((await kit.facilitator.settle(await kit.mechanism.prepareSettlement({ requirements: terms, payment, method: "eip3009", flow: "escrow", phase: "cancel", amount: "0" }), terms)).success, true);
  const { paymentInfo, saltNonce } = release.payload;
  const refund = { ...release, payload: { type: "refund", paymentInfo, ...(saltNonce ? { saltNonce } : {}), amount: "600", expectedCapturableAmount: "0", expectedRefundableAmount: "600" } };
  const result = await kit.facilitator.settle(refund, terms);
  assert.equal(result.success, true, result.errorReason);
  assert.deepEqual(kit.rpc.calls, ["authorize", "capture", "void", "refund"]);
  assert.deepEqual(kit.rpc.state, { hold: 0n, refundable: 0n, collected: true });
});
