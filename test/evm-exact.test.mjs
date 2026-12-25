import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { createPublicClient, createWalletClient, custom, encodeAbiParameters, encodeEventTopics, encodeFunctionData, fallback, http, keccak256, maxUint256, parseAbi, parseTransaction, toHex, verifyTypedData } from "viem";
import { mainnet } from "viem/chains";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator, ResourceServer, proofBinding, randomHex } from "x402-typescript/core";
import { encodeHeader, paymentHandler, readSettlement } from "x402-typescript/http";
import { MemoryIdempotencyStore, paymentIdentifier, validateIdentifier, withPaymentIdempotency } from "x402-typescript/extensions/identifier";
import { evmMechanism, evmProofNetwork, permit2, viemSigner, viemTransport } from "x402-typescript/evm";

const account = privateKeyToAccount("0x" + "11".repeat(32));
const receiver = privateKeyToAccount("0x" + "22".repeat(32));
const operator = privateKeyToAccount("0x" + "33".repeat(32));
const token = "0x0000000000000000000000000000000000000001";
const network = "eip155:1", now = 1800000000;
const base = { scheme: "exact", network, asset: token, payTo: receiver.address, amount: "100",
  maxTimeoutSeconds: 60, extra: { name: "Token", version: "2" } };
const required = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/a" }, accepts: [terms] });
const terms = (extra, scheme = "exact") => ({ ...base, scheme, extra: { ...base.extra, ...extra } });

function transport(patch = {}) {
  const calls = [];
  return { calls, sender: operator.address,
    async chainId() { return 1; },
    async read({ functionName }) { return functionName === "authorizationState" ? false : 100000n; },
    async simulate() {},
    async send(call) { calls.push(call); return "0x" + "ab".repeat(32); },
    async confirm() { return "success"; },
    verifyTyped: (address, data, signature) => verifyTypedData({ address, ...data, signature }),
    async code() { return undefined; }, ...patch };
}
const facilitatorFor = (options) => new PaymentFacilitator().register(evmMechanism({ network, now: () => now, ...options }), [network]);
const pay = (req, options = {}, challenge = required(req)) => new PaymentClient({ policy: () => true })
  .register(evmMechanism({ network, scheme: req.scheme, now: () => now, signer: viemSigner(account), ...options })).create(challenge);

test("oversized paid replies stay final when the provider still reports an unused authorization", async () => {
  const rpc = transport(), facilitator = facilitatorFor({ transport: rpc });
  const server = new ResourceServer(facilitator).register(evmMechanism({ network, now: () => now })).useExtension(validateIdentifier);
  const challenge = { ...required(base), extensions: { "payment-identifier": paymentIdentifier(true) } };
  const signed = { ...await pay(base), extensions: { "payment-identifier": { info: { required: true, id: "pay_0123456789abcdef" } } } };
  let calls = 0;
  const handler = withPaymentIdempotency(paymentHandler(server, () => challenge, () => {
    calls++;
    return new Response(new Uint8Array(1025));
  }), { maxBytes: 1024, scope: () => "merchant", store: new MemoryIdempotencyStore() });
  const send = () => handler(new Request(challenge.resource.url, { headers: { "payment-signature": encodeHeader(signed) } }));
  const first = await send();
  assert.equal(first.status, 200);
  assert.equal(readSettlement(first).success, true);
  assert.equal((await first.arrayBuffer()).byteLength, 1025);
  assert.deepEqual([(await send()).status, (await send()).status], [409, 409]);
  assert.equal(calls, 1);
  assert.equal(rpc.calls.length, 1);
});

test("a cancelled or replaced settlement transaction is not a payment", async () => {
  const hash = "0x" + "01".repeat(32), other = "0x" + "02".repeat(32), zero32 = "0x" + "00".repeat(32);
  const contract = token.toLowerCase(), sender = operator.address.toLowerCase();
  async function confirm(replacement) {
    const original = { hash, blockHash: null, blockNumber: null, transactionIndex: null, from: sender, to: contract, nonce: "0x5", value: "0x0",
      input: "0x1234", gas: "0x5208", gasPrice: "0x1", type: "0x0", v: "0x1b", r: zero32, s: zero32 };
    const mined = { ...original, ...replacement, hash: other, blockHash: "0x" + "03".repeat(32), blockNumber: "0xa", transactionIndex: "0x0" };
    let block = 9, seen = false;
    const client = createPublicClient({ chain: mainnet, pollingInterval: 5, cacheTime: 0, transport: custom({ async request({ method, params }) {
      if (method === "eth_blockNumber") return toHex(seen ? ++block : block);
      if (method === "eth_getTransactionByHash") { if (seen) return null; seen = true; return original; }
      if (method === "eth_getTransactionReceipt") return params[0] === other ? { transactionHash: other, blockHash: mined.blockHash, blockNumber: "0xa",
        transactionIndex: "0x0", from: sender, to: mined.to, status: "0x1", type: "0x0", gasUsed: "0x1", cumulativeGasUsed: "0x1", effectiveGasPrice: "0x1",
        logs: [], logsBloom: "0x", contractAddress: null } : null;
      if (method === "eth_getBlockByNumber") return { number: "0xa", hash: mined.blockHash, timestamp: "0x1", transactions: [mined], gasLimit: "0x1", gasUsed: "0x1" };
      throw new Error(method);
    } }, { retryCount: 0 }) });
    return viemTransport({ publicClient: client, account: operator.address }).confirm(hash);
  }
  assert.equal(await confirm({ to: sender, input: "0x" }), "reverted");
  assert.equal(await confirm({ to: receiver.address.toLowerCase(), input: "0x5678" }), "reverted");
  assert.equal(await confirm({ gasPrice: "0x2" }), "success");
});

test("the approval relay accepts the unlimited allowance official clients sign", async () => {
  const req = terms({ assetTransferMethod: "permit2" }), quote = { nonce: 3, balance: 0n, maxFeePerGas: 24n, maxPriorityFeePerGas: 0n, baseFeePerGas: 20n };
  const rpc = transport({ approvalQuote: async () => quote, approvalRelay: { async simulate() {}, async send() { return "0x" + "cd".repeat(32); } } });
  const read = rpc.read; rpc.read = async (call) => call.functionName === "allowance" ? 0n : read(call);
  const options = { transport: rpc, gasSponsoring: { approval: { maxGas: 60000n, maxFeePerGas: 1000n } } };
  const payment = await pay(req);
  const sponsored = async (approved, claimed = approved, fee = 24n) => ({ ...payment, extensions: { erc20ApprovalGasSponsoring: { info: {
    from: account.address, asset: token, spender: permit2, amount: claimed.toString(), version: "1",
    signedTransaction: await account.signTransaction({ type: "eip1559", chainId: 1, nonce: 3, to: token, value: 0n, gas: 60000n, maxFeePerGas: fee, maxPriorityFeePerGas: 0n,
      data: encodeFunctionData({ abi: parseAbi(["function approve(address,uint256)"]), functionName: "approve", args: [permit2, approved] }) }),
  } } } });
  const verify = async (value) => facilitatorFor(options).verify(value, req);
  assert.equal((await verify(await sponsored(100n))).isValid, true);
  const unlimited = await verify(await sponsored(maxUint256));
  assert.equal(unlimited.isValid, true, JSON.stringify(unlimited));
  assert.equal((await verify(await sponsored(99n))).invalidReason, "invalid_gas_sponsoring");
  assert.equal((await verify(await sponsored(100n, maxUint256))).invalidReason, "invalid_gas_sponsoring");
  Object.assign(quote, { maxFeePerGas: 26n, baseFeePerGas: 22n });
  assert.equal((await verify(await sponsored(100n))).isValid, true, "a small base fee rise keeps the signed fee usable");
  Object.assign(quote, { maxFeePerGas: 30n, baseFeePerGas: 25n });
  assert.equal((await verify(await sponsored(100n))).invalidReason, "invalid_approval_transaction");
});

test("upto facilitators advertise the address that clients must commit to", async () => {
  const supported = await facilitatorFor({ scheme: "upto", transport: transport() }).supported();
  assert.ok(supported.kinds.length);
  for (const kind of supported.kinds) assert.equal(kind.extra?.facilitatorAddress, operator.address, JSON.stringify(kind));
});

test("EIP-3009 rejections name the field that failed", async () => {
  const facilitator = facilitatorFor({ transport: transport() }), payment = await pay(base);
  const reason = async (patch) => (await facilitator.verify({ ...payment, payload: { ...payment.payload, authorization: { ...payment.payload.authorization, ...patch } } }, base)).invalidReason;
  assert.equal(await reason({ to: operator.address }), "invalid_exact_evm_payload_recipient_mismatch");
  assert.equal(await reason({ value: "99" }), "invalid_exact_evm_payload_authorization_value_mismatch");
  const early = await facilitatorFor({ transport: transport({ verifyTyped: async () => true }) }).verify({ ...payment, payload: { ...payment.payload,
    authorization: { ...payment.payload.authorization, validAfter: String(now) } } }, base);
  assert.equal(early.invalidReason, "invalid_exact_evm_payload_authorization_valid_after");
  const late = await facilitatorFor({ transport: transport(), now: () => now + 60 }).verify(payment, base);
  assert.equal(late.invalidReason, "invalid_exact_evm_payload_authorization_valid_before");
});

test("65-byte contract signatures that are not ECDSA use the bytes overload", async () => {
  const rpc = transport({ verifyTyped: async () => true }), payment = await pay(base), signature = "0x" + "ab".repeat(64) + "05";
  const result = await facilitatorFor({ transport: rpc }).settle({ ...payment, payload: { ...payment.payload, signature } }, base);
  assert.equal(result.success, true, JSON.stringify(result));
  assert.equal(rpc.calls[0].args.length, 7);
  assert.equal(rpc.calls[0].args[6], signature);
  assert.equal((await facilitatorFor({ transport: rpc }).settle(payment, base)).success, true);
  assert.equal(rpc.calls[1].args.length, 9);
});

test("ERC-7710 needs a deployed manager, a funded delegator, and an observed transfer", async () => {
  const req = terms({ assetTransferMethod: "erc7710" }), manager = "0x00000000000000000000000000000000000000d1";
  const payment = await pay(req, { delegation: async () => ({ delegationManager: manager, permissionContext: "0x" + randomHex(), delegator: account.address }) });
  const transfer = { asset: token, from: account.address, to: receiver.address, amount: "100" };
  const receipt = (patch) => ({ state: "pending", blockTime: now, transfers: [transfer], ...patch });
  const make = (patch = {}) => transport({ code: async () => "0x6000", proofTransaction: async () => receipt(), ...patch });
  assert.equal((await facilitatorFor({ transport: make() }).settle(payment, req)).success, true);
  assert.equal((await facilitatorFor({ transport: make({ code: async () => undefined }) }).verify(payment, req)).isValid, false);
  const poor = make({ read: async () => 99n });
  assert.equal((await facilitatorFor({ transport: poor }).verify(payment, req)).invalidReason, "insufficient_funds");
  for (const missing of [undefined, receipt({ blockTime: 0, transfers: [] })]) {
    const result = await facilitatorFor({ transport: make({ proofTransaction: async () => missing }) }).settle(payment, req);
    assert.equal(result.errorReason, "settlement_pending");
    assert.equal(result.transaction, "0x" + "ab".repeat(32));
  }
  const none = await facilitatorFor({ transport: make({ proofTransaction: async () => receipt({ transfers: [] }) }) }).settle(payment, req);
  assert.equal(none.errorReason, "settlement_transfer_missing");
});

test("an unknown upto transfer method uses the scheme's error code", async () => {
  const req = terms({ assetTransferMethod: "erc7710" }, "upto");
  const result = await facilitatorFor({ scheme: "upto", transport: transport() }).verify({ x402Version: 2, accepted: req, payload: {} }, req);
  assert.equal(result.invalidReason, "invalid_upto_evm_unsupported_asset_transfer_method");
});

test("a retried settlement looks up the transaction it already sent", async () => {
  for (const [method, scheme] of [["eip3009", "exact"], ["permit2", "exact"], ["permit2", "upto"]]) {
    const req = terms({ ...(method === "eip3009" ? {} : { assetTransferMethod: method }), ...(scheme === "upto" ? { facilitatorAddress: operator.address } : {}) }, scheme);
    let outcome = "timeout", used = false;
    const rpc = transport({ async confirm() { if (outcome === "timeout") throw new Error("timeout"); return outcome; } }), { read, send } = rpc;
    rpc.read = async (call) => call.functionName === "authorizationState" ? used : read(call);
    rpc.send = async (call) => { used = true; return send(call); };
    rpc.simulate = async () => { if (used) throw new Error("reverted"); };
    const facilitator = facilitatorFor({ scheme, transport: rpc }), payment = await pay(req);
    const first = await facilitator.settle(payment, req);
    assert.equal(first.errorReason, "settlement_pending");
    assert.equal((await facilitator.settle(payment, req)).transaction, first.transaction);
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    const altered = { ...payment, payload: { ...payment.payload, note: "changed" } };
    assert.equal((await facilitator.settle(altered, req)).errorReason, "duplicate_settlement");
    assert.equal((await facilitator.verify(altered, req)).isValid, false);
    outcome = "success";
    const settled = await Promise.all([1, 2, 3].map(() => facilitator.settle(payment, req)));
    assert.equal(settled.filter((r) => r.success).length, 1);
    const paid = settled.find((r) => r.success);
    assert.deepEqual([paid.transaction, paid.amount, paid.payer], [first.transaction, req.amount, account.address]);
    assert.equal((await facilitator.settle(payment, req)).success, false);
    assert.equal(rpc.calls.length, 1);
  }
});

test("a payment sent several times at once costs the facilitator one transaction", async () => {
  const rpc = transport(), facilitator = facilitatorFor({ transport: rpc }), req = terms({}), payment = await pay(req);
  const results = await Promise.all([1, 2, 3].map(() => facilitator.settle(payment, req)));
  assert.equal(results.filter((r) => r.success).length, 1);
  assert.ok(results.filter((r) => !r.success).every((r) => r.errorReason === "duplicate_settlement"));
  assert.equal(rpc.calls.length, 1);
  let fails = true; const broken = transport(), { send } = broken;
  broken.send = async (call) => { if (fails) { fails = false; throw new Error("insufficient funds"); } return send(call); };
  const retry = facilitatorFor({ transport: broken });
  assert.equal((await retry.settle(payment, req)).success, false);
  assert.equal((await retry.settle(payment, req)).success, true, "a payment that was never sent can be tried again");
});

test("the viem transport survives lost answers and concurrent sends", async () => {
  const sent = new Map(), nonces = []; let mode = "ok", mined = 7;
  const chain = custom({ async request({ method, params }) {
    if (method === "eth_chainId") return "0x1";
    if (method === "eth_getTransactionCount") return toHex(mined);
    if (method === "eth_estimateGas") return "0x5208";
    if (method === "eth_maxPriorityFeePerGas" || method === "eth_gasPrice") return "0x1";
    if (method === "eth_getBlockByNumber") return { number: "0x1", baseFeePerGas: "0x1", timestamp: "0x1", transactions: [] };
    if (method === "eth_getTransactionByHash") return sent.has(params[0]) ? { hash: params[0], blockNumber: null, from: operator.address, value: "0x0", nonce: "0x0" } : null;
    if (method === "eth_sendRawTransaction") {
      const hash = keccak256(params[0]), { nonce } = parseTransaction(params[0]);
      if (mode === "refuse") throw Object.assign(new Error("insufficient funds for gas"), { code: -32000, name: "RpcRequestError" });
      if (mode !== "lost request") { sent.set(hash, nonce); nonces.push(nonce); }
      if (mode !== "ok") throw Object.assign(new Error("socket closed"), { name: "HttpRequestError" });
      return hash;
    }
    throw new Error(method);
  } }, { retryCount: 0 });
  const signer = privateKeyToAccount("0x" + "7".repeat(64));
  const rpc = viemTransport({ account: signer, publicClient: createPublicClient({ chain: mainnet, transport: chain }), walletClient: createWalletClient({ chain: mainnet, transport: chain, account: signer }) });
  const call = { address: token, abi: parseAbi(["function transfer(address,uint256)"]), functionName: "transfer", args: [receiver.address, 1n] };
  await Promise.all([1, 2, 3, 4].map(() => rpc.send(call)));
  assert.deepEqual([...nonces].sort((a, b) => a - b), [7, 8, 9, 10]);
  mined = 11; mode = "lost answer";
  assert.ok(sent.has(await rpc.send(call)), "the transaction arrived although the answer did not");
  mined = 12; mode = "lost request";
  assert.equal(sent.has(await rpc.send(call)), false, "an unknown outcome keeps its hash");
  mode = "refuse";
  await assert.rejects(rpc.send(call), /insufficient funds/);
  mode = "ok"; await rpc.send(call);
  assert.deepEqual(nonces.slice(-2), [11, 12], "a nonce that was never used is used again");
});

test("a second process finds a payment that the first one sent before it stopped", async () => {
  const store = new MemorySettlementStore(), req = terms({}), payment = await pay(req), sender = transport({ confirm: () => new Promise(() => {}) });
  void facilitatorFor({ transport: sender, store }).settle(payment, req);
  while (!sender.calls.length) await new Promise((resolve) => setImmediate(resolve));
  await new Promise((resolve) => setImmediate(resolve));
  const rpc = transport({ async simulate() { throw new Error("reverted"); } }), other = facilitatorFor({ transport: rpc, store });
  assert.equal((await other.verify(payment, req)).isValid, true);
  const results = await Promise.all([1, 2].map(() => other.settle(payment, req)));
  assert.deepEqual(results.map((r) => r.success).sort(), [false, true]);
  assert.equal(rpc.calls.length, 0);
});

test("a Permit2 nonce is one payment however it is written", async () => {
  const req = terms({ assetTransferMethod: "permit2" }), payment = await pay(req), rpc = transport(), facilitator = facilitatorFor({ transport: rpc });
  const hex = BigInt(payment.payload.permit2Authorization.nonce).toString(16);
  const spellings = [payment.payload.permit2Authorization.nonce, "0x" + hex, "0x" + hex.toUpperCase(), "0x" + hex.padStart(64, "0")];
  const results = await Promise.all(spellings.map((nonce) => facilitator.settle({ ...payment,
    payload: { ...payment.payload, permit2Authorization: { ...payment.payload.permit2Authorization, nonce } } }, req)));
  assert.equal(results.filter((r) => r.success).length, 1);
  assert.equal(rpc.calls.length, 1);
});

test("a submission with an unknown outcome and no hash keeps the payment claimed", async () => {
  const req = terms({}), payment = await pay(req); let answer = "lost", asked = 0;
  const chain = custom({ async request({ method }) {
    if (method === "eth_chainId") return "0x1";
    if (method === "eth_sendTransaction") {
      asked++;
      if (answer === "lost") throw new Error("socket closed");
      throw Object.assign(new Error("User rejected the request."), { code: 4001 });
    }
    throw new Error(method);
  } }, { retryCount: 0 });
  const wallet = viemTransport({ account: operator.address, publicClient: createPublicClient({ chain: mainnet, transport: chain }), walletClient: createWalletClient({ chain: mainnet, transport: chain }) });
  const facilitator = facilitatorFor({ transport: transport({ send: wallet.send }) });
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_outcome_unknown");
  assert.equal((await facilitator.settle(payment, req)).errorReason, "duplicate_settlement");
  assert.equal(asked, 1);
  answer = "declined";
  const other = await pay(req);
  assert.notEqual((await facilitator.settle(other, req)).errorReason, "settlement_outcome_unknown");
  await facilitator.settle(other, req);
  assert.equal(asked, 3, "a declined submission can be tried again");
});

/** A node behind HTTP that keeps nonces like a real one. `respond` can replace the answer to a submission. */
function httpNode(options = {}) {
  const node = { nonces: [], sent: new Set(), down: false, respond: undefined, block: 0x20 };
  const answer = (id, body, status = 200) => new Response(JSON.stringify({ jsonrpc: "2.0", id, ...body }), { status, headers: { "content-type": "application/json" } });
  node.transport = http("http://node.test", { retryCount: 0, async fetchFn(_url, init) {
    const { id, method, params } = JSON.parse(init.body), pending = "0x" + node.nonces.length.toString(16);
    if (node.down) throw new TypeError("fetch failed");
    if (method === "eth_sendRawTransaction") {
      const refusal = node.respond?.((body, status) => answer(id, body, status), () => { node.sent.add(keccak256(params[0])); node.nonces.push(parseTransaction(params[0]).nonce); });
      if (refusal) return refusal;
      node.sent.add(keccak256(params[0])); node.nonces.push(parseTransaction(params[0]).nonce);
      return answer(id, { result: keccak256(params[0]) });
    }
    if (method === "eth_fillTransaction" && options.fills) {
      return answer(id, { result: { raw: "0x", tx: { ...params[0], nonce: pending, gas: "0x5208", maxFeePerGas: "0x3", maxPriorityFeePerGas: "0x1", type: "0x2", chainId: "0x1", value: "0x0", input: params[0].data } } });
    }
    const result = { eth_chainId: "0x1", eth_blockNumber: toHex(node.block), eth_getTransactionReceipt: null, eth_getTransactionCount: pending, eth_estimateGas: "0x5208", eth_maxPriorityFeePerGas: "0x1", eth_gasPrice: "0x1",
      eth_getBlockByNumber: { number: "0x1", baseFeePerGas: "0x1", timestamp: "0x1", transactions: [] }, eth_getTransactionByHash: null }[method];
    return result === undefined ? answer(id, { error: { code: -32601, message: "the method does not exist" } }) : answer(id, { result });
  } });
  return node;
}
const transfer = { address: token, abi: parseAbi(["function transfer(address,uint256)"]), functionName: "transfer", args: [receiver.address, 1n] };
function nodeTransport(chain, options = {}) {
  const signer = privateKeyToAccount("0x" + randomHex());
  return viemTransport({ ...options, account: signer, publicClient: createPublicClient({ chain: mainnet, transport: chain, pollingInterval: 10 }), walletClient: createWalletClient({ chain: mainnet, transport: chain, account: signer }) });
}

test("concurrent sends keep their own nonces on a node that fills transactions in", async () => {
  const node = httpNode({ fills: true }), rpc = nodeTransport(node.transport);
  await Promise.all([1, 2, 3, 4].map(() => rpc.send(transfer)));
  assert.deepEqual(node.nonces, [0, 1, 2, 3]);
});

test("a node outage leaves no gap in the nonces", async () => {
  const node = httpNode(), rpc = nodeTransport(node.transport);
  await rpc.send(transfer);
  node.respond = () => { node.down = true; throw new TypeError("fetch failed"); };
  assert.equal(node.sent.has(await rpc.send(transfer)), false);
  node.down = false; node.respond = undefined;
  await rpc.send(transfer);
  assert.deepEqual(node.nonces, [0, 1]);
});

test("only an answer that rules a submission out counts as a refusal", async () => {
  const error = (message, code = -32000) => ({ error: { code, message } });
  for (const [name, status, body] of [["gateway error", 504, error("upstream request timeout")], ["overload", 503, error("no healthy upstream")],
    ["node timeout", 200, error("request timed out", -32002)], ["internal error", 200, error("Internal error", -32603)], ["unknown message", 200, error("something else")]]) {
    const node = httpNode(), rpc = nodeTransport(node.transport);
    node.respond = (answer, accept) => { accept(); return answer(body, status); };
    assert.ok(node.sent.has(await rpc.send(transfer)), name);
  }
  for (const [status, body] of [[200, error("insufficient funds for gas * price + value")], [200, error("Internal error: insufficient funds", -32603)],
    [200, error("nonce too low: next nonce 5, tx nonce 4")], [200, error("replacement transaction underpriced")], [200, error("max fee per gas less than block base fee")],
    [200, error("tx fee (2.10 ether) exceeds the configured cap (1.00 ether)")], [200, error("invalid argument", -32602)], [429, {}], [401, {}]]) {
    const node = httpNode(), rpc = nodeTransport(node.transport);
    node.respond = (answer) => answer(body, status);
    await assert.rejects(rpc.send(transfer), JSON.stringify(body) + status);
    node.respond = undefined; await rpc.send(transfer);
    assert.deepEqual(node.nonces, [0], "a refused transaction frees its nonce");
  }
  const first = httpNode(), second = httpNode(), rpc = nodeTransport(fallback([first.transport, second.transport], { retryCount: 0 }));
  first.respond = (_answer, accept) => { accept(); throw new TypeError("fetch failed"); };
  for (const [body, status] of [[{}, 429], [error("transaction underpriced: gas tip cap 1, minimum needed 2"), 200], [error("tx fee (1.20 ether) exceeds the configured cap (1.00 ether)"), 200], [error("insufficient funds for gas"), 200]]) {
    second.respond = (answer) => answer(body, status);
    assert.ok(first.sent.has(await rpc.send(transfer)), "the first node may have taken what the second one refused");
  }
  second.respond = (answer) => answer(error("intrinsic gas too low"));
  await assert.rejects(rpc.send(transfer), "every node refuses it");
});

test("a transaction that never arrived fails once a later one has used its nonce", async () => {
  const node = httpNode(), rpc = nodeTransport(node.transport, { confirmationTimeoutMs: 100 });
  node.respond = () => { throw new TypeError("fetch failed"); };
  const lost = await rpc.send(transfer);
  await assert.rejects(rpc.confirm(lost), "it can still arrive");
  node.respond = undefined;
  await rpc.send(transfer);
  assert.equal(await rpc.confirm(lost), "reverted");
});

test("an expired payment is accepted again only when it is on the chain", async () => {
  for (const extra of [{}, { assetTransferMethod: "permit2" }]) {
    const req = terms(extra), payment = await pay(req); let clock = now, mined = false;
    const rpc = transport({ async confirm() { if (!mined) throw new Error("timeout"); return "success"; }, async logs() { if (!mined) throw new Error("not found"); return []; } });
    const facilitator = facilitatorFor({ transport: rpc, now: () => clock });
    assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
    assert.equal((await facilitator.verify(payment, req)).isValid, true, "it can still land");
    clock += 600;
    assert.equal((await facilitator.verify(payment, req)).invalidReason, "settlement_pending");
    mined = true;
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    assert.equal((await facilitator.settle(payment, req)).success, true);
  }
});

test("a transaction proof waits for the depth that its own settings ask for", async () => {
  const transactionId = "0x" + "ab".repeat(32), payer = account.address, mined = 100n, abi = parseAbi(["event Transfer(address indexed from,address indexed to,uint256 value)"]);
  const req = terms({ assetTransferMethod: "transaction-proof", paymentFlow: "upfront" });
  const signature = await account.signMessage({ message: { raw: proofBinding(req, evmProofNetwork({ network }), { transactionId, payer }) } });
  const settle = (depth, asked, fallbackDepth) => {
    const publicClient = { getChainId: async () => 1, getTransaction: async () => ({ hash: transactionId, blockNumber: mined, from: payer, to: token, value: 0n }),
      getTransactionReceipt: async () => ({ status: "success", blockNumber: mined, logs: [{ address: token, data: encodeAbiParameters([{ type: "uint256" }], [100n]),
        topics: encodeEventTopics({ abi, eventName: "Transfer", args: { from: payer, to: receiver.address } }) }] }),
      getBlock: async () => ({ timestamp: BigInt(Math.floor(Date.now() / 1000)) }), getBlockNumber: async () => mined + BigInt(depth), verifyMessage: async () => true };
    return new PaymentFacilitator().register(evmMechanism({ network, transport: viemTransport({ publicClient, ...(fallbackDepth ? { confirmations: fallbackDepth } : {}) }),
      proof: { maxTimeoutSeconds: 60, store: { claim: async () => true }, ...(asked ? { confirmations: asked } : {}) } }), [network])
      .settle({ x402Version: 2, accepted: req, payload: { transactionId, payer, signature } }, req);
  };
  for (const [depth, asked, fallbackDepth, final] of [[12, 64, undefined, false], [64, 64, undefined, true], [1, 64, 1, false], [5, 1, undefined, true],
    [11, undefined, undefined, false], [12, undefined, undefined, true], [3, undefined, 3, true]]) {
    const result = await settle(depth, asked, fallbackDepth);
    assert.deepEqual([result.success, result.errorReason], final ? [true, undefined] : [false, "settlement_pending"], JSON.stringify([depth, asked, fallbackDepth]));
  }
});

test("a Safe's approved hash is passed on as a contract signature", async () => {
  const rpc = transport({ verifyTyped: async () => true, code: async () => "0x01" }), payment = await pay(base);
  const signature = "0x" + account.address.slice(2).toLowerCase().padStart(64, "0") + "00".repeat(32) + "01";
  const result = await facilitatorFor({ transport: rpc }).settle({ ...payment, payload: { ...payment.payload, signature } }, base);
  assert.equal(result.success, true, result.errorReason);
  assert.deepEqual([rpc.calls[0].args.length, rpc.calls[0].args[6]], [7, signature]);
});

test("a metered request that cost nothing completes after the authorization expired", async () => {
  for (const method of ["eip3009", "permit2"]) {
    let time = now;
    const req = terms({ assetTransferMethod: method, facilitatorAddress: operator.address }, "upto"), rpc = transport();
    const mechanism = evmMechanism({ network, scheme: "upto", transport: rpc, now: () => time });
    const server = new ResourceServer(new PaymentFacilitator().register(mechanism, [network])).register(mechanism);
    const buy = async (cost) => { time = now; return server.execute(required(req), await pay(req, {}, required(req)), () => { time += 61; return "ok"; }, { amount: () => cost }); };
    assert.equal((await buy("0")).status, "ok", method);
    assert.equal((await buy("1")).status, "required", method);
    assert.equal(rpc.calls.length, 0);
  }
});
