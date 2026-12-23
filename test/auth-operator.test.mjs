import test from "node:test";
import assert from "node:assert/strict";
import { privateKeyToAccount } from "viem/accounts";
import { encodeAbiParameters, encodeEventTopics, encodeFunctionData, decodeFunctionData, parseAbi, parseAbiParameters, verifyTypedData } from "viem";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { viemSigner } from "@x402-typescript/evm";
import { authCaptureEvm, contractInfo, deployments, escrowAbi, infoHash, viemOperatorEvidence } from "@x402-typescript/auth-capture-evm";

const key = (n) => privateKeyToAccount("0x" + n.repeat(64));
const payer = key("1"), sender = key("2"), operator = key("3"), authorizer = key("4"), receiver = key("5"), store = key("6");
const token = "0x0000000000000000000000000000000000000001", network = "eip155:1", now = 1800000000;
const terms = { scheme: "auth-capture", network, asset: token, payTo: receiver.address, amount: "1000", maxTimeoutSeconds: 60,
  extra: { name: "Token", version: "2", captureAuthorizer: operator.address, receiverAuthorizer: authorizer.address,
    operatorType: "custom", captureMode: "deferred", captureDeadline: now + 3600, refundDeadline: now + 7200,
    minFeeBps: 100, maxFeeBps: 100, feeRecipient: receiver.address } };
const required = (req) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [req] });

test("custom operators are explicitly admitted and relay only collect calls", async () => {
  const seen = [], persisted = [];
  const rpc = { sender: sender.address, async chainId() { return 1; },
    async send(call) { seen.push(["send", call]); return "0x" + "ab".repeat(32); }, async confirm() { return "success"; },
    async verifyTyped(address, data, signature) { return verifyTypedData({ address, ...data, signature }); },
  };
  const evidence = { sender: sender.address,
    async simulate(call, e) { seen.push(["simulate", call, e]); },
    async confirm(hash, call, e) { seen.push(["confirm", call, e]); },
  };
  const options = { network, transport: rpc, payerSigner: viemSigner(payer), authorizerSigner: viemSigner(authorizer),
    now: () => now, customOperators: [operator.address], operatorEvidence: evidence,
    persistDeferred: async (r) => { persisted.push(r); } };
  const mechanism = authCaptureEvm(options), facilitator = new PaymentFacilitator().register(mechanism, [network]);
  const client = new PaymentClient({ policy: () => true }).register(mechanism), server = new ResourceServer(facilitator).register(mechanism);
  const challenge = required(terms), payment = await client.create(challenge);
  const result = await server.execute(challenge, payment, () => "ok");
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.deepEqual(seen.map(([type]) => type), ["simulate", "send", "confirm"]);
  assert.equal(seen[1][1].address, operator.address);
  assert.equal(seen[1][1].gas, 1000000n);
  assert.deepEqual(persisted.map((r) => r.stage), ["proposed", "ready"]);
  const denied = new PaymentFacilitator().register(authCaptureEvm({ ...options, customOperators: [] }), [network]);
  assert.equal((await denied.verify(payment, terms)).invalidReason, "invalid_auth_capture_evm_operator_not_admitted");
  const lifecycle = { ...payment, payload: { type: "capture" } };
  assert.equal((await facilitator.verify(lifecycle, terms)).invalidReason, "invalid_auth_capture_evm_lifecycle_not_relayed");
  evidence.confirm = async () => { throw new Error("missing receipt evidence"); };
  const failed = await facilitator.settle(payment, terms);
  assert.equal(failed.success, false);
  assert.equal(failed.errorReason, "invalid_auth_capture_evm_outcome");
  assert.equal(failed.transaction, "0x" + "ab".repeat(32));
  assert.equal((await facilitator.supported()).kinds[0].extra.operators[0].address, operator.address);
});

const tuple = "(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)";
const eventAbi = parseAbi([
  `event PaymentAuthorized(bytes32 indexed paymentInfoHash,${tuple} paymentInfo,uint256 amount,address tokenCollector)`,
  "event Transfer(address indexed from,address indexed to,uint256 value)",
]);
const readAbi = parseAbi([
  "function paymentState(bytes32) view returns (bool,uint120,uint120)", "function getTokenStore(address) view returns (address)",
  "function balanceOf(address) view returns (uint256)",
]);
const slot = "0x" + "01".repeat(32), one = "0x" + "00".repeat(31) + "01", hash = "0x" + "ab".repeat(32);
const info = { operator: operator.address, payer: payer.address, receiver: receiver.address, token, maxAmount: "1000",
  preApprovalExpiry: now + 60, authorizationExpiry: now + 3600, refundExpiry: now + 7200, minFeeBps: 0, maxFeeBps: 0,
  feeReceiver: receiver.address, salt: "0x" + "00".repeat(32) };
const collector = deployments.v11.eip3009, paymentHash = infoHash(network, deployments.v11.escrow, info);
const call = { address: operator.address, abi: escrowAbi, functionName: "authorize", gas: 1000000n,
  args: [contractInfo(info), 1000n, collector, "0x1234"] };
const expected = { escrow: deployments.v11.escrow, info, hash: paymentHash, collector, operation: "authorize", amount: 1000n, feeAmount: 0n, legacy: false };
function fixture() {
  const authLog = { address: expected.escrow, topics: encodeEventTopics({ abi: eventAbi, eventName: "PaymentAuthorized", args: { paymentInfoHash: paymentHash } }),
    data: encodeAbiParameters(parseAbiParameters(`${tuple},uint256,address`), [contractInfo(info), 1000n, collector]) };
  const transfer = { address: token, topics: encodeEventTopics({ abi: eventAbi, eventName: "Transfer", args: { from: payer.address, to: store.address } }),
    data: encodeAbiParameters(parseAbiParameters("uint256"), [1000n]) };
  const input = encodeFunctionData(call), logs = [authLog, transfer];
  const root = { from: sender.address, to: operator.address, input, value: "0x0", logs };
  const diff = { pre: {}, post: { [expected.escrow]: { storage: { [slot]: one } } } };
  const client = { async request({ method, params }) {
    if (method === "eth_blockNumber") return "0x123";
    if (method.startsWith("debug_trace")) return params.at(-1).tracer === "callTracer" ? root : diff;
    if (method === "eth_getTransactionByHash") return { hash, from: sender.address, to: operator.address, input, value: "0x0", gas: "0xf4240" };
    if (method === "eth_getTransactionReceipt") return { status: "0x1", blockNumber: "0x123", logs };
    if (method === "eth_call") {
      const { functionName, args } = decodeFunctionData({ abi: readAbi, data: params[0].data });
      const after = Object.values(params[2] ?? {}).some((a) => a.stateDiff?.[slot] === one);
      if (functionName === "getTokenStore") return encodeAbiParameters(parseAbiParameters("address"), [store.address]);
      if (functionName === "paymentState") return encodeAbiParameters(parseAbiParameters("bool,uint120,uint120"), [after, after ? 1000n : 0n, 0n]);
      const who = args[0].toLowerCase();
      const balance = who === payer.address.toLowerCase() ? (after ? 1000n : 2000n) : who === store.address.toLowerCase() ? (after ? 1000n : 0n) : 0n;
      return encodeAbiParameters(parseAbiParameters("uint256"), [balance]);
    }
    throw new Error(method);
  } };
  return { evidence: viemOperatorEvidence({ publicClient: client, sender: sender.address }), client, root, diff, logs };
}
test("operator traces require matching events, state and net token movements", async () => {
  const { evidence, root, diff, logs } = fixture();
  await evidence.simulate(call, expected);
  await evidence.confirm(hash, call, expected);
  diff.post = {};
  await assert.rejects(() => evidence.simulate(call, expected), /outcome/);
  const second = fixture();
  second.root.logs.pop();
  await assert.rejects(() => second.evidence.simulate(call, expected), /outcome/);
  const third = fixture();
  third.root.logs.push({ ...third.logs[1], topics: encodeEventTopics({ abi: eventAbi, eventName: "Transfer", args: { from: sender.address, to: payer.address } }) });
  await assert.rejects(() => third.evidence.simulate(call, expected), /outcome/);
});

test("operator evidence tells a node that does not answer from evidence that is missing", async () => {
  const fixed = fixture();
  await fixed.evidence.confirm(hash, call, expected);
  for (const [method, answer] of [["debug_traceTransaction", () => { throw new Error("fetch failed"); }], ["eth_getTransactionReceipt", () => null], ["eth_call", () => { throw new Error("fetch failed"); }]]) {
    const { client } = fixture(), { request } = client;
    client.request = async (args) => args.method === method ? answer() : request(args);
    await assert.rejects(viemOperatorEvidence({ publicClient: client, sender: sender.address }).confirm(hash, call, expected), { code: "settlement_pending" }, method);
  }
  const { root, evidence } = fixture(); root.logs = [];
  await assert.rejects(evidence.confirm(hash, call, expected), { code: "invalid_auth_capture_evm_outcome" });
});
