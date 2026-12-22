import test from "node:test";
import assert from "node:assert/strict";
import { KeyPair } from "@near-js/crypto";
import { actionCreators, DelegateAction, encodeDelegateAction, encodeSignedDelegate, Signature, SignedDelegate,
  decodeSignedTransaction } from "@near-js/transactions";
import { baseEncode } from "@near-js/utils";
import { createHash } from "node:crypto";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { nearExact, nearKeyPairSigner, NearRpcError, NearRpc } from "@x402-typescript/near";

const hash = (bytes) => Uint8Array.from(createHash("sha256").update(bytes).digest());
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const network = "near:testnet";
const terms = { scheme: "exact", network, asset: "usdc.testnet", payTo: "merchant.testnet", amount: "123", maxTimeoutSeconds: 60 };
const challenge = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };
const relayKey = KeyPair.fromRandom("ed25519");

function setup(curve = "ed25519") {
  const key = KeyPair.fromRandom(curve);
  const state = { height: 1000n, nonce: 10n, full: true, code: true, balance: "999", storage: { total: "1", available: "0" },
    status: "success", broadcasts: 0, signed: [], snapshots: [], missingStorage: false };
  const transport = {
    async snapshot() { const block = { height: state.height, hash: baseEncode(new Uint8Array(32).fill(7)) };
      state.snapshots.push(block); return block; },
    async accessKey(account, publicKey, block) {
      assert.ok(state.snapshots.includes(block));
      return { nonce: account === "relay.testnet" ? 42n : state.nonce, fullAccess: account === "relay.testnet" || state.full };
    },
    async hasCode(account, block) { assert.equal(account, terms.asset); assert.ok(state.snapshots.includes(block)); return state.code; },
    async view(contract, method, args, block) {
      assert.equal(contract, terms.asset); assert.ok(state.snapshots.includes(block));
      if (method === "ft_balance_of") { assert.equal(args.account_id, "alice.testnet"); return state.balance; }
      if (state.missingStorage) throw new NearRpcError({ cause: { name: "MethodNotFound" } });
      return state.storage;
    },
    async broadcast(bytes) {
      state.broadcasts++;
      const tx = decodeSignedTransaction(bytes);
      assert.equal(tx.transaction.signerId, "relay.testnet");
      assert.equal(tx.transaction.receiverId, "alice.testnet");
      assert.equal(tx.transaction.actions[0].enum, "signedDelegate");
      state.signed.push(tx);
      return baseEncode(hash(tx.transaction.encode()));
    },
    async outcome() { return state.status; },
  };
  const client = new PaymentClient({ policy: () => true }).register(nearExact({
    network, transport, signer: nearKeyPairSigner("alice.testnet", key),
  }));
  const facilitator = new PaymentFacilitator().register(nearExact({
    network, transport, relayer: nearKeyPairSigner("relay.testnet", relayKey),
    allowedAssets: [terms.asset], confirmationTimeoutMs: 3, pollIntervalMs: 1,
  }), [network]);
  return { key, state, transport, client, facilitator };
}

function payment(key, changes = {}) {
  const publicKey = key.getPublicKey();
  const action = new DelegateAction({
    senderId: "alice.testnet", receiverId: terms.asset, publicKey, nonce: 11n, maxBlockHeight: 1060n,
    actions: [actionCreators.functionCall("ft_transfer", { receiver_id: terms.payTo, amount: terms.amount }, 100n, 1n)],
    ...changes,
  });
  const sig = key.sign(hash(encodeDelegateAction(action))).signature;
  const signed = new SignedDelegate({ delegateAction: action, signature: new Signature({ keyType: publicKey.keyType, data: sig }) });
  return { x402Version: 2, resource: challenge.resource, accepted: terms, payload: { signedDelegateAction: b64(encodeSignedDelegate(signed)) } };
}

test("NEAR signs and settles both supported curves", async () => {
  for (const curve of ["ed25519", "secp256k1"]) {
    const { client, facilitator, state } = setup(curve);
    const signed = await client.create(challenge);
    assert.equal((await facilitator.verify(signed, terms)).isValid, true);
    const result = await facilitator.settle(signed, terms);
    assert.equal(result.success, true);
    assert.equal(result.payer, "alice.testnet");
    assert.equal(state.broadcasts, 1);
    assert.equal((await facilitator.settle(signed, terms)).errorReason, "duplicate_settlement");
  }
});

test("NEAR enforces exact actions, signatures, nonce, gas and pinned state", async () => {
  const { key, state, facilitator } = setup();
  const signed = payment(key);
  assert.equal((await facilitator.verify(signed, terms)).isValid, true);
  const call = (method, args, gas = 100n, deposit = 1n) => actionCreators.functionCall(method, args, gas, deposit);
  for (const change of [
    { receiverId: "other.testnet" }, { nonce: 10n }, { nonce: 1_000_000_000n }, { maxBlockHeight: 1000n },
    { maxBlockHeight: 1061n }, { actions: [call("ft_transfer", { receiver_id: "other.testnet", amount: "123" })] },
    { actions: [call("ft_transfer", { receiver_id: terms.payTo, amount: "124" })] },
    { actions: [call("ft_transfer", { receiver_id: terms.payTo, amount: "123" }, 1n, 0n)] },
    { actions: [call("ft_transfer", { receiver_id: terms.payTo, amount: "123" }, 300_000_000_000_001n)] },
    { actions: [call("ft_transfer", { receiver_id: terms.payTo, amount: "123" }), actionCreators.transfer(1n)] },
    { actions: [call("ft_transfer", new TextEncoder().encode('{"receiver_id":"merchant.testnet","amount":"999","amount":"123"}'))] },
  ]) assert.equal((await facilitator.verify(payment(key, change), terms)).isValid, false);
  const altered = Buffer.from(signed.payload.signedDelegateAction, "base64"); altered[altered.length - 2] ^= 1;
  assert.equal((await facilitator.verify({ ...signed, payload: { signedDelegateAction: b64(altered) } }, terms)).isValid, false);
  for (const [field, value] of [["full", false], ["code", false], ["balance", "122"], ["storage", null]]) {
    const old = state[field]; state[field] = value;
    assert.equal((await facilitator.verify(signed, terms)).isValid, false, field); state[field] = old;
  }
  state.missingStorage = true;
  assert.equal((await facilitator.verify(signed, terms)).isValid, true);
});

test("NEAR reconciles the inner receipt and serializes relayer use", async () => {
  const { client, facilitator, state } = setup();
  const signed = await client.create(challenge);
  state.status = "pending";
  const first = await facilitator.settle(signed, terms);
  assert.equal(first.errorReason, "settlement_pending");
  assert.equal((await facilitator.verify(signed, terms)).isValid, true);
  state.height = 1200n; state.nonce = 11n; state.status = "success";
  const settled = await facilitator.settle(signed, terms);
  assert.equal(settled.success, true); assert.equal(settled.transaction, first.transaction);
  assert.equal(state.broadcasts, 1);
});

test("NEAR RPC checks final block pinning and inspects the delegated receipt", async () => {
  const blockHash = baseEncode(new Uint8Array(32).fill(7));
  let inner = { SuccessValue: "" };
  const calls = [];
  const fetcher = async (_url, init) => {
    const request = JSON.parse(init.body); calls.push(request);
    let result;
    if (request.method === "status") result = { chain_id: "testnet" };
    else if (request.method === "block") result = { header: { height: 1000, hash: blockHash } };
    else if (request.method === "query") result = { block_hash: blockHash, nonce: 10, permission: "FullAccess",
      code_hash: "11111111111111111111111111111111", result: [...Buffer.from('"123"')] };
    else if (request.method === "tx") result = { final_execution_status: "FINAL",
      transaction: { hash: "hash", signer_id: "relay.testnet", receiver_id: "alice.testnet" },
      transaction_outcome: { outcome: { receipt_ids: ["delegate"] } },
      receipts_outcome: [
        { id: "delegate", outcome: { executor_id: "alice.testnet", status: { SuccessReceiptId: "transfer" }, receipt_ids: ["transfer"] } },
        { id: "transfer", outcome: { executor_id: "usdc.testnet", status: inner, receipt_ids: [] } },
      ] };
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: request.id, result }));
  };
  const rpc = new NearRpc("https://rpc.example.test", network, fetcher);
  const block = await rpc.snapshot();
  assert.equal((await rpc.accessKey("alice.testnet", "ed25519:key", block)).fullAccess, true);
  assert.equal(calls.at(-1).params.block_id, blockHash);
  assert.equal(await rpc.view(terms.asset, "ft_balance_of", { account_id: "alice.testnet" }, block), "123");
  assert.equal(await rpc.outcome("hash", "relay.testnet", "alice.testnet", terms.asset), "success");
  inner = { Failure: { ActionError: {} } };
  assert.equal(await rpc.outcome("hash", "relay.testnet", "alice.testnet", terms.asset), "failed");
});
