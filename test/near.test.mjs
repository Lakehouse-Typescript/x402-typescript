import test from "node:test";
import assert from "node:assert/strict";
import { KeyPair } from "@near-js/crypto";
import { actionCreators, DelegateAction, encodeDelegateAction, encodeSignedDelegate, Signature, SignedDelegate,
  decodeSignedTransaction, encodeTransaction } from "@near-js/transactions";
import { baseEncode } from "@near-js/utils";
import { createHash } from "node:crypto";
import { PaymentClient, PaymentFacilitator } from "x402-typescript/core";
import { nearExact, nearKeyPairSigner, NearRpcError, NearRpc } from "x402-typescript/near";

const hash = (bytes) => Uint8Array.from(createHash("sha256").update(bytes).digest());
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const network = "near:testnet";
const terms = { scheme: "exact", network, asset: "usdc.testnet", payTo: "merchant.testnet", amount: "123", maxTimeoutSeconds: 60 };
const challenge = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };
const relayKey = KeyPair.fromRandom("ed25519");

function setup(curve = "ed25519") {
  const key = KeyPair.fromRandom(curve);
  const state = { height: 1000n, nonce: 10n, full: true, code: true, balance: "999", storage: { total: "1", available: "0" },
    status: "success", relayNonce: 42n, lost: false, landed: new Set(), broadcasts: 0, signed: [], snapshots: [], missingStorage: false };
  const transport = {
    async snapshot() { const block = { height: state.height, hash: baseEncode(new Uint8Array(32).fill(7)) };
      state.snapshots.push(block); return block; },
    async accessKey(account, publicKey, block) {
      assert.ok(state.snapshots.includes(block));
      return { nonce: account === "relay.testnet" ? state.relayNonce : state.nonce, fullAccess: account === "relay.testnet" || state.full };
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
      assert.deepEqual(Object.keys(tx.transaction.actions[0]), ["signedDelegate"]);
      state.signed.push(tx);
      const id = baseEncode(hash(encodeTransaction(tx.transaction)));
      if (!state.lost) state.landed.add(id);
      return id;
    },
    async outcome(id) { return state.landed.has(id) ? state.status : "pending"; },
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

test("NEAR frees the relayer after a lost broadcast without paying twice", async () => {
  const { key, facilitator, state } = setup();
  const first = payment(key), second = payment(key, { nonce: 12n });
  state.lost = true;
  const lost = await facilitator.settle(first, terms);
  assert.equal(lost.errorReason, "settlement_pending");
  assert.equal((await facilitator.settle(second, terms)).errorReason, "near_relayer_busy");
  state.lost = false;
  const settled = await facilitator.settle(second, terms);
  assert.equal(settled.success, true, JSON.stringify(settled));
  const recovered = await facilitator.settle(first, terms);
  assert.deepEqual([recovered.success, recovered.transaction], [true, lost.transaction]);
  assert.equal(new Set(state.signed.map((tx) => baseEncode(hash(encodeTransaction(tx.transaction))))).size, 2);
  assert.equal(state.signed[0].transaction.nonce, 43n);
});

test("NEAR rebroadcasts a lost payment when it is retried", async () => {
  const { key, facilitator, state } = setup();
  const signed = payment(key);
  state.lost = true;
  const lost = await facilitator.settle(signed, terms);
  state.lost = false;
  const settled = await facilitator.settle(signed, terms);
  assert.deepEqual([settled.success, settled.transaction], [true, lost.transaction]);
});

test("NEAR frees the relayer once its nonce is used", async () => {
  const { key, facilitator, state } = setup();
  state.status = "pending";
  assert.equal((await facilitator.settle(payment(key), terms)).errorReason, "settlement_pending");
  state.relayNonce = 43n;
  await facilitator.settle(payment(key, { nonce: 12n }), terms);
  assert.deepEqual(state.signed.map((tx) => tx.transaction.nonce), [43n, 44n]);
});

test("NEAR advertises its relayer and reports standard payment errors", async () => {
  const { key, client, facilitator, state } = setup();
  assert.deepEqual((await facilitator.supported()).signers, { "near:*": ["relay.testnet"] });
  const args = (text) => ({ actions: [actionCreators.functionCall("ft_transfer", new TextEncoder().encode(text), 100n, 1n)] });
  const fields = '"receiver_id":"merchant.testnet","amount":"123"';
  assert.equal((await facilitator.verify(payment(key, args(`{${fields},"memo":null}`)), terms)).invalidReason, undefined);
  for (const text of [`{${fields},"memo":null,"memo":"x"}`, `{${fields},"amount":null}`, '{"receiver_id":null,"amount":"123"}']) {
    assert.equal((await facilitator.verify(payment(key, args(text)), terms)).invalidReason, "invalid_exact_near_arguments");
  }
  const split = { ...terms, extra: { splits: [{ payTo: terms.payTo, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment(key), accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  await assert.rejects(client.create({ ...challenge, accepts: [split] }), { code: "unsupported_payment_splits" });
  state.balance = "122";
  assert.equal((await facilitator.verify(payment(key), terms)).invalidReason, "insufficient_funds");
});

test("NEAR accepts tokens without a storage standard, whose nodes report the missing method inside the result", async () => {
  const { key } = setup(), block_hash = baseEncode(new Uint8Array(32).fill(7)), at = { block_hash, block_height: 1000 };
  const bytes = (value) => [...Buffer.from(JSON.stringify(value))]; let error = "wasm execution failed with error: MethodResolveError(MethodNotFound)";
  const node = async (_url, init) => {
    const { id, method, params } = JSON.parse(init.body), answer = (result) => Response.json({ jsonrpc: "2.0", id, result });
    if (method === "status") return answer({ chain_id: "testnet" });
    if (method === "block") return answer({ header: { hash: block_hash, height: 1000 } });
    if (params.request_type === "view_access_key") return answer({ ...at, nonce: 10, permission: "FullAccess" });
    if (params.request_type === "view_account") return answer({ ...at, code_hash: baseEncode(new Uint8Array(32).fill(9)) });
    return answer(params.method_name === "ft_balance_of" ? { ...at, logs: [], result: bytes("999") } : { ...at, logs: [], error });
  };
  const facilitator = new PaymentFacilitator().register(nearExact({ network, transport: new NearRpc("http://localhost:1", network, node),
    relayer: nearKeyPairSigner("relay.testnet", relayKey), allowedAssets: [terms.asset] }), [network]);
  const accepted = await facilitator.verify(payment(key), terms);
  assert.equal(accepted.isValid, true, accepted.invalidReason);
  error = "wasm execution failed with error: HostError(GuestPanic)";
  assert.equal((await facilitator.verify(payment(key), terms)).isValid, false);
});
