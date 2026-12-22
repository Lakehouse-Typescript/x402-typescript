import test from "node:test";
import assert from "node:assert/strict";
import { PrivateKey, KeyAlgorithm, Transaction } from "casper-js-sdk";
import { PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import { CasperRpc, buildCasperTransaction, casperAccount, casperAllowanceKey, casperBalanceKey, casperExact,
  casperKeySigner, casperNonceKey, casperUpto, casperUptoDigest, verifyCasperSignature } from "@x402-typescript/casper";

const network = "casper:casper-test";
const payer = PrivateKey.fromHex("01".repeat(32), KeyAlgorithm.ED25519);
const secp = PrivateKey.fromHex("01".repeat(32), KeyAlgorithm.SECP256K1);
const relayer = PrivateKey.fromHex("02".repeat(32), KeyAlgorithm.ED25519);
const payerAddress = casperAccount(payer.publicKey.toHex()), facilitatorAddress = casperAccount(relayer.publicKey.toHex());
const asset = "11".repeat(32), proxy = "22".repeat(32), permit2 = "33".repeat(32), recipient = "00" + "44".repeat(32);
const exact = { scheme: "exact", network, asset, payTo: recipient, amount: "100", maxTimeoutSeconds: 60,
  extra: { name: "Token", version: "1" } };
const upto = { ...exact, scheme: "upto", extra: { facilitatorAddress } };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });

function setup() {
  const calls = { time: Math.floor(Date.now() / 1000), balance: "1000", allowance: "1000", used: false,
    locked: true, linked: "hash-" + permit2, paused: false, submits: 0, simulations: 0, status: "success" };
  const records = new Map(), token = { locked: false,
    entryPoints: ["transfer_with_authorization", "balance_of", "transfer_from", "allowance"],
    namedKeys: { balances: "balances", allowances: "allowances", used_nonces: "used_nonces", chain_name: "chain", name: "name", version: "version" } };
  const permit = { locked: true, entryPoints: ["is_paused", "is_nonce_used", "chain_name", "permit_witness_transfer_from"],
    namedKeys: { chain_name: "chain", used_nonces: "used_nonces" } };
  const proxyContract = { locked: true, entryPoints: ["settle", "permit2"], namedKeys: { permit2: calls.linked } };
  const chain = {
    network, relayerAddress: facilitatorAddress,
    async snapshot() { return { network, blockHash: "aa".repeat(32), stateRoot: "bb".repeat(32), time: calls.time }; },
    async contract(hash) {
      if (hash === asset) return token;
      if (hash === permit2) return { ...permit, locked: calls.locked };
      if (hash === proxy) return { ...proxyContract, namedKeys: { permit2: calls.linked } };
      throw new Error("Unknown contract");
    },
    async value(key) { return ({ chain: network, name: "Token", version: "1" })[key]; },
    async dictionary(seed, item) {
      if (seed === "balances") { assert.equal(item, casperBalanceKey(payerAddress)); return calls.balance; }
      if (seed === "allowances") { assert.equal(item, casperAllowanceKey(payerAddress, "01" + permit2)); return calls.allowance; }
      return calls.used ? true : undefined;
    },
    async prepare(call) { return buildCasperTransaction(network, relayer, call); },
    async simulate(prepared) {
      calls.simulations++;
      assert.match(prepared.hash, /^[0-9a-f]{64}$/);
      if (calls.paused) throw new Error("UnpausedRequired");
    },
    async submit(prepared) { calls.submits++; records.set(prepared.hash, calls.status); },
    async execution(hash) {
      const status = records.get(hash) ?? "pending";
      return status === "failed" ? { state: "failed", reason: "NonceAlreadyUsed" } : { state: status };
    },
  };
  const deployment = { network, permit2, proxy };
  const base = { network, chain, confirmationTimeoutMs: 10, pollIntervalMs: 1 };
  const buyer = new PaymentClient({ policy: () => true })
    .register(casperExact({ ...base, signer: casperKeySigner(payer) }))
    .register(casperUpto({ ...base, deployment, signer: casperKeySigner(payer) }));
  const facilitator = new PaymentFacilitator()
    .register(casperExact(base), [network]).register(casperUpto({ ...base, deployment }), [network]);
  return { calls, chain, records, buyer, facilitator, deployment, base };
}

test("Casper Permit2 hashing and both signature schemes match published vectors", () => {
  const a = (tag, n) => tag + n.repeat(32);
  const permit = { from: a("00", "55"), permitted: { token: a("01", "11"), amount: "500" }, spender: a("01", "44"),
    nonce: "7", deadline: "1000", witness: { to: a("00", "55"), facilitator: a("00", "66"), validAfter: "900" } };
  const digest = casperUptoDigest(network, "33".repeat(32), permit);
  assert.equal(Buffer.from(digest.digest).toString("hex"), "b6bad959ddbf464b12434bacd0c2edc30c4282d2f352a14fb9b12ae803ff48bd");
  assert.equal(Buffer.from(digest.body).toString("hex"), "f5cad14e4e8ceadccbdbdb21f495f8f9ae1701a8266cf71c72338fff424ed09c");
  assert.equal(Buffer.from(digest.witness).toString("hex"), "6790d321a629f19074b1be4cf6c0aff3766d2bf073182613d014f4bcbdf5f420");
  for (const key of [payer, secp]) {
    const publicKey = key.publicKey.toHex(), signature = Buffer.from(key.signAndAddAlgorithmBytes(digest.digest)).toString("hex");
    assert.equal(verifyCasperSignature(publicKey, signature, digest.digest, casperAccount(publicKey)), true);
    assert.equal(verifyCasperSignature(publicKey, signature, digest.digest, "00" + "00".repeat(32)), false);
  }
  assert.equal(Buffer.from(secp.signAndAddAlgorithmBytes(digest.digest)).toString("hex"),
    "027dbca1dcd78e78c433524ccf27302b243be01e4a53892472d50a1f8f19a1d99f111e95b2b8ea629713d4132b212829bc625134f8da23b9d12901dc6a5dcaca1b");
});

test("Casper exact validates signatures, state, and single settlement", async () => {
  const { buyer, facilitator, calls } = setup();
  const payment = await buyer.create(challenge(exact));
  assert.equal((await facilitator.verify(payment, exact)).isValid, true);
  const results = await Promise.all([facilitator.settle(payment, exact), facilitator.settle(payment, exact)]);
  assert.equal(results.filter((r) => r.success).length, 1);
  assert.equal(calls.submits, 1);
  assert.equal((await facilitator.settle(payment, exact)).errorReason, "duplicate_settlement");
  const altered = structuredClone(payment);
  altered.payload.authorization.value = "101";
  assert.equal((await facilitator.verify(altered, exact)).isValid, false);
});

test("Casper upto settles partial and zero amounts with bound deployments", async () => {
  const { buyer, facilitator, calls, deployment, base } = setup();
  const payment = await buyer.create(challenge(upto));
  assert.equal((await facilitator.verify(payment, upto)).isValid, true);
  const partial = await facilitator.settle(payment, { ...upto, amount: "27" });
  assert.equal(partial.success, true);
  assert.equal(partial.amount, "27");
  assert.equal((await facilitator.settle(payment, { ...upto, amount: "0" })).errorReason, "duplicate_settlement");
  const zero = await buyer.create(challenge(upto));
  assert.equal((await facilitator.settle(zero, { ...upto, amount: "0" })).success, true);
  assert.equal((await facilitator.settle(zero, { ...upto, amount: "1" })).errorReason, "duplicate_settlement");
  assert.equal(calls.submits, 1);
  const other = await buyer.create(challenge(upto));
  calls.locked = false;
  assert.equal((await facilitator.verify(other, upto)).isValid, false);
  calls.locked = true;
  calls.linked = "hash-" + asset;
  assert.equal((await facilitator.verify(other, upto)).isValid, false);
  assert.throws(() => casperUpto({ ...base, deployment: undefined }));
  assert.throws(() => casperUpto({ ...base, deployment: { ...deployment, network: "casper:casper" } }));
});

test("Casper checks allowance, nonce, time, and recovers a pending submission", async () => {
  const { buyer, facilitator, calls, records } = setup();
  const payment = await buyer.create(challenge(upto));
  calls.allowance = "1";
  assert.equal((await facilitator.verify(payment, upto)).invalidReason, "permit2_allowance_required");
  calls.allowance = "1000";
  calls.used = true;
  assert.equal((await facilitator.verify(payment, upto)).invalidReason, "permit2_invalid_nonce");
  calls.used = false;
  calls.time += 61;
  assert.equal((await facilitator.verify(payment, upto)).isValid, false);
  calls.time -= 61;
  calls.status = "pending";
  const pending = await facilitator.settle(payment, { ...upto, amount: "20" });
  assert.equal(pending.errorReason, "settlement_pending");
  records.set(pending.transaction, "success");
  const settled = await facilitator.settle(payment, { ...upto, amount: "20" });
  assert.equal(settled.success, true);
  assert.equal(calls.submits, 1);
  assert.equal((await facilitator.settle(payment, { ...upto, amount: "20" })).errorReason, "duplicate_settlement");
});

test("Casper builds signed package calls and verifies RPC state responses", async () => {
  const auth = { from: payerAddress, to: recipient, value: "100", validAfter: "1", validBefore: "2", nonce: "55".repeat(32) };
  const key = casperKeySigner(payer);
  const payment = await setup().buyer.create(challenge(exact));
  const prepared = buildCasperTransaction(network, relayer, { kind: "exact", asset, authorization: auth,
    publicKey: key.publicKey, signature: payment.payload.signature });
  assert.equal(Transaction.fromJSON(prepared.transaction).validate(), true);
  const calls = [];
  const rpc = new CasperRpc({ network, url: "https://rpc.example.test", relayer,
    async fetch(_url, init) {
      const request = JSON.parse(init.body); calls.push(request);
      let result;
      if (request.method === "info_get_status") result = { chainspec_name: "casper-test", last_added_block_info: {
        hash: "aa".repeat(32), state_root_hash: "bb".repeat(32), timestamp: new Date().toISOString() } };
      else if (request.method === "query_global_state") {
        const name = request.params.key;
        if (name.startsWith("package-")) return Response.json({ jsonrpc: "2.0", id: request.id,
          error: { code: -32003, message: "ValueNotFound" } });
        if (name === "hash-" + asset) result = { stored_value: { ContractPackage: { lock_status: "Locked", disabled_versions: [[1, 2]],
          versions: [{ protocol_version_major: 1, contract_version: 1, contract_hash: "contract-" + "66".repeat(32) },
            { protocol_version_major: 1, contract_version: 2, contract_hash: "contract-" + "77".repeat(32) }] } } };
        else if (name === "hash-" + "66".repeat(32)) result = { stored_value: { Contract: {
          entry_points: [{ name: "transfer_with_authorization" }], named_keys: [{ name: "balances", key: "uref-" + "88".repeat(32) + "-007" }] } } };
        else throw new Error("Unexpected key");
      } else if (request.method === "state_get_dictionary_item") result = { stored_value: { CLValue: { cl_type: "U256", bytes: "0164" } } };
      else if (request.method === "speculative_exec_txn") result = { execution_result: { effects: [], error_message: null } };
      else if (request.method === "account_put_transaction") result = { transaction_hash: { Version1: prepared.hash } };
      else if (request.method === "info_get_transaction") result = { execution_info: { execution_result: { Version2: { effects: [], error_message: null } } } };
      else throw new Error("Unexpected method");
      return Response.json({ jsonrpc: "2.0", id: request.id, result });
    } });
  const state = await rpc.snapshot(), contract = await rpc.contract(asset, state);
  assert.equal(contract.locked, true);
  assert.equal(await rpc.dictionary(contract.namedKeys.balances, casperBalanceKey(payerAddress), state), "100");
  await rpc.simulate(prepared, state);
  await rpc.submit(prepared);
  assert.equal((await rpc.execution(prepared.hash)).state, "success");
  assert.equal(calls.find((r) => r.method === "query_global_state").params.state_identifier.StateRootHash, state.stateRoot);
  assert.notEqual(casperNonceKey(payerAddress, "55".repeat(32)), casperNonceKey(payerAddress, 7n));
});
