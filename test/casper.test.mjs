import test from "node:test";
import assert from "node:assert/strict";
import { PrivateKey, KeyAlgorithm, Transaction } from "casper-js-sdk";
import { PaymentClient, PaymentError, PaymentFacilitator, ResourceServer } from "x402-typescript/core";
import { CasperRpc, buildCasperTransaction, casperAccount, casperAllowanceKey, casperBalanceKey, casperExact, casperExactDigest,
  casperKeySigner, casperNonceKey, casperUpto, casperUptoDigest, verifyCasperSignature } from "x402-typescript/casper";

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

const hex = (bytes) => Buffer.from(bytes).toString("hex");
const wrap = async (accepted, payload, digest) => ({ x402Version: 2, resource: challenge(accepted).resource, accepted,
  payload: { ...payload, publicKey: payer.publicKey.toHex(), signature: hex(await casperKeySigner(payer).signDigest(digest)) } });
async function signExact(change = {}) {
  const at = Math.floor(Date.now() / 1000), authorization = { from: payerAddress, to: recipient, value: exact.amount,
    validAfter: "0", validBefore: String(at + exact.maxTimeoutSeconds), nonce: "77".repeat(32), ...change };
  return wrap(exact, { authorization }, casperExactDigest(network, asset, "Token", "1", authorization));
}
let serial = 0;
async function signUpto({ witness, permitted, ...change } = {}, accepted = upto) {
  const at = Math.floor(Date.now() / 1000), permit2Authorization = { from: payerAddress, permitted: { token: "01" + asset, amount: upto.amount, ...permitted },
    spender: "01" + proxy, nonce: String(++serial), deadline: String(at + upto.maxTimeoutSeconds), ...change,
    witness: { to: recipient, facilitator: facilitatorAddress, validAfter: String(at - 60), ...witness } };
  return wrap(accepted, { permit2Authorization }, casperUptoDigest(network, permit2, permit2Authorization).digest);
}

test("Casper accepts the validity windows of the specs and the reference SDK while the last block lags", async () => {
  const { facilitator, calls } = setup();
  calls.time -= 12;
  for (const [payment, terms] of [[await signExact(), exact], [await signExact({ validBefore: String(calls.time + 3600) }), exact], [await signUpto(), upto]]) {
    assert.deepEqual(await facilitator.verify(payment, terms), { isValid: true, payer: payerAddress });
  }
  for (const [payment, terms] of [[await signExact({ validBefore: String(calls.time + 15) }), exact], [await signExact({ validAfter: String(calls.time) }), exact]]) {
    assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  }
});

test("Casper upto reports the error codes of its binding", async () => {
  const { facilitator, calls, base, deployment } = setup(), at = Math.floor(Date.now() / 1000), other = "00" + "55".repeat(32);
  const reason = async (payment, terms = upto) => (await facilitator.verify(payment, terms)).invalidReason;
  for (const [change, code] of [
    [{ permitted: { token: "01" + proxy } }, "permit2_token_mismatch"],
    [{ witness: { to: other } }, "invalid_permit2_recipient_mismatch"],
    [{ witness: { facilitator: other } }, "upto_facilitator_mismatch"],
    [{ spender: "01" + asset }, "invalid_permit2_spender"],
    [{ from: other }, "invalid_permit2_signature"],
    [{ permitted: { amount: "99" } }, "permit2_amount_mismatch"],
    [{ witness: { validAfter: String(at + 30) } }, "permit2_not_yet_valid"],
    [{ deadline: String(at - 30) }, "permit2_deadline_expired"],
    [{ deadline: String(at + 3) }, "invalid_upto_casper_payload_deadline"],
    [{ deadline: String(at + 600) }, "invalid_upto_casper_payload_deadline"],
  ]) assert.equal(await reason(await signUpto(change)), code);
  const payment = await signUpto(), malformed = structuredClone(payment), forged = structuredClone(payment), own = { ...upto, payTo: payerAddress };
  malformed.payload.permit2Authorization.deadline = String(1n << 64n);
  assert.equal(await reason(malformed), "invalid_payload");
  forged.payload.signature = "02" + forged.payload.signature.slice(2);
  assert.equal(await reason(forged), "invalid_permit2_signature");
  assert.equal(await reason(await signUpto({ witness: { to: payerAddress } }, own), own), "invalid_upto_casper_payload_self_payment");
  await assert.rejects(casperUpto({ ...base, deployment }).settle({ payment, requirements: { ...upto, amount: "101" } }),
    { code: "invalid_upto_casper_payload_settlement_exceeds_amount" });
  for (const terms of [upto, exact]) {
    const split = { ...terms, extra: { ...terms.extra, splits: [{ payTo: other, amount: "1" }] } };
    const paid = terms === upto ? await signUpto({}, split) : { ...await signExact(), accepted: split };
    assert.equal(await reason(paid, split), terms === upto ? "invalid_payment_requirements" : "unsupported_payment_splits");
  }
  assert.equal(calls.submits, 0);
});

test("Casper maps contract reverts and frees the authorization once the failure is final", async () => {
  const { facilitator, chain, calls } = setup(), { execution, simulate } = chain;
  for (const [code, reason] of [[40232, "upto_facilitator_mismatch"], [40500, "permit2_deadline_expired"], [40501, "invalid_permit2_signature"],
    [21001, "invalid_upto_casper_permit2_paused"], [60001, "insufficient_funds"], [60002, "permit2_allowance_required"], [1, "invalid_transaction_state"]]) {
    const payment = await signUpto();
    chain.execution = async () => ({ state: "failed", reason: "User error: " + code });
    const failed = await facilitator.settle(payment, upto);
    assert.equal(failed.errorReason, reason); assert.match(failed.transaction, /^[0-9a-f]{64}$/);
    chain.execution = execution;
    assert.equal((await facilitator.settle(payment, upto)).success, true);
    chain.simulate = async () => { throw new PaymentError("casper_simulation_failed", "User error: " + code); };
    assert.equal((await facilitator.verify(await signUpto(), upto)).invalidReason, code === 1 ? "permit2_simulation_failed" : reason);
    chain.simulate = simulate;
  }
  assert.equal(calls.submits, 14);
});

test("Casper reads the Permit2 link of the deployed proxy from its state dictionary", async () => {
  const { facilitator, chain, calls } = setup(), { contract, dictionary } = chain;
  let link = "01" + permit2;
  chain.contract = async (hash) => hash === proxy ? { locked: true, entryPoints: ["settle", "permit2"], namedKeys: { state: "state" } } : contract(hash);
  chain.dictionary = async (seed, item) => {
    if (seed !== "state") return dictionary(seed, item);
    assert.equal(item, "270c07945707b0a86fdbd6930e7bb3cae8978a3bcfb6659e8062ef39ec58c32a");
    return link;
  };
  assert.equal((await facilitator.verify(await signUpto(), upto)).isValid, true);
  link = "01" + asset;
  assert.equal((await facilitator.verify(await signUpto(), upto)).isValid, false);
  assert.equal(calls.submits, 0);
});

test("Casper frees a payment whose transaction the node refused", async () => {
  const { facilitator, chain } = setup(), { submit } = chain, payment = await signExact();
  chain.submit = async () => { throw new PaymentError("facilitator_unavailable"); };
  const refused = await facilitator.settle(payment, exact);
  assert.equal(refused.errorReason, "facilitator_unavailable"); assert.equal(refused.transaction, "");
  chain.submit = submit;
  assert.equal((await facilitator.settle(payment, exact)).success, true);
});

test("Casper RPC handles the responses of Casper 2 nodes", async () => {
  const prepared = buildCasperTransaction(network, relayer, { kind: "approve", asset, spender: "01" + permit2, amount: "1" });
  const state = { network, blockHash: "aa".repeat(32), stateRoot: "bb".repeat(32), time: 1 }, uref = "uref-" + "88".repeat(32) + "-007";
  const missing = { error: { code: -32003, message: "Query failed", data: "value was not found in the global state" } };
  let reply;
  const rpc = new CasperRpc({ network, url: "https://rpc.example.test", relayer, async fetch(_url, init) {
    const request = JSON.parse(init.body), answer = reply(request);
    return answer instanceof Response ? answer : Response.json({ jsonrpc: "2.0", id: request.id, ...answer });
  } });
  reply = () => missing;
  assert.equal(await rpc.dictionary(uref, "item", state), undefined);
  reply = ({ params: { key } }) => key.startsWith("package-") ? missing : { result: { stored_value: key === "hash-" + asset
    ? { ContractPackage: { lock_status: "Unlocked", disabled_versions: [], versions: [{ protocol_version_major: 2, contract_version: 1, contract_hash: "contract-" + "66".repeat(32) }] } }
    : { Contract: { entry_points: [], named_keys: [{ name: "balances", key: uref }] } } } };
  assert.equal((await rpc.contract(asset, state)).namedKeys.balances, uref);
  reply = () => ({ result: { stored_value: { CLValue: { cl_type: { List: "U8" }, bytes: "2100000001" + permit2 } } } });
  assert.equal(await rpc.dictionary(uref, "item", state), "01" + permit2);
  const speculative = (error) => ({ params }) => Object.keys(params).join() === "transaction"
    ? { result: { execution_result: { block_hash: "aa".repeat(32), transfers: [], limit: "1", consumed: "1", effects: [], messages: [], error } } }
    : { error: { code: -32602, message: "Invalid params", data: "unknown field" } };
  reply = speculative(null);
  await rpc.simulate(prepared, state);
  reply = speculative("User error: 60002");
  await assert.rejects(() => rpc.simulate(prepared, state), { code: "casper_simulation_failed", message: "User error: 60002" });
  reply = () => ({ error: { code: -32016, message: "Invalid transaction", data: "insufficient balance" } });
  await assert.rejects(() => rpc.submit(prepared), { code: "facilitator_unavailable" });
  for (const unknown of [() => ({ error: { code: -32018, message: "Node request failure", data: "timeout" } }), () => ({ result: {} }),
    () => new Response("", { status: 504 }), () => new Response("not json")]) {
    reply = unknown;
    await assert.rejects(() => rpc.submit(prepared), (error) => !(error instanceof PaymentError));
  }
});

test("Casper digests match the reference vector and a signature settled on testnet", () => {
  const word = "aabbccddeeff0011223344556677889900aabbccddeeff001122334455667788";
  const authorization = { from: "01" + word, to: "00" + word, value: "1000000", validAfter: "1700000000", validBefore: "1700001000", nonce: word };
  assert.equal(hex(casperExactDigest("casper:casper-test", word, "TestToken", "1", authorization)), "6582fa2ee7b85d7dc2ef117b2d4ed6fe1e3181f6c987703d3cbf6848003d8a1d");
  assert.equal(hex(casperExactDigest("casper:casper", word, "TestToken", "1", authorization)), "4558ebff71a3217915a91a6df7ca0797d19a2b35fce8947be1edec8049b47bb2");
  // Transaction b84b9e6a1e87cd3373c07993fee59c46dfb68b16dcdea28384293499ffbb5d5c.
  const from = "0046496b5e7422fef1a11f650abcaffbc90adf29e1c80481eb696af90600bd0a00";
  const permit = { from, permitted: { token: "010cb6f94834c60510d532b0ae077b18b4100874a4c867396d61c2b13c790ead52", amount: "100000" },
    spender: "013092fce0e90825eda0c6e6398a1a1549de9e43a7f3cd11362cf629b94c887005", deadline: "1793802207",
    nonce: "55565645865130469434335311732180976303031322827051106972185107245794792940727",
    witness: { to: "0076d080b4e769f0b29c77fc6472d6e425710840c2f46a4506e5544d2ce34f43a3",
      facilitator: "0005a22b598f6d79cef07059ba51af296be6983fcf26eb73649cae96ab39d2a772", validAfter: "1793798547" } };
  const digest = casperUptoDigest(network, "6398a5df8bfafac003ecbb5a691fe7d10fa3f65f35a75471b757d0d39ffca4ae", permit).digest;
  const publicKey = "0202fbda46cb1f0a3929d094349d8a942509a514127ed3d11c97dcc811a8ed2c1b67";
  const signature = "02ade0709deba2b0f059454ddcf593ae78afeabf1eb498568f7db3ea258ab6e76437ca4e3427996586f20cc5539bc3f3f3731c3ce3bce76a62b78398941a78a400";
  assert.equal(verifyCasperSignature(publicKey, signature, digest, from), true);
  assert.equal(verifyCasperSignature(publicKey, signature, casperUptoDigest(network, "6398a5df8bfafac003ecbb5a691fe7d10fa3f65f35a75471b757d0d39ffca4ae", { ...permit, nonce: "1" }).digest, from), false);
});

test("Casper does not count a payment that reuses the nonce of another one", async () => {
  const sign = (terms, nonce, to) => {
    const now = Math.floor(Date.now() / 1000), key = casperKeySigner(payer);
    const auth = { from: payerAddress, to, value: terms.amount, validAfter: String(now - 60), validBefore: String(now + 55), nonce };
    const signature = Buffer.from(key.signDigest(casperExactDigest(network, asset, "Token", "1", auth))).toString("hex");
    return { x402Version: 2, accepted: terms, payload: { authorization: auth, publicKey: key.publicKey, signature } };
  };
  const { facilitator, calls, records } = setup(), nonce = "77".repeat(32), accomplice = "00" + "55".repeat(32);
  const small = { ...exact, amount: "1", payTo: accomplice };
  const paid = sign(small, nonce, accomplice), claimed = sign(exact, nonce, recipient);
  assert.equal((await facilitator.verify(claimed, exact)).isValid, true);
  calls.status = "pending";
  const pending = await facilitator.settle(paid, small);
  assert.equal(pending.errorReason, "settlement_pending");
  records.set(pending.transaction, "success");
  assert.equal((await facilitator.verify(claimed, exact)).invalidReason, "duplicate_settlement");
  assert.equal((await facilitator.settle(claimed, exact)).errorReason, "duplicate_settlement");
  const settled = await facilitator.settle(paid, small);
  assert.deepEqual([settled.success, settled.amount, calls.submits], [true, "1", 1]);
});

test("Casper completes a pending purchase on retry and reports the amount that was charged", async () => {
  for (const terms of [exact, upto]) {
    const { buyer, facilitator, calls, records, deployment, base } = setup();
    const server = new ResourceServer(facilitator).register(casperExact(base)).register(casperUpto({ ...base, deployment }));
    const payment = await buyer.create(challenge(terms));
    const buy = (amount) => server.execute(challenge(terms), payment, () => "goods", terms === upto ? { amount: () => amount } : {});
    calls.status = "pending";
    const first = await buy("20");
    assert.deepEqual([first.status, first.settlement.errorReason], ["required", "settlement_pending"]);
    records.set(first.settlement.transaction, "success");
    const second = await buy("35");
    assert.deepEqual([second.status, second.value, second.settlement.amount], ["ok", "goods", terms === upto ? "20" : "100"]);
    assert.equal((await buy("20")).status, "required");
    assert.equal(calls.submits, 1);
  }
});

test("Casper accepts an adapter with just the public key and signing operation", () => {
  const key = {
    publicKey: { toHex: () => relayer.publicKey.toHex() },
    signAndAddAlgorithmBytes: (message) => relayer.signAndAddAlgorithmBytes(message),
  };
  const rpc = new CasperRpc({ network, url: "https://example.test", relayer: key });
  assert.equal(rpc.relayerAddress, facilitatorAddress);
  const call = { kind: "approve", asset, spender: "01" + permit2, amount: "1" };
  const prepared = buildCasperTransaction(network, key, call);
  assert.equal(Transaction.fromJSON(prepared.transaction).validate(), true);
});
