import test from "node:test";
import assert from "node:assert/strict";
import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator } from "@x402-typescript/core";
import {
  BlockfrostTransport, CardanoClock, cardanoExact, cardanoKeySigner, declaredScript, FileMasumiIssuanceStore, inputCommitment,
  masumiDatum, masumiIdentifier, masumiKeySigner, masumiScriptHash, MasumiIssuer, MemoryMasumiIssuanceStore,
  parseCardanoTx, sameDatum, validateMasumi,
} from "@x402-typescript/cardano";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const network = "cardano:preprod", time = 1_700_000_000_000;
const key = (n) => C.PrivateKey.from_normal_bytes(Buffer.alloc(32, n));
const addr = (k) => C.EnterpriseAddress.new(0, C.Credential.from_keyhash(k.to_public().hash())).to_address().to_bech32();
const buyer = addr(key(1)), seller = addr(key(2)), policy = "ab".repeat(28), token = policy + ".74657374";
const ref = (n) => n.toString(16).padStart(64, "0") + "#0";
const parts = [{ name: "body", canonicalization: "jcs", mediaType: "application/json", content: { days: 3, units: "metric" } }];
const challenge = (r) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [r] });
function setup() {
  const state = { time, sends: 0, confirmed: true, accepted: true, height: 101, block: "aa".repeat(32), reverse: false,
    utxos: [{ ref: ref(1), address: buyer, amounts: { lovelace: "100000000", [token]: "5000000" } },
      { ref: ref(2), address: buyer, amounts: { lovelace: "100000000", [token]: "5000000" } }], last: undefined };
  const params = { clock: new CardanoClock(1_600_000_000, [
    { time: 0, slot: 0, slotLength: 20, endTime: 200, endSlot: 10 }, { time: 200, slot: 10, slotLength: 1 },
  ]), minFeeA: 44n, minFeeB: 155381n, coinsPerUtxoByte: 4310n, maxTxSize: 16384, maxValueSize: 5000 };
  const transport = { network,
    async parameters() { return params; },
    async utxo(r) { return state.utxos.find((u) => u.ref === r); },
    async utxos(a) { const x = state.utxos.filter((u) => u.address === a); return state.reverse ? x.reverse() : x; },
    async submit(bytes) {
      state.sends++;
      if (!state.accepted) throw Error("transport unavailable");
      const tx = parseCardanoTx(Buffer.from(bytes).toString("base64"), network);
      state.last = tx.id; return tx.id;
    },
    async transaction(id) { if (state.down) throw Error("provider unavailable"); return state.confirmed && id === state.last ? { hash: id, blockHash: "aa".repeat(32), height: 100, valid: true } : undefined; },
    async block() { return state.block; }, async tip() { return state.height; },
  };
  const common = { network, transport, store: new MemorySettlementStore(), now: () => state.time,
    confirmationTimeoutMs: 3, pollIntervalMs: 1 };
  return { state, transport, params, common, client: new PaymentClient({ policy: () => true }).register(cardanoExact({
    ...common, signer: cardanoKeySigner(key(1), buyer, network), approveMasumi: () => true,
  })), facilitator: new PaymentFacilitator().register(cardanoExact(common), [network]) };
}
const terms = { scheme: "exact", network, asset: "lovelace", amount: "5000000", payTo: seller, maxTimeoutSeconds: 600 };
test("Cardano balances fees and assets, verifies signatures and confirms canonical depth", async () => {
  for (const asset of ["lovelace", token]) {
    const { client, facilitator, state } = setup(), req = { ...terms, asset };
    const payment = await client.create(challenge(req)), tx = parseCardanoTx(payment.payload.transaction, network);
    assert.equal(tx.inputs[0], payment.payload.nonce);
    assert(tx.fee >= 155381n + 44n * BigInt(tx.bytes.length));
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    const settled = await facilitator.settle(payment, req);
    assert.equal(settled.success, true); assert.equal(settled.extra.confirmations, 1);
    assert.equal((await facilitator.settle(payment, req)).errorReason, "duplicate_settlement");
    assert.equal(state.sends, 1);
  }
});
test("Cardano normalizes CIP-34 aliases and rejects stale, unbalanced or unconfirmed payments", async () => {
  const { client, facilitator, state } = setup();
  const alias = { ...terms, network: "cip34:0-1" }, payment = await client.create(challenge(alias));
  assert.equal(payment.accepted.network, network);
  assert.equal((await facilitator.verify(payment, alias)).isValid, true);
  const bad = structuredClone(payment); bad.payload.nonce = ref(99);
  assert.equal((await facilitator.verify(bad, terms)).isValid, false);
  state.utxos[0].amounts.lovelace = "100000001";
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  state.utxos[0].amounts.lovelace = "100000000";
  state.confirmed = false;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.confirmed = true; state.block = "bb".repeat(32);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.block = "aa".repeat(32);
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal(state.sends, 1);
});
test("Cardano script payments bind the script credential and inline datum", async () => {
  const { client, facilitator } = setup(), code = "4d01000033222220051200120011";
  const hash = C.PlutusScript.new_v3(Buffer.from(code, "hex")).hash();
  const payTo = C.EnterpriseAddress.new(0, C.Credential.from_scripthash(hash)).to_address().to_bech32();
  const req = { ...terms, payTo, extra: { assetTransferMethod: "script", script: { type: "plutusV3", code }, datum: "d8799f182aff" } };
  const payment = await client.create(challenge(req));
  assert.equal((await facilitator.verify(payment, req)).isValid, true);
  await assert.rejects(() => declaredScript({ ...req, extra: { ...req.extra, scriptHash: "00".repeat(28) } }, network));
  assert.equal((await facilitator.verify(payment, { ...req, extra: { ...req.extra, datum: "d87980" } })).isValid, false);
});
function issueOptions(asset = "lovelace") {
  return { network, asset, amount: "5000000", maxTimeoutSeconds: 600, sellerAddress: seller,
    payByTime: String(time + 500000), submitResultTime: String(time + 1200000),
    unlockTime: String(time + 2100000), externalDisputeUnlockTime: String(time + 3000000),
    parts, sign: masumiKeySigner(key(2), seller, network), resource: "https://example.test/item" };
}
test("Masumi signs terms, builds an escrow and binds the first transaction to the request", async () => {
  const { client, facilitator, state } = setup(), store = new MemoryMasumiIssuanceStore();
  const issuer = new MasumiIssuer(store, {}, () => time);
  const req = await issuer.issue(issueOptions(token));
  assert.equal(masumiScriptHash().length, 56);
  const validated = await validateMasumi(req);
  assert.equal(validated.commitment.digest, inputCommitment(parts).digest);
  const payment = await client.create(challenge(req));
  assert.equal(await issuer.bind(payment, parts, "", "https://example.test/item"), parseCardanoTx(payment.payload.transaction, network).id);
  await issuer.bind(payment, parts, "", "https://example.test/item");
  await assert.rejects(() => issuer.bind(payment, [{ ...parts[0], content: { days: 4 } }], "", "https://example.test/item"));
  state.reverse = true;
  const second = await client.create(challenge(req));
  assert.notEqual(parseCardanoTx(second.payload.transaction, network).id, parseCardanoTx(payment.payload.transaction, network).id);
  await assert.rejects(() => issuer.bind(second, parts, "", "https://example.test/item"));
  assert.equal((await facilitator.verify(payment, req)).isValid, true);
  assert.equal((await facilitator.settle(payment, req)).success, true);
  const altered = structuredClone(req); altered.extra.terms.payByTime = String(time + 400000);
  await assert.rejects(() => validateMasumi(altered));
  const wrongKey = structuredClone(req); wrongKey.extra.referenceKey = "a10101";
  await assert.rejects(() => validateMasumi(wrongKey));
});
test("Masumi compatibility identifier and datum follow the published vectors", async () => {
  const encoded = masumiIdentifier({ sellerNonce: "11".repeat(32), buyerNonce: "" }, "55".repeat(16), "a10101",
    "addr_test1wzs4e6wc95hkwezlccjw9mdvq0r0rsgx6zk34avptga3ftgn37w4g");
  assert.equal(encoded, "230d7c6574f41d1c0acc96ade8eae04360019f607004d8809c07d005c053019cae007700bce8058680d89818c04e44002c035931a2c00daf5e00ac9bf00b6c401b80473c6535d00e6003cb8b110199db615001ca8eecc6019b58076c603b13763a80");
  const enterprise = (byte) => C.EnterpriseAddress.new(0, C.Credential.from_keyhash(C.Ed25519KeyHash.from_hex(byte.repeat(28)))).to_address();
  const v = { terms: { sellerAddress: enterprise("22").to_bech32(), sellerNonce: "33".repeat(32), buyerNonce: "",
    inputHash: "44".repeat(32), payByTime: "1785756000000", submitResultTime: "1785759600000",
    unlockTime: "1785763200000", externalDisputeUnlockTime: "1785766800000" },
    key: "a10101", signature: "55".repeat(16), deployment: { cooldownPeriod: "420000" } };
  const d = masumiDatum(v, enterprise("11"), undefined, 1435230n, network);
  assert.equal(d.as_constr_plutus_data().data().len(), 19);
  assert.equal(d.as_constr_plutus_data().data().get(9).as_integer().to_str(), "1435230");
  assert.equal(d.to_hex(), "d8799fd8799fd8799f581c" + "11".repeat(28) + "ffd87a80ffd87a80d8799fd8799f581c" + "22".repeat(28) +
    "ffd87a80ffd87a8043a1010150" + "55".repeat(16) + "5820" + "33".repeat(32) + "40401a0015e65e5820" + "44".repeat(32) +
    "401b0000019fc75a1f001b0000019fc7910d801b0000019fc7c7fc001b0000019fc7feea800000d87980ff");
});
test("Masumi file issuance claims are atomic across store instances", async () => {
  const dir = await mkdtemp(join(tmpdir(), "cardano-issuance-"));
  try {
    const a = new FileMasumiIssuanceStore(dir), b = new FileMasumiIssuanceStore(dir), digest = "11".repeat(32);
    await a.insert(digest, { requirements: terms });
    const results = await Promise.all([a.claim(digest, "22".repeat(32)), b.claim(digest, "33".repeat(32))]);
    assert.equal(results.filter(Boolean).length, 1);
    assert.equal(await a.claim(digest, results[0] ? "22".repeat(32) : "33".repeat(32)), true);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
test("Cardano clock converts across era boundaries", () => {
  const c = new CardanoClock(1000, [{ time: 0, slot: 0, slotLength: 20, endTime: 200, endSlot: 10 },
    { time: 200, slot: 10, slotLength: 2 }]);
  assert.equal(c.slotAt(1199000), 9); assert.equal(c.slotAt(1203000), 11);
  assert.equal(c.timeAt(11), 1202000);
  assert.throws(() => new CardanoClock(1000, [{ time: 1, slot: 0, slotLength: 1 }]));
});
test("Cardano pending settlements survive provider errors, paid retries and restarts", async () => {
  const { client, facilitator, state } = setup(), payment = await client.create(challenge(terms));
  state.down = true;
  const first = await facilitator.settle(payment, terms);
  assert.equal(first.errorReason, "settlement_pending");
  assert.equal(first.transaction, parseCardanoTx(payment.payload.transaction, network).id);
  state.utxos.shift(); state.down = false;
  const retry = await facilitator.verify(payment, terms);
  assert.equal(retry.isValid, true); assert.equal(retry.payer, buyer);
  const settled = await facilitator.settle(payment, terms);
  assert.equal(settled.success, true); assert.equal(settled.payer, buyer);
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "duplicate_settlement");
  assert.equal(state.sends, 1);

  const other = setup(), paid = await other.client.create(challenge(terms));
  other.transport.transaction = () => new Promise(() => {});
  void other.facilitator.settle(paid, terms);
  while (!other.state.sends) await new Promise((r) => setTimeout(r, 1));
  await new Promise((r) => setTimeout(r, 5));
  other.state.time += 120000;
  const restarted = new PaymentFacilitator().register(cardanoExact({ ...other.common, transport: { ...other.transport,
    async transaction(id) { return { hash: id, blockHash: "aa".repeat(32), height: 100, valid: true }; } } }), [network]);
  assert.equal((await restarted.settle(paid, terms)).success, true);
  assert.equal(other.state.sends, 1);
});
test("Cardano compares large datum integers exactly and rejects payment splits", async () => {
  const int = (n) => C.PlutusData.new_integer(C.BigInt.from_str(n));
  assert.equal(sameDatum(int("9007199254740993"), int("9007199254740992")), false);
  assert.equal(sameDatum(int("340282366920938463463374607431768211455"), int("340282366920938463463374607431768211455")), true);
  const { client, facilitator } = setup(), payment = await client.create(challenge(terms));
  const split = { ...terms, extra: { splits: [{ payTo: buyer, amount: "1000000" }] } };
  await assert.rejects(() => client.create(challenge(split)));
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
});
test("Cardano clients can pay a mempool policy that a facilitator has to opt into", async () => {
  const { client, facilitator, common, state } = setup();
  const req = { ...terms, extra: { confirmationPolicy: { l1Confirmations: -1 } } }, payment = await client.create(challenge(req));
  assert.equal((await facilitator.verify(payment, req)).isValid, false);
  const optedIn = new PaymentFacilitator().register(cardanoExact({ ...common, allowMempool: true }), [network]);
  const settled = await optedIn.settle(payment, req);
  assert.equal(settled.success, true); assert.equal(settled.extra.status, "mempool");
  assert.equal((await optedIn.settle(payment, req)).errorReason, "duplicate_settlement");
  assert.equal(state.sends, 1);
});
test("Masumi facilitators accept omitted request content that clients still have to resolve", async () => {
  const { facilitator, common } = setup(), issuer = new MasumiIssuer(new MemoryMasumiIssuanceStore(), {}, () => time);
  const req = await issuer.issue({ ...issueOptions(token), parts: [{ ...parts[0], includeContent: false }] });
  const options = { ...common, signer: cardanoKeySigner(key(1), buyer, network), approveMasumi: () => true };
  const payer = (extra) => new PaymentClient({ policy: () => true }).register(cardanoExact({ ...options, ...extra }));
  await assert.rejects(() => payer({}).create(challenge(req)));
  await assert.rejects(() => payer({ resolveCommitment: () => ({ days: 4 }) }).create(challenge(req)));
  const payment = await payer({ resolveCommitment: () => parts[0].content }).create(challenge(req));
  assert.equal((await facilitator.verify(payment, req)).isValid, true);
});
test("Blockfrost transport reads live parameter, era and output shapes", async () => {
  const output = (output_index, collateral) => ({ address: buyer, amount: [{ unit: "lovelace", quantity: "5000000" }], output_index,
    data_hash: null, inline_datum: null, collateral, reference_script_hash: null, consumed_by_tx: null });
  const empty = { start: { time: 0, slot: 0, epoch: 0 }, end: { time: 0, slot: 0, epoch: 0 }, parameters: { epoch_length: 4320, slot_length: 20, safe_zone: 864 } };
  const replies = { genesis: { network_magic: 2, system_start: 1666656000 },
    "network/eras": [empty, empty, { start: empty.start, end: null, parameters: { epoch_length: 86400, slot_length: 1, safe_zone: 25920 } }],
    "epochs/latest/parameters": { min_fee_a: 44, min_fee_b: 155381, max_tx_size: 16384, max_val_size: "5000", coins_per_utxo_size: "4310" },
    ["txs/" + "ab".repeat(32) + "/utxos"]: { hash: "ab".repeat(32), inputs: [], outputs: [output(0, false), output(1, true)] } };
  const transport = new BlockfrostTransport({ network: "cardano:preview", url: "https://blockfrost.test/api/v0", projectId: "test",
    fetcher: async (url) => Response.json(replies[url.pathname.slice("/api/v0/".length)]) });
  const p = await transport.parameters();
  assert.equal(p.maxValueSize, 5000); assert.equal(p.clock.slotAt(1666656060000), 60); assert.equal(p.clock.timeAt(60), 1666656060000);
  assert.equal((await transport.utxo("ab".repeat(32) + "#0")).address, buyer);
  assert.equal(await transport.utxo("ab".repeat(32) + "#1"), undefined);
});
