import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey } from "node:crypto";
import { gzipSync } from "node:zlib";
import { PaymentClient, PaymentFacilitator, MemorySettlementStore } from "@x402-typescript/core";
import { cantonExact, cantonEd25519Signer, cantonKeyFingerprint, cantonSubmission, CantonLedgerError, decodeGzip,
  decodePrepared, encodeGzip, inspectCanton, cantonTerms, preparedHash, CantonHttpLedger, CantonHttpRegistry } from "@x402-typescript/canton";
import { mainnetCoin, mainnetDso, mainnetPolicy, mainnetRegistrar, mainnetRegistry, mainnetSync } from "./fixtures/canton-mainnet.mjs";
import { network, now, buyer, seller, fee, sync, dso, ids, policy, requirements as req, fixture, createdHolding } from "./fixtures/canton.mjs";

const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.alloc(32, 7)]),
  format: "der", type: "pkcs8" });
const signer = cantonEd25519Signer(buyer, key);
const challenge = { x402Version: 2, resource: { url: "https://example.test/paid" }, accepts: [req] };
const terms = cantonTerms(req, network);
async function paymentFor(bytes) {
  const hash = preparedHash(decodePrepared(bytes)), signature = await signer.sign(hash);
  return { x402Version: 2, resource: challenge.resource, accepted: req, payload: { assetTransferMethod: "transfer-factory",
    preparedTransaction: encodeGzip(bytes), preparedTxHash: hash.toString("hex"),
    signature: Buffer.from(signature).toString("base64"), hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2" } };
}
function setup() {
  const state = { time: now, sends: 0, outcome: "success", observed: {}, prepared: undefined, spent: new Set() };
  const ledger = { network,
    async activeContracts(payer, synchronizer, templates) {
      assert.equal(payer, buyer); assert.equal(synchronizer, sync); assert(templates.length); return [createdHolding()];
    },
    async prepare(r) {
      assert.equal(r.payer, buyer); assert.equal(r.factoryId, ids.factory);
      assert.deepEqual(r.choiceArgument.transfer.inputHoldingCids, [ids.holding]);
      assert.equal(r.choiceArgument.transfer.amount, "0.1000000000");
      state.prepared = fixture({ time: state.time, commandId: r.commandId }).bytes; return state.prepared;
    },
    async ledgerEnd() { return { offset: 42, recordTime: state.time }; },
    async execute(s, p) {
      state.sends++; assert.equal(p, fee); assert.equal(s.payer, buyer);
      assert.equal(s.keyFingerprint, cantonKeyFingerprint(signer.publicKey));
      if (state.outcome !== "success") throw new CantonLedgerError("test", state.outcome);
      if (state.spent.has(s.hash)) throw new CantonLedgerError("CONTRACT_NOT_ACTIVE", "rejected");
      state.spent.add(s.hash);
      return "1220" + "f".repeat(64);
    },
    async observe(_payer, _sync, _command, _hash, offset) { assert.equal(offset, 42); return state.observed; },
  };
  const common = { network, policy, ledger, now: () => state.time, store: new MemorySettlementStore() };
  const keys = { async resolve(p, s) { assert.equal(p, buyer); assert.equal(s, sync); return { threshold: 1, keys: [signer.publicKey] }; } };
  const client = new PaymentClient({ policy: () => true }).register(cantonExact({ ...common, signer,
    registry: { async resolve(admin) { assert.equal(admin, dso); return { factoryId: ids.factory, choiceContext: { values: {} }, disclosedContracts: [] }; } } }));
  const facilitator = new PaymentFacilitator().register(cantonExact({ ...common, keys, feePayer: fee, recordTimeToleranceMs: 60000 }), [network]);
  return { state, ledger, client, facilitator, common, keys };
}
test("Canton signs and settles a self-contained, single-use transfer", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  assert.equal((await facilitator.verify(payment, req)).payer, buyer);
  const result = await facilitator.settle(payment, req);
  assert.equal(result.success, true); assert.equal(result.payer, buyer); assert.equal(state.sends, 1);
  assert.equal((await facilitator.settle(payment, req)).errorReason, "invalid_exact_canton_execute_failed");
  assert.equal(state.sends, 2);
});
test("Canton V2 hashing matches the independent reference vector", () => {
  assert.equal(preparedHash(decodePrepared(fixture().bytes)).toString("hex"),
    "00c24ac31bfb0203e214dc94a2c21be1a04c74fc44cba1f51f82a7abfefb58a2");
});
test("Canton rejects mismatched amounts, signatures, preapprovals, holdings and fee payers", async () => {
  const { client, facilitator } = setup(), payment = await client.create(challenge);
  for (const mutate of [
    (p) => { p.payload.signature = Buffer.alloc(64).toString("base64"); },
    (p) => { p.payload.preparedTxHash = "00".repeat(32); },
    (p) => { p.payload.preparedTransaction += "AAAA"; },
  ]) {
    const bad = structuredClone(payment); mutate(bad); assert.equal((await facilitator.verify(bad, req)).isValid, false);
  }
  for (const changed of [
    { ...req, amount: "1000000001" }, { ...req, payTo: fee },
    { ...req, extra: { ...req.extra, feePayer: seller } },
    { ...req, extra: { ...req.extra, memo: "another" } },
  ]) {
    const bad = { ...payment, accepted: changed };
    assert.equal((await facilitator.verify(bad, changed)).isValid, false);
  }
  for (const mutate of [
    (p) => { p.metadata.inputContracts[0].contract.v1.signatories = [buyer]; },
    (p) => { p.transaction.nodes[1].versionedNode.v1.nodeType.exercise.choiceId = "Other"; },
    (p) => { p.metadata.inputContracts.pop(); },
    (p) => { p.metadata.inputContracts[2].contract.v1.signatories = [dso, seller]; },
  ]) {
    const bad = await paymentFor(fixture({ mutate }).bytes);
    assert.equal((await facilitator.verify(bad, req)).isValid, false);
  }
});
test("Canton bounds gzip and protobuf decoding", () => {
  const valid = gzipSync(Buffer.from("one"));
  assert.equal(decodeGzip(valid.toString("base64")).toString(), "one");
  for (const bytes of [Buffer.concat([valid, valid]), Buffer.concat([valid, Buffer.from([0])]),
    gzipSync(Buffer.alloc(65537)), Buffer.from([1, 2]), (() => { const b = Buffer.from(valid); b[3] = 8; return b; })()])
    assert.throws(() => decodeGzip(bytes.toString("base64")));
  assert.throws(() => decodePrepared(Buffer.from([0x7a, 0x00])));
  assert.throws(() => decodeGzip("AB=="));
});
test("Canton keeps uncertain and duplicate submissions pending until proven", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  state.outcome = "duplicate";
  let result = await facilitator.settle(payment, req);
  assert.equal(result.errorReason, "settlement_pending"); assert.equal(result.transaction, payment.payload.preparedTxHash);
  state.time += 1_000_000; state.observed = { complete: true, recordTime: state.time };
  assert.equal((await facilitator.verify(payment, req)).isValid, true);
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending"); assert.equal(state.sends, 1);
  state.observed = { complete: false, updateId: "committed" };
  result = await facilitator.settle(payment, req); assert.equal(result.transaction, "committed"); assert.equal(result.success, true);
  assert.equal((await facilitator.settle(payment, req)).errorReason, "invalid_exact_canton_expired");
});
test("Canton proves a failed submission only after a complete local observation", async () => {
  const { state, client, facilitator } = setup(), payment = await client.create(challenge);
  state.outcome = "unknown";
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
  state.time += 1_000_000; state.observed = { complete: false, recordTime: state.time };
  assert.equal((await facilitator.settle(payment, req)).errorReason, "settlement_pending");
  state.observed.complete = true;
  assert.equal((await facilitator.settle(payment, req)).errorReason, "invalid_exact_canton_execute_failed");
  assert.equal(state.sends, 1);
});
test("Canton HTTP relay uses the external signature and reads the signed transaction hash", async () => {
  const hash = "12".repeat(32), calls = [];
  const transport = new CantonHttpLedger({ network, url: "https://ledger.test", token: "test", fetcher: async (url, options) => {
    const u = new URL(url); calls.push([u.pathname, options.body && JSON.parse(options.body)]);
    let body;
    if (u.pathname.endsWith("executeAndWait")) body = { updateId: "update" };
    else if (u.pathname.endsWith("ledger-end")) body = { offset: 43, synchronizerTimes: [{ synchronizerId: sync, recordTime: new Date(now).toISOString() }] };
    else if (u.pathname.includes("/parties/")) body = { partyDetails: [{ party: buyer, isLocal: true }] };
    else body = { updates: [{ update: { Transaction: { value: { synchronizerId: sync, commandId: "cmd",
      transactionHash: Buffer.from(hash, "hex").toString("base64"), updateId: "update" } } } }] };
    return Response.json(body);
  } });
  const s = cantonSubmission(Buffer.from([1]), Buffer.from(hash, "hex"), Buffer.alloc(64), buyer, signer.publicKey);
  assert.equal(await transport.execute(s, fee), "update");
  assert.equal(calls[0][1].accountId, fee);
  assert.equal(calls[0][1].partySignatures.signatures[0].signatures[0].format, "SIGNATURE_FORMAT_CONCAT");
  assert.equal((await transport.observe(buyer, sync, "cmd", hash, 42)).updateId, "update");
});
function transferOf(p) {
  const root = p.transaction.nodes.find((n) => n.nodeId === p.transaction.roots[0]).versionedNode.v1.nodeType.exercise;
  const transfer = root.chosenValue.sum.record.fields.find((f) => f.label === "transfer").value.sum.record.fields;
  return Object.fromEntries(transfer.map((f) => [f.label, f.value.sum]));
}
test("Canton accepts real MainNet coin and registry transfers across package upgrades", () => {
  const operator = "Bridge-Operator::", all = {};
  for (const [name, encoded, admin, id] of [["coin", mainnetCoin, mainnetDso, "Amulet"], ["registry", mainnetRegistry, mainnetRegistrar, "USDCx"]]) {
    const prepared = decodePrepared(decodeGzip(encoded)), transfer = transferOf(prepared);
    const t = { network: "canton:mainnet", coin: name === "coin", receiver: transfer.receiver.party, feePayer: fee, synchronizer: mainnetSync,
      amount: BigInt(transfer.amount.numeric.replace(".", "")), instrument: { admin, id }, executeBeforeSeconds: 120 };
    all[name] = { prepared, t, nowMs: Number(prepared.metadata.preparationTime / 1000n) + 500, payer: transfer.sender.party };
  }
  const rule = all.registry.prepared.metadata.inputContracts.map((i) => i.contract.v1).find((c) => c.templateId.entityName === "TransferRule");
  const infrastructure = rule.signatories.filter((s) => s.startsWith(operator));
  const inspect = ({ prepared, t, nowMs }, policy = mainnetPolicy(infrastructure), extra = {}) => inspectCanton(prepared, { ...t, ...extra }, policy, { nowMs });
  assert.equal(inspect(all.coin).payer, all.coin.payer);
  assert.equal(inspect(all.registry).payer, all.registry.payer);
  assert.throws(() => inspect(all.registry, mainnetPolicy()), /preapproval_missing/);
  assert.throws(() => inspect(all.coin, undefined, { synchronizer: sync }), /malformed_payload/);
  assert.throws(() => inspect(all.coin, undefined, { executeBeforeSeconds: 60 }), /execute_before_too_far/);
  for (const list of ["factory", "preapproval"]) for (const n of [0, 1]) {
    const policy = mainnetPolicy(infrastructure); policy.coin[list].splice(n, 1);
    assert.throws(() => inspect(all.coin, policy), /malformed_payload|preapproval_missing/);
  }
  const suffix = all.coin.prepared.metadata.synchronizerId;
  for (const bad of [suffix + "::1", mainnetSync + "::", mainnetSync + "::x-1", "x" + mainnetSync]) {
    all.coin.prepared.metadata.synchronizerId = bad;
    assert.throws(() => inspect(all.coin), /malformed_payload/);
  }
});
test("Canton allows the client clock margin before requestedAt and rejects payment splits", async () => {
  const { facilitator, client } = setup(), bytes = fixture({ mutate(p) {
    const t = transferOf(p); t.requestedAt.timestamp = String(BigInt(now - 2000) * 1000n); t.executeBefore.timestamp = String(BigInt(now + 120000) * 1000n);
  } }).bytes;
  assert.equal((await facilitator.verify(await paymentFor(bytes), req)).isValid, true);
  const split = { ...req, extra: { ...req.extra, splits: [{ payTo: fee, amount: "1" }] } };
  await assert.rejects(() => client.create({ ...challenge, accepts: [split] }));
  assert.equal((await facilitator.verify({ ...await paymentFor(bytes), accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  assert.equal((await facilitator.supported()).kinds[0].extra.feePayer, fee);
});
test("Canton reports overlapping settlements as pending and survives a restart while observing", async () => {
  const { state, ledger, client, facilitator, common, keys } = setup(), payment = await client.create(challenge);
  const execute = ledger.execute; let open;
  ledger.execute = async (...args) => { await new Promise((r) => { open = r; }); return execute(...args); };
  const first = facilitator.settle(payment, req);
  while (!open) await new Promise((r) => setTimeout(r, 1));
  const second = await facilitator.settle(payment, req);
  assert.equal(second.errorReason, "settlement_pending"); assert.equal(second.transaction, payment.payload.preparedTxHash);
  open(); assert.equal((await first).success, true); assert.equal(state.sends, 1);

  const next = await paymentFor(fixture({ commandId: "command-2" }).bytes);
  ledger.execute = async () => { throw new CantonLedgerError("test", "unknown"); };
  assert.equal((await facilitator.settle(next, req)).errorReason, "settlement_pending");
  let observing; const observe = ledger.observe;
  ledger.observe = () => { observing = true; return new Promise(() => {}); };
  void facilitator.settle(next, req);
  while (!observing) await new Promise((r) => setTimeout(r, 1));
  state.time += 200_000; ledger.observe = observe; state.observed = { complete: false, updateId: "committed" };
  const restarted = new PaymentFacilitator().register(cantonExact({ ...common, keys, feePayer: fee }), [network]);
  assert.equal((await restarted.settle(next, req)).transaction, "committed");
});
test("Canton HTTP refusals that never reached the ledger do not leave a settlement pending", async () => {
  let reply;
  const calls = [], http = new CantonHttpLedger({ network, url: "https://ledger.test", fetcher: async (url, options) => {
    const path = new URL(url).pathname; calls.push([path, options.body && JSON.parse(options.body)]);
    if (path.endsWith("ledger-end")) return Response.json({ offset: 42 });
    if (path.endsWith("/prepare")) return Response.json({ hashingSchemeVersion: "HASHING_SCHEME_VERSION_V2",
      preparedTransaction: Buffer.from(fixture().bytes).toString("base64"), preparedTransactionHash: preparedHash(decodePrepared(fixture().bytes)).toString("base64") });
    return reply();
  } });
  const { common, keys } = setup();
  const facilitator = new PaymentFacilitator().register(cantonExact({ ...common, ledger: http, keys, feePayer: fee }), [network]);
  const payment = await paymentFor(fixture().bytes);
  for (const [status, body, reason] of [[401, "unauthorized", "unexpected_canton_ledger_error"], [403, { code: "NA" }, "unexpected_canton_ledger_error"],
    [429, "slow down", "unexpected_canton_ledger_error"], [404, "not found", "unexpected_canton_ledger_error"],
    [404, { code: "CONTRACT_NOT_FOUND" }, "invalid_exact_canton_execute_failed"], [400, { code: "FAILED_PRECONDITION" }, "invalid_exact_canton_execute_failed"],
    [409, { code: "DUPLICATE_COMMAND" }, "settlement_pending"]]) {
    reply = () => typeof body === "string" ? new Response(body, { status }) : Response.json(body, { status });
    assert.equal((await facilitator.settle(payment, req)).errorReason, reason, String(status));
  }
  for (const status of [408, 500, 503]) {
    const other = await paymentFor(fixture({ commandId: "command-" + status }).bytes);
    reply = () => new Response("unavailable", { status });
    assert.equal((await facilitator.settle(other, req)).errorReason, "settlement_pending");
  }
  const submission = cantonSubmission(Buffer.from([1]), Buffer.alloc(32), Buffer.alloc(64), buyer, signer.publicKey);
  for (const [code, outcome] of [["LOCAL_VERDICT_LOCKED_CONTRACTS", "unknown"], ["DUPLICATE_COMMAND", "duplicate"], [undefined, "duplicate"]]) {
    reply = () => Response.json({ code }, { status: 409 });
    await assert.rejects(() => http.execute(submission, fee), (e) => e.outcome === outcome);
  }
  await http.prepare({ payer: buyer, synchronizer: sync, commandId: "c", factoryId: ids.factory, interfaceId: "i", choiceArgument: {}, disclosedContracts: [] });
  const body = calls.at(-1)[1];
  assert.deepEqual(body.packageIdSelectionPreference, []); assert.equal(body.verboseHashing, false);
});
