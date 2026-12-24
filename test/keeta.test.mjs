import test from "node:test";
import assert from "node:assert/strict";
import { lib } from "@keetanetwork/keetanet-client";
import { PaymentClient, PaymentError, PaymentFacilitator } from "x402-typescript/core";
import { keetaExact, MemoryKeetaSubmissionLock } from "x402-typescript/keeta";

const payer = lib.Account.fromSeed("1".repeat(64), 0);
const recipient = lib.Account.fromSeed("2".repeat(64), 0);
const sponsor = lib.Account.fromSeed("3".repeat(64), 0);
const delegate = lib.Account.fromSeed("4".repeat(64), 0);
const token = lib.Account.generateBaseAddresses(21378n).baseToken;
const network = "keeta:21378";
const base = { scheme: "exact", network, asset: token.publicKeyString.get(),
  payTo: recipient.publicKeyString.get(), amount: "123", maxTimeoutSeconds: 60 };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });

async function block({ account = payer, signer = account, purpose = lib.Block.Purpose.GENERIC, networkId = 21378n,
  to = recipient, asset = token, amount = 123n, external, previous = lib.Block.getAccountOpeningHash(account), date = new Date() } = {}) {
  const op = new lib.Block.Operation.SEND({ type: lib.Block.OperationType.SEND, to, amount, token: asset,
    ...(external === undefined ? {} : { external }) });
  return lib.Block.fromUnsignedJSON({ version: 2, network: networkId, subnet: undefined, idempotent: undefined,
    date, purpose, account, signer, previous, operations: [op] });
}

function setup() {
  const records = new Map(), calls = { submits: 0, maxActive: 0, active: 0, balance: 1000n, head: null,
    grants: [], fee: 2n, uncertain: false, published: false };
  const client = {
    async getHeadBlock() { return calls.head; },
    async getBalance() { return calls.balance; },
    async getVoteStaple(hash) { return records.get(hash.toString()) ?? null; },
    async listACLsByPrincipal(principal, entities) {
      return calls.grants.filter((grant) => grant.principal.comparePublicKey(principal) &&
        entities.some((entity) => grant.entity.comparePublicKey(entity)));
    },
  };
  const buyer = { network: 21378n, signer: payer, account: payer,
    initBuilder() { return { send(to, amount, asset, external) { Object.assign(this, { to, amount, asset, external }); } }; },
    async computeBuilderBlocks(builder) {
      return { blocks: [await block({ to: builder.to, amount: builder.amount, asset: builder.asset, external: builder.external })] };
    },
  };
  const sponsorClient = { network: 21378n, signer: sponsor, account: sponsor, baseToken: token,
    initBuilder() { return { async computeFeeBlock() {
      return block({ account: sponsor, purpose: lib.Block.Purpose.FEE, amount: calls.fee });
    } }; },
    async transmit(blocks, options) {
      calls.submits++;
      calls.active++;
      calls.maxActive = Math.max(calls.maxActive, calls.active);
      try {
        await options.generateFeeBlock({ blocks });
        await new Promise((resolve) => setTimeout(resolve, 5));
        if (calls.uncertain) throw new Error("connection lost");
        const staple = { blocks };
        if (calls.published) records.set(blocks[0].hash.toString(), staple);
        return { publish: calls.published, voteStaple: staple, from: "direct" };
      } finally { calls.active--; }
    },
  };
  const options = { network, client, buyer, sponsors: [{ client: sponsorClient, maxFee: "10" }] };
  const payerClient = new PaymentClient({ policy: () => true }).register(keetaExact(options));
  const facilitator = new PaymentFacilitator().register(keetaExact(options), [network]);
  return { records, calls, options, buyer: payerClient, facilitator };
}

function grant(principal, entity, target, permission = "SEND_ON_BEHALF") {
  return { principalType: "ACCOUNT", principal, entity, target, permissions: new lib.Permissions([permission]) };
}

function payload(terms, signed) {
  return { x402Version: 2, resource: { url: "https://example.test/item" }, accepted: terms,
    payload: { block: Buffer.from(signed.toBytes()).toString("base64") } };
}

test("Keeta signs and validates DER payments and reconciles publication", async () => {
  const terms = { ...base, extra: { external: "reference-1" } };
  const { buyer, facilitator, calls, records } = setup();
  const payment = await buyer.create(challenge(terms));
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const pending = await facilitator.settle(payment, terms);
  assert.equal(pending.errorReason, "settlement_pending");
  const signed = new lib.Block(Uint8Array.from(Buffer.from(payment.payload.block, "base64")).buffer);
  records.set(pending.transaction, { blocks: [signed] });
  const settled = await facilitator.settle(payment, terms);
  assert.equal(settled.success, true);
  assert.equal(settled.payer, payer.publicKeyString.get());
  assert.equal(calls.submits, 1);
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
});

test("Keeta rejects altered signatures, wrong network, recipient, amount, expiry and head", async () => {
  const { facilitator, calls } = setup();
  for (const signed of [
    await block({ networkId: 1413829460n }), await block({ to: sponsor }), await block({ amount: 124n }),
    await block({ external: "unexpected" }), await block({ date: new Date(Date.now() - 90_000) }),
    await block({ date: new Date(Date.now() + 90_000) }),
    await block({ previous: (await block()).hash }),
  ]) assert.equal((await facilitator.verify(payload(base, signed), base)).isValid, false);
  const signed = await block(), payment = payload(base, signed);
  const bytes = Buffer.from(payment.payload.block, "base64");
  bytes[bytes.length - 1] ^= 1;
  payment.payload.block = bytes.toString("base64");
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  calls.balance = 1n;
  assert.equal((await facilitator.verify(payload(base, signed), base)).invalidReason, "insufficient_funds");
});

test("Keeta checks delegated signers and limits sponsored fees", async () => {
  const { facilitator, calls } = setup();
  const signed = await block({ signer: delegate });
  const payment = payload(base, signed);
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  calls.grants = [grant(delegate, payer, token)];
  assert.equal((await facilitator.verify(payment, base)).isValid, true);
  calls.fee = 11n;
  const result = await facilitator.settle(payment, base);
  assert.equal(result.success, false);
});

test("Keeta serializes fee-payer submissions", async () => {
  const { facilitator, calls } = setup();
  calls.published = true;
  const a = payload(base, await block({ date: new Date(Date.now() - 1000) }));
  const b = payload(base, await block({ date: new Date() }));
  const results = await Promise.all([facilitator.settle(a, base), facilitator.settle(b, base)]);
  assert.equal(results.every((result) => result.success), true);
  assert.equal(calls.maxActive, 1);
  const lock = new MemoryKeetaSubmissionLock();
  await assert.rejects(lock.run("a", async () => { throw new Error("failed"); }));
  assert.equal(await lock.run("a", async () => 1), 1);
});

test("Keeta requires the payer to have authorized the signer", async () => {
  const { facilitator, calls } = setup();
  const opening = lib.Block.getAccountOpeningHash(payer);
  const reason = async (signed, terms = base) => (await facilitator.verify(payload(terms, signed), terms)).invalidReason;
  const signed = await block({ signer: delegate });
  for (const [grants, expected] of [
    [[grant(payer, delegate, token)], "invalid_exact_keeta_payload_permission"],
    [[grant(delegate, payer, recipient)], "invalid_exact_keeta_payload_permission"],
    [[grant(delegate, payer, payer), grant(delegate, payer, token, "ACCESS")], "invalid_exact_keeta_payload_permission"],
    [[grant(delegate, payer, payer)], undefined],
    [[grant(delegate, payer, payer, "OWNER")], undefined],
  ]) {
    calls.grants = grants;
    assert.equal(await reason(signed), expected);
  }
  const group = payer.generateIdentifier(lib.Account.AccountKeyAlgorithm.MULTISIG, opening, 0);
  calls.grants = [grant(group, payer, token)];
  assert.equal(await reason(await block({ signer: [group, [delegate]] })), "invalid_exact_keeta_payload_permission");
});

test("Keeta pays from and to storage accounts", async () => {
  const { facilitator, calls } = setup();
  const storage = (owner) => owner.generateIdentifier(lib.Account.AccountKeyAlgorithm.STORAGE, lib.Block.getAccountOpeningHash(owner), 0);
  const from = storage(payer), to = storage(recipient);
  const terms = { ...base, payTo: to.publicKeyString.get() };
  const payment = payload(terms, await block({ account: from, signer: payer, to }));
  assert.equal((await facilitator.verify(payment, terms)).invalidReason, "invalid_exact_keeta_payload_permission");
  calls.grants = [grant(payer, from, from, "OWNER")];
  assert.deepEqual(await facilitator.verify(payment, terms), { isValid: true, payer: from.publicKeyString.get() });
});

test("Keeta reports payments that expire while queued and rejects splits", async () => {
  const { options, buyer, facilitator, calls } = setup();
  const payment = await buyer.create(challenge(base)), clock = Date.now;
  const queued = new PaymentFacilitator().register(keetaExact({ ...options, lock: { run: async (_, operation) => {
    Date.now = () => clock() + 90_000;
    try { return await operation(); } finally { Date.now = clock; }
  } } }), [network]);
  assert.equal((await queued.settle(payment, base)).errorReason, "invalid_exact_keeta_payload_expired");
  assert.equal(calls.submits, 0);
  const split = { ...base, extra: { splits: [{ payTo: base.payTo, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  await assert.rejects(buyer.create(challenge(split)), { code: "unsupported_payment_splits" });
});

test("Keeta frees a payment that never got the submission lock", async () => {
  const { options, buyer, calls } = setup(), payment = await buyer.create(challenge(base));
  let busy = true;
  const facilitator = new PaymentFacilitator().register(keetaExact({ ...options, lock: { run: async (_, operation) => {
    if (busy) throw new PaymentError("submission_lock_busy");
    return operation();
  } } }), [network]);
  assert.equal((await facilitator.settle(payment, base)).errorReason, "submission_lock_busy");
  busy = false; calls.published = true;
  assert.equal((await facilitator.settle(payment, base)).success, true);
  assert.equal(calls.submits, 1);
});
