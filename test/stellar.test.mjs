import test from "node:test";
import assert from "node:assert/strict";
import {
  Account, Address, Keypair, Networks, Operation, SorobanDataBuilder, StrKey, Transaction, TransactionBuilder,
  buildAuthorizationEntryPreimage, hash, inspectAuthEntry, nativeToScVal, xdr,
} from "@stellar/stellar-sdk";
import { PaymentClient, PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { stellarExact, stellarKeypairFeePayer, stellarKeypairSigner } from "@x402-typescript/stellar";

const key = (value) => Keypair.fromRawEd25519Seed(Buffer.alloc(32, value));
const payer = key(1), sponsor = key(2), recipient = key(3).publicKey();
const asset = StrKey.encodeContract(Buffer.alloc(32, 4));
const network = "stellar:testnet";
const terms = { scheme: "exact", network, asset, payTo: recipient, amount: "100", maxTimeoutSeconds: 60,
  extra: { areFeesSponsored: true } };
const required = { x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] };

function event(from, to, amount, contract = asset) {
  const body = new xdr.ContractEventV0({
    topics: [nativeToScVal("transfer", { type: "symbol" }), new Address(from).toScVal(), new Address(to).toScVal()],
    data: nativeToScVal(amount, { type: "i128" }),
  });
  return new xdr.DiagnosticEvent({ inSuccessfulContractCall: true, event: new xdr.ContractEvent({
    ext: xdr.ExtensionPoint.v0(), contractId: new xdr.ContractId(StrKey.decodeContract(contract)),
    type: xdr.ContractEventType.contract, body: xdr.ContractEventBody.v0(body),
  }) });
}

function setup({ v2 = false, extraEvent = false, fee = "230", networkPassphrase = Networks.TESTNET, pending = false, sendStatus = "PENDING",
  attempts = 1 } = {}) {
  let used = false;
  const sent = [], state = { pending, sequence: 1000, lookupErrors: 0 };
  const transport = {
    async getNetwork() { return { passphrase: networkPassphrase }; },
    async getLatestLedger() { return { sequence: state.sequence }; },
    async getAccount(address) { return new Account(address, "50"); },
    async simulateTransaction(tx, _, mode) {
      const op = tx.operations[0];
      if (op?.type !== "invokeHostFunction" || op.func.type !== "hostFunctionTypeInvokeContract") throw new Error("unexpected operation");
      const call = op.func.value;
      const from = Address.fromScVal(call.args[0]).toString();
      const to = Address.fromScVal(call.args[1]).toString();
      if (mode === "record") {
        assert.notEqual(tx.source, from);
        const creds = new xdr.SorobanAddressCredentials({
          address: new Address(from).toScAddress(), nonce: xdr.Int64.fromString("42"),
          signatureExpirationLedger: 0, signature: xdr.ScVal.scvVoid(),
        });
        const auth = new xdr.SorobanAuthorizationEntry({
          credentials: v2 ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(creds) :
            xdr.SorobanCredentials.sorobanCredentialsAddress(creds),
          rootInvocation: new xdr.SorobanAuthorizedInvocation({
            function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(call), subInvocations: [],
          }),
        });
        return { _parsed: true, result: { auth: [auth] }, events: [] };
      }
      assert.equal(mode, "enforce");
      const entry = op.auth[0], info = inspectAuthEntry(entry);
      const signature = info.signers[0].signatures[0];
      const preimage = buildAuthorizationEntryPreimage(entry, info.signatureExpirationLedger, networkPassphrase);
      const valid = Keypair.fromPublicKey(signature.publicKey).verify(hash(preimage.toXDR()), signature.signature);
      if (!valid || used) return { error: "authorization failed", events: [] };
      return {
        _parsed: true, result: { auth: [] }, minResourceFee: fee, transactionData: new SorobanDataBuilder().setResourceFee(fee),
        events: [event(from, to, 100n), ...(extraEvent ? [event(from, to, 100n)] : [])],
      };
    },
    async sendTransaction(tx) {
      assert.equal(tx.source, sponsor.publicKey());
      assert.equal(tx.fee, String(BigInt(fee) + 100n));
      assert.equal(tx.signatures.length, 1);
      assert.equal(sponsor.verify(tx.hash(), tx.signatures[0].signature), true);
      const hash = Buffer.from(tx.hash()).toString("hex");
      sent.push(tx);
      used = sendStatus !== "TRY_AGAIN_LATER";
      return { status: sendStatus, hash };
    },
    async getTransaction() {
      if (state.lookupErrors-- > 0) throw new Error("rpc unavailable");
      return { status: state.failed ? "FAILED" : state.pending ? "NOT_FOUND" : "SUCCESS" };
    },
  };
  const client = new PaymentClient({ policy: () => true })
    .register(stellarExact({ network, rpc: transport, signer: stellarKeypairSigner(payer) }));
  const mechanism = stellarExact({ network, rpc: transport, feePayer: stellarKeypairFeePayer(sponsor),
    confirmationAttempts: attempts, confirmationIntervalMs: 0 });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  return { client, facilitator, sent, state, mechanism, server: new ResourceServer(facilitator).register(mechanism) };
}

test("Stellar signs and settles both address credential versions", async () => {
  for (const v2 of [false, true]) {
    const { client, facilitator, server, sent } = setup({ v2 });
    const payment = await client.create(required);
    const original = new Transaction(payment.payload.transaction, Networks.TESTNET);
    assert.equal(original.signatures.length, 0);
    assert.equal((await facilitator.verify(payment, terms)).isValid, true);
    const result = await server.execute(required, payment, () => "paid");
    assert.equal(result.status, "ok", JSON.stringify(result));
    assert.equal(result.settlement.payer, payer.publicKey());
    assert.equal(sent.length, 1);
    assert.equal((await facilitator.settle(payment, terms)).success, false);
  }
});

test("Stellar rejects changed terms, sponsor sources, excess fees, and extra transfers", async () => {
  const original = setup();
  const payment = await original.client.create(required);
  const changed = { ...terms, amount: "101" };
  assert.equal((await original.facilitator.verify({ ...payment, accepted: changed }, changed)).isValid, false);
  const tx = new Transaction(payment.payload.transaction, Networks.TESTNET);
  const op = tx.operations[0];
  const sponsored = new TransactionBuilder(new Account(sponsor.publicKey(), "0"), { fee: "100", networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.invokeHostFunction({ func: op.func, auth: op.auth })).setTimeout(60).build();
  assert.equal((await original.facilitator.verify({ ...payment, payload: { transaction: sponsored.toXDR() } }, terms)).isValid, false);
  for (const config of [{ fee: "50000" }, { extraEvent: true }, { networkPassphrase: Networks.PUBLIC }]) {
    const alternate = setup(config);
    assert.equal((await alternate.facilitator.verify(payment, terms)).isValid, false);
    assert.equal(alternate.sent.length, 0);
  }
});

test("Stellar reports a pending hash when confirmation is delayed", async () => {
  const { client, facilitator, sent } = setup({ pending: true });
  const result = await facilitator.settle(await client.create(required), terms);
  assert.equal(result.success, false);
  assert.equal(result.errorReason, "settlement_pending");
  assert.equal(result.transaction, Buffer.from(sent[0].hash()).toString("hex"));
});

test("Stellar completes a delayed payment on retry and settles it once", async () => {
  const { client, facilitator, server, sent, state } = setup({ pending: true });
  const payment = await client.create(required);
  const first = await server.execute(required, payment, () => "paid");
  assert.equal(first.settlement.errorReason, "settlement_pending");
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.pending = false;
  state.sequence = 1013;
  const second = await server.execute(required, payment, () => "paid");
  assert.equal(second.status, "ok", JSON.stringify(second));
  assert.equal(second.settlement.transaction, first.settlement.transaction);
  assert.equal(sent.length, 1);
  state.sequence = 1000;
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "duplicate_settlement");
});

test("Stellar rejects a delayed payment that failed and altered copies of it", async () => {
  const { client, facilitator, state } = setup({ pending: true });
  const payment = await client.create(required);
  await facilitator.settle(payment, terms);
  const tx = new Transaction(payment.payload.transaction, Networks.TESTNET), op = tx.operations[0];
  const entry = op.auth[0], credentials = entry.credentials.address;
  const forged = new xdr.SorobanAuthorizationEntry({
    credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(new xdr.SorobanAddressCredentials({
      address: credentials.address, nonce: credentials.nonce, signatureExpirationLedger: credentials.signatureExpirationLedger,
      signature: nativeToScVal([{ public_key: payer.rawPublicKey(), signature: Buffer.alloc(64, 1) }],
        { type: { public_key: ["symbol"], signature: ["symbol"] } }),
    })),
    rootInvocation: entry.rootInvocation,
  });
  const copy = new TransactionBuilder(new Account(tx.source, "0"), { fee: "100", networkPassphrase: Networks.TESTNET })
    .addOperation(Operation.invokeHostFunction({ func: op.func, auth: [forged] })).setTimeout(60).build();
  state.pending = false;
  assert.equal((await facilitator.settle({ ...payment, payload: { transaction: copy.toXDR() } }, terms)).success, false);
  state.failed = true;
  assert.equal((await facilitator.verify(payment, terms)).isValid, false);
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "invalid_transaction_state");
});

test("Stellar keeps polling through a failed lookup", async () => {
  const { client, facilitator, state } = setup({ attempts: 2 });
  state.lookupErrors = 1;
  const result = await facilitator.settle(await client.create(required), terms);
  assert.equal(result.success, true, JSON.stringify(result));
});

test("Stellar only counts its own accepted submission", async () => {
  const duplicate = setup({ sendStatus: "DUPLICATE" });
  const result = await duplicate.facilitator.settle(await duplicate.client.create(required), terms);
  assert.deepEqual([result.success, result.errorReason], [false, "duplicate_settlement"]);
  const busy = setup({ sendStatus: "TRY_AGAIN_LATER" });
  const payment = await busy.client.create(required);
  for (let i = 0; i < 2; i++) assert.equal((await busy.facilitator.settle(payment, terms)).errorReason, "settlement_submission_failed");
  assert.equal(busy.sent.length, 2);
});

test("Stellar advertises fee sponsorship and rejects payment splits", async () => {
  const { client, facilitator } = setup();
  assert.deepEqual((await facilitator.supported()).kinds[0].extra, { areFeesSponsored: true });
  const payment = await client.create(required);
  const split = { ...terms, extra: { ...terms.extra, splits: [{ payTo: recipient, amount: "1" }] } };
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
  await assert.rejects(client.create({ ...required, accepts: [split] }), { code: "unsupported_payment_splits" });
});
