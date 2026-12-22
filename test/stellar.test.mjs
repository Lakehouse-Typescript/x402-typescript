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

function setup({ v2 = false, extraEvent = false, fee = "230", networkPassphrase = Networks.TESTNET, pending = false } = {}) {
  let used = false;
  const sent = [];
  const transport = {
    async getNetwork() { return { passphrase: networkPassphrase }; },
    async getLatestLedger() { return { sequence: 1000 }; },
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
      used = true;
      return { status: "PENDING", hash };
    },
    async getTransaction() { return { status: pending ? "NOT_FOUND" : "SUCCESS" }; },
  };
  const client = new PaymentClient({ policy: () => true })
    .register(stellarExact({ network, rpc: transport, signer: stellarKeypairSigner(payer) }));
  const mechanism = stellarExact({ network, rpc: transport, feePayer: stellarKeypairFeePayer(sponsor),
    confirmationAttempts: 1, confirmationIntervalMs: 0 });
  const facilitator = new PaymentFacilitator().register(mechanism, [network]);
  return { client, facilitator, sent, mechanism, server: new ResourceServer(facilitator).register(mechanism) };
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
