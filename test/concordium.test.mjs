import test from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey } from "node:crypto";
import {
  AccountAddress, buildBasicAccountSigner, Cbor, CborAccountAddress, CcdAmount, SequenceNumber, TokenAmount, TokenHolder, TokenId,
  Transaction, TransactionEventTag, TransactionExpiry, TransactionKindString, TransactionStatusEnum, TransactionSummaryType,
} from "@concordium/web-sdk";
import { MemorySettlementStore, PaymentClient, PaymentFacilitator } from "x402-typescript/core";
import { concordiumExact } from "x402-typescript/concordium";

const address = (n) => AccountAddress.fromBuffer(Uint8Array.from({ length: 32 }, () => n).buffer);
const sender = address(1), recipient = address(2), sponsor = address(3);
const network = "ccd:9dd9ca4d19e9393877d2c44b70f89acb";
function identity(n) {
  const seed = Buffer.alloc(32, n);
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  return { signer: buildBasicAccountSigner(seed.toString("hex")), publicKey };
}
const user = identity(1), relay = identity(3);
const terms = { scheme: "exact", network, asset: "CCD", amount: "123", payTo: recipient.toString(), maxTimeoutSeconds: 60,
  extra: { feePayer: sponsor.toString() } };
const challenge = (requirements) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [requirements] });

function setup() {
  const state = { nonce: 42n, allFinal: true, balance: 1000n, tokenBalance: 1000n, genesis: network.slice(4) + "0".repeat(32),
    status: "finalized", blockTime: 0, to: recipient, submissions: 0, transactions: [], signatureKey: user.publicKey };
  const client = {
    async getConsensusStatus() { return { genesisBlock: { toString: () => state.genesis }, lastFinalizedBlock: "final" }; },
    async getAccountInfo(account, block) {
      assert.equal(block, "final");
      const isSponsor = AccountAddress.isAlias(account, sponsor);
      const canonical = isSponsor ? sponsor : sender;
      const key = isSponsor ? relay.publicKey : state.signatureKey;
      return { accountAddress: canonical, accountNonce: SequenceNumber.create(state.nonce),
        accountAvailableBalance: CcdAmount.fromMicroCcd(isSponsor ? 10_000_000n : state.balance),
        accountThreshold: 1, accountCredentials: { 0: { v: 0, value: { type: "normal", contents: {
          credentialPublicKeys: { threshold: 1, keys: { 0: { schemeId: "Ed25519", verifyKey: key } } },
        } } } }, accountTokens: [{ id: TokenId.fromString("EURR"), state: { balance: TokenAmount.create(state.tokenBalance, 6) } }] };
    },
    async getNextAccountNonce() { return { nonce: SequenceNumber.create(state.nonce), allFinal: state.allFinal }; },
    async getBlockInfo(block) { assert.equal(block, "final"); await state.delays?.shift(); return { blockSlotTime: new Date(state.blockTime) }; },
    async getTokenInfo(id, block) { assert.equal(block, "final"); return { id, state: { decimals: 6 } }; },
    async sendTransaction(tx) {
      state.submissions++; state.transactions.push(tx);
      const hash = Buffer.from(Transaction.getAccountTransactionHash(tx)).toString("hex");
      return { toString: () => hash };
    },
    async getBlockItemStatus(hash) {
      if (state.hang) return new Promise(() => {});
      if (state.status === "unknown") throw Error("NOT_FOUND");
      if (state.status !== "finalized") return { status: TransactionStatusEnum.Received };
      const tx = state.transactions.at(-1);
      const summary = { type: TransactionSummaryType.AccountTransaction, hash, sender, sponsor: { sponsor },
        ...(tx.payload.type === 3 ? {} : {}) };
      if (state.asset === "EURR") {
        summary.transactionType = TransactionKindString.TokenUpdate;
        summary.events = [{ tag: TransactionEventTag.TokenTransfer, tokenId: TokenId.fromString("EURR"),
          from: TokenHolder.fromAccountAddress(sender), to: TokenHolder.fromAccountAddress(state.to), amount: TokenAmount.create(123n, 6) }];
      } else {
        summary.transactionType = TransactionKindString.Transfer;
        summary.transfer = { to: state.to, amount: CcdAmount.fromMicroCcd(123n) };
      }
      return { status: TransactionStatusEnum.Finalized, outcome: { summary } };
    },
  };
  const payer = new PaymentClient({ policy: () => true }).register(concordiumExact({
    network, client, sender: { address: sender.toString(), signer: user.signer },
  }));
  const store = new MemorySettlementStore(), relayer = () => new PaymentFacilitator().register(concordiumExact({
    network, client, sponsor: { address: sponsor.toString(), signer: relay.signer },
    allowedAssets: ["CCD", "EURR"], confirmationTimeoutMs: 3, pollIntervalMs: 1, store,
  }), [network]);
  return { state, payer, relayer, facilitator: relayer() };
}

test("Concordium settles native and protocol-level token transfers", async () => {
  for (const asset of ["CCD", "EURR"]) {
    const { state, payer, facilitator } = setup(), req = { ...terms, asset };
    state.asset = asset;
    const payment = await payer.create(challenge(req));
    assert.equal((await facilitator.verify(payment, req)).isValid, true);
    const result = await facilitator.settle(payment, req);
    assert.equal(result.success, true, result.errorReason);
    assert.equal(result.payer, sender.toString());
    assert.equal(state.submissions, 1);
    assert.equal((await facilitator.settle(payment, req)).success, false);
    assert.equal(state.submissions, 1);
  }
});

test("Concordium rejects changed terms, signatures, gas, nonce and chain", async () => {
  const { state, payer, facilitator } = setup();
  const payment = await payer.create(challenge(terms));
  for (const change of [
    (tx) => { tx.payload.amount = "124"; },
    (tx) => { tx.payload.toAddress = sponsor.toString(); },
    (tx) => { tx.header.sponsor.account = recipient.toString(); },
    (tx) => { tx.header.executionEnergyAmount += 1; },
    (tx) => { tx.header.expiry += 1000; },
    (tx) => { tx.signatures.sender[0][0] = "00".repeat(64); },
    (tx) => { tx.signatures.sponsor = { 0: { 0: "00".repeat(64) } }; },
    (tx) => { tx.payload.extra = true; },
    (tx) => { tx.version = 0; },
  ]) {
    const bad = structuredClone(payment); change(bad.payload.signedTransaction);
    assert.equal((await facilitator.verify(bad, terms)).isValid, false);
  }
  for (const [field, value] of [["nonce", 43n], ["allFinal", false], ["balance", 122n], ["genesis", "0".repeat(64)], ["signatureKey", relay.publicKey]]) {
    const old = state[field]; state[field] = value;
    assert.equal((await facilitator.verify(payment, terms)).isValid, false, field); state[field] = old;
  }
  assert.equal(state.submissions, 0);
});

test("Concordium reconciles a submitted transaction without signing again", async () => {
  const { state, payer, facilitator } = setup(), payment = await payer.create(challenge(terms));
  state.status = "received";
  const pending = await facilitator.settle(payment, terms);
  assert.equal(pending.errorReason, "settlement_pending");
  state.status = "finalized"; state.nonce++;
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const settled = await facilitator.settle(payment, terms);
  assert.equal(settled.success, true);
  assert.equal(settled.transaction, pending.transaction);
  assert.equal(state.submissions, 1);
});

test("Concordium rejects bundled protocol-level operations", async () => {
  const { payer, facilitator } = setup(), req = { ...terms, asset: "EURR" };
  const payment = await payer.create(challenge(req));
  const tx = payment.payload.signedTransaction;
  const decoded = Transaction.signableFromJSON(tx);
  const { createTokenUpdatePayload, CborAccountAddress } = await import("@concordium/web-sdk");
  const transfer = { transfer: { amount: TokenAmount.create(123n, 6), recipient: CborAccountAddress.fromAccountAddress(recipient) } };
  tx.payload.operations = createTokenUpdatePayload(TokenId.fromString("EURR"), [transfer, transfer]).operations.toString();
  assert.equal(decoded.version, 1);
  assert.equal((await facilitator.verify(payment, req)).isValid, false);
});

function clock(t) {
  const real = Date.now; let offset = 0;
  Date.now = () => real() + offset; t.after(() => { Date.now = real; });
  return (seconds) => { offset += seconds * 1000; };
}
test("Concordium frees a nonce once its expired transaction provably never landed", async (t) => {
  for (const retryOld of [false, true]) {
    const advance = clock(t), { state, payer, facilitator } = setup(), first = await payer.create(challenge(terms));
    state.status = "unknown";
    assert.equal((await facilitator.settle(first, terms)).errorReason, "settlement_pending");
    advance(100);
    const second = await payer.create(challenge(terms));
    assert.equal((await facilitator.verify(second, terms)).invalidReason, "invalid_exact_concordium_duplicate");
    assert.equal((await facilitator.settle(first, terms)).errorReason, "settlement_pending");
    state.blockTime = Date.now();
    if (retryOld) assert.equal((await facilitator.settle(first, terms)).errorReason, "invalid_exact_concordium_expiry");
    assert.equal((await facilitator.verify(second, terms)).isValid, true);
    state.status = "finalized";
    assert.equal((await facilitator.settle(second, terms)).success, true);
    assert.equal((await facilitator.settle(second, terms)).errorReason, "duplicate_settlement");
    assert.equal((await facilitator.settle(first, terms)).success, false);
    assert.equal(state.submissions, 2);
  }
});
test("Concordium keeps a used nonce claimed after its transaction expired", async (t) => {
  const advance = clock(t), { state, payer, facilitator } = setup(), first = await payer.create(challenge(terms));
  state.status = "received";
  assert.equal((await facilitator.settle(first, terms)).errorReason, "settlement_pending");
  advance(100); const second = await payer.create(challenge(terms));
  state.blockTime = Date.now(); state.nonce++;
  assert.equal((await facilitator.verify(second, terms)).invalidReason, "invalid_exact_concordium_duplicate");
  state.status = "finalized";
  assert.equal((await facilitator.settle(first, terms)).success, true);
  assert.equal(state.submissions, 1);
});
test("Concordium resumes after a restart and accepts recipient aliases on chain", async () => {
  const { state, payer, facilitator, relayer } = setup(), payment = await payer.create(challenge(terms));
  state.status = "received";
  assert.equal((await facilitator.settle(payment, terms)).errorReason, "settlement_pending");
  state.hang = true; void facilitator.settle(payment, terms);
  await new Promise((r) => setTimeout(r, 5));
  Object.assign(state, { hang: false, status: "finalized", to: AccountAddress.getAlias(recipient, 7) });
  const results = await Promise.all([relayer().settle(payment, terms), relayer().settle(payment, terms)]);
  assert.deepEqual(results.map((r) => r.success).sort(), [false, true]);
  assert.equal(state.submissions, 1);
});
test("Concordium leaves clock margin, advertises its sponsor and rejects payment splits", async () => {
  const { payer, facilitator } = setup(), payment = await payer.create(challenge(terms));
  assert(payment.payload.signedTransaction.header.expiry <= Math.floor(Date.now() / 1000) + 55);
  assert.equal((await facilitator.supported()).kinds[0].extra.feePayer, sponsor.toString());
  const split = { ...terms, extra: { ...terms.extra, splits: [{ payTo: sender.toString(), amount: "1" }] } };
  await assert.rejects(() => payer.create(challenge(split)));
  assert.equal((await facilitator.verify({ ...payment, accepted: split }, split)).invalidReason, "unsupported_payment_splits");
});
test("Concordium accepts token transfers encoded like the reference client", async () => {
  const { facilitator } = setup(), req = { ...terms, asset: "EURR" };
  const operations = Cbor.encode([{ transfer: { amount: TokenAmount.create(123n, 6),
    recipient: CborAccountAddress.fromAccountAddress(recipient), memo: undefined } }]);
  const unsigned = Transaction.tokenUpdate({ tokenId: TokenId.fromString("EURR"), operations }).addMetadata({ sender,
    nonce: SequenceNumber.create(42n), expiry: TransactionExpiry.fromEpochSeconds(Math.floor(Date.now() / 1000) + 55) }).addSponsor(sponsor).build();
  const json = JSON.parse(JSON.stringify(Transaction.toJSON(await Transaction.sign(unsigned, user.signer)), (_k, v) => typeof v === "bigint" ? Number(v) : v));
  const payment = { x402Version: 2, resource: { url: "https://example.test/item" }, accepted: req, payload: { signedTransaction: json } };
  const result = await facilitator.verify(payment, req);
  assert.equal(result.isValid, true, result.invalidReason);
});

test("Concordium lets only one of two concurrent payments take over a dead nonce", async (t) => {
  const advance = clock(t), { state, payer, facilitator } = setup(), first = await payer.create(challenge(terms));
  state.status = "unknown"; await facilitator.settle(first, terms);
  advance(100); state.blockTime = Date.now();
  const second = await payer.create(challenge(terms)); advance(1); const third = await payer.create(challenge(terms));
  let submitted; state.delays = [undefined, new Promise((r) => { submitted = r; })];
  const winner = facilitator.settle(second, terms), late = facilitator.settle(third, terms);
  assert.equal((await winner).errorReason, "settlement_pending");
  submitted();
  assert.equal((await late).errorReason, "duplicate_settlement");
  assert.equal(state.submissions, 2);
  state.status = "finalized";
  assert.equal((await facilitator.settle(second, terms)).success, true);
});

test("Concordium lets only the account itself claim its nonce", async () => {
  const { payer, facilitator, state } = setup(), payment = await payer.create(challenge(terms));
  const forged = structuredClone(payment);
  forged.payload.signedTransaction.signatures.sender[0][0] = "00".repeat(64);
  const [refused, settled] = await Promise.all([facilitator.settle(forged, terms), facilitator.settle(payment, terms)]);
  assert.deepEqual([refused.errorReason, settled.success, state.submissions], ["invalid_exact_concordium_signature", true, 1]);
});
