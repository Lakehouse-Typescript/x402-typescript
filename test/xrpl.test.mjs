import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Wallet, decode, hashes, unixTimeToRippleTime } from "xrpl";
import { PaymentClient, PaymentFacilitator, ResourceServer, compareAmounts, spendLimits } from "x402-typescript/core";
import {
  MemoryXrplSettlementStore, XrplUptoResourceServer, xrplMechanism, xrplWalletClaimSigner, xrplWalletSigner,
} from "x402-typescript/xrpl";
import { FileXrplSettlementStore } from "x402-typescript/xrpl/file-store";

const payer = Wallet.fromEntropy(new Uint8Array(16).fill(1));
const recipient = Wallet.fromEntropy(new Uint8Array(16).fill(2));
const issuer = Wallet.fromEntropy(new Uint8Array(16).fill(3));
const channelKey = Wallet.fromEntropy(new Uint8Array(16).fill(4));
const network = "xrpl:1";
const base = { scheme: "exact", network, asset: "XRP", payTo: recipient.classicAddress, amount: "1000000",
  maxTimeoutSeconds: 60, extra: { areFeesSponsored: false, invoiceId: "invoice-1", destinationTag: 42 } };
const challenge = (terms) => ({ x402Version: 2, resource: { url: "https://example.test/item" }, accepts: [terms] });

function setup() {
  let index = 1000;
  const accounts = new Map([payer, recipient, issuer].map((wallet) => [wallet.classicAddress, {
    address: wallet.classicAddress, sequence: 10, balance: "1000000000", flags: 0, ownerCount: 0,
  }]));
  const channels = new Map(), tickets = new Map(), sent = [];
  const transport = {
    async ledger() { return { networkId: 1, index, closeTime: 1800000000, reserveBase: "1000000", reserveIncrement: "200000" }; },
    async account(address) { return accounts.get(address); },
    async tickets(address) { return [...(tickets.get(address) ?? [])]; },
    async ticket(address, sequence) { return tickets.get(address)?.has(sequence) ?? false; },
    async channel(id) { return channels.get(id.toUpperCase()); },
    async fee() { return "12"; },
    async simulate() { return "success"; },
    async preflightPayment() { return true; },
    async submit(blob) {
      const tx = decode(blob), hash = hashes.hashSignedTx(blob);
      sent.push(tx);
      const account = accounts.get(tx.Account);
      let metadata = { TransactionResult: "tesSUCCESS" };
      if (tx.TransactionType === "TicketCreate") {
        tickets.set(tx.Account, new Set([tx.Sequence + 1]));
      } else if (tx.TransactionType === "PaymentChannelCreate") {
        const id = hashes.hashPaymentChannel(tx.Account, tx.Destination, tx.Sequence);
        channels.set(id.toUpperCase(), { account: tx.Account, destination: tx.Destination, amount: tx.Amount,
          balance: "0", publicKey: tx.PublicKey, settleDelay: tx.SettleDelay, cancelAfter: tx.CancelAfter });
      } else if (tx.TransactionType === "PaymentChannelClaim") {
        const channel = channels.get(tx.Channel.toUpperCase());
        const delta = tx.Balance ? BigInt(tx.Balance) - BigInt(channel.balance) : 0n;
        metadata.AffectedNodes = [{ ModifiedNode: { LedgerEntryType: "AccountRoot",
          FinalFields: { Account: tx.Account, Balance: String(1000000000n + delta - BigInt(tx.Fee)) },
          PreviousFields: { Balance: "1000000000" } } }];
        channels.delete(tx.Channel.toUpperCase());
      }
      if (tx.TicketSequence) tickets.get(tx.Account).delete(tx.TicketSequence);
      else account.sequence += tx.TransactionType === "TicketCreate" ? tx.TicketCount + 1 : 1;
      index++;
      return { state: "success", hash, metadata };
    },
  };
  const store = new MemoryXrplSettlementStore();
  const client = new PaymentClient({ policy: () => true });
  return { transport, store, client, accounts, channels, tickets, sent };
}

test("XRPL exact signs, verifies, settles, and rejects repeated submissions", async () => {
  const { transport, store, client, sent } = setup();
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(base));
  assert.equal((await facilitator.verify(payment, base)).isValid, true);
  const [first, second] = await Promise.all([facilitator.settle(payment, base), facilitator.settle(payment, base)]);
  assert.equal([first, second].filter((result) => result.success).length, 1);
  assert.equal(sent.length, 1);
  assert.equal([first, second].find((result) => !result.success).errorReason, "duplicate_settlement");
  assert.equal(sent[0].InvoiceID.length, 64);
  assert.equal(sent[0].DestinationTag, 42);
});

test("XRPL issued amounts use exact decimal comparison and tickets", async () => {
  const { transport, store, client, sent } = setup();
  const terms = { ...base, asset: "USD", amount: "10.5000", extra: { areFeesSponsored: false,
    issuer: issuer.classicAddress, assetTransferMethod: "ticketSequence" } };
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer), maxSendAmount: () => "10.6" }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(terms));
  assert.equal(sent[0].TransactionType, "TicketCreate");
  const tx = decode(payment.payload.signedTxBlob);
  assert.equal(tx.Sequence, 0);
  assert.ok(tx.TicketSequence);
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  assert.equal((await facilitator.settle(payment, terms)).success, true);
  assert.equal(compareAmounts("10.5000", "10.5"), 0);
  assert.equal(compareAmounts("0.0000000000000001", "0.0000000000000002"), -1);
  assert.equal(await spendLimits([{ network, asset: "USD", maximum: "10.5" }])({ requirements: terms }), true);
});

test("XRPL rejects mismatched networks, stale sequences, and altered claims", async () => {
  const { transport, store, client, accounts } = setup();
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(base));
  accounts.get(payer.classicAddress).sequence++;
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
  accounts.get(payer.classicAddress).sequence--;
  transport.ledger = async () => ({ networkId: 0, index: 1000, closeTime: 1800000000 });
  assert.equal((await facilitator.verify(payment, base)).isValid, false);
});

test("XRPL upto opens a channel and settles a metered charge with a destination signature", async () => {
  const { transport, store, client, sent, channels } = setup();
  const terms = { scheme: "upto", network, asset: "XRP", payTo: recipient.classicAddress, amount: "1000000",
    maxTimeoutSeconds: 60, extra: { areFeesSponsored: false, minSettleDelay: 90 } };
  client.register(xrplMechanism({ network, scheme: "upto", transport, signer: xrplWalletSigner(payer),
    claimSigner: xrplWalletClaimSigner(channelKey) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, scheme: "upto", transport, store }), [network]);
  const server = new XrplUptoResourceServer(facilitator).register(xrplMechanism({ network, scheme: "upto", transport,
    settlementSigner: xrplWalletSigner(recipient) }));
  const payment = await client.create(challenge(terms));
  assert.equal(sent[0].TransactionType, "PaymentChannelCreate");
  assert.equal((await facilitator.verify(payment, terms)).isValid, true);
  const result = await server.execute(challenge(terms), payment, () => "done", { amount: () => "247000" });
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(result.settlement.amount, "247000");
  assert.equal(sent[1].Balance, "247000");
  assert.equal(sent[1].Amount, "1000000");
  assert.equal(channels.size, 0);
});

test("XRPL upto closes zero charges and rejects client-authored settlement blobs", async () => {
  const { transport, store, client, sent } = setup();
  const terms = { scheme: "upto", network, asset: "XRP", payTo: recipient.classicAddress, amount: "1000000",
    maxTimeoutSeconds: 60, extra: { areFeesSponsored: false } };
  client.register(xrplMechanism({ network, scheme: "upto", transport, signer: xrplWalletSigner(payer),
    claimSigner: xrplWalletClaimSigner(channelKey) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, scheme: "upto", transport, store }), [network]);
  const server = new XrplUptoResourceServer(facilitator).register(xrplMechanism({ network, scheme: "upto", transport,
    settlementSigner: xrplWalletSigner(recipient) }));
  const payment = await client.create(challenge(terms));
  assert.equal((await facilitator.verify({ ...payment, payload: { ...payment.payload, settlementTransaction: "AB" } }, terms)).isValid, false);
  const result = await server.execute(challenge(terms), payment, () => "done", { amount: () => "0" });
  assert.equal(result.status, "ok", JSON.stringify(result));
  assert.equal(sent[1].Balance, undefined);
  assert.equal(sent[1].Flags & 0x20000, 0x20000);
});

test("XRPL file claims are atomic and old releases cannot remove a new claim", async () => {
  const dir = await mkdtemp(join(tmpdir(), "xrpl-store-"));
  try {
    const a = new FileXrplSettlementStore(dir), b = new FileXrplSettlementStore(dir);
    const tokens = await Promise.all([a.claim("channel", 1, 10), b.claim("channel", 1, 10)]);
    assert.equal(tokens.filter(Boolean).length, 1);
    const newer = await b.claim("channel", 11, 20);
    await a.release("channel", tokens.find(Boolean));
    assert.equal(await a.claim("channel", 12, 20), undefined);
    await b.release("channel", newer);
    assert.ok(await a.claim("channel", 12, 20));
  } finally { await rm(dir, { recursive: true, force: true }); }
});

const uptoTerms = { scheme: "upto", network, asset: "XRP", payTo: recipient.classicAddress, amount: "1000000",
  maxTimeoutSeconds: 60, extra: { areFeesSponsored: false } };
function uptoSetup() {
  const s = setup();
  s.client.register(xrplMechanism({ network, scheme: "upto", transport: s.transport, signer: xrplWalletSigner(payer),
    claimSigner: xrplWalletClaimSigner(channelKey) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, scheme: "upto", transport: s.transport, store: s.store }), [network]);
  const resource = xrplMechanism({ network, scheme: "upto", transport: s.transport, settlementSigner: xrplWalletSigner(recipient) });
  return { ...s, facilitator, resource, server: new XrplUptoResourceServer(facilitator).register(resource) };
}

test("XRPL exact accepts a SourceTag and still refuses fields that change the payment", async () => {
  const { transport, store, client } = setup();
  const tagged = (extra) => ({ address: payer.classicAddress, sign: (tx) => payer.sign({ ...tx, ...extra }).tx_blob });
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(base));
  const { SigningPubKey: _key, TxnSignature: _signature, ...unsigned } = decode(payment.payload.signedTxBlob);
  const send = (extra) => facilitator.verify({ ...payment, payload: { signedTxBlob: tagged(extra).sign(unsigned) } }, base);
  assert.equal((await send({ SourceTag: 804681468 })).isValid, true);
  for (const extra of [{ Memos: [{ Memo: { MemoData: "AB" } }] }, { DeliverMin: "1", Flags: 0x20000 }, { SendMax: "1000000" }, { Flags: 0x20000 }]) {
    assert.equal((await send(extra)).isValid, false, JSON.stringify(extra));
  }
});

test("XRPL client does not create a ticket over a pending sequence payment", async () => {
  const { transport, client, sent } = setup();
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  await client.create(challenge(base));
  const ticketed = { ...base, extra: { ...base.extra, assetTransferMethod: "ticketSequence" } };
  await assert.rejects(client.create(challenge(ticketed)));
  assert.equal(sent.length, 0);
});

test("XRPL reports the validated failure code and separates node faults from payload faults", async () => {
  const { transport, store, client } = setup();
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(base));
  transport.submit = async (blob) => ({ state: "failed", hash: hashes.hashSignedTx(blob), metadata: { TransactionResult: "tecPATH_DRY" } });
  assert.equal((await facilitator.settle(payment, base)).errorReason, "transaction_failed: tecPATH_DRY");
  const u = uptoSetup(), metered = await u.client.create(challenge(uptoTerms));
  u.transport.channel = async () => { throw new Error("socket closed"); };
  assert.equal((await u.facilitator.verify(metered, uptoTerms)).invalidReason, "invalid_upto_xrpl_facilitator_error");
});

test("XRPL upto uses the specified settlement binding codes", async () => {
  const { client, facilitator, resource, accounts, transport } = uptoSetup();
  const payment = await client.create(challenge(uptoTerms));
  const context = { requirements: uptoTerms, method: "default", flow: "authorization", payment, phase: "charge", amount: "5000" };
  const good = await resource.prepareSettlement(context), charge = { ...uptoTerms, amount: "5000" };
  const { SigningPubKey: _key, TxnSignature: _signature, ...unsigned } = decode(good.payload.settlementTransaction);
  const send = (extra, wallet = recipient) => {
    const { tx_blob } = wallet.sign({ ...unsigned, ...extra });
    return facilitator.settle({ ...good, payload: { ...good.payload, settlementTransaction: tx_blob } }, charge);
  };
  for (const extra of [{ Balance: "5001" }, { Flags: 0 }, { LastLedgerSequence: 5000 }, { Channel: "AB".repeat(32) }, { NetworkID: 2000 }]) {
    assert.equal((await send(extra)).errorReason, "invalid_upto_xrpl_settlement_transaction_mismatch", JSON.stringify(extra));
  }
  assert.equal((await send({}, new Wallet(issuer.publicKey, issuer.privateKey, { masterAddress: recipient.classicAddress }))).errorReason, "invalid_upto_xrpl_settlement_signer_not_authorized");
  accounts.get(recipient.classicAddress).flags = 0x00100000;
  assert.equal((await send({})).errorReason, "invalid_upto_xrpl_settlement_signer_not_authorized");
  accounts.get(recipient.classicAddress).flags = 0;
  assert.equal((await send({ Sequence: 9 })).success, false);
  transport.simulate = async () => "unavailable";
  assert.equal((await send({ Sequence: 11 })).success, false);
  transport.simulate = async () => "success";
  assert.equal((await send({ Sequence: 11 })).success, true);
});

test("XRPL upto accepts a settlement sequenced by a destination ticket", async () => {
  const { client, facilitator, resource, tickets } = uptoSetup();
  const payment = await client.create(challenge(uptoTerms));
  const good = await resource.prepareSettlement({ requirements: uptoTerms, method: "default", flow: "authorization", payment, phase: "charge", amount: "5000" });
  const { SigningPubKey: _key, TxnSignature: _signature, ...unsigned } = decode(good.payload.settlementTransaction);
  const { tx_blob } = recipient.sign({ ...unsigned, Sequence: 0, TicketSequence: 77 });
  const ticketed = { ...good, payload: { ...good.payload, settlementTransaction: tx_blob } }, charge = { ...uptoTerms, amount: "5000" };
  assert.equal((await facilitator.settle(ticketed, charge)).success, false);
  tickets.set(recipient.classicAddress, new Set([77]));
  assert.equal((await facilitator.settle(ticketed, charge)).success, true);
});

test("XRPL upto reports a charge equal to the network fee as delivered", async () => {
  const { client, server, transport } = uptoSetup();
  const payment = await client.create(challenge(uptoTerms)), submit = transport.submit;
  transport.submit = async (blob) => {
    const result = await submit(blob);
    result.metadata.AffectedNodes = [{ ModifiedNode: { LedgerEntryType: "AccountRoot",
      FinalFields: { Account: recipient.classicAddress, Balance: "1000000000", Sequence: 11 }, PreviousFields: { Sequence: 10 } } }];
    return result;
  };
  const result = await server.execute(challenge(uptoTerms), payment, () => "done", { amount: () => "12" });
  assert.equal(result.status, "ok", JSON.stringify(result));
});

test("XRPL upto settles concurrent charges of one destination account", async () => {
  const { client, server, transport, accounts, sent } = uptoSetup();
  const payments = [await client.create(challenge(uptoTerms)), await client.create(challenge(uptoTerms))], submit = transport.submit;
  transport.submit = async (blob) => {
    const tx = decode(blob), hash = hashes.hashSignedTx(blob);
    await new Promise((resolve) => setTimeout(resolve, 50));
    return tx.Sequence === accounts.get(tx.Account).sequence ? submit(blob) : { state: "pending", hash };
  };
  const results = await Promise.all(payments.map((payment) =>
    server.execute(challenge(uptoTerms), payment, () => "done", { amount: () => "5000" })));
  assert.deepEqual(results.map((result) => result.status), ["ok", "ok"], JSON.stringify(results));
  assert.deepEqual(sent.filter((tx) => tx.TransactionType === "PaymentChannelClaim").map((tx) => tx.Sequence), [10, 11]);
});

test("XRPL looks up an unresolved payment when it is sent again", async () => {
  const { transport, store, client, sent } = setup(), { submit } = transport;
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, transport, store }), [network]);
  const payment = await client.create(challenge(base));
  let landed;
  transport.submit = async (...args) => { landed ??= await submit(...args); throw new Error("connection lost"); };
  const first = await facilitator.settle(payment, base);
  assert.equal(first.errorReason, "settlement_pending");
  assert.equal((await facilitator.verify(payment, base)).isValid, true);
  transport.submit = async () => landed;
  const other = { ...payment, payload: { ...payment.payload, note: "changed" } };
  assert.equal((await facilitator.settle(other, base)).success, false);
  const results = await Promise.all([1, 2].map(() => facilitator.settle(payment, base)));
  assert.deepEqual(results.map((r) => r.success).sort(), [false, true]);
  assert.equal(results.find((r) => r.success).transaction, first.transaction);
  assert.equal((await facilitator.settle(payment, base)).success, false);
  assert.equal(sent.length, 1);
});

test("XRPL upto completes a purchase whose claim landed after the first answer", async () => {
  const { transport, store, client, channels, sent } = setup(), { submit } = transport;
  const terms = { ...base, scheme: "upto", extra: { areFeesSponsored: false, minSettleDelay: 90 } };
  client.register(xrplMechanism({ network, scheme: "upto", transport, signer: xrplWalletSigner(payer), claimSigner: xrplWalletClaimSigner(channelKey) }));
  const facilitator = new PaymentFacilitator().register(xrplMechanism({ network, scheme: "upto", transport, store }), [network]);
  const server = new ResourceServer(facilitator).register(xrplMechanism({ network, scheme: "upto", transport, settlementSigner: xrplWalletSigner(recipient) }));
  const payment = await client.create(challenge(terms)), amounts = ["247000", "250000"]; let landed;
  const buy = () => server.execute(challenge(terms), payment, () => "done", { amount: () => amounts.shift() ?? "1" });
  transport.submit = async (...args) => { landed ??= await submit(...args); return { state: "pending", hash: landed.hash }; };
  const first = await buy();
  assert.equal(first.settlement.errorReason, "settlement_pending");
  assert.equal(channels.size, 0, "the claim closed the channel");
  transport.submit = async () => landed;
  const second = await buy();
  assert.equal(second.status, "ok", JSON.stringify(second));
  assert.deepEqual([second.settlement.transaction, second.settlement.amount], [first.settlement.transaction, "247000"]);
  assert.equal((await buy()).status, "required", "the purchase completes once");
  assert.equal(sent.filter((tx) => tx.TransactionType === "PaymentChannelClaim").length, 1);
});

test("XRPL does not run an operation again for a payment that can no longer land", async () => {
  const { transport, store, client, accounts } = setup(), { ledger } = transport;
  client.register(xrplMechanism({ network, transport, signer: xrplWalletSigner(payer) }));
  const mechanism = xrplMechanism({ network, transport, store }), server = new ResourceServer(new PaymentFacilitator().register(mechanism, [network])).register(mechanism);
  const payment = await client.create(challenge(base)); let runs = 0, state = "pending";
  transport.submit = async (blob) => ({ state, hash: hashes.hashSignedTx(blob) });
  const buy = () => server.execute(challenge(base), payment, () => { runs++; return "done"; });
  assert.equal((await buy()).settlement.errorReason, "settlement_pending");
  accounts.get(payer.classicAddress).sequence++;
  transport.ledger = async () => ({ ...await ledger(), index: 5000 });
  assert.equal((await buy()).required.error, "settlement_pending");
  state = "failed";
  assert.equal((await buy()).required.error, "invalid_xrpl_last_ledger");
  assert.equal(runs, 1);
});

test("XRPL upto runs one request per channel however the payment restates its terms", async () => {
  const state = (extra) => (payment) => ({ ...payment, accepted: { ...payment.accepted, extra: { ...payment.accepted.extra, ...extra } } });
  for (const restate of [(payment) => payment, state({ paymentFlow: "authorization" }), state({ assetTransferMethod: "default" }),
    ({ payload }) => ({ x402Version: 1, scheme: "upto", network, payload })]) {
    const { client, server } = uptoSetup(), payment = restate(await client.create(challenge(uptoTerms))); let runs = 0;
    const run = async () => { runs++; await new Promise((resolve) => setTimeout(resolve, 5)); return "done"; };
    const results = await Promise.all(Array.from({ length: 5 }, () => server.execute(challenge(uptoTerms), payment, run, { amount: () => "1000" })));
    assert.equal(runs, 1);
    assert.deepEqual(results.map((result) => result.required?.error).sort(), [...Array(4).fill("payment_pending"), undefined]);
  }
});

test("XRPL upto frees the channel when the operation fails, but not once a claim was sent", async () => {
  const { client, facilitator, resource, server } = uptoSetup(), payment = await client.create(challenge(uptoTerms));
  const buy = (on, run) => on.execute(challenge(uptoTerms), payment, run, { amount: () => "1000" });
  await assert.rejects(buy(server, () => { throw new Error("operation failed"); }), /operation failed/);
  const lost = new XrplUptoResourceServer({ supported: () => facilitator.supported(), verify: (...request) => facilitator.verify(...request),
    async settle() { throw new Error("connection lost"); } }).register(resource);
  await assert.rejects(buy(lost, () => "done"), /connection lost/);
  assert.equal((await buy(lost, () => assert.fail())).required.error, "payment_pending");
  assert.equal((await buy(server, () => "done")).status, "ok");
});

test("XRPL stores drop expired claims only of the kind that expired", async () => {
  const store = new MemoryXrplSettlementStore();
  assert.ok(await store.claim("xrpl:0:payment", 90_000_000, 90_000_020));
  for (let i = 0; i < 4097; i++) await store.claim("work:" + i, 1_800_000_000, 1_800_000_100);
  assert.equal(await store.claim("xrpl:0:payment", 90_000_001, 90_000_020), undefined);
});
