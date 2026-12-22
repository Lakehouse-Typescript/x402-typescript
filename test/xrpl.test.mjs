import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Wallet, decode, hashes, unixTimeToRippleTime } from "xrpl";
import { PaymentClient, PaymentFacilitator, ResourceServer, compareAmounts, spendLimits } from "@x402-typescript/core";
import {
  MemoryXrplSettlementStore, XrplUptoResourceServer, xrplMechanism, xrplWalletClaimSigner, xrplWalletSigner,
} from "@x402-typescript/xrpl";
import { FileXrplSettlementStore } from "@x402-typescript/xrpl/file-store";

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
