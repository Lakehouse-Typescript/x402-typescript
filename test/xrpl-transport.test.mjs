import test from "node:test";
import assert from "node:assert/strict";
import { Wallet, hashes } from "xrpl";
import { xrplClientTransport } from "x402-typescript/xrpl";

const payer = Wallet.fromEntropy(new Uint8Array(16).fill(1));
const recipient = Wallet.fromEntropy(new Uint8Array(16).fill(2));
const issuer = Wallet.fromEntropy(new Uint8Array(16).fill(3));
const { tx_blob: blob } = payer.sign({ TransactionType: "Payment", Account: payer.classicAddress, Destination: recipient.classicAddress,
  Amount: "1000000", Fee: "12", Sequence: 10, LastLedgerSequence: 1010 });
const hash = hashes.hashSignedTx(blob);
const rpcFailure = (error) => Object.assign(new Error(error), { data: { error } });
const options = { networkId: 1, confirmationAttempts: 5, confirmationIntervalMs: 0 };
const info = { network_id: 1, server_state: "full", validated_ledger: { reserve_base_xrp: 1, reserve_inc_xrp: 0.2 } };
const ledgerClient = (server) => ({ async request({ command }) {
  return command === "server_info" ? { result: { info: server } }
    : { result: { validated: true, ledger_index: 1000, ledger: { close_time: 800000000 } } };
} });

test("XRPL simulation is sent without the signature the ledger API refuses", async () => {
  const transport = xrplClientTransport({ async simulate(tx) {
    const signed = typeof tx === "string" || tx.TxnSignature || tx.SigningPubKey;
    if (signed) throw rpcFailure("transactionSigned");
    assert.equal(tx.Destination, recipient.classicAddress);
    return { result: { engine_result: "tesSUCCESS" } };
  } }, options);
  assert.equal(await transport.simulate(blob), "success");
});

test("XRPL transport accepts Clio servers and still refuses unsynced ones", async () => {
  const { server_state: _state, ...clio } = info;
  assert.equal((await xrplClientTransport(ledgerClient(clio), options).ledger()).index, 1000);
  assert.equal((await xrplClientTransport(ledgerClient(info), options).ledger()).reserveIncrement, "200000");
  await assert.rejects(xrplClientTransport(ledgerClient({ ...info, server_state: "syncing" }), options).ledger());
  await assert.rejects(xrplClientTransport(ledgerClient({ ...clio, network_id: 0 }), options).ledger());
});

function submitter(submit, outcomes) {
  let index = 1000;
  return xrplClientTransport({ submit, async getLedgerIndex() { return index++; }, async request() {
    const next = outcomes.shift() ?? rpcFailure("txnNotFound");
    if (next instanceof Error) throw next;
    return { result: { hash, validated: true, meta: { TransactionResult: next } } };
  } }, options);
}

test("XRPL submission follows the hash to a validated result whatever the provisional answer", async () => {
  const provisional = (engine_result) => async () => ({ result: { engine_result } });
  for (const code of ["tesSUCCESS", "terPRE_SEQ", "tecPATH_DRY", "telCAN_NOT_QUEUE", "tefPAST_SEQ"]) {
    const sent = await submitter(provisional(code), [rpcFailure("txnNotFound"), "tesSUCCESS"]).submit(blob, 1010);
    assert.equal(sent.state, "success", code);
  }
  const dropped = async () => { throw new Error("websocket closed"); };
  assert.equal((await submitter(dropped, ["tesSUCCESS"]).submit(blob, 1010)).state, "success");
  assert.equal((await submitter(provisional("tesSUCCESS"), [new Error("timeout"), "tesSUCCESS"]).submit(blob, 1010)).state, "success");
  assert.equal((await submitter(provisional("tesSUCCESS"), ["tecPATH_DRY"]).submit(blob, 1010)).state, "failed");
  assert.equal((await submitter(provisional("temMALFORMED"), []).submit(blob, 1010)).state, "failed");
  assert.equal((await submitter(provisional("tesSUCCESS"), []).submit(blob, 1010)).state, "pending");
});

test("XRPL submission decides expiry only from a lookup made after the last ledger", async () => {
  let index = 1009;
  const transport = xrplClientTransport({ async submit() { return { result: { engine_result: "tesSUCCESS" } }; },
    async getLedgerIndex() { return index = 1011; },
    async request() {
      if (index <= 1010) throw rpcFailure("txnNotFound");
      return { result: { hash, validated: true, meta: { TransactionResult: "tesSUCCESS" } } };
    } }, options);
  assert.equal((await transport.submit(blob, 1010)).state, "success");
});

test("XRPL issued preflight compares the balance with the charge, not the SendMax cap", async () => {
  const lines = { [payer.classicAddress]: "10.5", [recipient.classicAddress]: "0" };
  const transport = xrplClientTransport({ async request({ command, account }) {
    if (command === "account_info") return { result: { validated: true, account_data: { Account: account, Sequence: 10,
      Balance: "1000000000", Flags: 0, OwnerCount: 0 } } };
    return { result: { ledger_index: 1000, lines: [{ account: issuer.classicAddress, currency: "USD", balance: lines[account], limit: "1000" }] } };
  } }, options);
  const amount = (value) => ({ currency: "USD", issuer: issuer.classicAddress, value });
  const tx = { Account: payer.classicAddress, Destination: recipient.classicAddress, Fee: "12", Amount: amount("10.5"), SendMax: amount("10.6") };
  const ledger = { networkId: 1, index: 1000, closeTime: 1800000000, reserveBase: "1000000", reserveIncrement: "200000" };
  assert.equal(await transport.preflightPayment(tx, ledger), true);
  lines[payer.classicAddress] = "10.4";
  assert.equal(await transport.preflightPayment(tx, ledger), false);
});

test("XRPL submission fails for good only when every possible ledger was searched", async () => {
  const requests = [], transport = (searched_all) => xrplClientTransport({ async submit() { return { result: { engine_result: "tefPAST_SEQ" } }; },
    async getLedgerIndex() { return 1011; },
    async request(request) { requests.push(request); const error = rpcFailure("txnNotFound"); error.data = { ...error.data, searched_all }; throw error; } }, options);
  assert.equal((await transport(true).submit(blob, 1010, 990)).state, "failed");
  assert.deepEqual([requests[0].min_ledger, requests[0].max_ledger], [990, 1010]);
  assert.equal((await transport(false).submit(blob, 1010, 990)).state, "pending", "the node misses some ledgers");
  assert.equal((await transport(true).submit(blob, 1010)).state, "pending", "the first ledger is unknown");
});

test("XRPL issued preflight reads balances and limits in scientific notation", async () => {
  const preflight = (balance, limit) => xrplClientTransport({ async request({ command, account }) {
    if (command === "account_info") return { result: { validated: true, account_data: { Account: account, Sequence: 10,
      Balance: "1000000000", Flags: 0, OwnerCount: 0 } } };
    return { result: { ledger_index: 1000, lines: [{ account: issuer.classicAddress, currency: "USD",
      balance: account === payer.classicAddress ? balance : "0", limit }] } };
  } }, options).preflightPayment({ Account: payer.classicAddress, Destination: recipient.classicAddress, Fee: "12",
    ...Object.fromEntries(["Amount", "SendMax"].map((name) => [name, { currency: "USD", issuer: issuer.classicAddress, value: "10.5" }])) },
  { networkId: 1, index: 1000, closeTime: 1800000000, reserveBase: "1000000", reserveIncrement: "200000" });
  for (const [balance, limit, enough] of [["100", "9999999999999999e80", true], ["1050000000000000e-14", "1e9", true], ["1.05e1", "10.5", true],
    ["1049999999999999e-14", "1e9", false], ["100", "1049999999999999e-14", false], ["1e-7", "1e9", false]]) {
    assert.equal(await preflight(balance, limit), enough, balance + " " + limit);
  }
});
