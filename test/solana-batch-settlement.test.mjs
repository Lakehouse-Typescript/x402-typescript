import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { Keypair, PublicKey, VersionedTransaction } from "@solana/web3.js";
import bs58 from "bs58";
import nacl from "tweetnacl";
import { PaymentClient, PaymentFacilitator } from "x402-typescript/core";
import { paymentHandler, wrapFetch } from "x402-typescript/http";
import { TOKEN_PROGRAM_ID, associatedTokenAddress, keypairSigner } from "x402-typescript/solana";
import {
  CHANNEL_PROGRAM, ED25519_PROGRAM, MemoryBatchChannelStore, MemoryIdentityStore, SolanaBatchResourceServer,
  batchId, closeMessage, createBatchRefund, decodeChannel, messageKeypairSigner, publicKey, signBatchVoucher, solanaBatch,
} from "x402-typescript/solana-channels";

const key = (n) => Keypair.fromSeed(new Uint8Array(32).fill(n));
const payer = key(51), sponsor = key(52), receiver = key(53), closeSigner = key(54), operator = key(55);
const mint = key(56).publicKey, treasury = key(57).publicKey;
const genesis = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";
const network = "solana:" + genesis.slice(0, 32), prefix = "invalid_batch_settlement_svm_";
const tokenAccount = (owner) => associatedTokenAddress(mint, owner, TOKEN_PROGRAM_ID).toBase58();

function setup({ serverMode = false, delegated = false, extra = {}, maxDeposit = "1000" } = {}) {
  const channels = new Map(), transactions = new Map(), claims = new Set(), atas = new Map();
  const chain = { now: 1000, slot: 2000, simulation: null, hidden: false, failed: false, refuse: false, lost: false,
    blockhash: undefined, sent: [], channels, atas, stateless: false };
  const mintData = Buffer.alloc(82); mintData[44] = 6; mintData[45] = 1;
  for (const owner of [payer.publicKey, sponsor.publicKey, receiver.publicKey, treasury]) {
    const data = Buffer.alloc(165); mint.toBuffer().copy(data, 0); owner.toBuffer().copy(data, 32); data[108] = 1;
    data.writeBigUInt64LE(1_000_000n, 64);
    atas.set(tokenAccount(owner), { owner: TOKEN_PROGRAM_ID, data });
  }
  function credit(account, amount) {
    const data = atas.get(account.toBase58())?.data;
    data?.writeBigUInt64LE(data.readBigUInt64LE(64) + amount, 64);
  }
  const balances = (keys) => keys.flatMap((item, accountIndex) => {
    const data = atas.get(item.toBase58())?.data;
    return data ? [{ accountIndex, mint: mint.toBase58(), uiTokenAmount: { amount: data.readBigUInt64LE(64).toString() } }] : [];
  });
  function apply(message) {
    const keys = message.staticAccountKeys;
    let voucher;
    for (const ix of message.compiledInstructions) {
      const program = keys[ix.programIdIndex], data = Buffer.from(ix.data), at = ix.accountKeyIndexes.map((i) => keys[i]);
      if (program.equals(ED25519_PROGRAM)) { voucher = data.subarray(112); continue; }
      if (!program.equals(CHANNEL_PROGRAM)) continue;
      if (data[0] === 1) {
        const state = Buffer.alloc(256); state[0] = 1; state[1] = 1;
        data.copy(state, 4, 1, 17); data.copy(state, 52, 17, 21); data.copy(state, 248, 21, 29);
        createHash("sha256").update(data.subarray(29)).digest().copy(state, 56);
        [[0, 88], [2, 120], [4, 152], [3, 184], [1, 216]].forEach(([i, offset]) => at[i].toBuffer().copy(state, offset));
        channels.set(at[5].toBase58(), { owner: CHANNEL_PROGRAM, data: state });
        continue;
      }
      const state = channels.get(at[[3, 4, 5].includes(data[0]) ? 1 : 0].toBase58()).data;
      if (data[0] === 3) state.writeBigUInt64LE(state.readBigUInt64LE(12) + data.readBigUInt64LE(1), 12);
      if (data[0] === 2 || (data[0] === 4 && data[1])) voucher.copy(state, 20, 34, 42);
      if (data[0] === 4) state[3] = 1;
      if (data[0] === 5) { state[3] = 2; state.writeBigInt64LE(BigInt(chain.now), 36); }
      if (data[0] === 7) {
        const before = decodeChannel(state);
        credit(at[11], before.settled - before.payout);
        state.writeBigUInt64LE(before.settled, 28);
        if (before.status === 1) { credit(at[4], before.deposit - before.settled); state[3] = 3; }
      }
    }
  }
  const connection = {
    async getGenesisHash() { return genesis; },
    async getSlot(commitment) { return commitment === "finalized" ? chain.slot - 32 : chain.slot; },
    async getAccountInfo(address) {
      if (address.equals(mint)) return { owner: TOKEN_PROGRAM_ID, data: mintData };
      return channels.get(address.toBase58()) ?? atas.get(address.toBase58()) ?? null;
    },
    async getMultipleAccountsInfo(addresses) { return Promise.all(addresses.map((address) => this.getAccountInfo(address))); },
    async getLatestBlockhash() { return { blockhash: chain.blockhash ?? Keypair.generate().publicKey.toBase58(), lastValidBlockHeight: 2000 }; },
    async isBlockhashValid() { return { value: true }; },
    async getFeeForMessage() { return { value: 5000 }; },
    async getMinimumBalanceForRentExemption() { return 10000; },
    async getBalance() { return 1_000_000; },
    async simulateTransaction() { return { value: { err: chain.simulation } }; },
    async sendRawTransaction(bytes) {
      const tx = VersionedTransaction.deserialize(bytes), signature = bs58.encode(tx.signatures[0]);
      if (transactions.has(signature) || chain.lost) return signature;
      chain.sent.push(signature);
      const pre = balances(tx.message.staticAccountKeys);
      if (!chain.failed) apply(tx.message);
      transactions.set(signature, { transaction: tx, meta: { err: chain.failed ? {} : null, preTokenBalances: pre, postTokenBalances: balances(tx.message.staticAccountKeys) } });
      return signature;
    },
    async confirmTransaction(signature) {
      if (chain.hidden || chain.lost) throw new Error("block height exceeded");
      return { value: { err: transactions.get(signature)?.meta.err ?? null } };
    },
    async getTransaction(signature) { return chain.hidden ? null : transactions.get(signature) ?? null; },
  };
  const now = () => chain.now, store = { async claim(k) { if (claims.has(k)) return false; claims.add(k); return true; } };
  const identities = new MemoryIdentityStore(), channelStore = new MemoryBatchChannelStore();
  const terms = { scheme: "batch-settlement", network, asset: mint.toBase58(), payTo: receiver.publicKey.toBase58(),
    amount: "100", maxTimeoutSeconds: 60, extra: { feePayer: sponsor.publicKey.toBase58(),
      receiverAuthorizer: closeSigner.publicKey.toBase58(), withdrawDelay: 3600, tokenProgram: TOKEN_PROGRAM_ID.toBase58(),
      minDeposit: "1000", ...(serverMode ? { voucherSigner: "server", operator: operator.publicKey.toBase58() } : {}), ...extra } };
  const required = { x402Version: 2, resource: { url: "https://example.test/batch" }, accepts: [terms] };
  const app = { state: undefined, caller: "merchant" };
  const clientOptions = { network, connection, wallet: keypairSigner(payer), payerSigner: messageKeypairSigner(payer),
    maxDeposit, now, trustedOperators: [operator.publicKey.toBase58()], clientChannel: async () => app.state,
    async onVoucher(config, voucher) { app.state = { config, charged: voucher.maxClaimableAmount }; } };
  const facilitator = new PaymentFacilitator().register(solanaBatch({ network, connection, sponsor: keypairSigner(sponsor), treasury,
    store, identities, authorizeOperation: async () => true, now,
    ...(delegated ? { delegatedReceiver: closeSigner.publicKey, authenticatedCaller: async () => app.caller } : {}) }), [network]);
  const newServer = (port = facilitator) => new SolanaBatchResourceServer(port, { network, store: channelStore, now,
    receiverSigner: messageKeypairSigner(closeSigner), ...(serverMode ? { operatorSigner: messageKeypairSigner(operator) } : {}) })
    .register(solanaBatch({ network, connection, receiverSigner: messageKeypairSigner(closeSigner), now }));
  const client = new PaymentClient({ policy: () => true }).register(solanaBatch(clientOptions));
  const s = { chain, connection, terms, required, app, clientOptions, facilitator, newServer, server: newServer(), client, identities };
  s.create = (accepts = [terms]) => client.create({ ...required, accepts });
  s.settle = (payload, requirements = terms) => facilitator.settle({ x402Version: 2, accepted: terms, payload }, requirements);
  s.open = async (charged = "100") => {
    const payment = await s.create();
    const result = await s.facilitator.settle(payment, terms);
    assert.equal(result.success, true, result.errorReason);
    const config = payment.payload.channelConfig, id = batchId(config, terms, network);
    app.state = { config, charged };
    return { payment, config, id, channelId: id.toBase58(), state: () => decodeChannel(chain.channels.get(id.toBase58()).data) };
  };
  s.voucher = (channel, amount) => signBatchVoucher(messageKeypairSigner(payer), channel.id, BigInt(amount));
  s.entry = async (channel, amount) => ({ channelId: channel.channelId, channelConfig: channel.config,
    ...(amount === undefined ? {} : { voucher: await s.voucher(channel, amount) }) });
  s.close = async (type, channel, amount) => {
    const validBefore = chain.now + 30;
    const message = await closeMessage(network, publicKey(terms.extra.feePayer), channel.id, BigInt(amount), validBefore);
    return { type, ...(type === "seal" ? { channelId: channel.channelId } : {}), channelConfig: channel.config, voucher: await s.voucher(channel, amount),
      closeAuthorization: { validBefore, signature: bs58.encode(nacl.sign.detached(message, closeSigner.secretKey)) } };
  };
  return s;
}

test("Solana batch pays the receiver after the payer closes its token account", async () => {
  const s = setup(), channel = await s.open();
  s.chain.atas.delete(tokenAccount(payer.publicKey));
  assert.equal((await s.settle({ type: "claim", claims: [await s.entry(channel, 100)] })).success, true);
  const paid = await s.settle({ type: "settle", channels: [await s.entry(channel)] });
  assert.deepEqual([paid.errorReason, paid.amount], [undefined, "100"]);
  s.chain.channels.get(channel.channelId).data[3] = 2;
  s.chain.channels.get(channel.channelId).data.writeBigInt64LE(1000n, 36);
  const sealed = await s.settle(await s.close("seal", channel, 250));
  assert.deepEqual([sealed.errorReason, sealed.amount], [undefined, "150"]);
});

test("Solana batch reports what a seal paid and the final watermark", async () => {
  const s = setup(), channel = await s.open();
  s.chain.channels.get(channel.channelId).data[3] = 2;
  s.chain.channels.get(channel.channelId).data.writeBigInt64LE(1000n, 36);
  const sealed = await s.settle(await s.close("seal", channel, 300));
  assert.equal(sealed.success, true, sealed.errorReason);
  assert.deepEqual([sealed.amount, sealed.payer], ["300", payer.publicKey.toBase58()]);
  const { balance, totalClaimed, channelId } = sealed.extra.channelState;
  assert.deepEqual([balance, totalClaimed, channelId], ["1000", "300", channel.channelId]);
});

test("Solana batch retries redemptions whose simulation failed", async () => {
  const s = setup(), channel = await s.open();
  const claim = { type: "claim", claims: [await s.entry(channel, 100)] };
  s.chain.simulation = { InstructionError: [0, "Custom"] };
  assert.equal((await s.settle(claim)).errorReason, prefix + "settlement_simulation");
  s.chain.simulation = null;
  const retried = await s.settle(claim);
  assert.equal(retried.success, true, retried.errorReason);
});

test("Solana batch reconciles pending transactions exactly once", async () => {
  const s = setup();
  async function pending(send) {
    s.chain.hidden = true;
    const first = await send();
    assert.equal(first.errorReason, "settlement_pending");
    s.chain.hidden = false;
    const results = await Promise.all([send(), send()]), won = results.filter((result) => result.success);
    assert.equal(won.length, 1, JSON.stringify(results));
    assert.equal(won[0].transaction, first.transaction);
    assert.equal((await send()).success, false);
    return won[0];
  }
  const payment = await s.create(), config = payment.payload.channelConfig, id = batchId(config, s.terms, network);
  const channel = { config, id, channelId: id.toBase58() };
  assert.equal((await pending(() => s.facilitator.settle(payment, s.terms))).amount, "1000");
  const claim = { type: "claim", claims: [await s.entry(channel, 100)] }, payout = { type: "settle", channels: [await s.entry(channel)] };
  await pending(() => s.settle(claim));
  assert.equal((await pending(() => s.settle(payout))).amount, "100");
  const refund = await s.close("refund", channel, 250);
  assert.equal((await pending(() => s.settle(refund))).amount, "750");
  assert.equal(s.chain.sent.length, 4);
});

test("Solana batch sends again once a lost transaction can no longer land", async () => {
  const s = setup(), channel = await s.open(), claim = { type: "claim", claims: [await s.entry(channel, 100)] };
  s.chain.lost = true;
  const first = await s.settle(claim);
  assert.equal(first.errorReason, "settlement_pending");
  s.chain.lost = false; s.chain.now += 60;
  assert.equal((await s.settle(claim)).errorReason, "settlement_pending");
  s.chain.now += 100;
  const second = await s.settle(claim);
  assert.equal(second.success, true, second.errorReason);
  assert.notEqual(second.transaction, first.transaction);
});

test("Solana batch reports a failed transaction as failed", async () => {
  const s = setup(), channel = await s.open(), claim = { type: "claim", claims: [await s.entry(channel, 100)] };
  s.chain.failed = true;
  assert.equal((await s.settle(claim)).errorReason, "transaction_failed");
  s.chain.failed = false;
  assert.equal((await s.settle(claim)).success, true);
});

test("Solana batch pays each payout under a repeated blockhash", async () => {
  const s = setup(), channel = await s.open();
  s.chain.blockhash = key(58).publicKey.toBase58();
  for (const amount of [100, 200]) {
    assert.equal((await s.settle({ type: "claim", claims: [await s.entry(channel, amount)] })).success, true);
    const paid = await s.settle({ type: "settle", channels: [await s.entry(channel)] });
    assert.equal(paid.amount, "100");
    assert.equal(channel.state().payout, BigInt(amount));
  }
});

test("Solana batches that share a channel do not redeem it twice", async () => {
  const s = setup(), channels = [];
  for (let i = 0; i < 3; i++) { s.app.state = undefined; channels.push(await s.open()); }
  const [a, b, c] = channels, batch = (type, amount) => async (items) => s.settle({ type,
    [type === "claim" ? "claims" : "channels"]: await Promise.all(items.map((item) => s.entry(item, amount))) });
  for (const send of [batch("claim", 100), batch("settle")]) {
    const results = await Promise.all([send([a, b]), send([a, c])]);
    assert.deepEqual(results.map((result) => result.success).sort(), [false, true]);
    assert.equal(results.find((result) => !result.success).errorReason, "duplicate_settlement");
    assert.equal((await send([results[0].success ? c : b])).success, true);
  }
});

test("only the caller that opened a delegated Solana channel can retry its open", async () => {
  const s = setup({ delegated: true }), payment = await s.create();
  s.chain.lost = true;
  assert.equal((await s.facilitator.settle(payment, s.terms)).errorReason, "settlement_pending");
  s.app.caller = "other";
  assert.equal((await s.facilitator.settle(payment, s.terms)).errorReason, prefix + "delegated_unauthenticated");
  s.app.caller = "merchant"; s.chain.lost = false; s.chain.now += 130;
  const opened = await s.facilitator.settle(payment, s.terms);
  assert.equal(opened.success, true, opened.errorReason);
});

test("Solana batch accepts a top-up that lands beside another", async () => {
  const s = setup(), channel = await s.open("950"), send = s.connection.sendRawTransaction;
  const payment = await s.create();
  assert.equal(payment.payload.type, "deposit");
  s.connection.sendRawTransaction = async (bytes) => {
    const signature = await send(bytes), { data } = s.chain.channels.get(channel.channelId);
    data.writeBigUInt64LE(data.readBigUInt64LE(12) + 5n, 12);
    return signature;
  };
  const topped = await s.facilitator.settle(payment, s.terms);
  assert.equal(topped.success, true, topped.errorReason);
});

test("a failed request leaves the client's Solana channel usable", async () => {
  const s = setup();
  const first = await s.create();
  assert.equal((await s.server.execute(s.required, first, () => "ok")).status, "ok");
  s.app.state = { config: first.payload.channelConfig, charged: "100" };
  await assert.rejects(s.server.execute(s.required, await s.create(), () => { throw new Error("handler"); }));
  assert.equal((await s.server.execute(s.required, await s.create(), () => "bad", { shouldSettle: () => false })).status, "unsettled");
  const again = await s.server.execute(s.required, await s.create(), () => "ok");
  assert.equal(again.status, "ok", JSON.stringify(again));
  assert.equal(again.settlement.extra.channelState.chargedCumulativeAmount, "200");
});

test("a Solana client can force a close after the server's cooperative close fails", async () => {
  const s = setup();
  const first = await s.create();
  assert.equal((await s.server.execute(s.required, first, () => "ok")).status, "ok");
  s.app.state = { config: first.payload.channelConfig, charged: "100" };
  const read = s.identities.get.bind(s.identities); let reads = 0;
  s.identities.get = async (name) => reads++ ? undefined : read(name);
  const cooperative = await s.server.execute(s.required, await createBatchRefund(s.clientOptions, s.terms, s.app.state), () => "no");
  assert.equal(cooperative.settlement.errorReason, prefix + "receiver_binding_unavailable");
  const forced = await s.server.execute(s.required, await createBatchRefund(s.clientOptions, s.terms, s.app.state, true), () => "no");
  assert.equal(forced.status, "operation", JSON.stringify(forced));
  assert.equal(forced.settlement.amount, "");
});

test("a Solana reservation left by a stopped server expires", async () => {
  const s = setup();
  const first = await s.create();
  assert.equal((await s.server.execute(s.required, first, () => "ok")).status, "ok");
  s.app.state = { config: first.payload.channelConfig, charged: "100" };
  void s.server.execute(s.required, await s.create(), () => new Promise(() => {}));
  await new Promise((resolve) => setTimeout(resolve, 50));
  assert.notEqual((await s.newServer().execute(s.required, await s.create(), () => "ok")).status, "ok");
  s.chain.now += 61;
  const later = await s.newServer().execute(s.required, await s.create(), () => "ok");
  assert.equal(later.status, "ok", JSON.stringify(later));
});

test("a pending Solana deposit is reconciled and does not block the channel", async () => {
  const s = setup();
  const payment = await s.create(), settle = s.facilitator.settle.bind(s.facilitator);
  let attempts = 0, misses = 1;
  const port = { supported: () => s.facilitator.supported(), verify: (...args) => s.facilitator.verify(...args),
    async settle(...args) { s.chain.hidden = attempts++ < misses; try { return await settle(...args); } finally { s.chain.hidden = false; } } };
  const settled = await s.newServer(port).execute(s.required, payment, () => "ok");
  assert.equal(settled.status, "ok", JSON.stringify(settled));
  s.app.state = undefined; attempts = 0; misses = 9;
  const other = await s.create();
  assert.equal((await s.newServer(port).execute(s.required, other, () => "ok")).settlement.errorReason, "settlement_pending");
  s.app.state = { config: other.payload.channelConfig, charged: "0" };
  const next = await s.newServer().execute(s.required, await s.create(), () => "ok");
  assert.equal(next.status, "ok", JSON.stringify(next));
});

test("a Solana voucher response reports the channel's balance", async () => {
  const s = setup();
  const first = await s.create();
  assert.equal((await s.server.execute(s.required, first, () => "ok")).status, "ok");
  s.app.state = { config: first.payload.channelConfig, charged: "100" };
  const used = await s.server.execute(s.required, await s.create(), () => "ok");
  const { balance, totalClaimed, withdrawRequestedAt } = used.settlement.extra.channelState;
  assert.deepEqual([balance, totalClaimed, withdrawRequestedAt], ["1000", "0", 0]);
});

test("Solana batch uses the specified reasons", async () => {
  const s = setup(), channel = await s.open(), payment = await s.create();
  const reason = async (payload = {}, extra = {}) => {
    const terms = { ...s.terms, extra: { ...s.terms.extra, ...extra } };
    return (await s.facilitator.verify({ ...payment, accepted: terms, payload: { ...payment.payload, ...payload } }, terms)).invalidReason;
  };
  const config = (fields) => ({ channelConfig: { ...channel.config, ...fields } }), voucher = payment.payload.voucher;
  const cases = [
    [undefined, {}], ["withdraw_delay_out_of_range", {}, { withdrawDelay: 899 }], ["payment_flow", {}, { paymentFlow: "upfront" }],
    ["token_program", {}, { tokenProgram: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb" }], ["withdraw_delay_mismatch", config({ withdrawDelay: 901 })],
    ["fee_payer_mismatch", {}, { feePayer: payer.publicKey.toBase58() }],
    ["receiver_authorizer_mismatch", config({ receiverAuthorizer: payer.publicKey.toBase58() })],
    ["voucher_expiry", { voucher: { ...voucher, expiresAt: 5 } }], ["channel_id_mismatch", { voucher: { ...voucher, channelId: mint.toBase58() } }],
    ["voucher_signature", { voucher: { ...voucher, maxClaimableAmount: "201" } }],
    ["cumulative_exceeds_deposit", { voucher: await s.voucher(channel, 1001) }], ["cumulative_amount_mismatch", { voucher: await s.voucher(channel, 99) }],
    ["close_amount_unsupported", { type: "refund", amount: "1" }], ["payload_type", { type: "claim" }],
  ];
  for (const [code, payload, extra] of cases) assert.equal(await reason(payload, extra), code && prefix + code);
  const bound = s.identities.get;
  assert.equal(await reason({ type: "refund" }), undefined);
  s.identities.get = async () => undefined;
  assert.equal(await reason({ type: "refund" }), prefix + "receiver_binding_unavailable");
  assert.equal(await reason(), undefined);
  s.identities.get = bound;
  const opening = setup(), fresh = await opening.create();
  const bytes = Buffer.from(fresh.payload.deposit.transaction, "base64"); bytes[129] = 0x81;
  const verify = async (deposit) => (await opening.facilitator.verify({ ...fresh, payload: { ...fresh.payload, deposit: { ...fresh.payload.deposit, ...deposit } } }, opening.terms)).invalidReason;
  assert.equal(await verify({ transaction: bytes.toString("base64") }), "unsupported_transaction_version");
  assert.equal(await verify({ amount: "999" }), prefix + "setup_transaction");
  opening.chain.atas.delete(tokenAccount(payer.publicKey));
  assert.equal(await verify({}), prefix + "settlement_simulation");
  s.chain.channels.get(channel.channelId).data[3] = 2;
  assert.equal(await reason(), prefix + "channel_closing");
  assert.equal((await s.settle({ type: "claim", claims: [await s.entry(channel, 100)] })).errorReason, prefix + "channel_closing");
});

test("Solana batch redemption rejections carry the channels' state", async () => {
  const s = setup(), channel = await s.open(), claim = { type: "claim", claims: [await s.entry(channel, 100)] };
  assert.equal((await s.settle({ type: "settle", channels: [await s.entry(channel)] })).errorReason, prefix + "cumulative_amount_mismatch");
  assert.equal((await s.settle(claim)).success, true);
  const applied = await s.settle({ type: "claim", claims: [await s.entry(channel, 50)] });
  assert.equal(applied.errorReason, prefix + "cumulative_amount_mismatch");
  assert.equal(applied.extra.channelStates[0].totalClaimed, "100");
  s.chain.channels.delete(channel.channelId);
  const next = { type: "claim", claims: [await s.entry(channel, 200)] };
  assert.equal((await s.settle(next)).extra, undefined);
  s.chain.slot += 1600;
  const closed = await s.settle(next);
  assert.deepEqual([closed.errorReason, closed.extra.channelStates[0].status], [prefix + "channel_state", "closed"]);
});

test("Solana batch ignores hints that change between challenges, and only those", async () => {
  const s = setup({ extra: { recentSlot: 1900, recentBlockhash: key(59).publicKey.toBase58(), maxClaimChannels: 4, transactionVersions: [0, 1] } });
  const payment = await s.create();
  assert.equal(payment.payload.channelConfig.openSlot, 1900);
  const fresh = { ...s.terms, extra: { ...s.terms.extra, recentSlot: 1990, recentBlockhash: key(60).publicKey.toBase58(), maxClaimChannels: 3 } };
  const verified = await s.facilitator.verify(payment, fresh);
  assert.equal(verified.isValid, true, verified.invalidReason);
  const forged = { ...payment, accepted: { ...s.terms, extra: { ...s.terms.extra, voucherSigner: "server", operator: payer.publicKey.toBase58() } },
    payload: { ...payment.payload, channelConfig: { ...payment.payload.channelConfig, voucherSigner: "server" } } };
  assert.equal((await s.facilitator.verify(forged, fresh)).isValid, false);
  assert.equal((await setup().create()).payload.channelConfig.openSlot, 1968);
});

test("a Solana batch client caps the advertised deposit and accepts a correction without a proof", async () => {
  const s = setup({ extra: { minDeposit: "5000" }, maxDeposit: "400" });
  assert.equal((await s.create()).payload.deposit.amount, "400");
  await assert.rejects(setup({ maxDeposit: "99" }).create());
  const channel = await s.open(), snapshot = { channelId: channel.channelId, balance: "400", totalClaimed: "0", withdrawRequestedAt: 0, chargedCumulativeAmount: "0" };
  const corrected = await s.create([{ ...s.terms, extra: { ...s.terms.extra, channelState: snapshot } }]);
  assert.equal(corrected.payload.voucher.maxClaimableAmount, "100");
});

test("Solana server-mode proofs tolerate a slightly fast client clock", async () => {
  const s = setup({ serverMode: true });
  s.chain.now = 1010;
  const payment = await s.create();
  s.chain.now = 1000;
  const verified = await s.facilitator.verify(payment, s.terms);
  assert.equal(verified.isValid, true, verified.invalidReason);
});

test("a Solana batch purchase completes when its deposit landed after the first answer", async () => {
  const s = setup(), payment = await s.create(); let runs = 0;
  const buy = (sent = payment) => s.server.execute(s.required, sent, () => ++runs);
  s.chain.hidden = true;
  assert.equal((await buy()).settlement.errorReason, "settlement_pending");
  s.chain.hidden = false;
  // The channel now holds this deposit once. A second voucher must not count it again.
  const { channelConfig } = payment.payload, id = batchId(channelConfig, s.terms, network);
  const raised = { ...payment, payload: { ...payment.payload, voucher: await signBatchVoucher(messageKeypairSigner(payer), id, 2000n) } };
  assert.equal((await s.facilitator.verify(raised, s.terms)).isValid, false);
  assert.equal((await s.facilitator.settle(raised, s.terms)).success, false);
  const completed = await buy();
  assert.equal(completed.status, "ok", completed.required?.error);
  assert.equal((await buy()).status, "required");
  assert.deepEqual([runs, s.chain.sent.length], [2, 1]);
});

test("a pending Solana batch deposit can be looked up for an hour", async () => {
  const s = setup(), payment = await s.create();
  s.chain.hidden = true;
  assert.equal((await s.facilitator.settle(payment, s.terms)).errorReason, "settlement_pending");
  s.chain.hidden = false; s.chain.now += 3500;
  const settled = await s.facilitator.settle(payment, s.terms);
  assert.equal(settled.success, true, settled.errorReason);
  assert.equal(s.chain.sent.length, 1);
});

test("the Solana batch server refuses version 1 payments, which skip its own count", async () => {
  const s = setup();
  const payment = await s.create(), opened = await s.server.execute(s.required, payment, () => "ok");
  assert.equal(opened.status, "ok", opened.required?.error);
  const refund = await createBatchRefund(s.clientOptions, s.terms, { config: payment.payload.channelConfig, charged: "0" });
  for (const named of [network, "solana"]) {
    const result = await s.server.execute(s.required, { x402Version: 1, scheme: "batch-settlement", network: named, payload: refund.payload }, () => assert.fail());
    assert.deepEqual([result.status, result.required.error], ["required", "invalid_x402_version"]);
  }
  assert.equal((await s.server.execute(s.required, { x402Version: 2, payload: {} }, () => assert.fail())).required.error, "invalid_payment_requirements");
  assert.equal(s.chain.sent.length, 1);
});

test("a Solana batch client continues after a paid response got lost", async () => {
  for (const serverMode of [false, true]) {
    const s = setup({ serverMode }), prices = []; let runs = 0, drop = false;
    if (serverMode) s.clientOptions.unobservedCeilings = async () => "100";
    const handler = paymentHandler(s.server, () => s.required, () => new Response("item " + ++runs));
    const client = new PaymentClient({ policy: () => true }).register(solanaBatch(s.clientOptions));
    const pay = wrapFetch(client, { fetch: async (input, init) => {
      const response = await handler(new Request(input, init));
      if (drop && response.status === 200) { drop = false; throw new Error("connection lost"); }
      return response;
    } });
    const buy = async () => { assert.equal((await pay(s.required.resource.url)).status, 200); prices.push(s.app.state.charged); };
    await buy(); drop = true;
    await assert.rejects(pay(s.required.resource.url), /connection lost/);
    await buy(); await buy();
    assert.deepEqual([runs, prices], [4, ["100", "300", "400"]], "server mode " + serverMode);
  }
});

test("Solana channel clients accept only transaction versions 0 and 1 in an offer", async () => {
  for (const [versions, accepted] of [[[0], true], [[0, 1], true], [[0, 2], false], [[0, "1"], false], [[0, null], false], [[1], false], [0, false]]) {
    const created = await setup({ extra: { transactionVersions: versions } }).create().then(() => true, (error) => error.code);
    assert.equal(created, accepted || "unsupported_transaction_version", JSON.stringify(versions));
  }
});
