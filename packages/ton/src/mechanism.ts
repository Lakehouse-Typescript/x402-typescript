import { Address, SendMode, beginCell, external, internal, storeMessage } from "@ton/core";
import type { Cell, StateInit } from "@ton/core";
import { MemorySettlementStore, PaymentError, isObject } from "x402-typescript-core";
import type { Mechanism, Network, SettlementStore, VerifyContext } from "x402-typescript-core";
import {
  boc, checkOutgoing, fail, globalIds, internalTransferOpcode, jettonTransfer, parseJettonTransfer, parseSettlement,
  raw, samePayload, signedParts, terms, tonKeySigner, validWalletId, verifySignature, verifyWalletInit, w5CodeHash, walletData, wrapSigned,
} from "./codec.js";
import type { TonSigner } from "./codec.js";
import { outgoingTo, relayBody } from "./transport.js";
import type { TonEmulator, TonPath, TonStep, TonSubmission, TonTransport, TonWalletState } from "./transport.js";

export interface TonOptions {
  network: Network;
  assets?: readonly string[];
  signer?: TonSigner;
  relay?: TonSigner;
  transport?: TonTransport;
  emulator?: TonEmulator;
  store?: SettlementStore;
  jettonGas?: bigint;
  minJettonGas?: bigint;
  maxJettonGas?: bigint;
  relayValue?: bigint;
  maxRelayCost?: bigint;
  now?: () => number;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}
function walletInfo(state: TonWalletState, payer: Address, init: StateInit | null | undefined, globalId: number) {
  if (state.state === "frozen") return fail("invalid_exact_ton_wallet");
  let data: ReturnType<typeof walletData>;
  if (state.state === "active") {
    if (!state.code || !state.data || state.code.hash().toString("hex") !== w5CodeHash ||
        !state.publicKey || state.seqno === undefined || state.signatureAllowed !== true) return fail("invalid_exact_ton_wallet");
    data = walletData(state.data);
    if (!data.publicKey.equals(state.publicKey) || data.seqno !== state.seqno) return fail("invalid_exact_ton_wallet");
  } else {
    data = verifyWalletInit(init, payer);
    if (data.seqno !== 0) return fail("invalid_exact_ton_wallet");
  }
  if (!data.enabled || !validWalletId(data.walletId, globalId, payer.workChain)) return fail("invalid_exact_ton_wallet");
  return data;
}
function checkInternalTransfer(body: Cell, c: ReturnType<typeof terms>, payer: Address, queryId: bigint) {
  try {
    const s = body.beginParse();
    if (s.loadUint(32) !== internalTransferOpcode || s.loadUintBig(64) !== queryId || s.loadCoins() !== c.value ||
        !s.loadAddress().equals(payer)) return false;
    const response = s.loadMaybeAddress();
    if (response ? !c.response || !response.equals(c.response) : c.response !== null) return false;
    if (s.loadCoins() !== c.forward) return false;
    const byRef = s.loadBoolean(), payload = byRef ? s.loadRef() : s.asCell();
    if (byRef) s.endParse();
    return samePayload(payload, c.forwardPayload);
  } catch { return false; }
}
function evidence(steps: TonStep[], path: TonPath, relay: TonSubmission, signed: ReturnType<typeof parseSettlement>,
  t: ReturnType<typeof terms>, queryId: bigint): boolean {
  if (steps.length !== 4) return false;
  const addresses = [path.relay, path.payer, path.source, path.destination];
  if (steps.some((s, i) => !s.success || !s.account.equals(addresses[i]!) || !/^[0-9a-f]{64}$/i.test(s.hash) ||
      !s.incoming.destination.equals(s.account) || s.incoming.bounced)) return false;
  if (steps[0]!.incoming.source || !steps[0]!.incoming.body.hash().equals(relayBody(relay).hash())) return false;
  for (let i = 0; i < 3; i++) {
    const outgoing = outgoingTo(steps[i]!, addresses[i + 1]!);
    const incoming = steps[i + 1]!.incoming;
    if (!outgoing || !incoming.source?.equals(addresses[i]!) || outgoing.createdLt !== incoming.createdLt ||
        !outgoing.body.hash().equals(incoming.body.hash())) return false;
  }
  if (!steps[1]!.incoming.body.hash().equals(signed.body.hash()) ||
      !steps[2]!.incoming.body.hash().equals(signed.parts.message.body.hash())) return false;
  return checkInternalTransfer(steps[3]!.incoming.body, t, path.payer, queryId);
}
type Reference = { submission: TonSubmission; path: string[] };
function readReference(value: string): Reference {
  try {
    const r: unknown = JSON.parse(value);
    if (!isObject(r) || !isObject(r.submission) || typeof r.submission.boc !== "string" ||
        typeof r.submission.id !== "string" || !Array.isArray(r.path) || r.path.length !== 4 ||
        r.path.some((x: unknown) => typeof x !== "string")) return fail("invalid_payload");
    const result = r as unknown as Reference;
    relayBody(result.submission);
    return result;
  } catch { return fail("invalid_payload"); }
}
function referencePath(r: Reference): TonPath {
  return { relay: Address.parseRaw(r.path[0]!), payer: Address.parseRaw(r.path[1]!),
    source: Address.parseRaw(r.path[2]!), destination: Address.parseRaw(r.path[3]!) };
}
export function tonExact(options: TonOptions): Mechanism {
  const globalId = globalIds[options.network], gas = options.jettonGas ?? 30_000_000n;
  const minGas = options.minJettonGas ?? 1n, maxGas = options.maxJettonGas ?? 1_000_000_000n;
  const maxCost = options.maxRelayCost ?? 200_000_000n, surplus = gas > 30_000_000n ? gas : 30_000_000n;
  const wait = options.confirmationTimeoutMs ?? 30_000, interval = options.pollIntervalMs ?? 1000;
  if (!globalId || gas < minGas || minGas < 1n || maxGas < gas || maxCost < 1n ||
      !Number.isSafeInteger(wait) || wait < 1 || !Number.isSafeInteger(interval) || interval < 1 ||
      (options.transport && options.transport.network !== options.network) ||
      (options.emulator && options.emulator.network !== options.network)) return fail("invalid_payment_requirements");
  const assets = new Set((options.assets ?? []).map((x) => raw(Address.parseRaw(x))));
  const store = options.store ?? new MemorySettlementStore();
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const clock = () => { const n = now(); if (!Number.isSafeInteger(n) || n < 1 || n >= 2 ** 32) return fail("invalid_payment_requirements"); return n; };
  const rpc = () => options.transport ?? fail("facilitator_unavailable");
  const relay = options.relay;
  const relayAddress = relay?.wallet.address;
  const relayKey = "ton:relay:" + options.network + ":" + (relayAddress ? raw(relayAddress) : "");
  function checked(context: VerifyContext) {
    const t = terms(context.requirements, options.network), p = context.payment.payload;
    if (context.payment.x402Version !== 2 || raw(t.asset) !== p.asset || typeof p.settlementBoc !== "string" ||
        !assets.has(raw(t.asset))) return fail("invalid_payload");
    const signed = parseSettlement(p.settlementBoc);
    if (relayAddress?.equals(signed.payer)) return fail("invalid_exact_ton_wallet");
    const queryId = parseJettonTransfer(signed.parts.message.body, t);
    const key = "ton:" + options.network + ":" + raw(signed.payer) + ":" + signed.parts.seqno;
    return { ...t, signed, queryId, key, req: context.requirements };
  }
  type Checked = ReturnType<typeof checked>;
  async function preflight(c: Checked, settling: boolean) {
    const r = rpc(), sponsor = relay ?? fail("facilitator_unavailable"), emulator = options.emulator ?? fail("facilitator_unavailable");
    const time = clock(), p = c.signed.parts;
    if (p.validUntil <= time || p.validUntil > time + c.req.maxTimeoutSeconds) return fail("invalid_exact_ton_expiry");
    const state = await r.walletState(c.signed.payer);
    const data = walletInfo(state, c.signed.payer, c.signed.init, c.globalId);
    if (data.seqno !== p.seqno || data.walletId !== p.walletId) return fail("nonce_already_used");
    verifySignature(p, data.publicKey);
    const [source, destination] = await Promise.all([r.jettonWallet(c.asset, c.signed.payer), r.jettonWallet(c.asset, c.recipient)]);
    if (source.equals(destination) || c.signed.payer.equals(c.recipient)) return fail("invalid_exact_ton_recipient");
    checkOutgoing(p.message, c, source, minGas + c.forward, c.forward + surplus < maxGas ? c.forward + surplus : maxGas);
    const jetton = await r.jettonData(source);
    if (!jetton.owner.equals(c.signed.payer) || !jetton.master.equals(c.asset)) return fail("invalid_exact_ton_asset");
    if (jetton.balance < c.value) return fail("insufficient_funds");
    const relayState = await r.walletState(sponsor.wallet.address);
    const relayData = walletInfo(relayState, sponsor.wallet.address, relayState.state === "active" ? null : sponsor.wallet.init, c.globalId);
    if (!relayData.publicKey.equals(sponsor.wallet.publicKey)) return fail("facilitator_unavailable");
    const path: TonPath = { relay: sponsor.wallet.address, payer: c.signed.payer, source, destination };
    const init = state.state === "active" ? null : c.signed.init;
    async function build(value: bigint) {
      if (value < 1n || value > maxCost || relayState.balance < value) return fail("facilitator_unavailable");
      const outgoing = internal({ to: c.signed.payer, value, bounce: true, body: c.signed.body, ...(init ? { init } : {}) });
      const body = await sponsor.wallet.createTransfer({ authType: "external", seqno: relayData.seqno,
        timeout: relayExpiry(c, time), signer: (cell) => sponsor.sign(cell), sendMode: 3 as SendMode, messages: [outgoing] });
      const message = beginCell().store(storeMessage(external({ to: sponsor.wallet.address, body,
        ...(relayData.seqno === 0 && relayState.state !== "active" ? { init: sponsor.wallet.init } : {}) }))).endCell();
      const submission: TonSubmission = { boc: boc(message), id: message.hash().toString("hex") };
      const trace = await emulator.emulate(submission, path);
      if (!evidence(trace, path, submission, c.signed, c, c.queryId)) return fail("simulation_failed");
      const relayMessage = outgoingTo(trace[0]!, path.payer);
      if (!relayMessage || relayMessage.value > value || trace[0]!.fees + value > maxCost ||
          relayState.balance < trace[0]!.fees + value) return fail("facilitator_unavailable");
      return { submission, path, spent: trace[1]!.fees + (outgoingTo(trace[1]!, source)?.forwardFee ?? 0n) };
    }
    const inner = p.message.info.type === "internal" ? p.message.info.value.coins : fail("invalid_payload");
    const trial = await build(options.relayValue ?? inner + 50_000_000n);
    return settling && options.relayValue === undefined ? build(inner + trial.spent + 500_000n) : trial;
  }
  function relayExpiry(c: Checked, time: number) { return Math.min(c.signed.parts.validUntil, time + 120); }
  /** The recorded payment expired and the payer's seqno is still unused, so it can never land. */
  async function lapsed(c: Checked, ref: string) {
    const old = signedParts(signedParts(relayBody(readReference(ref).submission), "external").message.body);
    return old.validUntil + 60 < clock() && ((await rpc().walletState(c.signed.payer)).seqno ?? 0) === old.seqno;
  }
  async function releaseRelay(ref: string) {
    if (await store.reference(relayKey) !== ref) return;
    const token = await store.resume(relayKey, clock());
    if (token) await store.release(relayKey, token);
  }
  async function validateReference(c: Checked, ref: string) {
    const r = readReference(ref), path = referencePath(r);
    if (!relayAddress?.equals(path.relay) || !c.signed.payer.equals(path.payer)) return fail("invalid_transaction_state");
    const relayMessage = signedParts(relayBody(r.submission), "external").message;
    if (relayMessage.info.type !== "internal" || !relayMessage.info.dest.equals(path.payer) ||
        !relayMessage.body.hash().equals(c.signed.body.hash())) return fail("invalid_transaction_state");
    const [source, destination] = await Promise.all([rpc().jettonWallet(c.asset, path.payer), rpc().jettonWallet(c.asset, c.recipient)]);
    if (!source.equals(path.source) || !destination.equals(path.destination)) return fail("invalid_transaction_state");
    return { r, path };
  }
  async function observe(c: Checked, ref: string, token: string, resend = false) {
    try { return await observeChecked(c, ref, token, resend); }
    catch (error) {
      await store.markPending(c.key, token, ref);
      if (error instanceof PaymentError) throw error;
      return pending(ref);
    }
  }
  function pending(ref: string) {
    return { success: false, transaction: readReference(ref).submission.id, network: options.network, errorReason: "settlement_pending" };
  }
  async function observeChecked(c: Checked, ref: string, token: string, resend: boolean) {
    const { r, path } = await validateReference(c, ref);
    if (resend) try { await rpc().broadcast(r.submission); } catch { /* The node may already have accepted it. */ }
    const end = Date.now() + wait;
    for (;;) {
      let steps: TonStep[] | undefined;
      try { steps = await rpc().trace(r.submission, path); } catch { /* The node may still be indexing. */ }
      if (steps) {
        const valid = evidence(steps, path, r.submission, c.signed, c, c.queryId);
        if (!valid) {
          await store.release(c.key, token);
          await releaseRelay(ref);
          return { success: false, transaction: "", network: options.network, errorReason: "invalid_transaction_state" };
        }
        await releaseRelay(ref);
        return { success: true, transaction: steps[3]!.hash, network: options.network, payer: raw(c.signed.payer), amount: c.req.amount };
      }
      if (Date.now() >= end) break;
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, end - Date.now())));
    }
    await store.markPending(c.key, token, ref);
    return pending(ref);
  }
  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization"] } },
    ...(relayAddress ? { signerAddresses: [raw(relayAddress)], supportedExtra: { default: { areFeesSponsored: true } } } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network), signer = options.signer, payer = signer.wallet.address;
      const r = rpc(), state = await r.walletState(payer);
      const data = walletInfo(state, payer, state.state === "active" ? null : signer.wallet.init, t.globalId);
      if (!data.publicKey.equals(signer.wallet.publicKey)) return fail("wallet_unavailable");
      const source = await r.jettonWallet(t.asset, payer);
      const value = gas + t.forward, seconds = context.requirements.maxTimeoutSeconds;
      if (value > maxGas) return fail("invalid_payment_requirements");
      const body = await signer.wallet.createTransfer({ authType: "internal", seqno: data.seqno,
        timeout: clock() + (seconds > 10 ? seconds - 5 : Math.ceil(seconds / 2)), signer: (cell) => signer.sign(cell), sendMode: SendMode.PAY_GAS_SEPARATELY,
        messages: [internal({ to: source, value, bounce: true, body: jettonTransfer(t) })] });
      verifySignature(signedParts(body), data.publicKey);
      return { payload: { asset: raw(t.asset), settlementBoc: wrapSigned(payer, body,
        state.state === "active" ? null : signer.wallet.init) } };
    },
    async verify(context) {
      const c = checked(context);
      const existing = await store.reference(c.key);
      if (existing !== undefined && !await lapsed(c, existing)) {
        if (!await store.isPending(c.key, clock())) throw new PaymentError("duplicate_settlement");
        await validateReference(c, existing);
      } else await preflight(c, false);
      return { isValid: true, payer: raw(c.signed.payer) };
    },
    async settle(context) {
      const c = checked(context), time = clock(), activeKey = c.key + ":active";
      const active = await store.claim(activeKey, time, time + 120);
      if (!active) throw new PaymentError("duplicate_settlement");
      try {
        const existing = await store.reference(c.key);
        if (existing !== undefined) {
          const dead = await lapsed(c, existing).catch(() => false), token = await store.resume(c.key, time);
          if (!dead) {
            if (!token) throw new PaymentError("duplicate_settlement");
            return await observe(c, existing, token, true);
          }
          if (token) await store.release(c.key, token);
        }
        const claim = await store.claim(c.key, time, time + c.req.maxTimeoutSeconds + 3600);
        if (!claim) throw new PaymentError("duplicate_settlement");
        const relayLock = await store.claim(relayKey, time, relayExpiry(c, time) + 60);
        if (!relayLock) { await store.release(c.key, claim); return fail("facilitator_unavailable"); }
        let recorded = false;
        try {
          const { submission, path } = await preflight(c, true);
          const ref = JSON.stringify({ submission, path: [path.relay, path.payer, path.source, path.destination].map(raw) });
          await store.markPending(relayKey, relayLock, ref);
          await store.markPending(c.key, claim, ref);
          recorded = true;
          const token = await store.resume(c.key, time);
          if (!token) throw new PaymentError("duplicate_settlement");
          try { await rpc().broadcast(submission); } catch { /* The node may have accepted the message. */ }
          return await observe(c, ref, token);
        } catch (error) {
          if (!recorded) { await store.release(c.key, claim); await store.release(relayKey, relayLock); }
          throw error;
        }
      } finally { await store.release(activeKey, active); }
    },
  };
}
export { tonKeySigner };
