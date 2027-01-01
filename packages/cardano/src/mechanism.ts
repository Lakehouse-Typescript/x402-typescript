import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { createHash } from "node:crypto";
import { canonical, MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, Network, PaymentRequirements, SettleContext, SettlementStore, VerifyContext } from "x402-typescript-core";
import {
  addAmounts, address, cardanoTerms, fail, makeValue, networkInfo, parseCardanoTx, paymentKey, reference,
  utxoAmounts, valueAmounts,
} from "./codec.js";
import type { Amounts, CardanoNetwork, CardanoTx, CardanoUtxo } from "./codec.js";
import { declaredScript, sameDatum } from "./script.js";
import { minimumAda, masumiDatum, verifyMasumiLock } from "./datum.js";
import { validateMasumi } from "./masumi.js";
import type { MasumiValidated, MasumiValidationOptions } from "./masumi.js";
import type { CardanoParameters, CardanoTransport } from "./transport.js";

export interface CardanoSigner {
  addresses: readonly string[]; changeAddress: string; buyerReturnAddress?: string;
  sign(unsignedTransaction: Uint8Array): Promise<Uint8Array>;
}
export function cardanoKeySigner(key: C.PrivateKey, owner: string, network: Network, buyerReturnAddress?: string): CardanoSigner {
  const a = address(owner, network, true);
  if (paymentKey(a) !== key.to_public().hash().to_hex()) return fail("wallet_unavailable");
  if (buyerReturnAddress !== undefined) address(buyerReturnAddress, network, true);
  return { addresses: [owner], changeAddress: owner, ...(buyerReturnAddress ? { buyerReturnAddress } : {}),
    async sign(unsigned) {
      const tx = C.FixedTransaction.from_bytes(unsigned);
      tx.sign_and_add_vkey_signature(key);
      return tx.witness_set().to_bytes();
    } };
}
export interface Cip30Wallet {
  getUsedAddresses(): Promise<string[]>; getChangeAddress(): Promise<string>;
  signTx(transaction: string, partialSign: boolean): Promise<string>;
}
export async function cardanoCip30Signer(wallet: Cip30Wallet, network: Network): Promise<CardanoSigner> {
  const decode = (v: string) => {
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(v) || v.length > 400) return fail("wallet_unavailable");
    const a = C.Address.from_bytes(Buffer.from(v, "hex")).to_bech32();
    address(a, network, true); return a;
  };
  const changeAddress = decode(await wallet.getChangeAddress());
  const addresses = [...new Set([...(await wallet.getUsedAddresses()).map(decode), changeAddress])];
  return { addresses, changeAddress, async sign(unsigned) {
    const witness = await wallet.signTx(Buffer.from(unsigned).toString("hex"), true);
    if (!/^(?:[0-9a-fA-F]{2})+$/.test(witness) || witness.length > 262144) return fail("wallet_unavailable");
    return Buffer.from(witness, "hex");
  } };
}
export interface CardanoOptions extends MasumiValidationOptions {
  network: CardanoNetwork; transport: CardanoTransport; signer?: CardanoSigner; store?: SettlementStore;
  allowMempool?: boolean; maxFeeLovelace?: bigint; now?: () => number; confirmationTimeoutMs?: number; pollIntervalMs?: number;
  approveMasumi?: (validated: MasumiValidated, requirements: PaymentRequirements) => boolean | Promise<boolean>;
}
const bn = (n: bigint | number) => C.BigNum.from_str(String(n));
function amountAt(out: C.TransactionOutput, asset: string): bigint { return valueAmounts(out.amount()).get(asset) ?? 0n; }
function targetOutput(req: PaymentRequirements, amounts: Amounts, datum?: C.PlutusData): C.TransactionOutput {
  const out = C.TransactionOutput.new(address(req.payTo, req.network), makeValue(amounts));
  if (datum) out.set_plutus_data(datum);
  return out;
}
function minCoinOutput(req: PaymentRequirements, values: Amounts, datum: C.PlutusData | undefined, p: CardanoParameters) {
  let out = targetOutput(req, values, datum);
  for (let i = 0; i < 8; i++) {
    const min = minimumAda(out, p), coin = values.get("lovelace") ?? 0n;
    if (coin >= min) return out;
    values.set("lovelace", min); out = targetOutput(req, values, datum);
  }
  return fail("invalid_payment_requirements");
}
function bodyFor(inputs: readonly CardanoUtxo[], outputs: readonly C.TransactionOutput[], fee: bigint, ttl: number): C.TransactionBody {
  const ins = C.TransactionInputs.new(), outs = C.TransactionOutputs.new();
  for (const input of inputs) {
    const [hash, index] = reference(input.ref).split("#");
    if (!ins.add(C.TransactionInput.new(C.TransactionHash.from_hex(hash!), Number(index)))) return fail();
  }
  for (const out of outputs) outs.add(out);
  const body = C.TransactionBody.new_tx_body(ins, outs, bn(fee));
  body.set_ttl(bn(ttl)); return body;
}
function estimateSize(body: C.TransactionBody, keys: number): number {
  const tx = C.FixedTransaction.new_from_body_bytes(body.to_bytes());
  for (let i = 0; i < keys; i++) {
    const seed = createHash("sha256").update("cardano fee estimate " + i).digest();
    tx.sign_and_add_vkey_signature(C.PrivateKey.from_normal_bytes(seed));
  }
  return tx.to_bytes().length;
}
function sizeCheck(out: C.TransactionOutput, p: CardanoParameters): void {
  if (out.amount().to_bytes().length > p.maxValueSize || amountAt(out, "lovelace") < minimumAda(out, p)) return fail();
}
function checkRef(ref: string, id: string, binding: string) {
  try {
    const r: unknown = JSON.parse(ref);
    if (!r || typeof r !== "object") return fail("invalid_transaction_state");
    const v = r as Record<string, unknown>;
    if (v.id !== id || v.binding !== binding || typeof v.accepted !== "boolean") return fail("invalid_transaction_state");
    return { accepted: v.accepted, ...(typeof v.payer === "string" ? { payer: v.payer } : {}) };
  } catch { return fail("invalid_transaction_state"); }
}
export function cardanoExact(options: CardanoOptions): Mechanism {
  const network = networkInfo(options.network).network, rpc = options.transport, store = options.store ?? new MemorySettlementStore();
  const cap = options.maxFeeLovelace ?? 5_000_000n, wait = options.confirmationTimeoutMs ?? 10_000, interval = options.pollIntervalMs ?? 1000;
  if (rpc.network !== network || cap < 1n || !Number.isSafeInteger(wait) || wait < 1 ||
      !Number.isSafeInteger(interval) || interval < 1) return fail("invalid_payment_requirements");
  const now = () => { const n = (options.now ?? Date.now)(); if (!Number.isSafeInteger(n) || n < 1) return fail(); return n; };
  const seconds = () => Math.floor(now() / 1000);
  async function validate(req: PaymentRequirements, resource: string | undefined, allowOmittedContent: boolean) {
    const t = cardanoTerms(req, network);
    const datum = t.method === "script" ? await declaredScript(req, network, rpc) : undefined;
    const masumi = t.method === "masumi" ? await validateMasumi(req, { ...options, allowOmittedContent }, resource) : undefined;
    return { t, datum, masumi };
  }
  async function checked(context: VerifyContext) {
    if (context.payment.x402Version !== 2) return fail("invalid_x402_version");
    const req = context.requirements, payload = context.payment.payload;
    if (Object.keys(payload).some((k) => k !== "transaction" && k !== "nonce")) return fail();
    const info = await validate(req, context.payment.resource?.url, true);
    if (info.t.confirmations === -1 && !options.allowMempool) return fail("invalid_payment_requirements");
    const tx = parseCardanoTx(payload.transaction, network);
    const nonce = reference(payload.nonce);
    if (!tx.inputs.includes(nonce)) return fail();
    const key = "cardano:" + network + ":" + tx.id;
    const binding = createHash("sha256").update(canonical({ ...req, network })).digest("hex");
    return { ...info, req, tx, nonce, key, binding };
  }
  type Checked = Awaited<ReturnType<typeof checked>>;
  async function preflight(c: Checked): Promise<string> {
    const p = await rpc.parameters(), time = now(), current = p.clock.slotAt(time);
    if (c.tx.ttl <= current || c.tx.ttl > p.clock.slotAt(time + c.req.maxTimeoutSeconds * 1000) ||
        (c.tx.start !== undefined && c.tx.start > current) || c.tx.bytes.length > p.maxTxSize ||
        c.tx.fee < p.minFeeB + p.minFeeA * BigInt(c.tx.bytes.length) || c.tx.fee > cap) return fail();
    if (c.masumi && (BigInt(time) >= BigInt(c.masumi.terms.payByTime) ||
        BigInt(p.clock.timeAt(c.tx.ttl)) > BigInt(c.masumi.terms.payByTime))) return fail();
    const inputs = await Promise.all(c.tx.inputs.map((ref) => rpc.utxo(ref)));
    const balance: Amounts = new Map();
    let nonce: CardanoUtxo | undefined;
    for (let i = 0; i < inputs.length; i++) {
      const input = inputs[i];
      if (!input || input.ref !== c.tx.inputs[i]) return fail("invalid_utxo");
      const a = address(input.address, network, true);
      if (!c.tx.witnesses.has(paymentKey(a))) return fail();
      if (input.ref === c.nonce) nonce = input;
      addAmounts(balance, utxoAmounts(input));
    }
    if (!nonce) return fail();
    for (const out of c.tx.outputs) {
      sizeCheck(out, p);
      addAmounts(balance, valueAmounts(out.amount()), -1n);
    }
    balance.set("lovelace", (balance.get("lovelace") ?? 0n) - c.tx.fee);
    if ([...balance.values()].some((n) => n !== 0n)) return fail("invalid_value_conservation");
    const outputs = c.tx.outputs.filter((out) => out.address().to_bech32() === c.req.payTo);
    if (!outputs.length || !outputs.some((out) => amountAt(out, c.t.asset) >= c.t.amount)) return fail("invalid_payment_amount");
    if (c.t.method === "script" && outputs.some((out) => !sameDatum(out.plutus_data(), c.datum))) return fail();
    if (c.masumi) {
      if (outputs.length !== 1) return fail();
      verifyMasumiLock(c.req, c.masumi, outputs[0]!, nonce, c.tx.witnesses, p);
    }
    return nonce.address;
  }
  async function poll(c: Checked) {
    const evidence = await rpc.transaction(c.tx.id);
    if (!evidence) return { expired: now() >= (await rpc.parameters()).clock.timeAt(c.tx.ttl) + 120_000 };
    if (evidence.hash !== c.tx.id) return {};
    if (!evidence.valid) return { invalid: true };
    const [block, tip] = await Promise.all([rpc.block(evidence.height), rpc.tip()]);
    return block === evidence.blockHash && tip >= evidence.height ? { confirmations: tip - evidence.height } : {};
  }
  async function observe(c: Checked, ref: string) {
    const { accepted, payer } = checkRef(ref, c.tx.id, c.binding), end = Date.now() + wait;
    const base = { transaction: c.tx.id, network, ...(payer ? { payer } : {}) };
    const finish = async () => {
      const token = await store.resume(c.key, seconds());
      if (!token) throw new PaymentError("duplicate_settlement");
      return token;
    };
    if (c.t.confirmations === -1 && accepted) {
      await finish();
      return { success: true, ...base, amount: c.req.amount, extra: { status: "mempool", confirmations: -1 } };
    }
    let confirmations: number | undefined;
    for (;;) {
      const seen: { expired?: boolean; invalid?: boolean; confirmations?: number } = await poll(c).catch(() => ({}));
      if (seen.invalid || seen.expired) {
        await store.release(c.key, await finish());
        return { success: false, ...base, errorReason: seen.invalid ? "settlement_status_not_success" : "settlement_expired" };
      }
      confirmations = seen.confirmations;
      if (confirmations !== undefined && confirmations >= c.t.confirmations) {
        await finish();
        return { success: true, ...base, amount: c.req.amount, extra: { status: "confirmed", confirmations } };
      }
      if (Date.now() >= end) return { success: false, ...base, errorReason: "settlement_pending",
        extra: { status: "pending", transactionId: c.tx.id, ...(confirmations === undefined ? {} : { confirmations }) } };
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, end - Date.now())));
    }
  }
  async function build(context: Parameters<NonNullable<Mechanism["create"]>>[0]) {
    if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
    const req = context.requirements, signer = options.signer;
    const { t, datum, masumi } = await validate(req, context.resource.url, false);
    if (masumi && (!options.approveMasumi || !await options.approveMasumi(masumi, req))) return fail("payment_not_approved");
    const p = await rpc.parameters(), time = now();
    const deadline = Math.min(time + req.maxTimeoutSeconds * 1000, masumi ? Number(masumi.terms.payByTime) : Number.MAX_SAFE_INTEGER);
    const ttl = p.clock.slotAt(deadline);
    if (ttl <= p.clock.slotAt(time)) return fail("payment_expired");
    const owners = [...new Set(signer.addresses)];
    if (!owners.length || owners.length > 128) return fail("wallet_unavailable");
    for (const a of [...owners, signer.changeAddress, ...(signer.buyerReturnAddress ? [signer.buyerReturnAddress] : [])]) address(a, network, true);
    const listed = (await Promise.all(owners.map((a) => rpc.utxos(a)))).flat();
    const seen = new Set<string>();
    for (const u of listed) {
      reference(u.ref);
      if (!owners.includes(u.address) || seen.has(u.ref)) return fail("invalid_utxo");
      seen.add(u.ref); utxoAmounts(u);
    }
    const selected: CardanoUtxo[] = [], total: Amounts = new Map();
    for (const u of listed.slice(0, 128)) {
      selected.push(u); addAmounts(total, utxoAmounts(u));
      const nonce = selected[0]!, buyer = address(nonce.address, network, true);
      let output: C.TransactionOutput;
      if (masumi) {
        let collateral = t.asset === "lovelace" ? 0n : 1435230n;
        const requested = t.asset === "lovelace" ? t.amount : 0n;
        for (let i = 0; i < 8; i++) {
          const values: Amounts = new Map([["lovelace", requested + collateral]]);
          if (t.asset !== "lovelace") values.set(t.asset, t.amount);
          const post = targetOutput(req, values, masumiDatum(masumi, buyer,
            signer.buyerReturnAddress ? address(signer.buyerReturnAddress, network, true) : undefined, collateral, network, true));
          const minimum = minimumAda(post, p);
          if (requested + collateral >= minimum) break;
          const needed = minimum - requested;
          collateral = needed > 1435230n ? needed : 1435230n;
          if (i === 7) return fail("invalid_payment_requirements");
        }
        const values: Amounts = new Map([["lovelace", requested + collateral]]);
        if (t.asset !== "lovelace") values.set(t.asset, t.amount);
        output = targetOutput(req, values, masumiDatum(masumi, buyer,
          signer.buyerReturnAddress ? address(signer.buyerReturnAddress, network, true) : undefined, collateral, network));
        verifyMasumiLock(req, masumi, output, nonce, new Set([paymentKey(buyer)]), p);
      } else {
        const values: Amounts = new Map([["lovelace", t.asset === "lovelace" ? t.amount : 0n]]);
        if (t.asset !== "lovelace") values.set(t.asset, t.amount);
        output = minCoinOutput(req, values, datum, p);
        if (t.asset === "lovelace" && amountAt(output, "lovelace") !== t.amount) return fail("invalid_payment_amount");
      }
      sizeCheck(output, p);
      const payment = valueAmounts(output.amount()), keys = new Set(selected.map((x) => paymentKey(address(x.address, network, true))));
      let fee = p.minFeeB;
      for (let round = 0; round < 16; round++) {
        const change = new Map(total); addAmounts(change, payment, -1n);
        change.set("lovelace", (change.get("lovelace") ?? 0n) - fee);
        if ([...change.values()].some((n) => n < 0n)) break;
        const outputs = [output];
        if ([...change.values()].some((n) => n > 0n)) {
          const changeOut = C.TransactionOutput.new(address(signer.changeAddress, network, true), makeValue(change));
          if (amountAt(changeOut, "lovelace") < minimumAda(changeOut, p)) break;
          sizeCheck(changeOut, p); outputs.push(changeOut);
        }
        const body = bodyFor(selected, outputs, fee, ttl), size = estimateSize(body, keys.size);
        if (size > p.maxTxSize || fee > cap) return fail("invalid_payment_requirements");
        const needed = p.minFeeA * BigInt(size) + p.minFeeB;
        if (fee < needed) { fee = needed; continue; }
        const unsigned = C.FixedTransaction.new_from_body_bytes(body.to_bytes());
        const witness = await signer.sign(unsigned.to_bytes());
        unsigned.set_witness_set(witness);
        const encoded = Buffer.from(unsigned.to_bytes()).toString("base64");
        const tx = parseCardanoTx(encoded, network);
        if (tx.fee < p.minFeeB + p.minFeeA * BigInt(tx.bytes.length) || tx.bytes.length > p.maxTxSize ||
            [...keys].some((k) => !tx.witnesses.has(k))) return fail("wallet_unavailable");
        return { payload: { transaction: encoded, nonce: nonce.ref } };
      }
    }
    return fail("insufficient_funds");
  }
  return {
    scheme: "exact", network, defaultMethod: "default",
    requiresResourceBinding: ["masumi"],
    methods: { default: { defaultFlow: "authorization", flows: ["authorization"] },
      script: { defaultFlow: "authorization", flows: ["authorization"] }, masumi: { defaultFlow: "authorization", flows: ["authorization"] } },
    supportedExtra: { default: { assetTransferMethods: ["default", "script", "masumi"], areFeesSponsored: false,
      l1Confirmations: { minimum: options.allowMempool ? -1 : 0, maximum: 20 } } },
    tracksSubmission: true,
    create: build,
    async verify(context) {
      const c = await checked(context), ref = await store.reference(c.key);
      if (ref !== undefined) {
        const { payer } = checkRef(ref, c.tx.id, c.binding);
        if (!await store.isPending(c.key, seconds())) throw new PaymentError("duplicate_settlement");
        return { isValid: true, ...(payer ? { payer } : {}) };
      }
      const payer = await preflight(c);
      return { isValid: true, payer };
    },
    async settle(context: SettleContext) {
      const c = await checked(context), time = seconds(), active = await store.claim(c.key + ":active", time, time + Math.ceil(wait / 1000) + 60);
      if (!active) throw new PaymentError("duplicate_settlement");
      const activeKey = c.key + ":active";
      try {
        const existing = await store.reference(c.key);
        if (existing !== undefined) {
          checkRef(existing, c.tx.id, c.binding);
          if (!await store.isPending(c.key, time)) throw new PaymentError("duplicate_settlement");
          return await observe(c, existing);
        }
        const p = await rpc.parameters(), until = Math.ceil(p.clock.timeAt(c.tx.ttl) / 1000) + 600;
        const claim = await store.claim(c.key, time, until);
        if (!claim) throw new PaymentError("duplicate_settlement");
        let sent = false;
        try {
          const payer = await preflight(c);
          if (c.masumi) {
            const logical = "cardano:" + network + ":masumi:" + c.masumi.digest, prior = await store.reference(logical);
            if (prior !== undefined && prior !== c.tx.id) throw new PaymentError("duplicate_settlement");
            if (prior === undefined) {
              const token = await store.claim(logical, time, until);
              if (!token) throw new PaymentError("duplicate_settlement");
              await store.markPending(logical, token, c.tx.id);
            }
          }
          let ref = JSON.stringify({ id: c.tx.id, binding: c.binding, accepted: false, payer });
          await store.markPending(c.key, claim, ref);
          sent = true;
          try {
            if (await rpc.submit(c.tx.bytes) === c.tx.id) {
              ref = JSON.stringify({ id: c.tx.id, binding: c.binding, accepted: true, payer });
              await store.markPending(c.key, claim, ref);
            }
          } catch { /* The node may have accepted the transaction. */ }
          return await observe(c, ref);
        } catch (error) { if (!sent) await store.release(c.key, claim); throw error; }
      } finally { await store.release(activeKey, active); }
    },
  };
}
