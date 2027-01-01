import { randomUUID } from "node:crypto";
import { isObject, MemorySettlementStore } from "x402-typescript-core";
import type { Mechanism, Network, PaymentPayload, SettlementStore, VerifyContext } from "x402-typescript-core";
import {
  cantonError, cantonKeyFingerprint, cantonNetworks, cantonTerms, cid, decimal, decimalText, encodeGzip,
  hashingScheme, parseCantonPayload, party, verifyCantonSignature,
} from "./codec.js";
import type { CantonSigner, CantonTerms } from "./codec.js";
import { decodePrepared, preparedHash } from "./hash.js";
import { inspectCanton } from "./policy.js";
import type { CantonPolicy } from "./policy.js";
import { cantonSubmission, CantonLedgerError } from "./transport.js";
import type { CantonFactoryResolver, CantonLedger, CantonPartyKeys } from "./transport.js";

export interface CantonOptions {
  network: Network;
  policy: CantonPolicy;
  ledger?: CantonLedger;
  keys?: CantonPartyKeys;
  feePayer?: string;
  merchants?: readonly string[];
  signer?: CantonSigner;
  registry?: CantonFactoryResolver;
  holdingTemplates?: Readonly<Record<string, readonly string[]>>;
  interfaceId?: string;
  store?: SettlementStore;
  now?: () => number;
  safetyMs?: number;
  maxAheadMs?: number;
  recordTimeToleranceMs?: number;
}
type Pending = { payer: string; commandId: string; hash: string; signature: string; offset: number; deadline: number; duplicate: boolean };
function pending(value: string, expected: Omit<Pending, "offset" | "duplicate">): Pending {
  try {
    const p: unknown = JSON.parse(value);
    if (!isObject(p) || p.payer !== expected.payer || p.commandId !== expected.commandId || p.hash !== expected.hash ||
        p.signature !== expected.signature || p.deadline !== expected.deadline ||
        !Number.isSafeInteger(p.offset) || (p.offset as number) < 0 || typeof p.duplicate !== "boolean")
      return cantonError("invalid_transaction_state");
    return p as unknown as Pending;
  } catch { return cantonError("invalid_transaction_state"); }
}
function jsonPath(v: unknown, path: readonly string[]): unknown {
  for (const name of path) { if (!isObject(v)) return undefined; v = v[name]; }
  return v;
}
function sameParties(v: unknown, wanted: readonly string[]): boolean {
  if (!Array.isArray(v) || v.some((x: unknown) => typeof x !== "string")) return false;
  const a = new Set<string>(v as string[]), b = new Set(wanted);
  return a.size === v.length && a.size === b.size && [...a].every((x) => b.has(x));
}
function selectHoldings(events: Record<string, unknown>[], t: CantonTerms, policy: CantonPolicy, payer: string): string[] {
  const coin = t.coin, registry = policy.registries?.[t.instrument.admin];
  const choices: { id: string; amount: bigint }[] = [];
  for (const e of events) {
    if (typeof e.templateId !== "string" || typeof e.contractId !== "string" || !isObject(e.createArgument) ||
        !sameParties(e.signatories, [t.instrument.admin, payer])) continue;
    const a = e.createArgument;
    let amount: unknown;
    if (coin && policy.coin?.holding.includes(e.templateId) && a.dso === t.instrument.admin && a.owner === payer)
      amount = jsonPath(a, ["amount", "initialAmount"]);
    else if (registry?.holding.templates.includes(e.templateId) &&
        jsonPath(a, registry.holding.owner) === payer && jsonPath(a, registry.holding.admin) === t.instrument.admin &&
        jsonPath(a, registry.holding.instrument) === t.instrument.id) amount = jsonPath(a, registry.holding.amount);
    else continue;
    try { const n = decimal(amount); if (n > 0n) choices.push({ id: cid(e.contractId), amount: n }); } catch { /* Ignore unusable holdings. */ }
  }
  choices.sort((a, b) => a.amount > b.amount ? -1 : a.amount < b.amount ? 1 : a.id.localeCompare(b.id));
  let total = 0n;
  const ids: string[] = [];
  for (const c of choices) {
    if (ids.includes(c.id)) continue;
    ids.push(c.id); total += c.amount;
    if (total >= t.amount) return ids;
    if (ids.length >= 128) break;
  }
  return cantonError("invalid_exact_canton_insufficient_inputs");
}
export function cantonExact(options: CantonOptions): Mechanism {
  if (!cantonNetworks.some((n) => n === options.network) || (options.ledger && options.ledger.network !== options.network) ||
      (options.safetyMs !== undefined && (!Number.isSafeInteger(options.safetyMs) || options.safetyMs < 0)) ||
      (options.maxAheadMs !== undefined && (!Number.isSafeInteger(options.maxAheadMs) || options.maxAheadMs < 1)) ||
      (options.recordTimeToleranceMs !== undefined && (!Number.isSafeInteger(options.recordTimeToleranceMs) || options.recordTimeToleranceMs < 0)))
    return cantonError("invalid_payment_requirements");
  if (options.feePayer) party(options.feePayer);
  const merchants = options.merchants ? new Set(options.merchants.map(party)) : undefined;
  const store = options.store ?? new MemorySettlementStore();
  const clock = () => {
    const n = (options.now ?? Date.now)();
    if (!Number.isSafeInteger(n) || n < 1) return cantonError("invalid_payment_requirements");
    return n;
  };
  const ledger = () => options.ledger ?? cantonError("facilitator_unavailable");
  function checked(context: VerifyContext) {
    if (context.payment.x402Version !== 2) return cantonError("invalid_x402_version");
    const t = cantonTerms(context.requirements, options.network);
    if (!options.feePayer || t.feePayer !== options.feePayer) return cantonError("invalid_exact_canton_fee_payer_mismatch");
    if (merchants && !merchants.has(t.receiver)) return cantonError("invalid_exact_canton_merchant_not_registered");
    const proof = parseCantonPayload(context.payment.payload), hash = preparedHash(proof.prepared);
    if (!hash.equals(proof.hash)) return cantonError("invalid_exact_canton_signature_invalid");
    const inspection = inspectCanton(proof.prepared, t, options.policy, {
      nowMs: clock(), ...(options.safetyMs === undefined ? {} : { safetyMs: options.safetyMs }),
      ...(options.maxAheadMs === undefined ? {} : { maxAheadMs: options.maxAheadMs }),
    }, true);
    return { t, proof, ...inspection, key: "canton:" + options.network + ":" + hash.toString("hex") };
  }
  type Checked = ReturnType<typeof checked>;
  function fresh(c: Checked) {
    inspectCanton(c.proof.prepared, c.t, options.policy, {
      nowMs: clock(), ...(options.safetyMs === undefined ? {} : { safetyMs: options.safetyMs }),
      ...(options.maxAheadMs === undefined ? {} : { maxAheadMs: options.maxAheadMs }),
    });
    const left = c.executeBeforeMs - clock();
    if (left < (options.safetyMs ?? 5000)) return cantonError("invalid_exact_canton_expired");
    if (options.maxAheadMs !== undefined && left > options.maxAheadMs) return cantonError("invalid_exact_canton_execute_before_too_far");
  }
  async function signature(c: Checked): Promise<Uint8Array> {
    const keys = options.keys ?? cantonError("facilitator_unavailable");
    const set = await keys.resolve(c.payer, c.t.synchronizer);
    if (set.threshold !== 1 || !set.keys.length || set.keys.length > 64) return cantonError("invalid_exact_canton_signature_invalid");
    const key = set.keys.find((k) => verifyCantonSignature(c.proof.hash, c.proof.signature, k));
    return key ?? cantonError("invalid_exact_canton_signature_invalid");
  }
  function expected(c: Checked) {
    return { payer: c.payer, commandId: c.commandId, hash: c.proof.hash.toString("hex"),
      signature: c.proof.signature.toString("base64"), deadline: c.executeBeforeMs };
  }
  function pendingResult(c: Checked) {
    return { success: false, network: options.network, payer: c.payer, transaction: c.proof.hash.toString("hex"), errorReason: "settlement_pending" };
  }
  async function observe(c: Checked, value: string) {
    const p = pending(value, expected(c));
    try {
      const result = await ledger().observe(c.payer, c.t.synchronizer, c.commandId, p.hash, p.offset,
        { inspection: c, terms: c.t });
      const done = result.updateId || (!p.duplicate && result.complete && result.recordTime !== undefined &&
        options.recordTimeToleranceMs !== undefined && result.recordTime > p.deadline + options.recordTimeToleranceMs);
      const token = done ? await store.resume(c.key, Math.floor(clock() / 1000)) : undefined;
      if (!token) return pendingResult(c);
      await store.release(c.key, token);
      if (result.updateId) {
        return { success: true, network: options.network, payer: c.payer, transaction: result.updateId, amount: c.t.amount.toString() };
      }
      return { success: false, network: options.network, payer: c.payer, transaction: "", errorReason: "invalid_exact_canton_execute_failed" };
    } catch { /* A missing observation cannot establish failure. */ }
    return pendingResult(c);
  }
  return {
    scheme: "exact", network: options.network, defaultMethod: "transfer-factory",
    methods: { "transfer-factory": { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(options.feePayer ? { signerAddresses: [options.feePayer], supportedExtra: { "transfer-factory": { feePayer: options.feePayer } } } : {}),
    validatePaymentBinding(payment: PaymentPayload, requirements) {
      if (payment.x402Version !== 2) return cantonError("invalid_x402_version");
      if (payment.accepted.scheme !== "exact" || requirements.scheme !== "exact") return cantonError("unsupported_scheme");
      if (payment.accepted.network !== requirements.network || requirements.network !== options.network) return cantonError("invalid_network");
    },
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer || !options.registry) return cantonError("wallet_unavailable");
      const t = cantonTerms(context.requirements, options.network), signer = options.signer, payer = party(signer.party);
      if (payer === t.feePayer) return cantonError("invalid_exact_canton_self_payment");
      const templates = options.holdingTemplates?.[t.instrument.admin] ??
        (t.coin ? ["#splice-amulet:Splice.Amulet:Amulet"] : []);
      const ids = selectHoldings(await ledger().activeContracts(payer, t.synchronizer, templates), t, options.policy, payer);
      const requested = clock() - 1000, deadline = requested + t.executeBeforeSeconds * 1000;
      const transfer = { sender: payer, receiver: t.receiver, amount: decimalText(t.amount), instrumentId: t.instrument,
        requestedAt: new Date(requested).toISOString(), executeBefore: new Date(deadline).toISOString(),
        inputHoldingCids: ids, meta: { values: t.memo === undefined ? {} : { "x402.memo": t.memo } } };
      const base = { expectedAdmin: t.instrument.admin, transfer, extraArgs: { context: { values: {} }, meta: { values: {} } } };
      const factory = await options.registry.resolve(t.instrument.admin, base);
      const commandId = randomUUID();
      const bytes = await ledger().prepare({ payer, synchronizer: t.synchronizer, commandId,
        factoryId: cid(factory.factoryId), interfaceId: options.interfaceId ?? "#splice-api-token-transfer-instruction-v1:Splice.Api.Token.TransferInstructionV1:TransferFactory",
        choiceArgument: { ...base, extraArgs: { context: factory.choiceContext, meta: { values: {} } } },
        disclosedContracts: factory.disclosedContracts });
      const prepared = decodePrepared(bytes), hash = preparedHash(prepared);
      const check = inspectCanton(prepared, t, options.policy, { nowMs: clock(), safetyMs: options.safetyMs ?? 5000 });
      const root = prepared.transaction?.nodes.find((n) => n.nodeId === prepared.transaction?.roots[0])?.versionedNode;
      if (check.payer !== payer || check.commandId !== commandId || check.executeBeforeMs !== deadline ||
          check.inputs.length !== ids.length || check.inputs.some((id) => !ids.includes(id)) ||
          root?.oneofKind !== "v1" || root.v1.nodeType.oneofKind !== "exercise" ||
          root.v1.nodeType.exercise.contractId !== factory.factoryId) return cantonError("invalid_exact_canton_signature_invalid");
      const signature = await signer.sign(hash);
      if (!verifyCantonSignature(hash, signature, signer.publicKey)) return cantonError("invalid_exact_canton_signature_invalid");
      return { payload: { assetTransferMethod: "transfer-factory", preparedTransaction: encodeGzip(bytes),
        preparedTxHash: hash.toString("hex"), signature: Buffer.from(signature).toString("base64"), hashingSchemeVersion: hashingScheme } };
    },
    async verify(context) {
      const c = checked(context), saved = await store.reference(c.key);
      if (saved !== undefined) pending(saved, expected(c));
      else { fresh(c); await signature(c); }
      return { isValid: true, payer: c.payer };
    },
    async settle(context) {
      const c = checked(context), seconds = Math.floor(clock() / 1000), activeKey = c.key + ":active";
      const active = await store.claim(activeKey, seconds, seconds + 120);
      if (!active) return pendingResult(c);
      try {
        const saved = await store.reference(c.key);
        if (saved !== undefined) {
          pending(saved, expected(c));
          return await observe(c, saved);
        }
        fresh(c);
        const key = await signature(c);
        const end = await ledger().ledgerEnd(c.t.synchronizer).catch(() => cantonError("unexpected_canton_ledger_error"));
        const claim = await store.claim(c.key, seconds, Number.MAX_SAFE_INTEGER);
        if (!claim) return pendingResult(c);
        const p: Pending = { ...expected(c), offset: end.offset, duplicate: false };
        const value = JSON.stringify(p);
        await store.markPending(c.key, claim, value);
        try {
          const result = await ledger().execute(cantonSubmission(c.proof.bytes, c.proof.hash, c.proof.signature, c.payer, key), c.t.feePayer);
          if (!result) throw new CantonLedgerError("unreadable_response");
          await store.release(c.key, claim);
          return { success: true, network: options.network, transaction: result, payer: c.payer, amount: c.t.amount.toString() };
        } catch (error) {
          if (error instanceof CantonLedgerError && error.outcome === "rejected") {
            await store.release(c.key, claim);
            return { success: false, network: options.network, transaction: "", payer: c.payer,
              errorReason: error.code.startsWith("http_") ? "unexpected_canton_ledger_error" : "invalid_exact_canton_execute_failed" };
          }
          if (error instanceof CantonLedgerError && error.outcome === "duplicate") {
            p.duplicate = true;
            await store.markPending(c.key, claim, JSON.stringify(p));
          }
          return pendingResult(c);
        }
      } finally { await store.release(activeKey, active); }
    },
  };
}
