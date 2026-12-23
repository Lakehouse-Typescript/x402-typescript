import type { Create, Exercise, Identifier, PreparedTransaction, Value } from "@canton-network/core-ledger-proto";
import { cantonError, cid, decimal, party } from "./codec.js";
import type { CantonTerms } from "./codec.js";
import { malformed } from "./hash.js";

type Path = readonly string[];
export interface CantonHoldingPolicy {
  templates: readonly string[];
  owner: Path;
  admin: Path;
  instrument: Path;
  amount: Path;
}
export interface CantonRegistryPolicy {
  preapproval: readonly string[];
  transferRule: readonly string[];
  holding: CantonHoldingPolicy;
  receiver: Path;
  admin: Path;
  infrastructure?: readonly string[];
}
export interface CantonPolicy {
  transferFactoryInterfaces: readonly string[];
  coin?: { factory: readonly string[]; preapproval: readonly string[]; holding: readonly string[] };
  registries?: Readonly<Record<string, CantonRegistryPolicy>>;
}
export interface CantonInspectionOptions {
  nowMs: number;
  safetyMs?: number;
  maxAheadMs?: number;
}
export function templateName(id: Identifier | undefined): string {
  if (!id || !/^[0-9a-f]{64}$/.test(id.packageId) || !id.moduleName || !id.entityName) return malformed();
  return id.packageId + ":" + id.moduleName + ":" + id.entityName;
}
function record(v: Value | undefined, order: readonly string[] = []): Map<string, Value> {
  if (v?.sum.oneofKind !== "record") return malformed();
  const fields = v.sum.record.fields, result = new Map<string, Value>();
  if (fields.length > 128) return malformed();
  const named = fields.every((f) => !!f.label);
  if (!named && (fields.some((f) => !!f.label) || fields.length !== order.length)) return malformed();
  for (const [i, f] of fields.entries()) {
    const name = named ? f.label : order[i];
    if (!name || !f.value || result.has(name)) return malformed();
    result.set(name, f.value);
  }
  return result;
}
function get(v: Value | undefined, field: string, order: readonly string[] = []): Value {
  return record(v, order).get(field) ?? malformed();
}
function path(v: Value | undefined, fields: Path): Value {
  if (!fields.length || fields.length > 8) return malformed();
  for (const field of fields) v = get(v, field);
  return v ?? malformed();
}
function text(v: Value | undefined, kind: "party" | "text" | "numeric" | "timestamp" | "contractId"): string {
  const s = v?.sum;
  if (!s || s.oneofKind !== kind) return malformed();
  return (s as unknown as Record<string, string>)[kind] ?? malformed();
}
function parties(actual: readonly string[], expected: readonly string[]): boolean {
  const a = new Set(actual), b = new Set(expected);
  return a.size === actual.length && a.size === b.size && [...a].every((p) => b.has(p));
}
function exactId(c: Create | Exercise, id: string, template: string, signatories: readonly string[]): boolean {
  return c.contractId === id && templateName(c.templateId) === template &&
    parties(c.signatories, signatories);
}
function trusted(id: string, choices: readonly string[] | undefined, suffix?: string): boolean {
  return !!choices?.includes(id) && (!suffix || id.endsWith(":" + suffix));
}
// Signed metadata names the physical synchronizer: the logical id plus "::<protocol version>-<serial>".
function sameSynchronizer(actual: string, wanted: string): boolean {
  return actual === wanted || (actual.startsWith(wanted + "::") && /^[0-9]+-[0-9]+$/.test(actual.slice(wanted.length + 2)));
}
function time(v: Value): bigint {
  const s = text(v, "timestamp");
  if (!/^-?[0-9]{1,18}$/.test(s)) return malformed();
  return BigInt(s);
}
function instrument(v: Value, terms: CantonTerms): boolean {
  const r = record(v, ["admin", "id"]);
  return text(r.get("admin"), "party") === terms.instrument.admin && text(r.get("id"), "text") === terms.instrument.id;
}
function account(v: Value): string {
  if (v.sum.oneofKind === "party") return party(v.sum.party);
  const r = record(v, ["owner", "provider", "id"]), owner = r.get("owner"), provider = r.get("provider");
  if (owner?.sum.oneofKind !== "optional" || provider?.sum.oneofKind !== "optional" ||
      provider.sum.optional.value !== undefined || text(r.get("id"), "text") !== "" ||
      !owner.sum.optional.value) return malformed();
  return party(text(owner.sum.optional.value, "party"));
}
function memo(v: Value): string | undefined {
  const values = get(v, "values", ["values"]).sum;
  if (values.oneofKind !== "textMap") return malformed();
  const seen = new Set<string>();
  let found: string | undefined;
  for (const entry of values.textMap.entries) {
    if (seen.has(entry.key)) return malformed();
    seen.add(entry.key);
    if (entry.key === "x402.memo") found = text(entry.value, "text");
  }
  return found;
}
export interface CantonInspection {
  payer: string;
  commandId: string;
  executeBeforeMs: number;
  inputs: string[];
  factoryId: string;
  approvalId: string;
}
export function inspectCanton(p: PreparedTransaction, t: CantonTerms, policy: CantonPolicy,
  options: CantonInspectionOptions, allowExpired = false): CantonInspection {
  const tx = p.transaction, meta = p.metadata, info = meta?.submitterInfo;
  if (!tx || !meta || !info || tx.roots.length !== 1 || !sameSynchronizer(meta.synchronizerId, t.synchronizer) ||
      !info.commandId || info.commandId.length > 255 || info.actAs.length !== 1) return malformed();
  const payer = party(info.actAs[0]);
  if (payer === t.feePayer) return cantonError("invalid_exact_canton_self_payment");
  const nodes = new Map<string, Exercise>();
  for (const n of tx.nodes) {
    if (n.versionedNode.oneofKind !== "v1") return malformed();
    const kind = n.versionedNode.v1.nodeType;
    if (kind.oneofKind === "rollback" || kind.oneofKind === undefined) return malformed();
    if (kind.oneofKind === "exercise") {
      if (nodes.has(n.nodeId)) return malformed();
      nodes.set(n.nodeId, kind.exercise);
    }
  }
  const root = nodes.get(tx.roots[0]!);
  if (!root || root.choiceId !== "TransferFactory_Transfer" || root.consuming ||
      [...nodes.values()].filter((n) => n.choiceId === "TransferFactory_Transfer").length !== 1 ||
      !parties(root.actingParties, [payer]) ||
      !trusted(templateName(root.interfaceId), policy.transferFactoryInterfaces) ||
      !/:Splice\.Api\.Token\.TransferInstructionV[12]:TransferFactory$/.test(templateName(root.interfaceId))) return malformed();
  const inputs = new Map<string, Create>();
  for (const input of meta.inputContracts) {
    if (input.contract.oneofKind !== "v1") return malformed();
    const c = input.contract.v1, id = cid(c.contractId);
    if (inputs.has(id)) return malformed();
    inputs.set(id, c);
  }
  // An upgraded package may exercise a contract created under an older one, so both package ids have to be trusted.
  function inputFor(e: Exercise, choices: readonly string[] | undefined, suffix?: string): Create | undefined {
    const c = inputs.get(cid(e.contractId));
    if (!c || c.packageName !== e.packageName || templateName(c.templateId).slice(64) !== templateName(e.templateId).slice(64) ||
        !parties(c.signatories, e.signatories)) return undefined;
    return [c, e].every((v) => trusted(templateName(v.templateId), choices, suffix)) ? c : undefined;
  }
  const coin = t.coin;
  const registry = policy.registries?.[t.instrument.admin];
  let approvalId: string;
  const factory = (coin ? inputFor(root, policy.coin?.factory, "Splice.ExternalPartyAmuletRules:ExternalPartyAmuletRules") :
    inputFor(root, registry?.preapproval, "Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval")) ?? malformed();
  if (coin) {
    if (!parties(factory.signatories, [t.instrument.admin])) return malformed();
  } else {
    if (!registry || !parties(factory.signatories, [t.receiver]) ||
        text(path(factory.argument, registry.receiver), "party") !== t.receiver ||
        text(path(factory.argument, registry.admin), "party") !== t.instrument.admin) return malformed();
  }
  const v2 = templateName(root.interfaceId).includes("TransferInstructionV2:");
  const choice = record(root.chosenValue, v2 ? ["transfer", "actors", "extraArgs"] : ["expectedAdmin", "transfer", "extraArgs"]);
  if (!v2 && text(choice.get("expectedAdmin"), "party") !== t.instrument.admin) return cantonError("invalid_exact_canton_instrument_id_mismatch");
  if (v2) {
    const actors = choice.get("actors")?.sum;
    if (actors?.oneofKind !== "list" || !parties(actors.list.elements.map((v) => text(v, "party")), [payer])) return malformed();
  }
  const transfer = choice.get("transfer") ?? malformed();
  const fields = record(transfer, ["sender", "receiver", "amount", "instrumentId", "requestedAt", "executeBefore", "inputHoldingCids", "meta"]);
  if (account(fields.get("sender") ?? malformed()) !== payer) return malformed();
  if (account(fields.get("receiver") ?? malformed()) !== t.receiver) return cantonError("invalid_exact_canton_merchant_mismatch");
  if (decimal(text(fields.get("amount"), "numeric")) !== t.amount) return cantonError("invalid_exact_canton_amount_mismatch");
  if (!instrument(fields.get("instrumentId") ?? malformed(), t)) return cantonError("invalid_exact_canton_instrument_id_mismatch");
  if (t.memo !== undefined && memo(fields.get("meta") ?? malformed()) !== t.memo) return cantonError("invalid_exact_canton_memo_mismatch");
  const requested = time(fields.get("requestedAt") ?? malformed()), deadline = time(fields.get("executeBefore") ?? malformed());
  const now = BigInt(Math.floor(options.nowMs)) * 1000n;
  if (requested > now + 30_000_000n || deadline <= requested) return malformed();
  if (meta.maxLedgerEffectiveTime !== undefined && meta.maxLedgerEffectiveTime > deadline) return malformed();
  const remaining = deadline - now;
  if (remaining > BigInt(t.executeBeforeSeconds) * 1_000_000n + 30_000_000n) return cantonError("invalid_exact_canton_execute_before_too_far");
  if (!allowExpired && remaining < BigInt(options.safetyMs ?? 5000) * 1000n) return cantonError("invalid_exact_canton_expired");
  if (!allowExpired && options.maxAheadMs !== undefined && remaining > BigInt(options.maxAheadMs) * 1000n)
    return cantonError("invalid_exact_canton_execute_before_too_far");
  const holdingList = fields.get("inputHoldingCids")?.sum;
  if (holdingList?.oneofKind !== "list" || !holdingList.list.elements.length) return cantonError("invalid_exact_canton_insufficient_inputs");
  const holdingIds = holdingList.list.elements.map((v) => cid(text(v, "contractId")));
  if (new Set(holdingIds).size !== holdingIds.length) return cantonError("invalid_exact_canton_insufficient_inputs");
  let total = 0n;
  for (const id of holdingIds) {
    const c = inputs.get(id);
    if (!c || !parties(c.signatories, [t.instrument.admin, payer])) return cantonError("invalid_exact_canton_insufficient_inputs");
    if (coin) {
      if (!trusted(templateName(c.templateId), policy.coin?.holding, "Splice.Amulet:Amulet") ||
          text(get(c.argument, "dso", ["dso", "owner", "amount"]), "party") !== t.instrument.admin ||
          text(get(c.argument, "owner", ["dso", "owner", "amount"]), "party") !== payer)
        return cantonError("invalid_exact_canton_insufficient_inputs");
      const amount = get(c.argument, "amount", ["dso", "owner", "amount"]);
      total += decimal(text(get(amount, "initialAmount", ["initialAmount", "createdAt", "ratePerRound"]), "numeric"));
    } else {
      const h = registry?.holding;
      if (!h || !trusted(templateName(c.templateId), h.templates) ||
          text(path(c.argument, h.owner), "party") !== payer || text(path(c.argument, h.admin), "party") !== t.instrument.admin ||
          text(path(c.argument, h.instrument), "text") !== t.instrument.id) return cantonError("invalid_exact_canton_insufficient_inputs");
      total += decimal(text(path(c.argument, h.amount), "numeric"));
    }
  }
  if (total < t.amount) return cantonError("invalid_exact_canton_insufficient_inputs");
  if (coin) {
    const approvals = [...nodes.values()].filter((n) => n.choiceId === "TransferPreapproval_SendV2");
    if (approvals.length !== 1) return cantonError("invalid_exact_canton_preapproval_missing");
    const c = inputFor(approvals[0]!, policy.coin?.preapproval, "Splice.AmuletRules:TransferPreapproval") ??
      cantonError("invalid_exact_canton_preapproval_missing");
    approvalId = c.contractId;
    const order = ["dso", "receiver", "provider", "validFrom", "lastRenewedAt", "expiresAt"];
    const dso = text(get(c.argument, "dso", order), "party"), receiver = text(get(c.argument, "receiver", order), "party"),
      provider = text(get(c.argument, "provider", order), "party");
    const approvalTime = allowExpired ? meta.preparationTime : now;
    if (meta.preparationTime > now + 30_000_000n || dso !== t.instrument.admin || receiver !== t.receiver ||
        !parties(c.signatories, [dso, receiver, provider]) ||
        time(get(c.argument, "validFrom", order)) > approvalTime || time(get(c.argument, "expiresAt", order)) <= approvalTime)
      return cantonError("invalid_exact_canton_preapproval_missing");
  } else {
    const rules = [...nodes.values()].filter((n) => n.choiceId === "TransferRule_DirectTransfer");
    if (!registry || rules.length !== 1) return cantonError("invalid_exact_canton_preapproval_missing");
    const c = inputFor(rules[0]!, registry.transferRule) ?? cantonError("invalid_exact_canton_preapproval_missing");
    approvalId = c.contractId;
    if (text(get(c.argument, "registrar", ["operator", "provider", "registrar"]), "party") !== t.instrument.admin ||
        !c.signatories.includes(t.instrument.admin) ||
        c.signatories.some((p) => p !== t.instrument.admin && !registry.infrastructure?.includes(p)))
      return cantonError("invalid_exact_canton_preapproval_missing");
  }
  return { payer, commandId: info.commandId, executeBeforeMs: Number(deadline / 1000n), inputs: holdingIds,
    factoryId: factory.contractId, approvalId };
}
