import { randomUUID } from "node:crypto";
import { credentials } from "@grpc/grpc-js";
import { GrpcTransport } from "@protobuf-ts/grpc-transport";
import { ListPartyToParticipantRequest, TopologyManagerReadServiceClient } from "@canton-network/core-ledger-proto";
import { isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";
import { cantonError, cantonKeyFingerprint, decimal, hashingScheme, party } from "./codec.js";
import type { CantonTerms } from "./codec.js";
import type { CantonInspection } from "./policy.js";

type Token = string | (() => string | Promise<string>);
export interface CantonPartyKeySet { threshold: number; keys: readonly Uint8Array[] }
export interface CantonPartyKeys {
  resolve(party: string, synchronizer: string): Promise<CantonPartyKeySet>;
}
export class CantonStaticPartyKeys implements CantonPartyKeys {
  constructor(private readonly entries: Readonly<Record<string, CantonPartyKeySet>>) {}
  async resolve(id: string, synchronizer: string): Promise<CantonPartyKeySet> {
    return this.entries[party(id) + "@" + party(synchronizer)] ?? cantonError("unexpected_canton_ledger_error");
  }
}
export interface CantonTopologyOptions { target: string; token?: Token; insecure?: boolean; timeoutMs?: number }
export class CantonTopologyKeys implements CantonPartyKeys {
  private readonly client: TopologyManagerReadServiceClient;
  constructor(private readonly options: CantonTopologyOptions) {
    const transport = new GrpcTransport({ host: options.target,
      channelCredentials: options.insecure ? credentials.createInsecure() : credentials.createSsl(), timeout: options.timeoutMs ?? 10000 });
    this.client = new TopologyManagerReadServiceClient(transport);
  }
  async resolve(id: string, synchronizer: string): Promise<CantonPartyKeySet> {
    const token = typeof this.options.token === "function" ? await this.options.token() : this.options.token;
    const request = ListPartyToParticipantRequest.create({
      baseQuery: { store: { store: { oneofKind: "synchronizer", synchronizer: { kind: { oneofKind: "id", id: party(synchronizer) } } } },
        proposals: false, operation: 1, timeQuery: { oneofKind: "headState", headState: {} }, filterSignedKey: "" },
      filterParty: party(id), filterParticipant: "",
    });
    const response = await this.client.listPartyToParticipant(request, token ? { meta: { authorization: "Bearer " + token } } : {}).response;
    if (response.results.length !== 1) return cantonError("unexpected_canton_ledger_error");
    const item = response.results[0]!.item;
    const entry = item.oneofKind === "v30" ? item.v30 : item.oneofKind === "v31" ? item.v31 : undefined;
    if (!entry || entry.party !== id || !entry.partySigningKeys) return cantonError("unexpected_canton_ledger_error");
    const keys = entry.partySigningKeys.keys.filter((k) => k.keySpec === 1 && k.usage.includes(4)).map((k) => {
      const raw = Buffer.from(k.publicKey);
      if (k.format === 4 && raw.length === 44 && raw.subarray(0, 12).equals(Buffer.from("302a300506032b6570032100", "hex"))) return raw.subarray(12);
      if (k.format === 3 && raw.length === 32) return raw;
      return cantonError("unexpected_canton_ledger_error");
    });
    return { threshold: entry.partySigningKeys.threshold, keys };
  }
}
export interface CantonSubmission {
  preparedTransaction: string;
  hash: string;
  signature: string;
  payer: string;
  keyFingerprint: string;
}
export interface CantonLedgerEnd { offset: number; recordTime?: number }
export interface CantonObservation { updateId?: string; complete: boolean; recordTime?: number }
export interface CantonObservationProof {
  inspection: CantonInspection;
  terms: CantonTerms;
}
export interface CantonPrepare {
  payer: string;
  synchronizer: string;
  commandId: string;
  factoryId: string;
  interfaceId: string;
  choiceArgument: Record<string, unknown>;
  disclosedContracts: Record<string, unknown>[];
}
export interface CantonLedger {
  network: Network;
  prepare(request: CantonPrepare): Promise<Uint8Array>;
  activeContracts(payer: string, synchronizer: string, templates: readonly string[]): Promise<Record<string, unknown>[]>;
  ledgerEnd(synchronizer: string): Promise<CantonLedgerEnd>;
  execute(submission: CantonSubmission, feePayer: string): Promise<string>;
  observe(payer: string, synchronizer: string, commandId: string, hash: string, offset: number,
    proof?: CantonObservationProof): Promise<CantonObservation>;
}
export class CantonLedgerError extends Error {
  constructor(readonly code: string, readonly outcome: "rejected" | "duplicate" | "unknown" = "unknown") {
    super(code);
    this.name = "CantonLedgerError";
  }
}
export interface CantonHttpOptions {
  network: Network;
  url: string;
  token?: Token;
  userId?: string;
  timeoutMs?: number;
  fetcher?: typeof fetch;
}
function object(v: unknown): Record<string, unknown> {
  if (!isObject(v)) return cantonError("unexpected_canton_ledger_error");
  return v;
}
function safeOffset(v: unknown): number {
  const n = typeof v === "string" && /^[0-9]+$/.test(v) ? Number(v) : v;
  if (typeof n !== "number" || !Number.isSafeInteger(n) || n < 0) return cantonError("unexpected_canton_ledger_error");
  return n;
}
function timeMs(v: unknown): number | undefined {
  if (typeof v !== "string") return undefined;
  const n = Date.parse(v);
  return Number.isFinite(n) ? n : undefined;
}
function binary(v: unknown, max: number): Buffer {
  if (typeof v !== "string" || v.length > Math.ceil(max / 3) * 4 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(v))
    return cantonError("unexpected_canton_ledger_error");
  const b = Buffer.from(v, "base64");
  if (!b.length || b.length > max || b.toString("base64") !== v) return cantonError("unexpected_canton_ledger_error");
  return b;
}
function owner(v: unknown): unknown { return isObject(v) ? v.owner : v; }
function matchesEffects(tx: Record<string, unknown>, proof: CantonObservationProof): boolean {
  const { inspection: i, terms: t } = proof;
  if (!Array.isArray(tx.events)) return false;
  const events = tx.events.flatMap((v: unknown) => isObject(v) && isObject(v.ExercisedEvent) ? [v.ExercisedEvent] : []);
  const roots = events.filter((e) => e.contractId === i.factoryId && e.choice === "TransferFactory_Transfer");
  if (roots.length !== 1) return false;
  const root = roots[0]!, args = root.choiceArgument;
  if (!Array.isArray(root.actingParties) || root.actingParties.length !== 1 || root.actingParties[0] !== i.payer ||
      !isObject(args) || !isObject(args.transfer)) return false;
  const v = args.transfer;
  if (owner(v.sender) !== i.payer || owner(v.receiver) !== t.receiver || !isObject(v.instrumentId) ||
      v.instrumentId.admin !== t.instrument.admin || v.instrumentId.id !== t.instrument.id ||
      !Array.isArray(v.inputHoldingCids) || v.inputHoldingCids.length !== i.inputs.length ||
      v.inputHoldingCids.some((id: unknown, n: number) => id !== i.inputs[n]) ||
      typeof v.executeBefore !== "string" || Date.parse(v.executeBefore) !== i.executeBeforeMs ||
      (t.memo !== undefined && (!isObject(v.meta) || !isObject(v.meta.values) || v.meta.values["x402.memo"] !== t.memo))) return false;
  try { if (decimal(v.amount) !== t.amount) return false; } catch { return false; }
  if (args.expectedAdmin !== undefined && args.expectedAdmin !== t.instrument.admin) return false;
  const approval = events.some((e) => e.contractId === i.approvalId &&
    (e.choice === "TransferPreapproval_SendV2" || e.choice === "TransferRule_DirectTransfer"));
  return approval && i.inputs.every((id) => events.some((e) => e.contractId === id && e.consuming === true));
}
export function decodeCantonBinary(v: unknown, max: number): Buffer { return binary(v, max); }
async function jsonBody(response: Response, limit: number): Promise<unknown> {
  if (!response.body) return cantonError("unexpected_canton_ledger_error");
  const reader = response.body.getReader(), chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const item = await reader.read();
      if (item.done) break;
      length += item.value.length;
      if (length > limit) { await reader.cancel(); return cantonError("unexpected_canton_ledger_error"); }
      chunks.push(item.value);
    }
    return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
  } catch { return cantonError("unexpected_canton_ledger_error"); }
  finally { reader.releaseLock(); }
}
export class CantonHttpLedger implements CantonLedger {
  readonly network: Network;
  private readonly base: string;
  private readonly fetcher: typeof fetch;
  constructor(private readonly options: CantonHttpOptions) {
    const url = new URL(options.url);
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.search || url.hash ||
        (options.timeoutMs !== undefined && (!Number.isSafeInteger(options.timeoutMs) || options.timeoutMs < 1)))
      cantonError("invalid_payment_requirements");
    this.base = url.toString().replace(/\/?$/, "/");
    this.network = options.network; this.fetcher = options.fetcher ?? fetch;
  }
  private async request(path: string, body?: unknown): Promise<unknown> {
    const token = typeof this.options.token === "function" ? await this.options.token() : this.options.token;
    const response = await this.fetcher(new URL(path, this.base), { method: body === undefined ? "GET" : "POST",
      headers: { accept: "application/json", ...(body === undefined ? {} : { "content-type": "application/json" }),
        ...(token ? { authorization: "Bearer " + token } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(this.options.timeoutMs ?? 15000),
      redirect: "error" });
    let data: unknown;
    try { data = await jsonBody(response, 4 * 1024 * 1024); }
    catch { if (response.ok) throw new CantonLedgerError("unreadable_response"); }
    if (!response.ok) {
      const code = isObject(data) && typeof data.code === "string" && ![401, 403, 429].includes(response.status) ? data.code : "http_" + response.status;
      const duplicate = code === "http_409" || /DUPLICATE|ALREADY_EXISTS/i.test(code);
      const refused = [400, 401, 403, 404, 413, 422, 429].includes(response.status);
      throw new CantonLedgerError(code, duplicate ? "duplicate" : refused ? "rejected" : "unknown");
    }
    return data;
  }
  async prepare(r: CantonPrepare): Promise<Uint8Array> {
    const result = object(await this.request("v2/interactive-submission/prepare", {
      ...(this.options.userId ? { userId: this.options.userId } : {}), commandId: r.commandId,
      actAs: [party(r.payer)], readAs: [], synchronizerId: party(r.synchronizer), hashingSchemeVersion: hashingScheme,
      commands: [{ ExerciseCommand: { templateId: r.interfaceId, contractId: r.factoryId,
        choice: "TransferFactory_Transfer", choiceArgument: r.choiceArgument } }], disclosedContracts: r.disclosedContracts,
      packageIdSelectionPreference: [], verboseHashing: false,
    }));
    if (result.hashingSchemeVersion !== hashingScheme) return cantonError("unexpected_canton_ledger_error");
    const bytes = binary(result.preparedTransaction, 65536), hash = binary(result.preparedTransactionHash, 32);
    const { decodePrepared, preparedHash } = await import("./hash.js");
    if (!preparedHash(decodePrepared(bytes)).equals(hash)) return cantonError("invalid_exact_canton_signature_invalid");
    return bytes;
  }
  async activeContracts(payer: string, synchronizer: string, templates: readonly string[]): Promise<Record<string, unknown>[]> {
    if (!templates.length || templates.length > 32) return cantonError("invalid_payment_requirements");
    const end = await this.ledgerEnd(synchronizer);
    if (!end.offset) return [];
    const data = await this.request("v2/state/active-contracts", { activeAtOffset: end.offset, eventFormat: {
      filtersByParty: { [party(payer)]: { cumulative: templates.map((templateId) => ({
        identifierFilter: { TemplateFilter: { value: { templateId } } },
      })) } }, verbose: true } });
    if (!Array.isArray(data) || data.length > 10000) return cantonError("unexpected_canton_ledger_error");
    return data.flatMap((x: unknown) => {
      const entry = object(x).contractEntry;
      if (!isObject(entry) || !isObject(entry.JsActiveContract)) return [];
      const active = entry.JsActiveContract;
      return active.synchronizerId === synchronizer && isObject(active.createdEvent) ? [active.createdEvent] : [];
    });
  }
  async ledgerEnd(synchronizer: string): Promise<CantonLedgerEnd> {
    const r = object(await this.request("v2/state/ledger-end?synchronizer_id=" + encodeURIComponent(party(synchronizer))));
    const result: CantonLedgerEnd = { offset: safeOffset(r.offset ?? 0) };
    if (Array.isArray(r.synchronizerTimes)) {
      for (const t of r.synchronizerTimes) if (isObject(t) && t.synchronizerId === synchronizer) {
        const n = timeMs(t.recordTime);
        if (n !== undefined) result.recordTime = n;
      }
    }
    return result;
  }
  async execute(s: CantonSubmission, feePayer: string): Promise<string> {
    const r = object(await this.request("v2/interactive-submission/executeAndWait", {
      preparedTransaction: s.preparedTransaction, hashingSchemeVersion: hashingScheme,
      submissionId: randomUUID(), deduplicationPeriod: { Empty: {} }, ...(this.options.userId ? { userId: this.options.userId } : {}), accountId: party(feePayer),
      partySignatures: { signatures: [{ party: party(s.payer), signatures: [{
        format: "SIGNATURE_FORMAT_CONCAT", signature: s.signature, signedBy: s.keyFingerprint,
        signingAlgorithmSpec: "SIGNING_ALGORITHM_SPEC_ED25519",
      }] }] },
    }));
    if (typeof r.updateId !== "string" || !r.updateId.length || r.updateId.length > 255)
      throw new CantonLedgerError("unreadable_response");
    return r.updateId;
  }
  async observe(payer: string, synchronizer: string, commandId: string, hash: string, offset: number,
    proof?: CantonObservationProof): Promise<CantonObservation> {
    const end = await this.ledgerEnd(synchronizer);
    const details = await this.request("v2/parties/" + encodeURIComponent(party(payer)));
    const local = isObject(details) && Array.isArray(details.partyDetails) &&
      details.partyDetails.some((x: unknown) => isObject(x) && x.party === payer && x.isLocal === true);
    let token: string | undefined, complete = local && offset <= end.offset, pages = 0;
    if (offset > end.offset) return { complete: false };
    do {
      if (++pages > 100) { complete = false; break; }
      const page = object(await this.request("v2/updates/get-updates-page", {
        beginOffsetExclusive: offset, endOffsetInclusive: end.offset, maxPageSize: 1000,
        updateFormat: { includeTransactions: { transactionShape: "TRANSACTION_SHAPE_LEDGER_EFFECTS",
          eventFormat: { filtersByParty: { [payer]: {} }, verbose: true } } },
        ...(token ? { pageToken: token } : {}),
      }));
      const updates = page.updates ?? [];
      if (!Array.isArray(updates)) { complete = false; break; }
      for (const raw of updates) {
        if (!isObject(raw) || !isObject(raw.update)) { complete = false; continue; }
        if (!Object.hasOwn(raw.update, "Transaction")) {
          if (!["OffsetCheckpoint", "Reassignment", "TopologyTransaction"].some((k) => Object.hasOwn(raw.update as object, k))) complete = false;
          continue;
        }
        if (!isObject(raw.update.Transaction) || !isObject(raw.update.Transaction.value)) { complete = false; continue; }
        const tx = raw.update.Transaction.value;
        if (tx.synchronizerId !== synchronizer) continue;
        const h = typeof tx.transactionHash === "string" ? tx.transactionHash : tx.externalTransactionHash;
        const match = typeof h === "string" && (h.toLowerCase() === hash || h === Buffer.from(hash, "hex").toString("base64"));
        const equivalent = h === undefined && tx.commandId === commandId && proof && matchesEffects(tx, proof);
        if ((match || equivalent) && typeof tx.updateId === "string" && tx.updateId.length && (!tx.commandId || tx.commandId === commandId))
          return { updateId: tx.updateId, complete: false, ...(end.recordTime === undefined ? {} : { recordTime: end.recordTime }) };
        if (tx.commandId === commandId || !tx.commandId) complete = false;
      }
      const next = typeof page.nextPageToken === "string" && page.nextPageToken ? page.nextPageToken : undefined;
      if (next && next === token) { complete = false; break; }
      if (!next) {
        try { if (safeOffset(page.highestPageOffsetInclusive) < end.offset) complete = false; }
        catch { complete = false; }
      }
      token = next;
    } while (token);
    return { complete, ...(end.recordTime === undefined ? {} : { recordTime: end.recordTime }) };
  }
}
export interface CantonFactory {
  factoryId: string;
  choiceContext: Record<string, unknown>;
  disclosedContracts: Record<string, unknown>[];
}
export interface CantonFactoryResolver {
  resolve(admin: string, choiceArguments: Record<string, unknown>): Promise<CantonFactory>;
}
export interface CantonRegistryOptions { urls: Readonly<Record<string, string>>; fetcher?: typeof fetch; timeoutMs?: number }
export class CantonHttpRegistry implements CantonFactoryResolver {
  constructor(private readonly options: CantonRegistryOptions) {}
  async resolve(admin: string, choiceArguments: Record<string, unknown>): Promise<CantonFactory> {
    const base = this.options.urls[party(admin)];
    if (!base) return cantonError("invalid_exact_canton_instrument_id_mismatch");
    const url = new URL(base.replace(/\/?$/, "/"));
    if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.search || url.hash)
      return cantonError("invalid_payment_requirements");
    const response = await (this.options.fetcher ?? fetch)(new URL("registry/transfer-instruction/v1/transfer-factory", url), {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ choiceArguments, excludeDebugFields: true }),
      signal: AbortSignal.timeout(this.options.timeoutMs ?? 15000), redirect: "error",
    });
    if (!response.ok) return cantonError("unexpected_canton_ledger_error");
    const r = object(await jsonBody(response, 1024 * 1024)), ctx = object(r.choiceContext);
    if (r.transferKind !== "direct" || typeof r.factoryId !== "string" || !isObject(ctx.choiceContextData) ||
        !Array.isArray(ctx.disclosedContracts) || ctx.disclosedContracts.some((v: unknown) => !isObject(v)))
      return cantonError("invalid_exact_canton_preapproval_missing");
    return { factoryId: r.factoryId, choiceContext: ctx.choiceContextData, disclosedContracts: ctx.disclosedContracts };
  }
}
export function cantonSubmission(bytes: Uint8Array, hash: Uint8Array, signature: Uint8Array, payer: string, publicKey: Uint8Array): CantonSubmission {
  return { preparedTransaction: Buffer.from(bytes).toString("base64"), hash: Buffer.from(hash).toString("hex"),
    signature: Buffer.from(signature).toString("base64"), payer: party(payer), keyFingerprint: cantonKeyFingerprint(publicKey) };
}
