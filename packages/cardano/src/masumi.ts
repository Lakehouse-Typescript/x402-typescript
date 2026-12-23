import * as C from "@emurgo/cardano-serialization-lib-nodejs";
import { createHash, randomBytes } from "node:crypto";
import { link, mkdir, open, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import { Decoder, Encoder, Tag } from "cbor-x";
import lz from "lz-string";
import { canonical, equalRequirements, isObject, normalizeNetwork } from "@x402-typescript/core";
import type { Network, PaymentPayload, PaymentRequirements } from "@x402-typescript/core";
import { address, assetId, fail, hex, integer, networkInfo, paymentKey } from "./codec.js";
import { assertEscrow, defaultDeployment } from "./script.js";
import type { MasumiDeployment } from "./script.js";

const cbor = new Encoder({ useRecords: false, mapsAsObjects: false, tagUint8Array: false });
const decoder = new Decoder({ mapsAsObjects: false });
export const registryPolicy = "67ab0c92c4ac1610895a1c965ee50aba41a8f1513b15240723b3bd0b";
const sha = (v: Uint8Array | string) => createHash("sha256").update(v).digest("hex");
const prefixed = (prefix: string, value: unknown) => sha(prefix + canonical(value));
function closed(value: unknown, keys: readonly string[], required: readonly string[]): Record<string, unknown> {
  if (!isObject(value) || Object.keys(value).some((k) => !keys.includes(k)) || required.some((k) => !Object.hasOwn(value, k))) return fail("invalid_payment_requirements");
  return value;
}
function lower(value: unknown, min: number, max = min): string {
  if (typeof value !== "string" || value.length < min * 2 || value.length > max * 2 || !/^(?:[0-9a-f]{2})*$/.test(value)) return fail("invalid_payment_requirements");
  return value;
}
function jcs(value: unknown): string {
  const validate = (v: unknown, depth: number) => {
    if (depth > 64) return fail("invalid_payment_requirements");
    if (typeof v === "string" && /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/u.test(v)) return fail("invalid_payment_requirements");
    if (Array.isArray(v)) v.forEach((x) => validate(x, depth + 1));
    else if (isObject(v)) for (const [k, x] of Object.entries(v)) { validate(k, depth + 1); validate(x, depth + 1); }
  };
  validate(value, 0);
  return canonical(value);
}
export interface CommitmentInput {
  name: string; canonicalization: "jcs" | "raw"; mediaType?: string; content: unknown; includeContent?: boolean;
}
export interface CommitmentPart {
  name: string; canonicalization: "jcs" | "raw"; mediaType?: string; content?: unknown; digest: string;
}
export interface InputCommitment { version: "1"; algorithm: "sha256"; parts: CommitmentPart[]; digest: string }
function partDigest(type: "jcs" | "raw", content: unknown): string {
  if (type === "jcs") return sha(jcs(content));
  if (typeof content !== "string" || content.length > 131072 || !/^[A-Za-z0-9_-]*$/.test(content)) return fail("invalid_payment_requirements");
  const bytes = Buffer.from(content, "base64url");
  if (bytes.toString("base64url") !== content) return fail("invalid_payment_requirements");
  return sha(bytes);
}
function manifest(parts: CommitmentPart[]) {
  return { version: "1", algorithm: "sha256", parts: parts.map(({ content: _content, ...p }) => p) };
}
export function inputCommitment(inputs: readonly CommitmentInput[]): InputCommitment {
  if (!inputs.length || inputs.length > 32) return fail("invalid_payment_requirements");
  const names = new Set<string>();
  const parts = inputs.map((p): CommitmentPart => {
    if (!p.name || p.name.length > 128 || names.has(p.name) || !["jcs", "raw"].includes(p.canonicalization) ||
        (p.mediaType !== undefined && (typeof p.mediaType !== "string" || !p.mediaType.length || p.mediaType.length > 256))) return fail("invalid_payment_requirements");
    names.add(p.name);
    return { name: p.name, canonicalization: p.canonicalization, ...(p.mediaType ? { mediaType: p.mediaType } : {}),
      ...(p.includeContent === false ? {} : { content: p.content }), digest: partDigest(p.canonicalization, p.content) };
  });
  return { version: "1", algorithm: "sha256", parts, digest: prefixed("masumi:x402:input:v1\n", manifest(parts)) };
}
export type ResolveCommitment = (name: string, part: Readonly<CommitmentPart>) => unknown | Promise<unknown>;
export async function verifyCommitment(value: unknown, resolve?: ResolveCommitment, allowOmitted = false): Promise<{ commitment: InputCommitment; contents: Record<string, unknown> }> {
  const c = closed(value, ["version", "algorithm", "parts", "digest"], ["version", "algorithm", "parts", "digest"]);
  if (c.version !== "1" || c.algorithm !== "sha256" || !Array.isArray(c.parts) || !c.parts.length || c.parts.length > 32) return fail("invalid_payment_requirements");
  const parts: CommitmentPart[] = [], names = new Set<string>(), contents: Record<string, unknown> = Object.create(null);
  for (const raw of c.parts) {
    const p = closed(raw, ["name", "canonicalization", "mediaType", "content", "digest"], ["name", "canonicalization", "digest"]);
    if (typeof p.name !== "string" || !p.name.length || p.name.length > 128 || names.has(p.name) ||
        (p.canonicalization !== "jcs" && p.canonicalization !== "raw") ||
        (p.mediaType !== undefined && (typeof p.mediaType !== "string" || !p.mediaType.length || p.mediaType.length > 256))) return fail("invalid_payment_requirements");
    names.add(p.name);
    const part: CommitmentPart = { name: p.name, canonicalization: p.canonicalization, digest: lower(p.digest, 32),
      ...(p.mediaType === undefined ? {} : { mediaType: p.mediaType as string }), ...(Object.hasOwn(p, "content") ? { content: p.content } : {}) };
    if (!Object.hasOwn(p, "content") && !resolve && allowOmitted) { parts.push(part); continue; }
    const content = Object.hasOwn(p, "content") ? p.content : resolve ? await resolve(p.name, part) : fail("invalid_payment_requirements");
    if (partDigest(part.canonicalization, content) !== part.digest) return fail("invalid_payment_requirements");
    parts.push(part); contents[p.name] = content;
  }
  const digest = lower(c.digest, 32);
  if (digest !== prefixed("masumi:x402:input:v1\n", manifest(parts))) return fail("invalid_payment_requirements");
  return { commitment: { version: "1", algorithm: "sha256", parts, digest }, contents };
}
export interface MasumiTerms {
  version: "1"; paymentType: "Web3CardanoV2"; sellerAddress: string; sellerReturnAddress?: string;
  sellerNonce: string; buyerNonce: string; agentIdentifier?: string | null; inputHash: string;
  payByTime: string; submitResultTime: string; unlockTime: string; externalDisputeUnlockTime: string;
}
export interface MasumiRegistryEntry {
  network: Network; identifier: string; sellerAddress: string; endpoint: string; amount: string; asset: string; authorized: boolean;
}
export interface MasumiValidationOptions {
  allowedDeployments?: readonly MasumiDeployment[];
  resolveCommitment?: ResolveCommitment;
  /** Accept parts without content, as a facilitator that never saw the request must. Payers always resolve every part. */
  allowOmittedContent?: boolean;
  registry?: (identifier: string, network: Network) => Promise<MasumiRegistryEntry>;
}
export interface MasumiValidated {
  terms: MasumiTerms; commitment: InputCommitment; contents: Record<string, unknown>; key: string; signature: string;
  digest: string; deployment: MasumiDeployment;
}
function deployment(value: unknown, options: MasumiValidationOptions, network: Network): MasumiDeployment {
  if (value === undefined) {
    if (normalizeNetwork(network) === "cardano:preview") return fail("invalid_payment_requirements");
    return { ...defaultDeployment, adminVkeys: [...defaultDeployment.adminVkeys] };
  }
  const d = closed(value, ["requiredAdmins", "adminVkeys", "cooldownPeriod"], ["requiredAdmins", "adminVkeys", "cooldownPeriod"]);
  if (!Array.isArray(d.adminVkeys) || !d.adminVkeys.length || d.adminVkeys.length > 64) return fail("invalid_payment_requirements");
  const result = { requiredAdmins: integer(d.requiredAdmins, true).toString(), adminVkeys: d.adminVkeys.map((k) => lower(k, 28)),
    cooldownPeriod: integer(d.cooldownPeriod).toString() };
  if (BigInt(result.requiredAdmins) > BigInt(result.adminVkeys.length) ||
      (canonical(result) !== canonical(defaultDeployment) && !options.allowedDeployments?.some((v) => canonical(v) === canonical(result)))) return fail("invalid_payment_requirements");
  return result;
}
export function masumiTermsDigest(req: PaymentRequirements, terms: MasumiTerms): string {
  return prefixed("masumi:x402:terms:v1\n", { ...terms, scheme: req.scheme, assetTransferMethod: "masumi",
    network: normalizeNetwork(req.network), contractAddress: req.payTo, amount: req.amount, asset: req.asset, maxTimeoutSeconds: req.maxTimeoutSeconds });
}
export function masumiIdentifier(t: Pick<MasumiTerms, "sellerNonce" | "buyerNonce" | "agentIdentifier">, signature: string, key: string, contract: string): string {
  const text = [t.sellerNonce + (t.agentIdentifier || ""), t.buyerNonce, signature, key, contract].join(".");
  return Buffer.from(lz.compressToUint8Array(text)).toString("hex");
}
function coseKeySignature(keyHex: string, signatureHex: string, seller: C.Address, digest: string): void {
  try {
    const key: unknown = decoder.decode(Buffer.from(keyHex, "hex"));
    let sig: unknown = decoder.decode(Buffer.from(signatureHex, "hex"));
    if (sig instanceof Tag && sig.tag === 18) sig = sig.value;
    if (!(key instanceof Map) || [...key.keys()].some((k) => ![1, 2, 3, -1, -2].includes(k)) ||
        key.get(1) !== 1 || key.get(3) !== -8 || key.get(-1) !== 6 ||
        !(key.get(-2) instanceof Uint8Array) || key.get(-2).length !== 32 ||
        !Array.isArray(sig) || sig.length !== 4 || !(sig[0] instanceof Uint8Array) ||
        !(sig[1] instanceof Map) || !(sig[2] instanceof Uint8Array) || sig[2].length !== 32 ||
        !(sig[3] instanceof Uint8Array) || sig[3].length !== 64) return fail("invalid_payment_requirements");
    const protectedMap: unknown = decoder.decode(sig[0]), unprotected = sig[1] as Map<unknown, unknown>;
    if (!(protectedMap instanceof Map) || protectedMap.get(1) !== -8 ||
        !(protectedMap.get("address") instanceof Uint8Array) ||
        !Buffer.from(protectedMap.get("address")).equals(Buffer.from(seller.to_bytes())) ||
        unprotected.get("hashed") !== false || !Buffer.from(sig[2]).equals(Buffer.from(digest, "hex"))) return fail("invalid_payment_requirements");
    const keyKid = key.get(2), sigKid = protectedMap.get(4) ?? unprotected.get(4);
    if (keyKid !== undefined && sigKid !== undefined &&
        (!(keyKid instanceof Uint8Array) || !(sigKid instanceof Uint8Array) || !Buffer.from(keyKid).equals(Buffer.from(sigKid)))) return fail("invalid_payment_requirements");
    const publicKey = C.PublicKey.from_bytes(key.get(-2));
    const structure = cbor.encode(["Signature1", Buffer.from(sig[0]), Buffer.alloc(0), Buffer.from(digest, "hex")]);
    if (publicKey.hash().to_hex() !== paymentKey(seller) ||
        !publicKey.verify(structure, C.Ed25519Signature.from_bytes(sig[3]))) return fail("invalid_payment_requirements");
  } catch { return fail("invalid_payment_requirements"); }
}
export async function validateMasumi(req: PaymentRequirements, options: MasumiValidationOptions = {}, resource?: string): Promise<MasumiValidated> {
  const extra = closed(req.extra, ["assetTransferMethod", "inputCommitment", "terms", "referenceKey", "referenceSignature",
    "blockchainIdentifier", "deployment", "confirmationPolicy", "areFeesSponsored"],
    ["assetTransferMethod", "inputCommitment", "terms", "referenceKey", "referenceSignature", "blockchainIdentifier"]);
  if (extra.assetTransferMethod !== "masumi" || (extra.areFeesSponsored !== undefined && extra.areFeesSponsored !== false)) return fail("invalid_payment_requirements");
  if (extra.confirmationPolicy !== undefined) {
    const p = closed(extra.confirmationPolicy, ["l1Confirmations"], []);
    if (p.l1Confirmations !== undefined && (!Number.isSafeInteger(p.l1Confirmations) || (p.l1Confirmations as number) < -1 || (p.l1Confirmations as number) > 20)) return fail("invalid_payment_requirements");
  }
  const t = closed(extra.terms, ["version", "paymentType", "sellerAddress", "sellerReturnAddress", "sellerNonce", "buyerNonce", "agentIdentifier",
    "inputHash", "payByTime", "submitResultTime", "unlockTime", "externalDisputeUnlockTime"],
    ["version", "paymentType", "sellerAddress", "sellerNonce", "buyerNonce", "inputHash", "payByTime", "submitResultTime", "unlockTime", "externalDisputeUnlockTime"]);
  if (t.version !== "1" || t.paymentType !== "Web3CardanoV2" || typeof t.sellerAddress !== "string" ||
      (t.sellerReturnAddress !== undefined && typeof t.sellerReturnAddress !== "string") ||
      (t.agentIdentifier !== undefined && t.agentIdentifier !== null && typeof t.agentIdentifier !== "string")) return fail("invalid_payment_requirements");
  const seller = address(t.sellerAddress, req.network, true);
  if (t.sellerReturnAddress !== undefined) address(t.sellerReturnAddress, req.network, true);
  lower(t.sellerNonce, 32);
  const bn = lower(t.buyerNonce, 0, 13);
  if (bn.length && bn.length < 14) return fail("invalid_payment_requirements");
  const agent = t.agentIdentifier == null ? "" : lower(t.agentIdentifier, 0, 60);
  if (agent && !agent.startsWith(registryPolicy)) return fail("invalid_payment_requirements");
  const times = [t.payByTime, t.submitResultTime, t.unlockTime, t.externalDisputeUnlockTime].map((v) => integer(v, true));
  if (times[1]! < times[0]! + 300000n || times[2]! < times[1]! + 900000n || times[3]! < times[2]! + 900000n) return fail("invalid_payment_requirements");
  const { commitment, contents } = await verifyCommitment(extra.inputCommitment, options.resolveCommitment, options.allowOmittedContent);
  if (lower(t.inputHash, 32) !== commitment.digest) return fail("invalid_payment_requirements");
  const terms = t as unknown as MasumiTerms, key = lower(extra.referenceKey, 1, 4096), signature = lower(extra.referenceSignature, 16, 8192);
  const d = deployment(extra.deployment, options, req.network);
  assertEscrow(req, req.network, d);
  const digest = masumiTermsDigest(req, terms);
  coseKeySignature(key, signature, seller, digest);
  if (lower(extra.blockchainIdentifier, 1, 32768) !== masumiIdentifier(terms, signature, key, req.payTo)) return fail("invalid_payment_requirements");
  if (agent) {
    if (!options.registry || !resource) return fail("invalid_payment_requirements");
    const entry = await options.registry(agent, normalizeNetwork(req.network));
    if (!entry.authorized || normalizeNetwork(entry.network) !== normalizeNetwork(req.network) || entry.identifier !== agent ||
        entry.sellerAddress !== terms.sellerAddress || entry.endpoint !== resource || entry.amount !== req.amount || assetId(entry.asset) !== req.asset) return fail("invalid_payment_requirements");
  }
  return { terms, commitment, contents, key, signature, digest, deployment: d };
}
export function masumiKeySigner(privateKey: C.PrivateKey, sellerAddress: string, network: Network) {
  const seller = address(sellerAddress, network, true), publicKey = privateKey.to_public();
  if (publicKey.hash().to_hex() !== paymentKey(seller)) return fail("invalid_payment_requirements");
  return async (digest: string) => {
    const payload = Buffer.from(lower(digest, 32), "hex"), protectedBytes = cbor.encode(new Map<unknown, unknown>([[1, -8], ["address", Buffer.from(seller.to_bytes())]]));
    const signature = privateKey.sign(cbor.encode(["Signature1", protectedBytes, Buffer.alloc(0), payload]));
    return { key: cbor.encode(new Map<unknown, unknown>([[1, 1], [3, -8], [-1, 6], [-2, Buffer.from(publicKey.as_bytes())]])).toString("hex"),
      signature: cbor.encode([protectedBytes, new Map([["hashed", false]]), payload, Buffer.from(signature.to_bytes())]).toString("hex") };
  };
}

export interface MasumiIssued { requirements: PaymentRequirements; resource?: string }
export interface MasumiIssuanceStore {
  insert(digest: string, record: MasumiIssued): Promise<MasumiIssued>;
  get(digest: string): Promise<MasumiIssued | undefined>;
  claim(digest: string, transaction: string): Promise<boolean>;
}
export class MemoryMasumiIssuanceStore implements MasumiIssuanceStore {
  private readonly records = new Map<string, MasumiIssued>();
  private readonly claims = new Map<string, string>();
  constructor(private readonly capacity = 10000) {}
  async insert(digest: string, record: MasumiIssued): Promise<MasumiIssued> {
    const key = lower(digest, 32), old = this.records.get(key);
    if (old) return structuredClone(old);
    if (this.records.size >= this.capacity) return fail("issuer_capacity_exceeded");
    this.records.set(key, structuredClone(record)); return structuredClone(record);
  }
  async get(digest: string): Promise<MasumiIssued | undefined> {
    const r = this.records.get(lower(digest, 32)); return r && structuredClone(r);
  }
  async claim(digest: string, transaction: string): Promise<boolean> {
    const key = lower(digest, 32), tx = lower(transaction, 32);
    if (!this.records.has(key)) return false;
    const old = this.claims.get(key);
    if (old && old !== tx) return false;
    this.claims.set(key, tx); return true;
  }
}
export class FileMasumiIssuanceStore implements MasumiIssuanceStore {
  constructor(private readonly directory: string) {}
  private path(digest: string, suffix: string) { return join(this.directory, lower(digest, 32) + suffix); }
  private async read(path: string): Promise<unknown | undefined> {
    try { return JSON.parse(await readFile(path, "utf8")) as unknown; }
    catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw e; }
  }
  private async insertFile(path: string, data: unknown): Promise<boolean> {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    const temporary = path + "." + randomBytes(16).toString("hex") + ".tmp";
    const file = await open(temporary, "wx", 0o600);
    try {
      try { await file.writeFile(JSON.stringify(data), "utf8"); await file.sync(); } finally { await file.close(); }
      try { await link(temporary, path); }
      catch (e) { if ((e as NodeJS.ErrnoException).code === "EEXIST") return false; throw e; }
      const dir = await open(this.directory, "r");
      try { await dir.sync(); } finally { await dir.close(); }
      return true;
    } finally { await unlink(temporary).catch(() => undefined); }
  }
  async insert(digest: string, record: MasumiIssued): Promise<MasumiIssued> {
    await this.insertFile(this.path(digest, ".json"), record);
    return await this.get(digest) ?? fail("issuer_unavailable");
  }
  async get(digest: string): Promise<MasumiIssued | undefined> {
    const value = await this.read(this.path(digest, ".json"));
    if (value === undefined) return undefined;
    if (!isObject(value) || !isObject(value.requirements) ||
        (value.resource !== undefined && typeof value.resource !== "string")) return fail("issuer_unavailable");
    return value as unknown as MasumiIssued;
  }
  async claim(digest: string, transaction: string): Promise<boolean> {
    const tx = lower(transaction, 32), path = this.path(digest, ".claim");
    if (!await this.get(digest)) return false;
    if (await this.insertFile(path, tx)) return true;
    return await this.read(path) === tx;
  }
}
export interface MasumiIssueOptions {
  network: Network; asset: string; amount: string; maxTimeoutSeconds: number; sellerAddress: string;
  sellerReturnAddress?: string; buyerNonce?: string; agentIdentifier?: string | null; deployment?: MasumiDeployment;
  confirmationPolicy?: { l1Confirmations: number }; resource?: string;
  payByTime: string; submitResultTime: string; unlockTime: string; externalDisputeUnlockTime: string;
  parts: readonly CommitmentInput[];
  sign(digest: string): Promise<{ key: string; signature: string }>;
}
export class MasumiIssuer {
  constructor(private readonly store: MasumiIssuanceStore, private readonly validation: MasumiValidationOptions = {},
    private readonly now: () => number = Date.now) {}
  async issue(o: MasumiIssueOptions): Promise<PaymentRequirements> {
    const n = networkInfo(o.network), d = o.deployment ?? defaultDeployment as MasumiDeployment;
    const { masumiScriptHash } = await import("./script.js");
    const payTo = C.EnterpriseAddress.new(n.id, C.Credential.from_scripthash(C.ScriptHash.from_hex(masumiScriptHash(d)))).to_address().to_bech32();
    const current = this.now(), by = integer(o.payByTime, true), submit = integer(o.submitResultTime, true);
    if (!Number.isSafeInteger(current) || by <= BigInt(current) || by > BigInt(current) + BigInt(o.maxTimeoutSeconds) * 1000n ||
        submit < BigInt(current) + 900000n) return fail("invalid_payment_requirements");
    const commitment = inputCommitment(o.parts);
    const terms: MasumiTerms = { version: "1", paymentType: "Web3CardanoV2", sellerAddress: o.sellerAddress,
      ...(o.sellerReturnAddress === undefined ? {} : { sellerReturnAddress: o.sellerReturnAddress }),
      sellerNonce: randomBytes(32).toString("hex"), buyerNonce: o.buyerNonce ?? "",
      ...(o.agentIdentifier === undefined ? {} : { agentIdentifier: o.agentIdentifier }), inputHash: commitment.digest,
      payByTime: o.payByTime, submitResultTime: o.submitResultTime, unlockTime: o.unlockTime,
      externalDisputeUnlockTime: o.externalDisputeUnlockTime };
    const req: PaymentRequirements = { scheme: "exact", network: n.network, asset: assetId(o.asset), amount: o.amount,
      maxTimeoutSeconds: o.maxTimeoutSeconds, payTo, extra: { assetTransferMethod: "masumi", inputCommitment: commitment, terms,
        ...(o.deployment ? { deployment: o.deployment } : {}),
        ...(o.confirmationPolicy ? { confirmationPolicy: o.confirmationPolicy } : {}) } };
    const digest = masumiTermsDigest(req, terms), sig = await o.sign(digest);
    Object.assign(req.extra!, { referenceKey: sig.key, referenceSignature: sig.signature,
      blockchainIdentifier: masumiIdentifier(terms, sig.signature, sig.key, payTo) });
    const resolveCommitment: ResolveCommitment = (name) => o.parts.find((p) => p.name === name)?.content;
    await validateMasumi(req, { ...this.validation, resolveCommitment }, o.resource);
    return (await this.store.insert(digest, { requirements: req, ...(o.resource ? { resource: o.resource } : {}) })).requirements;
  }
  async restore(payment: PaymentPayload, resource?: string): Promise<PaymentRequirements> {
    if (payment.x402Version !== 2 || payment.accepted.extra?.assetTransferMethod !== "masumi" ||
        !isObject(payment.accepted.extra.terms)) return fail("invalid_payment_requirements");
    const digest = masumiTermsDigest(payment.accepted, payment.accepted.extra.terms as unknown as MasumiTerms);
    const issued = await this.store.get(digest);
    if (!issued || !equalRequirements(issued.requirements, payment.accepted) ||
        (issued.resource !== undefined && issued.resource !== resource)) return fail("invalid_payment_requirements");
    return issued.requirements;
  }
  async bind(payment: PaymentPayload, parts: readonly CommitmentInput[], buyerNonce = "", resource?: string): Promise<string> {
    if (payment.x402Version !== 2 || payment.accepted.extra?.assetTransferMethod !== "masumi") return fail("invalid_payment_requirements");
    const req = payment.accepted, raw = req.extra?.terms;
    if (!isObject(raw)) return fail("invalid_payment_requirements");
    const terms = raw as unknown as MasumiTerms, digest = masumiTermsDigest(req, terms);
    const issued = await this.store.get(digest);
    if (!issued || !equalRequirements(issued.requirements, req) || (issued.resource !== undefined && issued.resource !== resource) ||
        terms.buyerNonce !== buyerNonce || inputCommitment(parts).digest !== terms.inputHash) return fail("invalid_payment_requirements");
    const { parseCardanoTx, reference } = await import("./codec.js");
    const tx = parseCardanoTx(payment.payload.transaction, req.network), nonce = reference(payment.payload.nonce);
    if (!tx.inputs.includes(nonce) || !await this.store.claim(digest, tx.id)) return fail("duplicate_settlement");
    return tx.id;
  }
}
