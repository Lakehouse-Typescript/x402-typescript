import { createHash } from "node:crypto";
import { PreparedTransaction } from "@canton-network/core-ledger-proto";
import type {
  Create, DamlTransaction_Node, Exercise, Fetch, Identifier, Metadata, Value,
} from "@canton-network/core-ledger-proto";
import { PaymentError } from "@x402-typescript/core";

export function malformed(): never { throw new PaymentError("invalid_exact_canton_malformed_payload"); }
const purpose = Buffer.from([0, 0, 0, 48]);
const sha = (b: Uint8Array) => createHash("sha256").update(b).digest();
const join = (...b: Uint8Array[]) => Buffer.concat(b);
const byte = (n: number) => Buffer.from([n]);
function i32(n: number): Buffer {
  if (!Number.isInteger(n) || n < -2147483648 || n > 2147483647) return malformed();
  const b = Buffer.alloc(4); b.writeInt32BE(n); return b;
}
function i64(n: bigint | string): Buffer {
  try { const b = Buffer.alloc(8); b.writeBigInt64BE(BigInt(n)); return b; } catch { return malformed(); }
}
const sized = (v: Uint8Array) => join(i32(v.length), v);
const string = (v: string) => typeof v === "string" && Buffer.byteLength(v) <= 65536 ? sized(Buffer.from(v, "utf8")) : malformed();
function hex(v: string): Buffer {
  if (typeof v !== "string" || !v.length || v.length > 1024 || v.length % 2 || !/^[0-9a-f]+$/i.test(v)) return malformed();
  return sized(Buffer.from(v, "hex"));
}
function list<T>(values: readonly T[], encode: (v: T) => Uint8Array): Buffer {
  if (values.length > 1024) return malformed();
  return join(i32(values.length), ...values.map(encode));
}
function optional<T>(value: T | undefined, encode: (v: T) => Uint8Array): Buffer {
  return value === undefined ? byte(0) : join(byte(1), encode(value));
}
function identifier(id: Identifier | undefined): Buffer {
  if (!id || !id.packageId || !id.moduleName || !id.entityName) return malformed();
  return join(string(id.packageId), list(id.moduleName.split("."), string), list(id.entityName.split("."), string));
}
function value(v: Value | undefined, depth = 0): Buffer {
  if (!v || depth > 32) return malformed();
  const s = v.sum, nested = (x: Value | undefined) => value(x, depth + 1);
  switch (s.oneofKind) {
    case "unit": return byte(0);
    case "bool": return join(byte(1), byte(s.bool ? 1 : 0));
    case "int64": return join(byte(2), i64(s.int64));
    case "numeric": return join(byte(3), string(s.numeric));
    case "timestamp": return join(byte(4), i64(s.timestamp));
    case "date": return join(byte(5), i32(s.date));
    case "party": return join(byte(6), string(s.party));
    case "text": return join(byte(7), string(s.text));
    case "contractId": return join(byte(8), hex(s.contractId));
    case "optional": return join(byte(9), optional(s.optional.value, nested));
    case "list": return join(byte(10), list(s.list.elements, nested));
    case "textMap": return join(byte(11), list(s.textMap.entries, (e) => join(string(e.key), nested(e.value))));
    case "record": return join(byte(12), optional(s.record.recordId, identifier),
      list(s.record.fields, (f) => join(optional(f.label, string), nested(f.value))));
    case "variant": return join(byte(13), optional(s.variant.variantId, identifier), string(s.variant.constructor), nested(s.variant.value));
    case "enum": return join(byte(14), optional(s.enum.enumId, identifier), string(s.enum.constructor));
    case "genMap": return join(byte(15), list(s.genMap.entries, (e) => join(nested(e.key), nested(e.value))));
    default: return malformed();
  }
}
function seed(v: Uint8Array): Uint8Array { return v.length === 32 ? v : malformed(); }
function create(c: Create, s?: Uint8Array): Buffer {
  if (c.key) return malformed();
  return join(byte(1), string(c.lfVersion), byte(0), optional(s, seed), hex(c.contractId), string(c.packageName),
    identifier(c.templateId), value(c.argument), list(c.signatories, string), list(c.stakeholders, string));
}
function exercise(e: Exercise, s: Uint8Array, child: (id: string) => Uint8Array): Buffer {
  if (e.key || e.byKey || e.externalCallResults.length) return malformed();
  return join(byte(1), string(e.lfVersion), byte(1), seed(s), hex(e.contractId), string(e.packageName),
    identifier(e.templateId), list(e.signatories, string), list(e.stakeholders, string), list(e.actingParties, string),
    optional(e.interfaceId, identifier), string(e.choiceId), value(e.chosenValue), byte(e.consuming ? 1 : 0),
    optional(e.exerciseResult, (v) => value(v)), list(e.choiceObservers, string), list(e.children, child));
}
function fetch(f: Fetch): Buffer {
  if (f.key || f.byKey) return malformed();
  return join(byte(1), string(f.lfVersion), byte(2), hex(f.contractId), string(f.packageName), identifier(f.templateId),
    list(f.signatories, string), list(f.stakeholders, string), optional(f.interfaceId, identifier), list(f.actingParties, string));
}
interface Field { no: number; kind: string; T: number | (() => Descriptor); repeat: number; oneof?: string }
interface Descriptor { fields: readonly Field[] }
function wireBounds(bytes: Uint8Array): void {
  const start = performance.now(), decoder = new TextDecoder("utf-8", { fatal: true });
  let count = 0;
  function read(pos: number, end: number): [bigint, number] {
    let n = 0n;
    for (let i = 0; i < 10 && pos < end; i++) {
      const b = bytes[pos++]!; n |= BigInt(b & 127) << BigInt(i * 7);
      if (!(b & 128)) { if (i && b === 0) return malformed(); return [n, pos]; }
    }
    return malformed();
  }
  function scan(begin: number, end: number, type: Descriptor, depth: number): void {
    if (depth > 40 || performance.now() - start > 250) return malformed();
    const singular = new Set<number>(), oneof = new Set<string>();
    let p = begin;
    while (p < end) {
      if (++count > 20000) return malformed();
      const [tag, after] = read(p, end); p = after;
      if (tag > 0xffffffffn) return malformed();
      const no = Number(tag >> 3n), wire = Number(tag & 7n), field = type.fields.find((f) => f.no === no);
      if (!field || !no || (field.repeat === 0 && singular.has(no)) || (field.oneof && oneof.has(field.oneof))) return malformed();
      singular.add(no); if (field.oneof) oneof.add(field.oneof);
      const scalar = typeof field.T === "number" ? field.T : 0;
      const expected = field.kind === "message" || scalar === 9 || scalar === 12 ? 2 :
        [1, 6, 16].includes(scalar) ? 1 : [2, 7, 15].includes(scalar) ? 5 : 0;
      if (wire !== expected) return malformed();
      if (wire === 0) { [, p] = read(p, end); continue; }
      if (wire === 1 || wire === 5) { p += wire === 1 ? 8 : 4; if (p > end) return malformed(); continue; }
      const [length, next] = read(p, end);
      if (length > BigInt(end - next)) return malformed();
      const finish = next + Number(length);
      if (field.kind === "message") scan(next, finish, (field.T as () => Descriptor)(), depth + 1);
      else if (scalar === 9) { try { decoder.decode(bytes.subarray(next, finish)); } catch { return malformed(); } }
      p = finish;
    }
    if (p !== end) return malformed();
  }
  scan(0, bytes.length, PreparedTransaction as unknown as Descriptor, 0);
}
export function decodePrepared(bytes: Uint8Array): PreparedTransaction {
  if (!bytes.length || bytes.length > 65536) return malformed();
  try {
    wireBounds(bytes);
    const p = PreparedTransaction.fromBinary(bytes, { readUnknownField: "throw" });
    if (!p.transaction || !p.metadata || !p.metadata.submitterInfo || p.metadata.globalKeyMapping.length ||
        p.metadata.maxRecordTime !== undefined) return malformed();
    return p;
  } catch (e) { if (e instanceof PaymentError) throw e; return malformed(); }
}
export function preparedHash(p: PreparedTransaction): Buffer {
  try {
    const tx = p.transaction, meta = p.metadata;
    if (!tx || !meta?.submitterInfo || !tx.roots.length || tx.roots.length > 16 || !tx.nodes.length || tx.nodes.length > 256 ||
        tx.nodeSeeds.length > 256 || meta.inputContracts.length > 256 || meta.globalKeyMapping.length || meta.maxRecordTime !== undefined) return malformed();
    const nodes = new Map<string, DamlTransaction_Node>(), seeds = new Map<string, Uint8Array>();
    for (const n of tx.nodes) {
      if (!/^(?:0|[1-9][0-9]{0,8})$/.test(n.nodeId) || nodes.has(n.nodeId)) return malformed();
      nodes.set(n.nodeId, n);
    }
    for (const s of tx.nodeSeeds) {
      const id = String(s.nodeId);
      if (s.nodeId < 0 || seeds.has(id) || !nodes.has(id)) return malformed();
      seeds.set(id, seed(s.seed));
    }
    const visiting = new Set<string>(), used = new Set<string>();
    function node(id: string, depth = 0): Uint8Array {
      if (depth > 32 || visiting.has(id) || used.has(id)) return malformed();
      const n = nodes.get(id);
      if (n?.versionedNode.oneofKind !== "v1") return malformed();
      visiting.add(id); used.add(id);
      const k = n.versionedNode.v1.nodeType, child = (i: string) => node(i, depth + 1);
      let encoded: Uint8Array;
      switch (k.oneofKind) {
        case "create": encoded = create(k.create, seeds.get(id)); break;
        case "exercise": { const s = seeds.get(id); if (!s) return malformed(); encoded = exercise(k.exercise, s, child); break; }
        case "fetch": encoded = fetch(k.fetch); break;
        case "rollback": encoded = join(byte(1), byte(3), list(k.rollback.children, child)); break;
        default: return malformed();
      }
      visiting.delete(id); return sha(encoded);
    }
    const txHash = sha(join(purpose, string(tx.version), list(tx.roots, (id) => node(id))));
    if (used.size !== nodes.size) return malformed();
    const m = join(byte(1), list(meta.submitterInfo.actAs, string), string(meta.submitterInfo.commandId),
      string(meta.transactionUuid), i32(meta.mediatorGroup), string(meta.synchronizerId),
      optional(meta.minLedgerEffectiveTime, i64), optional(meta.maxLedgerEffectiveTime, i64), i64(meta.preparationTime),
      list(meta.inputContracts, (c) => {
        if (c.contract.oneofKind !== "v1") return malformed();
        return join(i64(c.createdAt), sha(create(c.contract.v1)));
      }));
    return sha(join(purpose, byte(2), txHash, sha(join(purpose, m))));
  } catch (e) { if (e instanceof PaymentError) throw e; return malformed(); }
}
