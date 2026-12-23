import { isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";
import { address, assetId, fail, hex, integer, networkInfo, reference } from "./codec.js";
import type { CardanoNetwork, CardanoUtxo } from "./codec.js";

export interface CardanoEra { time: number; slot: number; slotLength: number; endTime?: number; endSlot?: number }
export class CardanoClock {
  constructor(readonly systemStart: number, readonly eras: readonly CardanoEra[]) {
    if (!Number.isSafeInteger(systemStart) || systemStart < 1 || !eras.length || eras.length > 64) return fail("invalid_network");
    for (let i = 0; i < eras.length; i++) {
      const e = eras[i]!, prev = eras[i - 1];
      if (![e.time, e.slot, e.slotLength].every(Number.isSafeInteger) || e.time < 0 || e.slot < 0 || e.slotLength < 1 ||
          (i === 0 && (e.time !== 0 || e.slot !== 0)) ||
          (prev && (e.time < prev.time || e.slot < prev.slot ||
            e.time - prev.time !== (e.slot - prev.slot) * prev.slotLength ||
            (prev.endTime !== undefined && prev.endTime !== e.time) ||
            (prev.endSlot !== undefined && prev.endSlot !== e.slot))) ||
          (e.endTime !== undefined && (e.endTime < e.time || e.endSlot === undefined ||
            e.endTime - e.time !== (e.endSlot - e.slot) * e.slotLength))) return fail("invalid_network");
    }
  }
  slotAt(ms: number): number {
    if (!Number.isSafeInteger(ms)) return fail("invalid_network");
    const t = ms / 1000 - this.systemStart;
    const era = [...this.eras].reverse().find((e) => t >= e.time);
    if (!era || (era.endTime !== undefined && t >= era.endTime)) return fail("invalid_network");
    const slot = era.slot + Math.floor((t - era.time) / era.slotLength);
    if (!Number.isSafeInteger(slot)) return fail("invalid_network");
    return slot;
  }
  timeAt(slot: number): number {
    if (!Number.isSafeInteger(slot) || slot < 0) return fail("invalid_network");
    const era = [...this.eras].reverse().find((e) => slot >= e.slot);
    if (!era || (era.endSlot !== undefined && slot >= era.endSlot)) return fail("invalid_network");
    const ms = (this.systemStart + era.time + (slot - era.slot) * era.slotLength) * 1000;
    if (!Number.isSafeInteger(ms)) return fail("invalid_network");
    return ms;
  }
}
export interface CardanoParameters {
  clock: CardanoClock; minFeeA: bigint; minFeeB: bigint; coinsPerUtxoByte: bigint; maxTxSize: number; maxValueSize: number;
}
export interface CardanoEvidence { hash: string; blockHash: string; height: number; valid: boolean }
export interface CardanoScript { type: "plutusV1" | "plutusV2" | "plutusV3"; code: string }
export interface CardanoTransport {
  network: CardanoNetwork;
  parameters(): Promise<CardanoParameters>;
  utxo(ref: string): Promise<CardanoUtxo | undefined>;
  utxos(address: string): Promise<CardanoUtxo[]>;
  transaction(hash: string): Promise<CardanoEvidence | undefined>;
  block(height: number): Promise<string | undefined>;
  tip(): Promise<number>;
  submit(bytes: Uint8Array): Promise<string>;
  script?(hash: string): Promise<CardanoScript | undefined>;
}
function number(value: unknown): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) return fail("facilitator_unavailable");
  return value;
}
function hash(value: unknown): string {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) return fail("facilitator_unavailable");
  return value;
}
function object(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return fail("facilitator_unavailable");
  return value;
}
function parseUtxo(value: unknown, tx: string, network: Network, listed = false): CardanoUtxo {
  const u = object(value);
  if (typeof u.address !== "string" || !Array.isArray(u.amount) ||
      (!listed && !Object.hasOwn(u, "consumed_by_tx")) || (Object.hasOwn(u, "consumed_by_tx") && u.consumed_by_tx !== null)) return fail("facilitator_unavailable");
  address(u.address, network);
  const amounts: Record<string, string> = {};
  for (const item of u.amount) {
    const a = object(item), unit = a.unit;
    if (typeof unit !== "string") return fail("facilitator_unavailable");
    const id = unit === "lovelace" ? unit : assetId(unit.slice(0, 56) + "." + unit.slice(56));
    if (Object.hasOwn(amounts, id)) return fail("facilitator_unavailable");
    amounts[id] = integer(a.quantity).toString();
  }
  return { ref: reference(tx + "#" + number(u.output_index)), address: u.address, amounts };
}
export interface BlockfrostOptions { network: CardanoNetwork; url: string; projectId: string; fetcher?: typeof fetch; timeoutMs?: number }
export class BlockfrostTransport implements CardanoTransport {
  readonly network: CardanoNetwork;
  private readonly fetcher: typeof fetch;
  private readonly base: string;
  private readonly timeout: number;
  constructor(private readonly options: BlockfrostOptions) {
    this.network = networkInfo(options.network).network;
    const url = new URL(options.url);
    if (!["https:", "http:"].includes(url.protocol) || !options.projectId) fail("invalid_payment_requirements");
    this.base = url.toString().replace(/\/?$/, "/");
    this.fetcher = options.fetcher ?? fetch; this.timeout = options.timeoutMs ?? 15000;
    if (!Number.isSafeInteger(this.timeout) || this.timeout < 1) return fail("invalid_payment_requirements");
  }
  private async request(path: string, body?: Uint8Array): Promise<unknown | undefined> {
    const response = await this.fetcher(new URL(path, this.base), { method: body ? "POST" : "GET",
      headers: { project_id: this.options.projectId, ...(body ? { "content-type": "application/cbor" } : {}) },
      ...(body ? { body: Buffer.from(body) } : {}), signal: AbortSignal.timeout(this.timeout) });
    if (response.status === 404 && !body) return undefined;
    if (!response.ok) return fail("facilitator_unavailable");
    return response.json();
  }
  async parameters(): Promise<CardanoParameters> {
    const [gen, rawEras, rawParams] = await Promise.all([this.request("genesis"), this.request("network/eras"), this.request("epochs/latest/parameters")]);
    const g = object(gen), p = object(rawParams);
    if (number(g.network_magic) !== networkInfo(this.network).magic || !Array.isArray(rawEras)) return fail("invalid_network");
    const eras = rawEras.map((raw): CardanoEra => {
      const e = object(raw), s = object(e.start), params = object(e.parameters);
      const end = e.end == null ? undefined : object(e.end);
      return { time: number(s.time), slot: number(s.slot), slotLength: number(params.slot_length),
        ...(end ? { endTime: number(end.time), endSlot: number(end.slot) } : {}) };
    });
    const result = { clock: new CardanoClock(number(g.system_start), eras), minFeeA: BigInt(number(p.min_fee_a)),
      minFeeB: BigInt(number(p.min_fee_b)), coinsPerUtxoByte: integer(p.coins_per_utxo_size, true),
      maxTxSize: number(p.max_tx_size), maxValueSize: Number(integer(p.max_val_size, true)) };
    if (!result.maxTxSize || !result.maxValueSize) return fail("facilitator_unavailable");
    return result;
  }
  async utxo(ref: string): Promise<CardanoUtxo | undefined> {
    const [tx, index] = reference(ref).split("#"), raw = await this.request("txs/" + tx + "/utxos");
    if (raw === undefined) return undefined;
    const data = object(raw);
    if (data.hash !== tx || !Array.isArray(data.outputs)) return fail("facilitator_unavailable");
    const output = data.outputs.find((u: unknown) => object(u).output_index === Number(index));
    if (!output) return undefined;
    const u = object(output);
    if (!Object.hasOwn(u, "consumed_by_tx")) return fail("facilitator_unavailable");
    return u.consumed_by_tx === null && u.collateral !== true ? parseUtxo(u, tx!, this.network) : undefined;
  }
  async utxos(owner: string): Promise<CardanoUtxo[]> {
    address(owner, this.network, true);
    const result: CardanoUtxo[] = [];
    for (let page = 1; page <= 100; page++) {
      const raw = await this.request("addresses/" + encodeURIComponent(owner) + "/utxos?count=100&page=" + page + "&order=asc");
      if (raw === undefined) return result;
      if (!Array.isArray(raw)) return fail("facilitator_unavailable");
      for (const item of raw) {
        const u = object(item);
        if (u.address !== owner) return fail("facilitator_unavailable");
        result.push(parseUtxo(u, hash(u.tx_hash), this.network, true));
      }
      if (raw.length < 100) return result;
    }
    return fail("facilitator_unavailable");
  }
  async transaction(id: string): Promise<CardanoEvidence | undefined> {
    const raw = await this.request("txs/" + hash(id));
    if (raw === undefined) return undefined;
    const t = object(raw);
    if (hash(t.hash) !== id || typeof t.valid_contract !== "boolean") return fail("facilitator_unavailable");
    return { hash: id, blockHash: hash(t.block), height: number(t.block_height), valid: t.valid_contract };
  }
  async block(height: number): Promise<string | undefined> {
    const raw = await this.request("blocks/" + number(height));
    if (raw === undefined) return undefined;
    const b = object(raw);
    if (number(b.height) !== height) return fail("facilitator_unavailable");
    return hash(b.hash);
  }
  async tip(): Promise<number> { return number(object(await this.request("blocks/latest")).height); }
  async submit(bytes: Uint8Array): Promise<string> { return hash(await this.request("tx/submit", bytes)); }
  async script(id: string): Promise<CardanoScript | undefined> {
    if (!/^[0-9a-f]{56}$/.test(id)) return fail();
    const [meta, data] = await Promise.all([this.request("scripts/" + id), this.request("scripts/" + id + "/cbor")]);
    if (meta === undefined || data === undefined) return undefined;
    const m = object(meta), d = object(data), type = m.type;
    if (type !== "plutusV1" && type !== "plutusV2" && type !== "plutusV3") return fail("invalid_payment_requirements");
    return { type, code: hex(d.cbor, 131072) };
  }
}
