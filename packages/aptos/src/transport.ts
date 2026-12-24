import { PaymentError } from "@x402-typescript/core";
import { address, fail, nodeAddress } from "./codec.js";

export interface AptosLedger {
  chainId: number;
  timestamp: number;
}

export interface AptosAccountState {
  sequence: bigint;
  authenticationKey: string;
}

export interface AptosEvent {
  type: string;
  data: Record<string, unknown>;
}

export interface AptosExecution {
  hash: string;
  state: "pending" | "success" | "failed";
  events: AptosEvent[];
}

export interface AptosStoreState {
  owner: string;
  asset: string;
}

export interface AptosTransport {
  ledger(): Promise<AptosLedger>;
  account(address: string): Promise<AptosAccountState>;
  balance(owner: string, asset: string): Promise<bigint>;
  gasPrice(): Promise<bigint>;
  store(address: string): Promise<AptosStoreState>;
  simulate(transaction: Uint8Array): Promise<{ success: boolean; events: AptosEvent[] }>;
  submit(transaction: Uint8Array): Promise<string>;
  transaction(hash: string): Promise<AptosExecution | undefined>;
}

type RecordValue = Record<string, unknown>;

function object(value: unknown): RecordValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail("response");
  return value as RecordValue;
}

function integer(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]*)$/.test(value) || value.length > 30) return fail("response");
  return BigInt(value);
}

function events(value: unknown): AptosEvent[] {
  if (!Array.isArray(value) || value.length > 1024) return fail("response");
  return value.map((item) => {
    const event = object(item);
    if (typeof event.type !== "string") return fail("response");
    return { type: event.type, data: object(event.data) };
  });
}

export class AptosRestTransport implements AptosTransport {
  private readonly base: string;

  constructor(url: string, private readonly fetcher: typeof fetch = fetch, private readonly timeoutMs = 10_000) {
    const target = new URL(url);
    if (!["http:", "https:"].includes(target.protocol) || target.username || target.password || target.search || target.hash ||
        !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) fail("configuration");
    this.base = target.toString().replace(/\/$/, "");
  }

  private async request(path: string, body?: Uint8Array | RecordValue, missing = false): Promise<unknown> {
    const binary = body instanceof Uint8Array;
    const response = await this.fetcher(this.base + path, {
      method: body === undefined ? "GET" : "POST",
      ...(body === undefined ? {} : { headers: { "content-type": binary ? "application/x.aptos.signed_transaction+bcs" : "application/json" },
        body: binary ? new Uint8Array(body) : JSON.stringify(body) }),
      redirect: "error", signal: AbortSignal.timeout(this.timeoutMs),
    });
    if (missing && response.status === 404) return undefined;
    if (!response.ok) throw new PaymentError("aptos_rpc_error", "Aptos RPC returned HTTP " + response.status);
    return response.json();
  }

  async ledger(): Promise<AptosLedger> {
    const data = object(await this.request(""));
    if (typeof data.chain_id !== "number" || !Number.isSafeInteger(data.chain_id)) return fail("response");
    const timestamp = Number(integer(data.ledger_timestamp) / 1_000_000n);
    if (!Number.isSafeInteger(timestamp)) return fail("response");
    return { chainId: data.chain_id, timestamp };
  }

  async account(value: string): Promise<AptosAccountState> {
    const data = object(await this.request("/accounts/" + address(value)));
    return { sequence: integer(data.sequence_number), authenticationKey: nodeAddress(data.authentication_key) };
  }

  async balance(owner: string, asset: string): Promise<bigint> {
    const result = await this.request("/view", { function: "0x1::primary_fungible_store::balance",
      type_arguments: ["0x1::object::ObjectCore"], arguments: [address(owner), address(asset)] });
    if (!Array.isArray(result) || result.length !== 1) return fail("response");
    return integer(result[0]);
  }

  async gasPrice(): Promise<bigint> {
    const data = object(await this.request("/estimate_gas_price"));
    if (typeof data.gas_estimate !== "number" || !Number.isSafeInteger(data.gas_estimate) || data.gas_estimate < 1) return fail("response");
    return BigInt(data.gas_estimate);
  }

  async store(value: string): Promise<AptosStoreState> {
    const path = "/accounts/" + address(value) + "/resource/";
    const [core, store] = await Promise.all([
      this.request(path + "0x1::object::ObjectCore"), this.request(path + "0x1::fungible_asset::FungibleStore"),
    ]);
    const owner = object(object(core).data).owner;
    const metadata = object(object(store).data).metadata;
    return { owner: nodeAddress(owner), asset: nodeAddress(object(metadata).inner) };
  }

  async simulate(transaction: Uint8Array): Promise<{ success: boolean; events: AptosEvent[] }> {
    const result = await this.request("/transactions/simulate", transaction);
    if (!Array.isArray(result) || result.length !== 1) return fail("response");
    const data = object(result[0]);
    return { success: data.success === true, events: events(data.events) };
  }

  async submit(transaction: Uint8Array): Promise<string> {
    const data = object(await this.request("/transactions", transaction));
    if (typeof data.hash !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(data.hash)) return fail("response");
    return data.hash.toLowerCase();
  }

  async transaction(hash: string): Promise<AptosExecution | undefined> {
    if (!/^0x[0-9a-fA-F]{64}$/.test(hash)) return fail("hash");
    const result = await this.request("/transactions/by_hash/" + hash, undefined, true);
    if (result === undefined) return undefined;
    const data = object(result);
    if (typeof data.hash !== "string" || data.hash.toLowerCase() !== hash.toLowerCase()) return fail("response");
    if (data.type === "pending_transaction") return { hash: hash.toLowerCase(), state: "pending", events: [] };
    if (data.type !== "user_transaction" || typeof data.success !== "boolean") return fail("response");
    return { hash: hash.toLowerCase(), state: data.success ? "success" : "failed", events: events(data.events) };
  }
}
