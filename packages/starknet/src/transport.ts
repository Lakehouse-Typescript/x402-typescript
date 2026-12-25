import { Account, hash, transaction } from "starknet";
import type { Call } from "starknet";
import type { StarknetCall } from "./codec.js";
import { isObject } from "@x402-typescript/core";
import { address, chains, fail, felt } from "./codec.js";
import type { Network } from "@x402-typescript/core";

export class StarknetRpcError extends Error {
  constructor(readonly rpcCode: number) { super("Starknet RPC error"); }
}
export interface StarknetSubmission { id: string; transaction: Record<string, unknown> }
export interface StarknetExecutor {
  address: string;
  build(call: StarknetCall): Promise<StarknetSubmission>;
}
export interface StarknetEvent { from_address?: string; keys?: string[]; data?: string[] }
export interface StarknetReceipt {
  transaction_hash?: string; block_number?: number; finality_status?: string; execution_status?: string; events?: StarknetEvent[];
}
export interface StarknetTransport {
  chainId(): Promise<string>;
  classHash(account: string): Promise<string>;
  call(account: string, entrypoint: string, calldata: string[]): Promise<string[]>;
  simulate(tx: StarknetSubmission): Promise<unknown>;
  broadcast(tx: StarknetSubmission): Promise<void>;
  receipt(id: string): Promise<StarknetReceipt | undefined>;
}

export class StarknetRpc implements StarknetTransport {
  constructor(private readonly url: string, private readonly fetcher: typeof fetch = fetch, private readonly timeoutMs = 15_000) {
    if (!["https:", "http:"].includes(new URL(url).protocol) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) return fail("invalid_payment_requirements");
  }
  private async request(method: string, params: object): Promise<unknown> {
    try {
      const response = await this.fetcher(this.url, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(this.timeoutMs) });
      const body: unknown = await response.json();
      if (!response.ok || !isObject(body) || body.id !== 1) throw new Error();
      if (isObject(body.error) && typeof body.error.code === "number") throw new StarknetRpcError(body.error.code);
      if (!Object.hasOwn(body, "result")) throw new Error();
      return body.result;
    } catch (error) {
      if (error instanceof StarknetRpcError) throw error;
      throw new StarknetRpcError(-1);
    }
  }
  async chainId(): Promise<string> {
    const value = await this.request("starknet_chainId", {});
    if (typeof value !== "string") throw new StarknetRpcError(-1);
    felt(value);
    return value;
  }
  async classHash(account: string): Promise<string> {
    const value = await this.request("starknet_getClassHashAt", { block_id: "latest", contract_address: address(account) });
    if (typeof value !== "string" || !felt(value)) throw new StarknetRpcError(-1);
    return value;
  }
  async call(account: string, entrypoint: string, calldata: string[]): Promise<string[]> {
    const value = await this.request("starknet_call", { block_id: "latest", request: {
      contract_address: address(account), entry_point_selector: hash.getSelectorFromName(entrypoint), calldata,
    } });
    if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) throw new StarknetRpcError(-1);
    return value as string[];
  }
  async simulate(tx: StarknetSubmission): Promise<unknown> {
    return this.request("starknet_simulateTransactions", { block_id: "latest", transactions: [tx.transaction],
      simulation_flags: ["SKIP_VALIDATE", "SKIP_FEE_CHARGE"] });
  }
  async broadcast(tx: StarknetSubmission): Promise<void> {
    const result = await this.request("starknet_addInvokeTransaction", { invoke_transaction: tx.transaction });
    if (!isObject(result) || typeof result.transaction_hash !== "string" || felt(result.transaction_hash) !== felt(tx.id)) throw new StarknetRpcError(-1);
  }
  async receipt(id: string): Promise<StarknetReceipt | undefined> {
    try {
      const value = await this.request("starknet_getTransactionReceipt", { transaction_hash: id });
      if (!isObject(value)) throw new StarknetRpcError(-1);
      return value as StarknetReceipt;
    } catch (error) {
      if (error instanceof StarknetRpcError && error.rpcCode === 29) return undefined;
      throw error;
    }
  }
}

export type StarknetResourceBounds = Record<"l1_gas" | "l2_gas" | "l1_data_gas", {
  max_amount: bigint;
  max_price_per_unit: bigint;
}>;
type Bounds = StarknetResourceBounds;

export interface StarknetAccount {
  readonly address: string;
  readonly cairoVersion?: string | undefined;
  readonly provider: { getChainId(): Promise<string> };
  getSignedTransaction(calls: StarknetCall | StarknetCall[], options?: { resourceBounds?: Bounds }): Promise<object>;
}
function boundsCost(bounds: Bounds): bigint {
  let total = 0n;
  for (const name of ["l1_gas", "l2_gas", "l1_data_gas"] as const) {
    const item = bounds[name];
    if (!item || typeof item.max_amount !== "bigint" || typeof item.max_price_per_unit !== "bigint" ||
        item.max_amount < 0n || item.max_price_per_unit < 0n || item.max_amount >= 1n << 64n ||
        item.max_price_per_unit >= 1n << 128n) return fail("invalid_payment_requirements");
    total += item.max_amount * item.max_price_per_unit;
  }
  return total;
}

export class StarknetAccountExecutor implements StarknetExecutor {
  readonly address: string;
  constructor(account: StarknetAccount, network: Network, bounds: Bounds, maxFeeFri: bigint);
  constructor(private readonly account: Account, private readonly network: Network, private readonly bounds: Bounds, maxFeeFri: bigint) {
    this.address = address(account.address);
    if (!chains[network] || maxFeeFri < 1n || boundsCost(bounds) > maxFeeFri) return fail("invalid_payment_requirements");
  }
  build(call: StarknetCall): Promise<StarknetSubmission>;
  async build(call: Call): Promise<StarknetSubmission> {
    const chain = chains[this.network]!;
    if (felt(await this.account.provider.getChainId()) !== felt(chain)) return fail("invalid_network");
    const tx = await this.account.getSignedTransaction([call], { resourceBounds: this.bounds, tip: 0, paymasterData: [],
      accountDeploymentData: [], blockIdentifier: "latest" });
    if (tx.version !== "0x3" || address(tx.sender_address) !== this.address || BigInt(tx.tip) !== 0n ||
        tx.paymaster_data.length || tx.account_deployment_data.length || tx.proof_facts?.length ||
        tx.nonce_data_availability_mode !== "L1" || tx.fee_data_availability_mode !== "L1" || !this.account.cairoVersion) return fail("facilitator_unavailable");
    const expected = transaction.getExecuteCalldata([call], this.account.cairoVersion);
    if (tx.calldata.length !== expected.length || tx.calldata.some((v, i) => felt(v) !== felt(expected[i]))) return fail("facilitator_unavailable");
    const actual: Bounds = {
      l1_gas: { max_amount: BigInt(tx.resource_bounds.l1_gas.max_amount), max_price_per_unit: BigInt(tx.resource_bounds.l1_gas.max_price_per_unit) },
      l2_gas: { max_amount: BigInt(tx.resource_bounds.l2_gas.max_amount), max_price_per_unit: BigInt(tx.resource_bounds.l2_gas.max_price_per_unit) },
      l1_data_gas: { max_amount: BigInt(tx.resource_bounds.l1_data_gas.max_amount), max_price_per_unit: BigInt(tx.resource_bounds.l1_data_gas.max_price_per_unit) },
    };
    for (const name of ["l1_gas", "l2_gas", "l1_data_gas"] as const) {
      if (actual[name].max_amount > this.bounds[name].max_amount ||
          actual[name].max_price_per_unit > this.bounds[name].max_price_per_unit) return fail("facilitator_unavailable");
    }
    const id = hash.calculateInvokeTransactionHash({ senderAddress: this.address, version: "0x3", compiledCalldata: tx.calldata,
      chainId: chain as never, nonce: tx.nonce, accountDeploymentData: [], nonceDataAvailabilityMode: 0, feeDataAvailabilityMode: 0,
      resourceBounds: actual, tip: 0, paymasterData: [] });
    return { id: "0x" + felt(id).toString(16), transaction: tx };
  }
}
