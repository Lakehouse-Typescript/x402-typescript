import { TronWeb, utils } from "tronweb";
import type { Types } from "tronweb";
import { recoverAddress, serializeSignature } from "viem";
import type { Hex } from "viem";
import { privateKeyToAccount, sign } from "viem/accounts";
import { isObject } from "@x402-typescript/core";
import { evmHex, fail, hex, tronAddress, tronHex } from "./codec.js";
import type { TronCall, TronTypedData } from "./codec.js";

export interface TronSigner {
  address: string;
  signTypedData(data: TronTypedData): Promise<Hex>;
  signDigest(digest: Hex): Promise<Hex>;
}

export function tronPrivateKeySigner(privateKey: Hex): TronSigner {
  const account = privateKeyToAccount(hex(privateKey, 32));
  return {
    address: tronAddress(account.address),
    async signTypedData(data) { return account.signTypedData(data as never); },
    async signDigest(hash) { return serializeSignature(await sign({ hash, privateKey })); },
  };
}

export interface TronReceipt {
  id?: string;
  blockNumber?: number;
  receipt?: { result?: string };
  log?: { address?: string; topics?: string[]; data?: string }[];
}
export interface TronSubmission { id: string; transaction: unknown }
export interface TronTransport {
  chainId(): Promise<number>;
  blockTime(): Promise<number>;
  read(call: TronCall): Promise<Hex>;
  simulate(call: TronCall): Promise<{ energy: number }>;
  ready(energy: number): Promise<boolean>;
  prepare(call: TronCall): Promise<TronSubmission>;
  /** Throws a PaymentError only when the transaction was certainly not submitted. */
  broadcast(submission: TronSubmission): Promise<void>;
  receipt(id: string): Promise<TronReceipt | undefined>;
}

interface TronNode {
  request(path: string, body: object, method: "post"): Promise<unknown>;
}

/** The node, builder and broadcast operations used by this transport. */
export interface TronWebClient {
  fullNode: TronNode;
  solidityNode: TronNode;
  transactionBuilder: {
    triggerSmartContract(contract: string, selector: string, options: {
      txLocal: true; feeLimit: number; rawParameter: string;
    }, parameters: [], owner: string): Promise<{ transaction?: object; result?: { result?: boolean } }>;
  };
  trx: { sendRawTransaction(transaction: object): Promise<unknown> };
}
export interface TronRpcOptions {
  tronWeb: TronWebClient;
  jsonRpcUrl: string;
  signer: TronSigner;
  feeLimit: number;
  confirmation?: "solidified" | "included";
  fetch?: typeof fetch;
  headers?: Record<string, string>;
  timeoutMs?: number;
  bandwidthReserveSun?: number;
}

const refused = new Set(["SIGERROR", "CONTRACT_VALIDATE_ERROR", "CONTRACT_EXE_ERROR", "BANDWITH_ERROR", "TAPOS_ERROR",
  "TOO_BIG_TRANSACTION_ERROR", "TRANSACTION_EXPIRATION_ERROR", "SERVER_BUSY", "NO_CONNECTION", "BLOCK_UNSOLIDIFIED"]);

export class TronRpc implements TronTransport {
  private readonly owner: string;
  private readonly timeout: number;
  constructor(options: TronRpcOptions);
  constructor(private readonly options: Omit<TronRpcOptions, "tronWeb"> & { tronWeb: TronWeb }) {
    this.owner = tronHex(options.signer.address);
    this.timeout = options.timeoutMs ?? 15_000;
    if (!Number.isSafeInteger(options.feeLimit) || options.feeLimit < 1 || !Number.isSafeInteger(this.timeout) ||
        this.timeout < 1 || !Number.isSafeInteger(options.bandwidthReserveSun ?? 2_000_000) ||
        (options.bandwidthReserveSun ?? 2_000_000) < 0) return fail("invalid_payment_requirements");
    const url = new URL(options.jsonRpcUrl);
    if (!["https:", "http:"].includes(url.protocol)) return fail("invalid_payment_requirements");
  }

  private async full(path: string, payload: object): Promise<unknown> {
    try { return await this.options.tronWeb.fullNode.request(path, payload, "post"); }
    catch { return fail("chain_read_failed"); }
  }

  async chainId(): Promise<number> {
    try {
      const response = await (this.options.fetch ?? fetch)(this.options.jsonRpcUrl, {
        method: "POST", headers: { "content-type": "application/json", ...this.options.headers },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }),
        signal: AbortSignal.timeout(this.timeout),
      });
      const result: unknown = await response.json();
      if (!response.ok || !isObject(result) || typeof result.result !== "string" ||
          !/^0x[0-9a-fA-F]{1,8}$/.test(result.result)) return fail("chain_read_failed");
      return Number(BigInt(result.result));
    } catch { return fail("chain_read_failed"); }
  }

  async blockTime(): Promise<number> {
    const block = await this.full("wallet/getnowblock", {});
    const header = isObject(block) && isObject(block.block_header) && isObject(block.block_header.raw_data)
      ? block.block_header.raw_data : undefined;
    if (!header || !Number.isSafeInteger(header.timestamp) || (header.timestamp as number) < 1000) return fail("chain_time_unavailable");
    return Math.floor((header.timestamp as number) / 1000);
  }

  private async trigger(call: TronCall) {
    const result = await this.full("wallet/triggerconstantcontract", {
      owner_address: "41" + this.owner.slice(2), contract_address: "41" + tronHex(call.contract).slice(2),
      data: hex(call.data).slice(2), visible: false,
    });
    if (!isObject(result) || !isObject(result.result) || typeof result.result.result !== "boolean") return fail("chain_read_failed");
    if (!result.result.result || (isObject(result.transaction) && Array.isArray(result.transaction.ret) &&
        result.transaction.ret.some((item: unknown) => isObject(item) &&
          (item.ret === "FAILED" || (item.contractRet !== undefined && item.contractRet !== "SUCCESS"))))) return fail("simulation_reverted");
    return result;
  }

  async read(call: TronCall): Promise<Hex> {
    const result = await this.trigger(call).catch(() => fail("chain_read_failed"));
    if (!Array.isArray(result.constant_result) || result.constant_result.length !== 1 || typeof result.constant_result[0] !== "string") return fail("chain_read_failed");
    return hex("0x" + result.constant_result[0].replace(/^0x/i, ""));
  }

  async simulate(call: TronCall): Promise<{ energy: number }> {
    const result = await this.trigger(call);
    if (!Number.isSafeInteger(result.energy_used) || (result.energy_used as number) < 0) return fail("chain_read_failed");
    return { energy: result.energy_used as number };
  }

  async ready(energy: number): Promise<boolean> {
    const [account, resources, parameters] = await Promise.all([
      this.full("wallet/getaccount", { address: "41" + this.owner.slice(2), visible: false }),
      this.full("wallet/getaccountresource", { address: "41" + this.owner.slice(2), visible: false }),
      this.full("wallet/getchainparameters", {}),
    ]);
    if (!isObject(account) || typeof account.address !== "string" || account.address.toLowerCase() !== "41" + this.owner.slice(2) ||
        !isObject(resources) || !isObject(parameters) || !Array.isArray(parameters.chainParameter)) return false;
    const entry = parameters.chainParameter.find((item: unknown) => isObject(item) && item.key === "getEnergyFee");
    const price = isObject(entry) ? entry.value : undefined;
    const available = Math.max(0, Number(resources.EnergyLimit ?? 0) - Number(resources.EnergyUsed ?? 0));
    const balance = Number(account.balance ?? 0), reserve = this.options.bandwidthReserveSun ?? 2_000_000;
    if (![price, available, balance, energy].every((v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0)) return false;
    const required = Math.max(0, energy - available) * (price as number);
    return Number.isSafeInteger(required) && energy * (price as number) <= this.options.feeLimit && balance >= required + reserve;
  }

  async prepare(call: TronCall): Promise<TronSubmission> {
    const result = await this.options.tronWeb.transactionBuilder.triggerSmartContract(call.contract, call.selector,
      { txLocal: true, feeLimit: this.options.feeLimit, rawParameter: hex(call.data).slice(10) }, [], this.options.signer.address);
    const tx = result.transaction;
    if (!result.result?.result || !tx || !utils.transaction.txCheck(tx) || tx.visible || tx.raw_data.data ||
        tx.raw_data.fee_limit !== this.options.feeLimit || tx.raw_data.contract.length !== 1 ||
        !/^[0-9a-fA-F]{64}$/.test(tx.txID) || !/^[0-9a-fA-F]{4}$/.test(tx.raw_data.ref_block_bytes) ||
        !/^[0-9a-fA-F]{16}$/.test(tx.raw_data.ref_block_hash) || !Number.isSafeInteger(tx.raw_data.timestamp) ||
        !Number.isSafeInteger(tx.raw_data.expiration) || tx.raw_data.timestamp > Date.now() + 60_000 ||
        tx.raw_data.expiration <= Date.now() || tx.raw_data.expiration > Date.now() + 300_000) return fail("facilitator_unavailable");
    const contract = tx.raw_data.contract[0]!;
    const value = contract.parameter.value as unknown;
    if (contract.type !== "TriggerSmartContract" || contract.Permission_id || !isObject(value) ||
        typeof value.owner_address !== "string" || value.owner_address.toLowerCase() !== "41" + this.owner.slice(2) ||
        typeof value.contract_address !== "string" || value.contract_address.toLowerCase() !== "41" + tronHex(call.contract).slice(2) ||
        typeof value.data !== "string" || value.data.replace(/^0x/i, "").toLowerCase() !== call.data.slice(2) ||
        value.call_value || value.call_token_value || value.token_id) return fail("facilitator_unavailable");
    const id = tx.txID.toLowerCase(), digest = ("0x" + id) as Hex;
    const sig = hex(await this.options.signer.signDigest(digest), 65);
    try { if (evmHex(await recoverAddress({ hash: digest, signature: sig })) !== this.owner) return fail("facilitator_unavailable"); }
    catch { return fail("facilitator_unavailable"); }
    const transaction: Types.SignedTransaction<Types.TriggerSmartContract> = { ...tx, signature: [sig.slice(2)] };
    return { id, transaction };
  }

  async broadcast(submission: TronSubmission): Promise<void> {
    const tx = submission.transaction as Types.SignedTransaction;
    if (!tx || tx.txID.toLowerCase() !== submission.id || !utils.transaction.txCheck(tx)) return fail("facilitator_unavailable");
    const { result, code } = await this.options.tronWeb.trx.sendRawTransaction(tx) as { result?: boolean; code?: unknown };
    if (!result && refused.has(String(code))) return fail("facilitator_unavailable");
  }

  async receipt(id: string): Promise<TronReceipt | undefined> {
    if (!/^[0-9a-f]{64}$/.test(id)) return fail("invalid_payload");
    const path = this.options.confirmation === "included" ? "wallet" : "walletsolidity";
    let result: unknown;
    try {
      result = await (path === "wallet" ? this.options.tronWeb.fullNode : this.options.tronWeb.solidityNode)
        .request(path + "/gettransactioninfobyid", { value: id }, "post");
    } catch { return undefined; }
    if (!isObject(result) || result.Error || !result.id) return undefined;
    return result as TronReceipt;
  }
}
