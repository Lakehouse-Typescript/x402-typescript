import {
  AccountId, AccountInfoQuery, ContractExecuteTransaction, Hbar, TokenId, TokenInfoQuery, TokenType, Transaction,
  TransactionId, TransactionRecordQuery,
} from "@hiero-ledger/sdk";
import type { Client, Key, TransactionRecord } from "@hiero-ledger/sdk";
import { isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";
import { chainIds, entity, fail, hbar } from "./codec.js";
import type { HederaChange } from "./codec.js";

export interface HederaAccount {
  key: Key;
  balance: bigint;
  tokenBalance?: bigint;
  associated?: boolean;
  freeAssociation?: boolean;
  frozen?: boolean;
  kyc?: boolean;
}
export interface HederaToken { fungible: boolean; decimals: number; customFees: boolean }
export interface HederaSubmission { id: string; bytes: string }
export interface HederaRecord {
  id: string;
  success: boolean;
  fee: string;
  changes: HederaChange[];
  rewards?: { account: string; amount: string }[];
  nfts: boolean;
  logs: { topics: string[] }[];
}
export interface HederaTransport {
  network: Network;
  nodes: readonly string[];
  operator?: string;
  account(id: string, asset: string): Promise<HederaAccount>;
  token(id: string): Promise<HederaToken>;
  resolve(id: string): Promise<string>;
  simulate(executor: string, from: string, data: string, gas: bigint): Promise<boolean>;
  signFee(bytes: Uint8Array): Promise<Uint8Array>;
  prepareContract(executor: string, data: string, gas: bigint, maxFee: bigint): Promise<HederaSubmission>;
  broadcast(submission: HederaSubmission): Promise<void>;
  record(id: string): Promise<HederaRecord | undefined>;
}
function evm(value: unknown): string {
  if (typeof value !== "string" || !/^(?:0x)?[0-9a-fA-F]{40}$/.test(value)) return fail("address_resolution_failed");
  return "0x" + value.replace(/^0x/, "").toLowerCase();
}
function records(root: TransactionRecord): HederaRecord {
  const changes: HederaChange[] = [], rewards: { account: string; amount: string }[] = [], logs: { topics: string[] }[] = [];
  let nfts = false, count = 0;
  const visit = (r: TransactionRecord, depth: number) => {
    if (++count > 100 || depth > 8) return fail("settlement_check_failed");
    for (const t of r.transfers) changes.push({ asset: hbar, account: t.accountId.toString(), amount: t.amount.toTinybars().toString() });
    for (const t of r.tokenTransfersList) changes.push({ asset: t.tokenId.toString(), account: t.accountId.toString(), amount: t.amount.toString() });
    for (const t of r.paidStakingRewards) rewards.push({ account: t.accountId.toString(), amount: t.amount.toTinybars().toString() });
    if (r.nftTransfers.size) nfts = true;
    for (const log of r.contractFunctionResult?.logs ?? []) logs.push({ topics: log.topics.map((x) => Buffer.from(x).toString("hex")) });
    for (const child of r.children) visit(child, depth + 1);
  };
  visit(root, 0);
  return { id: root.transactionId.toString(), success: root.receipt.status.toString() === "SUCCESS",
    fee: root.transactionFee.toTinybars().toString(), changes, rewards, nfts, logs };
}
export interface HederaSdkOptions {
  network: Network;
  client: Client;
  mirrorUrl?: string;
  rpcUrl?: string;
  fetcher?: typeof fetch;
  timeoutMs?: number;
}
export class HederaSdkTransport implements HederaTransport {
  readonly network: Network;
  readonly nodes: readonly string[];
  readonly operator?: string;
  private readonly client: Client;
  private readonly fetcher: typeof fetch;
  private readonly timeout: number;
  constructor(private readonly options: HederaSdkOptions) {
    const name = options.network.split(":")[1];
    if (!chainIds[options.network] || options.client.ledgerId?.toString() !== name ||
        (options.mirrorUrl && !["http:", "https:"].includes(new URL(options.mirrorUrl).protocol)) ||
        (options.rpcUrl && !["http:", "https:"].includes(new URL(options.rpcUrl).protocol))) fail("invalid_network");
    this.network = options.network;
    this.client = options.client.setDefaultRegenerateTransactionId(false);
    this.nodes = [...new Set(Object.values(this.client.network).map((id) => typeof id === "string" ? entity(id) : entity(id.toString())))];
    const operator = this.client.operatorAccountId?.toString();
    if (operator) this.operator = entity(operator);
    this.fetcher = options.fetcher ?? fetch;
    this.timeout = options.timeoutMs ?? 15_000;
    if (!this.nodes.length || !Number.isSafeInteger(this.timeout) || this.timeout < 1) return fail("invalid_payment_requirements");
  }
  async account(id: string, asset: string): Promise<HederaAccount> {
    const info = await new AccountInfoQuery().setAccountId(entity(id)).execute(this.client);
    if (info.isDeleted || info.accountId.toString() !== id) return fail("invalid_payload");
    const balance = BigInt(info.balance.toTinybars().toString());
    if (asset !== hbar && this.options.mirrorUrl) {
      return { key: info.key, balance, ...await this.relationship(id, asset, BigInt(info.maxAutomaticTokenAssociations.toString())) };
    }
    const rel = asset === hbar ? null : info.tokenRelationships.get(entity(asset));
    let automatic = 0n;
    for (const r of info.tokenRelationships.values()) if (r.automaticAssociation) automatic++;
    return { key: info.key, balance,
      associated: !!rel, freeAssociation: info.maxAutomaticTokenAssociations.toString() === "-1" ||
        BigInt(info.maxAutomaticTokenAssociations.toString()) > automatic,
      ...(rel ? { tokenBalance: BigInt(rel.balance.toString()), frozen: rel.isFrozen === true, kyc: rel.isKycGranted !== false } : {}) };
  }
  private async mirror(path: string): Promise<{ ok: boolean; data: unknown }> {
    if (!this.options.mirrorUrl) return fail("address_resolution_failed");
    const base = new URL(this.options.mirrorUrl.replace(/\/?$/, "/")), url = new URL(path, base);
    if (url.origin !== base.origin) return fail("invalid_payload");
    const response = await this.fetcher(url, { signal: AbortSignal.timeout(this.timeout) });
    return { ok: response.ok, data: await response.json() };
  }
  private async relationship(id: string, asset: string, slots: bigint): Promise<Omit<HederaAccount, "key" | "balance">> {
    const page = async (path: string) => {
      const { ok, data } = await this.mirror(path);
      if (!ok || !isObject(data) || !Array.isArray(data.tokens) || !data.tokens.every(isObject)) return fail("unexpected_verify_error");
      return { tokens: data.tokens as Record<string, unknown>[], next: isObject(data.links) ? data.links.next : null };
    };
    const path = "api/v1/accounts/" + entity(id) + "/tokens";
    const rel = (await page(path + "?token.id=" + entity(asset))).tokens.find((t) => t.token_id === asset);
    if (rel) {
      if (typeof rel.balance !== "number" || !Number.isInteger(rel.balance) || rel.balance < 0) return fail("unexpected_verify_error");
      return { associated: true, freeAssociation: false, tokenBalance: BigInt(rel.balance),
        frozen: rel.freeze_status === "FROZEN", kyc: rel.kyc_status !== "REVOKED" };
    }
    let used = 0n, next: unknown = path + "?limit=100";
    for (let i = 0; slots > 0n && used < slots && typeof next === "string" && i < 100; i++) {
      const result = await page(next);
      used += BigInt(result.tokens.filter((t) => t.automatic_association === true).length);
      next = result.next;
    }
    return { associated: false, freeAssociation: slots === -1n || used < slots };
  }
  async token(id: string): Promise<HederaToken> {
    const info = await new TokenInfoQuery().setTokenId(entity(id)).execute(this.client);
    return { fungible: info.tokenType?.toString() === TokenType.FungibleCommon.toString() && !info.isDeleted,
      decimals: info.decimals, customFees: !!info.customFees.length };
  }
  async resolve(id: string): Promise<string> {
    const { ok, data } = await this.mirror("api/v1/accounts/" + entity(id));
    if (!ok || !isObject(data) || data.account !== id) return fail("address_resolution_failed");
    return evm(data.evm_address || AccountId.fromString(id).toEvmAddress());
  }
  async simulate(executor: string, from: string, data: string, gas: bigint): Promise<boolean> {
    if (!this.options.rpcUrl || gas < 1n) return fail("facilitator_unavailable");
    const call = async (method: string, params: unknown[]) => {
      const response = await this.fetcher(this.options.rpcUrl!, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }), signal: AbortSignal.timeout(this.timeout) });
      const body: unknown = await response.json();
      if (!response.ok || !isObject(body) || body.id !== 1) return fail("unexpected_verify_error");
      if (isObject(body.error)) {
        if (method === "eth_call" && (body.error.code === 3 || body.error.code === -32000)) return undefined;
        return fail("unexpected_verify_error");
      }
      return body.result;
    };
    const chain = await call("eth_chainId", []);
    if (typeof chain !== "string" || !/^0x[0-9a-f]+$/i.test(chain) || BigInt(chain) !== BigInt(chainIds[this.network]!)) return fail("invalid_network");
    const result = await call("eth_call", [{ from: evm(from), to: evm(executor), data, gas: "0x" + gas.toString(16) }, "latest"]);
    return typeof result === "string" && /^0x(?:[0-9a-f]{2})*$/i.test(result);
  }
  async signFee(bytes: Uint8Array): Promise<Uint8Array> {
    if (!this.operator) return fail("facilitator_unavailable");
    const tx = Transaction.fromBytes(bytes);
    if (tx.transactionId?.accountId?.toString() !== this.operator) return fail("invalid_payment_requirements");
    await tx.signWithOperator(this.client);
    return tx.toBytes();
  }
  async prepareContract(executor: string, data: string, gas: bigint, maxFee: bigint): Promise<HederaSubmission> {
    if (!this.operator || gas < 1n || gas > BigInt(Number.MAX_SAFE_INTEGER) || maxFee < 1n ||
        !/^0x(?:[0-9a-fA-F]{2})+$/.test(data)) return fail("facilitator_unavailable");
    const id = TransactionId.generate(this.operator);
    const tx = new ContractExecuteTransaction().setContractId(entity(executor)).setGas(Number(gas))
      .setFunctionParameters(Buffer.from(data.slice(2), "hex")).setTransactionId(id)
      .setNodeAccountIds([AccountId.fromString(this.nodes[0]!)]).setMaxTransactionFee(Hbar.fromTinybars(maxFee.toString()))
      .setRegenerateTransactionId(false).freeze();
    await tx.signWithOperator(this.client);
    return { id: id.toString(), bytes: Buffer.from(tx.toBytes()).toString("base64") };
  }
  async broadcast(submission: HederaSubmission): Promise<void> {
    const tx = Transaction.fromBytes(Buffer.from(submission.bytes, "base64"));
    if (tx.transactionId?.toString() !== submission.id) return fail("invalid_payload");
    await tx.execute(this.client);
  }
  async record(id: string): Promise<HederaRecord | undefined> {
    const [, account, seconds, nanos] = /^(\d+\.\d+\.\d+)@(\d+)\.(\d{9})$/.exec(id) ?? [];
    const archived = this.options.mirrorUrl && account ? "api/v1/transactions/" + [account, seconds, nanos].join("-") : undefined;
    if (!archived || Date.now() / 1000 - Number(seconds) < nodeRecordSeconds) {
      try {
        const r = await new TransactionRecordQuery().setTransactionId(id).setIncludeChildren(true)
          .setValidateReceiptStatus(false).execute(this.client);
        return records(r);
      } catch { /* The mirror node may know the transaction. */ }
    }
    if (!archived) return undefined;
    try {
      const { ok, data } = await this.mirror(archived);
      return ok ? mirrorRecord(id, data) : undefined;
    } catch { return undefined; }
  }
}
/** Consensus nodes forget a transaction after three minutes. */
const nodeRecordSeconds = 180;
/** Reads a signed transfer. The logs of a contract call are listed elsewhere, so those records are left out. */
function mirrorRecord(id: string, data: unknown): HederaRecord | undefined {
  const list = (value: unknown): Record<string, unknown>[] =>
    Array.isArray(value) && value.every(isObject) ? value : fail("settlement_check_failed");
  const whole = (value: unknown): string => Number.isSafeInteger(value) ? String(value) : fail("settlement_check_failed");
  const all = list(isObject(data) ? data.transactions : undefined).filter((t) => t.scheduled !== true && t.result !== "DUPLICATE_TRANSACTION");
  const roots = all.filter((t) => t.nonce === 0), root = roots[0];
  if (!root || roots.length !== 1 || root.name !== "CRYPTOTRANSFER") return undefined;
  const changes: HederaChange[] = [], rewards: { account: string; amount: string }[] = [];
  for (const t of all) {
    for (const x of list(t.transfers)) changes.push({ asset: hbar, account: entity(x.account), amount: whole(x.amount) });
    for (const x of list(t.token_transfers)) changes.push({ asset: entity(x.token_id), account: entity(x.account), amount: whole(x.amount) });
    for (const x of list(t.staking_reward_transfers ?? [])) rewards.push({ account: entity(x.account), amount: whole(x.amount) });
  }
  return { id, success: root.result === "SUCCESS", fee: whole(root.charged_tx_fee), changes, rewards,
    nfts: all.some((t) => list(t.nft_transfers ?? []).length > 0), logs: [] };
}
export function hederaTokenAddress(id: string): string { return evm(TokenId.fromString(entity(id)).toEvmAddress()); }
export function hederaContractAddress(id: string): string {
  return evm(AccountId.fromString(entity(id)).toEvmAddress());
}
