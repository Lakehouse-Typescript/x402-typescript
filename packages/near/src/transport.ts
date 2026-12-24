import { PaymentError } from "@x402-typescript/core";
import { accountId, unsigned } from "./codec.js";

export interface NearBlock { height: bigint; hash: string }
export interface NearAccessKey { nonce: bigint; fullAccess: boolean }
export interface NearTransport {
  snapshot(): Promise<NearBlock>;
  accessKey(account: string, publicKey: string, block: NearBlock): Promise<NearAccessKey>;
  hasCode(account: string, block: NearBlock): Promise<boolean>;
  view(contract: string, method: string, args: object, block: NearBlock): Promise<unknown>;
  broadcast(bytes: Uint8Array): Promise<string>;
  outcome(hash: string, relayer: string, sender: string, token: string): Promise<"success" | "failed" | "pending">;
}

type RecordValue = Record<string, unknown>;
function object(value: unknown): RecordValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new PaymentError("invalid_near_rpc");
  return value as RecordValue;
}
function has(value: unknown, names: readonly string[]): boolean {
  if (typeof value === "string") return names.some((name) => value === name || value.includes("MethodResolveError(" + name + ")"));
  if (Array.isArray(value)) return value.some((part) => has(part, names));
  if (value && typeof value === "object") return Object.entries(value).some(([key, part]) => names.includes(key) || has(part, names));
  return false;
}
export class NearRpcError extends Error {
  constructor(readonly detail: unknown) { super("NEAR RPC request failed"); }
  isMethodMissing(): boolean { return has(this.detail, ["MethodNotFound", "METHOD_NOT_FOUND"]); }
}

export class NearRpc implements NearTransport {
  private id = 0;
  constructor(private readonly url: string, private readonly network: "near:mainnet" | "near:testnet",
    private readonly fetcher: typeof fetch = fetch) {}

  private async request(method: string, params: unknown): Promise<unknown> {
    const id = ++this.id;
    const response = await this.fetcher(this.url, { method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }), signal: AbortSignal.timeout(30_000) });
    if (!response.ok) throw new PaymentError("near_rpc_unavailable");
    const text = await response.text();
    if (text.length > 4_000_000) throw new PaymentError("invalid_near_rpc");
    const data = object(JSON.parse(text) as unknown);
    if (data.id !== id || data.jsonrpc !== "2.0") throw new PaymentError("invalid_near_rpc");
    if (data.error !== undefined) throw new NearRpcError(data.error);
    return data.result;
  }

  async snapshot(): Promise<NearBlock> {
    const [status, block] = await Promise.all([this.request("status", []), this.request("block", { finality: "final" })]);
    if (object(status).chain_id !== this.network.slice(5)) throw new PaymentError("invalid_near_network");
    const header = object(object(block).header);
    if (typeof header.hash !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,48}$/.test(header.hash)) throw new PaymentError("invalid_near_rpc");
    return { height: unsigned(header.height, 64), hash: header.hash };
  }

  private async query(account: string, block: NearBlock, fields: RecordValue): Promise<RecordValue> {
    const result = object(await this.request("query", { ...fields, account_id: accountId(account), block_id: block.hash }));
    // Nodes report a failed contract call inside the result.
    if (typeof result.error === "string") throw new NearRpcError(result.error);
    if (result.block_hash !== block.hash) throw new PaymentError("invalid_near_rpc");
    return result;
  }
  async accessKey(account: string, publicKey: string, block: NearBlock): Promise<NearAccessKey> {
    const result = await this.query(account, block, { request_type: "view_access_key", public_key: publicKey });
    return { nonce: unsigned(result.nonce, 64), fullAccess: result.permission === "FullAccess" };
  }
  async hasCode(account: string, block: NearBlock): Promise<boolean> {
    const result = await this.query(account, block, { request_type: "view_account" });
    if (typeof result.code_hash !== "string" || !/^[1-9A-HJ-NP-Za-km-z]{32,48}$/.test(result.code_hash)) {
      throw new PaymentError("invalid_near_rpc");
    }
    return result.code_hash !== "11111111111111111111111111111111";
  }
  async view(contract: string, method: string, args: object, block: NearBlock): Promise<unknown> {
    const encoded = new TextEncoder().encode(JSON.stringify(args));
    let raw = "";
    for (const byte of encoded) raw += String.fromCharCode(byte);
    const result = await this.query(contract, block, { request_type: "call_function", method_name: method, args_base64: btoa(raw) });
    if (!Array.isArray(result.result) || result.result.length > 65_536 ||
        !result.result.every((byte: unknown) => Number.isInteger(byte) && Number(byte) >= 0 && Number(byte) < 256)) {
      throw new PaymentError("invalid_near_rpc");
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Uint8Array.from(result.result as number[]))) as unknown;
  }
  async broadcast(bytes: Uint8Array): Promise<string> {
    let raw = "";
    for (const byte of bytes) raw += String.fromCharCode(byte);
    const result = await this.request("broadcast_tx_async", [btoa(raw)]);
    if (typeof result !== "string") throw new PaymentError("invalid_near_rpc");
    return result;
  }

  async outcome(hash: string, relayer: string, sender: string, token: string): Promise<"success" | "failed" | "pending"> {
    let response: RecordValue;
    try {
      response = object(await this.request("tx", { tx_hash: hash, sender_account_id: relayer, wait_until: "FINAL" }));
    } catch { return "pending"; }
    if (response.final_execution_status !== "FINAL" || !Array.isArray(response.receipts_outcome)) return "pending";
    const tx = object(response.transaction);
    if (tx.hash !== hash || tx.signer_id !== relayer || tx.receiver_id !== sender) return "failed";
    const transactionOutcome = object(object(response.transaction_outcome).outcome);
    const outcomes = new Map<string, RecordValue>();
    for (const item of response.receipts_outcome) {
      const receipt = object(item);
      if (typeof receipt.id !== "string" || outcomes.has(receipt.id)) return "failed";
      outcomes.set(receipt.id, object(receipt.outcome));
    }
    const roots = transactionOutcome.receipt_ids;
    if (!Array.isArray(roots) || roots.length !== 1 || typeof roots[0] !== "string") return "failed";
    const delegated = outcomes.get(roots[0]);
    if (!delegated || delegated.executor_id !== sender || !Array.isArray(delegated.receipt_ids)) return "failed";
    if (object(delegated.status).Failure !== undefined) return "failed";
    const transfers = delegated.receipt_ids.filter((id): id is string => typeof id === "string")
      .map((id) => outcomes.get(id)).filter((outcome) => outcome?.executor_id === token);
    if (transfers.length !== 1) return "failed";
    const status = object(transfers[0]!.status);
    return typeof status.SuccessValue === "string" ? "success" : "failed";
  }
}
