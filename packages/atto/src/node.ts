import { isObject, PaymentError } from "@x402-typescript/core";
import { attoAddress, attoNativeJson, attoPublicKey, decimal, fail, nativeNetwork, type AttoNetwork, type AttoTransaction, type NativeNetwork } from "./codec.js";

export interface AttoAccount {
  network: NativeNetwork; publicKey: string; algorithm: "V1"; version: number; height: string;
  balance: string; lastTransactionHash: string; lastTransactionTimestamp: string;
}
export interface AttoTransport {
  account(publicKey: string): Promise<AttoAccount | undefined>;
  transaction(hash: string): Promise<AttoTransaction | undefined>;
  submit(transaction: AttoTransaction): Promise<void>;
}

function hex(value: unknown, bytes: number): string {
  if (typeof value !== "string" || value.length !== bytes * 2 || !/^[0-9a-fA-F]+$/.test(value)) return fail("node_response");
  return value.toUpperCase();
}
function object(value: unknown): Record<string, unknown> {
  if (!isObject(value)) return fail("node_response");
  return value;
}

// Preserve integer tokens from the native API before JavaScript can round them.
export function parseAttoJson(text: string): unknown {
  if (text.length > 1_048_576) return fail("node_response");
  const quoted = text.replace(/"(?:\\.|[^"\\])*"|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/g,
    (token) => token.startsWith('"') ? token : JSON.stringify(token));
  try { return JSON.parse(quoted) as unknown; } catch { return fail("node_response"); }
}

export function attoProfileFromNative(value: unknown): AttoTransaction {
  const tx = object(value), b = object(tx.block);
  const sender = hex(b.publicKey, 32), receiver = hex(b.receiverPublicKey, 32);
  if (b.version !== "0" && b.version !== 0 || b.type !== "SEND" || b.algorithm !== "V1" ||
      b.receiverAlgorithm !== "V1") return fail("node_response");
  const address = attoAddress(Buffer.from(sender, "hex")), receiverAddress = attoAddress(Buffer.from(receiver, "hex"));
  if (b.address !== undefined && b.address !== address || b.receiverAddress !== undefined && b.receiverAddress !== receiverAddress) return fail("node_response");
  const block = { type: "SEND", network: b.network, version: 0, algorithm: "V1", address, receiverAddress,
    height: b.height, balance: b.balance, timestamp: b.timestamp, previous: hex(b.previous, 32), amount: b.amount,
    publicKey: sender, receiverAlgorithm: "V1", receiverPublicKey: receiver };
  return { block: block as AttoTransaction["block"], signature: hex(tx.signature, 64), work: hex(tx.work, 8) };
}

export class AttoNode implements AttoTransport {
  private readonly base: string;
  constructor(url: string, private readonly fetcher: typeof fetch = fetch, options: { allowInsecureHttp?: boolean } = {}) {
    const u = new URL(url);
    const local = ["localhost", "127.0.0.1", "[::1]"].includes(u.hostname);
    if (u.username || u.password || u.search || u.hash ||
        u.protocol !== "https:" && !(u.protocol === "http:" && (local || options.allowInsecureHttp))) fail("node_url");
    this.base = u.toString().replace(/\/$/, "");
  }
  private async request(path: string, init?: RequestInit, timeout = 10_000): Promise<unknown | undefined> {
    const response = await this.fetcher(this.base + path, { ...init, signal: AbortSignal.timeout(timeout), redirect: "error" });
    if (response.status === 404 && !init) return undefined;
    if (!response.ok) throw new PaymentError("atto_node_unavailable");
    const length = response.headers.get("content-length");
    if (length && Number(length) > 1_048_576) return fail("node_response");
    const body = await response.text();
    return parseAttoJson(body);
  }
  async account(publicKey: string): Promise<AttoAccount | undefined> {
    const key = hex(publicKey, 32);
    const response = await this.request("/accounts/" + key);
    if (response === undefined) return undefined;
    const a = object(response);
    if (hex(a.publicKey, 32) !== key || a.algorithm !== "V1" || a.version !== "0" ||
        typeof a.network !== "string" || !["LIVE", "BETA", "DEV", "LOCAL"].includes(a.network)) return fail("node_response");
    if (a.address !== undefined && a.address !== attoAddress(Buffer.from(key, "hex"))) return fail("node_response");
    decimal(a.height, 1n, (1n << 64n) - 1n);
    decimal(a.balance, 0n, 18_000_000_000_000_000_000n);
    decimal(a.lastTransactionTimestamp, -(1n << 63n), (1n << 63n) - 1n, true);
    return { network: a.network as NativeNetwork, publicKey: key, algorithm: "V1", version: 0,
      height: String(a.height), balance: String(a.balance), lastTransactionHash: hex(a.lastTransactionHash, 32),
      lastTransactionTimestamp: String(a.lastTransactionTimestamp) };
  }
  async transaction(hash: string): Promise<AttoTransaction | undefined> {
    const result = await this.request("/transactions/" + hex(hash, 32));
    return result === undefined ? undefined : attoProfileFromNative(result);
  }
  async submit(transaction: AttoTransaction): Promise<void> {
    await this.request("/transactions?deduplicate=true", { method: "POST",
      headers: { "content-type": "application/json", accept: "application/json" }, body: attoNativeJson(transaction) }, 45_000);
  }
}
