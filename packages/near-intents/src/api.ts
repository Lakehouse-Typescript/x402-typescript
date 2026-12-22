import { PaymentError, isObject } from "@x402-typescript/core";
import type { JsonObject } from "@x402-typescript/core";

export interface OneClickApi {
  tokens(): Promise<readonly string[]>;
  quote(request: JsonObject): Promise<JsonObject>;
  status(address: string, memo?: string): Promise<JsonObject>;
  notify?(transaction: string, address: string, memo?: string, sender?: string): Promise<void>;
}

export class OneClickHttp implements OneClickApi {
  private readonly base: string;
  private cache?: { until: number; ids: readonly string[] };
  private loading?: Promise<readonly string[]>;
  constructor(baseUrl: string, private readonly apiKey: string, private readonly fetcher: typeof fetch = fetch) {
    const url = new URL(baseUrl);
    if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash || !apiKey) {
      throw new PaymentError("invalid_near_intents_configuration");
    }
    this.base = url.href.replace(/\/$/, "");
  }
  private async request(path: string, body?: JsonObject): Promise<unknown> {
    const headers = new Headers({ "X-API-Key": this.apiKey });
    if (body) headers.set("content-type", "application/json");
    const response = await this.fetcher(this.base + path, { method: body ? "POST" : "GET", headers,
      ...(body ? { body: JSON.stringify(body) } : {}), signal: AbortSignal.timeout(30_000), redirect: "error" });
    if (!response.ok) throw new PaymentError("invalid_exact_near_intents_quote_unavailable");
    const reader = response.body?.getReader();
    if (!reader) throw new PaymentError("invalid_near_intents_response");
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const item = await reader.read();
        if (item.done) break;
        size += item.value.length;
        if (size > 16_000_000) { await reader.cancel(); throw new PaymentError("invalid_near_intents_response"); }
        chunks.push(item.value);
      }
    } finally { reader.releaseLock(); }
    const bytes = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.length; }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)) as unknown;
  }
  async tokens(): Promise<readonly string[]> {
    if (this.cache && this.cache.until > Date.now()) return this.cache.ids;
    if (!this.loading) this.loading = (async () => {
      const result = await this.request("/v0/tokens");
      if (!Array.isArray(result) || !result.every((token) => isObject(token) && typeof token.assetId === "string")) {
        throw new PaymentError("invalid_near_intents_response");
      }
      const ids = result.map((token) => (token as JsonObject).assetId as string);
      this.cache = { ids, until: Date.now() + 300_000 };
      return ids;
    })().finally(() => { delete this.loading; });
    return this.loading;
  }
  async quote(request: JsonObject): Promise<JsonObject> {
    const result = await this.request("/v0/quote", request);
    if (!isObject(result)) throw new PaymentError("invalid_near_intents_response");
    return result;
  }
  async status(address: string, memo?: string): Promise<JsonObject> {
    const params = new URLSearchParams({ depositAddress: address });
    if (memo !== undefined) params.set("depositMemo", memo);
    const result = await this.request("/v0/status?" + params);
    if (!isObject(result)) throw new PaymentError("invalid_near_intents_response");
    return result;
  }
  async notify(transaction: string, address: string, memo?: string, sender?: string): Promise<void> {
    await this.request("/v0/deposit/submit", { txHash: transaction, depositAddress: address,
      ...(memo === undefined ? {} : { memo }), ...(sender === undefined ? {} : { nearSenderAccount: sender }) });
  }
}
