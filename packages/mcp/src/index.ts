import { ChargedOperationError, PaymentClient, PaymentError, ResourceServer, canonicalJcs, isObject, parseLegacySettlement, parsePayment, parseRequired, parseSettlement, requestBindingDomain, sha256 } from "@x402-typescript/core";
import type { ExecutionResult, JsonObject, PaymentMessage, PaymentPayload, PaymentRequired, RequiredMessage, Settlement } from "@x402-typescript/core";

export interface ToolCall {
  name: string;
  arguments?: JsonObject;
  _meta?: JsonObject;
}

export interface ToolResult {
  content: { type: string; text?: string; [key: string]: unknown }[];
  structuredContent?: JsonObject;
  isError?: boolean;
  _meta?: JsonObject;
  [key: string]: unknown;
}

function invalidBinding(): never { throw new PaymentError("invalid_exact_transaction_proof_request_binding"); }

export async function mcpRequestHash(call: ToolCall, parameters: unknown, trustedServer: string,
  domain = "x402:exact:transaction-proof"): Promise<string> {
  if (typeof call.name !== "string" || !call.name || (call.arguments !== undefined && !isObject(call.arguments)) ||
      (call._meta !== undefined && !isObject(call._meta)) || !isObject(parameters) ||
      Object.keys(parameters).sort().join(",") !== "metadata,server" ||
      parameters.server !== trustedServer || !Array.isArray(parameters.metadata)) return invalidBinding();
  let url: URL;
  try { url = new URL(trustedServer); } catch { return invalidBinding(); }
  if (url.username || url.password || trustedServer.includes("#") || !/^[\x21-\x7e]+$/.test(trustedServer)) return invalidBinding();
  const names = parameters.metadata;
  if (!names.every((name) => typeof name === "string" && name.length > 0 && name !== "x402/payment" && name !== "progressToken") ||
      new Set(names).size !== names.length || [...names].sort().some((name, i) => name !== names[i])) return invalidBinding();
  const metadata = await Promise.all((names as string[]).map(async (name) => {
    const present = Object.hasOwn(call._meta ?? {}, name);
    const encoded = present ? new TextEncoder().encode(canonicalJcs(call._meta![name])) : new Uint8Array();
    const data = new Uint8Array(encoded.length + 1);
    if (present) { data[0] = 1; data.set(encoded, 1); }
    return { name, valueHash: await sha256(data) };
  }));
  return sha256(new TextEncoder().encode(canonicalJcs({
    domain: domain + ":mcp:1", server: trustedServer, method: "tools/call",
    name: call.name, arguments: call.arguments ?? {}, metadata,
  })));
}

export async function bindMcpRequirements(call: ToolCall, required: PaymentRequired, serverUrl?: string): Promise<PaymentRequired> {
  const accepts = await Promise.all(required.accepts.map(async (item) => {
    if (item.extra?.requestBindingProfile !== "mcp:1") return item;
    if (!serverUrl) return invalidBinding();
    const requestHash = await mcpRequestHash(call, item.extra.requestBindingParams, serverUrl, requestBindingDomain(item));
    return { ...item, extra: { ...item.extra, requestHash } };
  }));
  return { ...required, accepts };
}

export async function verifyMcpChallenge(call: ToolCall, required: PaymentRequired, serverUrl?: string): Promise<void> {
  for (const item of required.accepts) {
    if (item.extra?.requestBindingProfile !== "mcp:1") continue;
    if (!serverUrl || await mcpRequestHash(call, item.extra.requestBindingParams, serverUrl, requestBindingDomain(item)) !== item.extra.requestHash) {
      throw new PaymentError("invalid_exact_transaction_proof_request_mismatch");
    }
  }
}

export function mcpRequired(required: RequiredMessage): ToolResult {
  return { isError: true, structuredContent: { ...required }, content: [{ type: "text", text: JSON.stringify(required) }] };
}

export function readMcpRequired(result: ToolResult): RequiredMessage | undefined {
  if (!result.isError) return undefined;
  let value: unknown = result.structuredContent;
  if (!isObject(value) || !("x402Version" in value)) {
    try {
      const text = result.content[0];
      value = text?.type === "text" && typeof text.text === "string" ? JSON.parse(text.text) : undefined;
    } catch {
      return undefined;
    }
  }
  if (!isObject(value) || !("x402Version" in value)) return undefined;
  return parseRequired(value, { skipUnreadable: true });
}

/** A refusal that cannot be read is left for the caller, who receives it unchanged. */
function readRefusal(result: ToolResult): RequiredMessage | undefined {
  try { return readMcpRequired(result); } catch { return undefined; }
}

export function wrapMcpClient(
  client: PaymentClient,
  call: (request: ToolCall) => Promise<ToolResult>,
  onSettlement?: (settlement: Settlement) => void | Promise<void>,
  serverUrl?: string,
  /** Called when a paid result carries a receipt that cannot be read. The result is still returned. */
  onReceiptError?: (error: unknown, result: ToolResult) => void | Promise<void>,
): (request: ToolCall) => Promise<ToolResult> {
  return async (request) => {
    const result = await call(request);
    const required = readMcpRequired(result);
    if (!required) return result;
    if (required.x402Version === 2) await verifyMcpChallenge(request, required, serverUrl);
    const bindings = required.x402Version === 2 ? required.accepts.flatMap((item) =>
      item.extra?.requestBindingProfile === "mcp:1" && typeof item.extra.requestHash === "string"
        ? [{ profile: "mcp:1", hash: item.extra.requestHash }] : []) : [];
    const pay = (message: PaymentMessage): Promise<ToolResult> =>
      call({ ...request, _meta: { ...request._meta, "x402/payment": message } });
    let payment = await client.create(required, bindings);
    let paid = await pay(payment);
    const refusal = readRefusal(paid);
    const corrected = refusal && await client.correct(payment, refusal, bindings);
    if (corrected) {
      payment = corrected;
      paid = await pay(payment);
    }
    const receipt = paid._meta?.["x402/payment-response"];
    if (receipt === undefined) return paid;
    let settlement: Settlement;
    try { settlement = payment.x402Version === 1 ? parseLegacySettlement(receipt) : parseSettlement(receipt); }
    catch (error) { await onReceiptError?.(error, paid); return paid; }
    await client.acceptSettlement(payment, settlement);
    await onSettlement?.(settlement);
    return paid;
  };
}

export interface McpToolOptions {
  version?: 1 | 2;
  serverUrl?: string;
  /** Returns the atomic amount to charge for metered schemes. */
  amount?: (result: ToolResult) => string | Promise<string>;
  /** Ties a payment to the call it pays for. Methods that require resource binding are refused without it. */
  bindPayment?: (call: ToolCall, payment: PaymentPayload) => void | Promise<void>;
  /**
   * Creates the result when the tool throws after the buyer was charged, as can happen with the `upfront` flow.
   * The receipt is added to it. By default, the buyer receives an error result with the message of the error, as MCP
   * servers do for every tool that throws.
   */
  onChargedError?: (error: unknown, call: ToolCall) => ToolResult | Promise<ToolResult>;
}

export function mcpTool(
  server: ResourceServer,
  required: (call: ToolCall) => PaymentRequired | Promise<PaymentRequired>,
  execute: (call: ToolCall) => ToolResult | Promise<ToolResult>,
  options: McpToolOptions = {},
): (call: ToolCall) => Promise<ToolResult> {
  return async (call) => {
    const terms = await bindMcpRequirements(call, await required(call), options.serverUrl);
    const raw = call._meta?.["x402/payment"];
    let payment;
    if (raw !== undefined) {
      try {
        payment = parsePayment(raw);
      } catch {
        return mcpRequired(await server.prepareRequired(server.required(terms, options.version ?? 2, "invalid_payload")));
      }
    }
    const paid = (value: ToolResult, settlement: Settlement): ToolResult =>
      ({ ...value, _meta: { ...value._meta, "x402/payment-response": settlement } });
    let result: ExecutionResult<ToolResult>;
    try {
      result = await server.execute(terms, payment, () => execute(call), {
        version: options.version ?? payment?.x402Version ?? 2,
        shouldSettle: (value) => !value.isError,
        ...(options.amount ? { amount: options.amount } : {}),
        ...(options.bindPayment ? { bindPayment: (bound: PaymentPayload) => options.bindPayment!(call, bound) } : {}),
      });
    } catch (error) {
      if (!(error instanceof ChargedOperationError)) throw error;
      const text = error.cause instanceof Error ? error.cause.message : String(error.cause);
      return paid(await options.onChargedError?.(error.cause, call) ?? { isError: true, content: [{ type: "text", text }] }, error.settlement);
    }
    if (result.status === "required") {
      const refused = mcpRequired(result.required);
      return result.settlement ? paid(refused, result.settlement) : refused;
    }
    if (result.status === "unsettled") return result.value;
    return paid(result.status === "ok" ? result.value : { content: [] }, result.settlement);
  };
}
