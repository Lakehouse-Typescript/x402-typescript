import { PaymentClient, PaymentError, ResourceServer, canonical, isObject, parsePayment, parseRequired, sha256 } from "@x402-typescript/core";
import type { JsonObject, PaymentRequired, RequiredMessage, Settlement } from "@x402-typescript/core";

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

export async function mcpRequestHash(call: ToolCall, parameters: unknown, trustedServer: string): Promise<string> {
  if (typeof call.name !== "string" || !call.name || (call.arguments !== undefined && !isObject(call.arguments)) ||
      !isObject(parameters) || parameters.server !== trustedServer || !Array.isArray(parameters.metadata)) return invalidBinding();
  let url: URL;
  try { url = new URL(trustedServer); } catch { return invalidBinding(); }
  if (url.username || url.password || trustedServer.includes("#")) return invalidBinding();
  const names = parameters.metadata;
  if (!names.every((name) => typeof name === "string" && name.length > 0 && name !== "x402/payment" && name !== "progressToken") ||
      new Set(names).size !== names.length || [...names].sort().some((name, i) => name !== names[i])) return invalidBinding();
  const metadata = await Promise.all((names as string[]).map(async (name) => {
    const present = Object.hasOwn(call._meta ?? {}, name);
    const encoded = present ? new TextEncoder().encode(canonical(call._meta![name])) : new Uint8Array();
    const data = new Uint8Array(encoded.length + 1);
    if (present) { data[0] = 1; data.set(encoded, 1); }
    return { name, valueHash: await sha256(data) };
  }));
  return sha256(new TextEncoder().encode(canonical({
    domain: "x402:exact:transaction-proof:mcp:1", server: trustedServer, method: "tools/call",
    name: call.name, arguments: call.arguments ?? {}, metadata,
  })));
}

export async function bindMcpRequirements(call: ToolCall, required: PaymentRequired, serverUrl?: string): Promise<PaymentRequired> {
  const accepts = await Promise.all(required.accepts.map(async (item) => {
    if (item.extra?.requestBindingProfile !== "mcp:1") return item;
    if (!serverUrl) return invalidBinding();
    const requestHash = await mcpRequestHash(call, item.extra.requestBindingParams, serverUrl);
    return { ...item, extra: { ...item.extra, requestHash } };
  }));
  return { ...required, accepts };
}

export async function verifyMcpChallenge(call: ToolCall, required: PaymentRequired, serverUrl?: string): Promise<void> {
  for (const item of required.accepts) {
    if (item.extra?.requestBindingProfile !== "mcp:1") continue;
    if (!serverUrl || await mcpRequestHash(call, item.extra.requestBindingParams, serverUrl) !== item.extra.requestHash) {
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
  return parseRequired(value);
}

export function wrapMcpClient(
  client: PaymentClient,
  call: (request: ToolCall) => Promise<ToolResult>,
  onSettlement?: (settlement: Settlement) => void | Promise<void>,
  serverUrl?: string,
): (request: ToolCall) => Promise<ToolResult> {
  return async (request) => {
    const result = await call(request);
    const required = readMcpRequired(result);
    if (!required) return result;
    if (required.x402Version === 2) await verifyMcpChallenge(request, required, serverUrl);
    const payment = await client.create(required);
    const paid = await call({ ...request, _meta: { ...request._meta, "x402/payment": payment } });
    const receipt = paid._meta?.["x402/payment-response"];
    if (isObject(receipt)) {
      await client.acceptSettlement(payment, receipt as unknown as Settlement);
      await onSettlement?.(receipt as unknown as Settlement);
    }
    return paid;
  };
}

export function mcpTool(
  server: ResourceServer,
  required: (call: ToolCall) => PaymentRequired | Promise<PaymentRequired>,
  execute: (call: ToolCall) => ToolResult | Promise<ToolResult>,
  options: { version?: 1 | 2; serverUrl?: string; amount?: (result: ToolResult) => string | Promise<string> } = {},
): (call: ToolCall) => Promise<ToolResult> {
  return async (call) => {
    const terms = await bindMcpRequirements(call, await required(call), options.serverUrl);
    const raw = call._meta?.["x402/payment"];
    let payment;
    if (raw !== undefined) {
      try {
        payment = parsePayment(raw);
      } catch {
        return mcpRequired(server.required(terms, options.version ?? 2, "invalid_payload"));
      }
    }
    const result = await server.execute(terms, payment, () => execute(call), {
      version: options.version ?? payment?.x402Version ?? 2,
      shouldSettle: (value) => !value.isError,
      ...(options.amount ? { amount: options.amount } : {}),
    });
    if (result.status === "required") return mcpRequired(result.required);
    if (result.status === "operation") return { content: [], _meta: { "x402/payment-response": result.settlement } };
    if (result.status === "unsettled") return result.value;
    return { ...result.value, _meta: { ...result.value._meta, "x402/payment-response": result.settlement } };
  };
}
