import { PaymentClient, ResourceServer, isObject, parsePayment, parseRequired, parseSettlement } from "@x402-typescript/core";
import type { JsonObject, PaymentMessage, PaymentRequired, RequiredMessage, Settlement } from "@x402-typescript/core";

export const extensionUri = "https://github.com/google-a2a/a2a-x402/v0.1";

export interface A2aMessage {
  kind?: "message";
  role: "user" | "agent";
  taskId?: string;
  parts: JsonObject[];
  metadata?: JsonObject;
  [key: string]: unknown;
}

export interface A2aTask {
  kind: "task";
  id: string;
  status: { state: string; message?: A2aMessage };
  [key: string]: unknown;
}

function statusMessage(text: string, metadata: JsonObject): A2aMessage {
  return { kind: "message", role: "agent", parts: [{ kind: "text", text }], metadata };
}

export function requiredTask(id: string, required: RequiredMessage): A2aTask {
  return {
    kind: "task", id,
    status: {
      state: "input-required",
      message: statusMessage("Payment required", { "x402.payment.status": "payment-required", "x402.payment.required": required }),
    },
  };
}

export function settledTask(task: A2aTask, receipts: readonly Settlement[]): A2aTask {
  const success = receipts.every((receipt) => receipt.success);
  const error = receipts.find((receipt) => !receipt.success)?.errorReason;
  const metadata: JsonObject = {
    ...task.status.message?.metadata,
    "x402.payment.status": success ? "payment-completed" : "payment-failed",
    "x402.payment.receipts": receipts,
    ...(error === undefined ? {} : { "x402.payment.error": error }),
  };
  return {
    ...task,
    status: {
      state: success ? "completed" : "failed",
      message: { ...(task.status.message ?? statusMessage(success ? "Payment completed" : "Payment failed", {})), metadata },
    },
  };
}

export function attachPayment(message: A2aMessage, payment: PaymentMessage, taskId: string): A2aMessage {
  return {
    ...message, taskId,
    metadata: { ...message.metadata, "x402.payment.status": "payment-submitted", "x402.payment.payload": payment },
  };
}

export function readA2aRequired(task: A2aTask): RequiredMessage | undefined {
  const metadata = task.status.message?.metadata;
  if (task.status.state !== "input-required" || metadata?.["x402.payment.status"] !== "payment-required") return undefined;
  return parseRequired(metadata["x402.payment.required"]);
}

export function readA2aPayment(message: A2aMessage): PaymentMessage | undefined {
  const raw = message.metadata?.["x402.payment.payload"];
  return raw === undefined ? undefined : parsePayment(raw);
}

export function readA2aReceipts(task: A2aTask): Settlement[] {
  const receipts = task.status.message?.metadata?.["x402.payment.receipts"];
  return Array.isArray(receipts) ? receipts.map(parseSettlement) : [];
}

export function a2aClient(
  client: PaymentClient,
  send: (message: A2aMessage, extensions: readonly string[]) => Promise<A2aTask>,
): (message: A2aMessage) => Promise<A2aTask> {
  return async (message) => {
    const task = await send(message, [extensionUri]);
    const required = readA2aRequired(task);
    if (!required) return task;
    const payment = await client.create(required);
    const paid = await send(attachPayment(message, payment, task.id), [extensionUri]);
    for (const receipt of readA2aReceipts(paid)) await client.acceptSettlement(payment, receipt);
    return paid;
  };
}

export async function a2aTask(
  server: ResourceServer,
  taskId: string,
  message: A2aMessage,
  required: PaymentRequired,
  execute: () => A2aTask | Promise<A2aTask>,
  version: 1 | 2 = 2,
): Promise<A2aTask> {
  let payment: PaymentMessage | undefined;
  try {
    payment = readA2aPayment(message);
  } catch {
    return requiredTask(taskId, server.required(required, version, "invalid_payload"));
  }
  const result = await server.execute(required, payment, execute, { version });
  if (result.status === "required") {
    if (result.settlement) return settledTask({ kind: "task", id: taskId, status: { state: "failed" } }, [result.settlement]);
    return requiredTask(taskId, result.required);
  }
  if (result.status === "operation") return settledTask({ kind: "task", id: taskId, status: { state: "completed" } }, [result.settlement]);
  if (result.status === "unsettled") return result.value;
  return settledTask(result.value, [result.settlement]);
}

export function declareA2aExtension(card: JsonObject, required = true): JsonObject {
  const capabilities = isObject(card.capabilities) ? card.capabilities : {};
  const extensions = Array.isArray(capabilities.extensions) ? capabilities.extensions : [];
  return {
    ...card, capabilities: {
      ...capabilities,
      extensions: [...extensions.filter((entry) => !isObject(entry) || entry.uri !== extensionUri), {
        uri: extensionUri, description: "Supports x402 payments", required,
      }],
    },
  };
}
