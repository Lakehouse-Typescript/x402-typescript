import { ChargedOperationError, PaymentClient, ResourceServer, errorCode, isObject, parseLegacySettlement, parsePayment, parseRequired } from "@x402-typescript/core";
import type {
  ExecutionResult, JsonObject, PaymentMessage, PaymentPayload, PaymentRequired, PaymentRequirements, RequiredMessage, Settlement,
} from "@x402-typescript/core";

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
      state: success ? task.status.state : "failed",
      message: { ...(task.status.message ?? statusMessage(success ? "Payment completed" : "Payment failed", {})), metadata },
    },
  };
}

/** Adds a payment to a message. The result is a new message to the agent, so it gets an identifier of its own. */
export function attachPayment(message: A2aMessage, payment: PaymentMessage, taskId: string): A2aMessage {
  return {
    ...message, taskId, ...(message.messageId === undefined ? {} : { messageId: crypto.randomUUID() }),
    metadata: { ...message.metadata, "x402.payment.status": "payment-submitted", "x402.payment.payload": payment },
  };
}

export function readA2aRequired(task: A2aTask): RequiredMessage | undefined {
  const metadata = task.status.message?.metadata;
  if (task.status.state !== "input-required" || metadata?.["x402.payment.status"] !== "payment-required") return undefined;
  return parseRequired(metadata["x402.payment.required"], { skipUnreadable: true });
}

export function readA2aPayment(message: A2aMessage): PaymentMessage | undefined {
  const raw = message.metadata?.["x402.payment.payload"];
  return raw === undefined ? undefined : parsePayment(raw);
}

function rawReceipts(task: A2aTask): unknown[] {
  const receipts = task.status.message?.metadata?.["x402.payment.receipts"];
  return Array.isArray(receipts) ? receipts : [];
}

export function readA2aReceipts(task: A2aTask): Settlement[] {
  return rawReceipts(task).map((receipt) => parseLegacySettlement(receipt));
}

/** A refusal that cannot be read is left for the caller, who receives it unchanged. */
function readRefusal(task: A2aTask): RequiredMessage | undefined {
  try { return readA2aRequired(task); } catch { return undefined; }
}

export interface A2aClientOptions {
  onSettlement?: (settlement: Settlement) => void | Promise<void>;
  /** Called for each receipt that cannot be read. The task is still returned. */
  onReceiptError?: (error: unknown, task: A2aTask) => void | Promise<void>;
}

export function a2aClient(
  client: PaymentClient,
  send: (message: A2aMessage, extensions: readonly string[]) => Promise<A2aTask>,
  options: A2aClientOptions = {},
): (message: A2aMessage) => Promise<A2aTask> {
  return async (message) => {
    const task = await send(message, [extensionUri]);
    const required = readA2aRequired(task);
    if (!required) return task;
    let payment = await client.create(required);
    let paid = await send(attachPayment(message, payment, task.id), [extensionUri]);
    const refusal = readRefusal(paid);
    const corrected = refusal && await client.correct(payment, refusal);
    if (corrected) {
      payment = corrected;
      paid = await send(attachPayment(message, payment, task.id), [extensionUri]);
    }
    for (const receipt of rawReceipts(paid)) {
      let settlement: Settlement;
      try { settlement = parseLegacySettlement(receipt); }
      catch (error) { await options.onReceiptError?.(error, paid); continue; }
      await client.acceptSettlement(payment, settlement);
      await options.onSettlement?.(settlement);
    }
    return paid;
  };
}

export interface A2aTaskOptions {
  version?: 1 | 2;
  /** Returns the atomic amount to charge for metered schemes. */
  amount?: (task: A2aTask, requirements: PaymentRequirements) => string | Promise<string>;
  /** Ties a payment to the message it pays for. Methods that require resource binding are refused without it. */
  bindPayment?: (message: A2aMessage, payment: PaymentPayload) => void | Promise<void>;
  /**
   * Creates the task when the operation throws after the buyer was charged, as can happen with the `upfront` flow.
   * The receipt is added to it. By default, the error is logged and the buyer receives a failed task.
   */
  onChargedError?: (error: unknown) => A2aTask | Promise<A2aTask>;
}

/** States in which the agent has not done the paid work. */
const unpaidStates = ["failed", "canceled", "rejected", "input-required", "auth-required"];

export async function a2aTask(
  server: ResourceServer,
  taskId: string,
  message: A2aMessage,
  required: PaymentRequired,
  execute: () => A2aTask | Promise<A2aTask>,
  options: A2aTaskOptions = {},
): Promise<A2aTask> {
  let payment: PaymentMessage | undefined;
  const refuse = (errorReason: string): A2aTask => settledTask({ kind: "task", id: taskId, status: { state: "failed" } }, [{
    success: false, errorReason, transaction: "",
    network: payment?.x402Version === 2 ? payment.accepted.network : payment?.network ?? required.accepts[0]?.network ?? "",
  }]);
  try {
    payment = readA2aPayment(message);
  } catch (error) {
    return refuse(errorCode(error, "invalid_payload"));
  }
  let result: ExecutionResult<A2aTask>;
  try {
    result = await server.execute(required, payment, execute, {
      version: options.version ?? payment?.x402Version ?? 2, shouldSettle: (task) => !unpaidStates.includes(task.status.state),
      ...(options.amount ? { amount: options.amount } : {}),
      ...(options.bindPayment ? { bindPayment: (bound: PaymentPayload) => options.bindPayment!(message, bound) } : {}),
    });
  } catch (error) {
    if (!(error instanceof ChargedOperationError)) throw error;
    if (!options.onChargedError) console.error(error.cause);
    const failed: A2aTask = { kind: "task", id: taskId, status: { state: "failed" } };
    return settledTask(await options.onChargedError?.(error.cause) ?? failed, [error.settlement]);
  }
  if (result.status === "required") {
    if (result.settlement) return settledTask({ kind: "task", id: taskId, status: { state: "failed" } }, [result.settlement]);
    return payment && !result.retry ? refuse(result.required.error ?? "invalid_payload") : requiredTask(taskId, result.required);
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
