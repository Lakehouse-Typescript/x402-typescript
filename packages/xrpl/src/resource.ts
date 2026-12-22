import { equalRequirements, parsePayment, ResourceServer } from "@x402-typescript/core";
import type {
  ExecutionOptions, ExecutionResult, FacilitatorPort, PaymentMessage, PaymentRequired,
} from "@x402-typescript/core";
import { hex } from "./codec.js";
import { MemoryXrplSettlementStore } from "./store.js";
import type { XrplSettlementStore } from "./store.js";

export class XrplUptoResourceServer extends ResourceServer {
  constructor(facilitator: FacilitatorPort, private readonly workStore: XrplSettlementStore = new MemoryXrplSettlementStore()) {
    super(facilitator);
  }

  override async execute<T>(required: PaymentRequired, input: PaymentMessage | undefined,
    run: () => T | Promise<T>, options: ExecutionOptions<T> = {}): Promise<ExecutionResult<T>> {
    let payment;
    try { payment = input ? parsePayment(input) : undefined; } catch { return super.execute(required, input, run, options); }
    if (!payment || payment.x402Version !== 2 || payment.accepted.scheme !== "upto" ||
        !payment.accepted.network.startsWith("xrpl:") ||
        !required.accepts.some((item) => equalRequirements(item, payment.accepted))) return super.execute(required, input, run, options);
    let channel;
    try { channel = hex(payment.payload.channelId, 32); } catch { return super.execute(required, input, run, options); }
    const key = "work:" + payment.accepted.network + ":" + channel;
    const now = Math.floor(Date.now() / 1000);
    const token = await this.workStore.claim(key, now, now + payment.accepted.maxTimeoutSeconds + 20);
    if (!token) return { status: "required", required: this.required(required, options.version ?? 2, "payment_pending") };
    const result = await super.execute(required, input, run, options);
    if (!(result.status === "required" && result.settlement?.errorReason === "settlement_pending")) {
      await this.workStore.release(key, token);
    }
    return result;
  }
}
