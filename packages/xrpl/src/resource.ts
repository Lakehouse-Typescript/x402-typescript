import { parsePayment, ResourceServer } from "@x402-typescript/core";
import type {
  ExecutionOptions, ExecutionResult, FacilitatorPort, PaymentMessage, PaymentRequired,
} from "@x402-typescript/core";
import { hex } from "./codec.js";
import { MemoryXrplSettlementStore } from "./store.js";
import type { XrplSettlementStore } from "./store.js";

function channelOf(payload: Record<string, unknown>): string | undefined {
  try { return hex(payload.channelId, 32); } catch { return undefined; }
}

export class XrplUptoResourceServer extends ResourceServer {
  /** Channels whose current request reached settlement, so its transaction may be on the way. */
  private readonly submitted: Set<string | undefined>;

  constructor(facilitator: FacilitatorPort, private readonly workStore: XrplSettlementStore = new MemoryXrplSettlementStore()) {
    const submitted = new Set<string | undefined>();
    super({
      supported: () => facilitator.supported(),
      verify: (...request) => facilitator.verify(...request),
      settle: (payment, ...terms) => { submitted.add(channelOf(payment.payload)); return facilitator.settle(payment, ...terms); },
    });
    this.submitted = submitted;
  }

  override async execute<T>(required: PaymentRequired, input: PaymentMessage | undefined,
    run: () => T | Promise<T>, options: ExecutionOptions<T> = {}): Promise<ExecutionResult<T>> {
    let payment;
    try { payment = input ? parsePayment(input) : undefined; } catch { return super.execute(required, input, run, options); }
    // The channel decides, not how the payment restates the terms: core accepts several spellings and version 1.
    const offers = required.accepts.filter(({ scheme, network }) => scheme === "upto" && network.startsWith("xrpl:"));
    const channel = payment && channelOf(payment.payload);
    if (!channel || !offers.length) return super.execute(required, input, run, options);
    const key = "work:" + channel, now = Math.floor(Date.now() / 1000);
    const token = await this.workStore.claim(key, now, now + Math.max(...offers.map((item) => item.maxTimeoutSeconds)) + 20);
    if (!token) return { status: "required", required: this.required(required, options.version ?? 2, "payment_pending") };
    let result: ExecutionResult<T>;
    try { result = await super.execute(required, input, run, options); }
    catch (error) {
      if (!this.submitted.delete(channel)) await this.workStore.release(key, token);
      throw error;
    }
    this.submitted.delete(channel);
    if (!(result.status === "required" && result.settlement?.errorReason === "settlement_pending")) {
      await this.workStore.release(key, token);
    }
    return result;
  }
}
