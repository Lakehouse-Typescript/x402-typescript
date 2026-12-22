import { PaymentError } from "./errors.js";
import { boundPayment } from "./facilitator.js";
import { applyNearIntentsQuote, isNearIntents, matchesNearIntents } from "./near-intents.js";
import { LegacyNetworks, toLegacyRequired } from "./legacy.js";
import { MechanismRegistry } from "./registry.js";
import { compareAmounts, equalRequirements, isPaymentAmount, parsePayment, parseRequired, validateExtensionEcho } from "./validation.js";
import type {
  FacilitatorPort, Mechanism, PaymentMessage, PaymentPayload, PaymentRequired, PaymentRequirements,
  RequiredMessage, Settlement, SettlementPhase, VerifyResult,
} from "./types.js";

export interface ExecutionOptions<T> {
  version?: 1 | 2;
  amount?: (value: T, requirements: PaymentRequirements) => string | Promise<string>;
  shouldSettle?: (value: T) => boolean;
}

export type ExecutionResult<T> =
  | { status: "required"; required: RequiredMessage; settlement?: Settlement }
  | { status: "ok"; value: T; settlement: Settlement }
  | { status: "operation"; settlement: Settlement }
  | { status: "unsettled"; value: T };

function withoutBatchCorrection(requirements: PaymentRequirements): PaymentRequirements {
  if (requirements.scheme !== "batch-settlement" || !requirements.extra) return requirements;
  const { channelState: _channel, voucherState: _voucher, recentBlockhash: _blockhash,
    lastValidBlockHeight: _height, recentSlot: _slot, maxClaimChannels: _claims,
    maxSettleChannels: _settles, ...extra } = requirements.extra;
  return { ...requirements, extra };
}

export class ResourceServer {
  readonly registry = new MechanismRegistry();
  private readonly extensionValidators: ((required: PaymentRequired, payment: PaymentPayload) => void)[] = [];
  constructor(private readonly facilitator: FacilitatorPort, private readonly networks = new LegacyNetworks()) {}

  register(mechanism: Mechanism): this {
    this.registry.register(mechanism);
    return this;
  }

  useExtension(validate: (required: PaymentRequired, payment: PaymentPayload) => void): this {
    this.extensionValidators.push(validate);
    return this;
  }

  required(input: PaymentRequired, version: 1 | 2 = 2, reason?: string): RequiredMessage {
    const parsed = parseRequired(input);
    if (parsed.x402Version !== 2) throw new PaymentError("invalid_x402_version");
    for (const requirements of parsed.accepts) this.registry.resolve(requirements);
    const message: PaymentRequired = { ...parsed, ...(reason === undefined ? {} : { error: reason }) };
    return version === 1 ? toLegacyRequired(message, this.networks) : message;
  }

  private bind(input: PaymentMessage, required: PaymentRequired): PaymentPayload {
    const payment = parsePayment(input);
    if (payment.x402Version === 2) {
      const match = required.accepts.find((item) => matchesNearIntents(payment, item) || equalRequirements(
        withoutBatchCorrection(item), withoutBatchCorrection(payment.accepted),
      ));
      if (!match) throw new PaymentError("invalid_payment_requirements");
      if (payment.resource && payment.resource.url !== required.resource.url) throw new PaymentError("invalid_resource");
      validateExtensionEcho(required.extensions, payment.extensions);
      for (const validate of this.extensionValidators) validate(required, payment);
      const accepted = match.scheme === "batch-settlement" || isNearIntents(match) ? payment.accepted : match;
      boundPayment(payment, match.scheme === "batch-settlement" ? accepted : match, isNearIntents(match));
      return { ...payment, resource: required.resource, accepted };
    }
    const network = this.networks.normalize(payment.network);
    const matches = required.accepts.filter((item) => item.scheme === payment.scheme && item.network === network);
    if (matches.length !== 1) throw new PaymentError("invalid_payment_requirements");
    return {
      x402Version: 2,
      resource: required.resource,
      accepted: matches[0]!,
      payload: payment.payload,
    };
  }

  async execute<T>(
    required: PaymentRequired,
    input: PaymentMessage | undefined,
    run: () => T | Promise<T>,
    options: ExecutionOptions<T> = {},
  ): Promise<ExecutionResult<T>> {
    const version = options.version ?? 2;
    const ask = (reason: string, settlement?: Settlement): ExecutionResult<T> => ({
      status: "required",
      required: this.required(required, version, reason),
      ...(settlement === undefined ? {} : { settlement }),
    });
    if (!input) return ask("Payment required");
    let payment: PaymentPayload;
    try {
      payment = this.bind(input, required);
    } catch (error) {
      if (error instanceof PaymentError) return ask(error.code);
      throw error;
    }
    const requirements = isNearIntents(payment.accepted)
      ? required.accepts.find((item) => matchesNearIntents(payment, item)) ?? payment.accepted
      : payment.accepted;
    const { context, mechanism } = this.registry.resolve(requirements);
    let verification: VerifyResult | undefined;
    const settle = async (phase: SettlementPhase, amount?: string): Promise<Settlement> => {
      const terms = amount === undefined || requirements.scheme === "auth-capture" ? requirements : { ...requirements, amount };
      const prepared = await mechanism.prepareSettlement?.({
        ...context, payment, phase, ...(verification ? { verification } : {}), ...(amount === undefined ? {} : { amount }),
      }) ?? payment;
      boundPayment(prepared, requirements, isNearIntents(requirements));
      const result = await this.facilitator.settle(prepared, terms, {
        phase, version, ...(amount === undefined ? {} : { amount }),
      });
      if (result.success && mechanism.validateSettlement) {
        try { await mechanism.validateSettlement({ ...context, payment: prepared, phase }, result); }
        catch (error) {
          if (!(error instanceof PaymentError)) throw error;
          return { success: false, transaction: "", network: requirements.network, errorReason: error.code };
        }
      }
      return result;
    };
    const cancelDeferred = async (): Promise<boolean> => await mechanism.cancelSettlement?.({
      ...context, payment, phase: "cancel", amount: "0",
    }) ?? false;
    let first: Settlement | undefined;
    if (context.flow === "authorization") {
      const verified = await this.facilitator.verify(payment, requirements, version);
      if (!verified.isValid) {
        const reason = verified.invalidReason ?? "Payment verification failed";
        if (requirements.scheme === "batch-settlement" && verified.extra?.channelState && verified.extra.voucherState) {
          const corrected = { ...required, accepts: required.accepts.map((item) =>
            equalRequirements(withoutBatchCorrection(item), withoutBatchCorrection(requirements))
              ? { ...item, extra: { ...item.extra, channelState: verified.extra!.channelState, voucherState: verified.extra!.voucherState } } : item) };
          return { status: "required", required: this.required(corrected, version, reason) };
        }
        return ask(reason);
      }
      verification = verified;
    } else {
      first = await settle(context.flow === "escrow" ? "deposit" : "charge");
      if (isNearIntents(requirements) && payment.payload.type === "quote" && first.errorReason === "requirements_unresolved") {
        try {
          const quoted = applyNearIntentsQuote(requirements, first);
          return { status: "required", required: this.required({ ...required,
            accepts: required.accepts.map((item) => item === requirements ? quoted : item),
          }, version, "requirements_unresolved") };
        } catch (error) {
          if (!(error instanceof PaymentError)) throw error;
          return ask(error.code);
        }
      }
      if (!first.success) return ask(first.errorReason ?? "Payment settlement failed", first);
    }
    if (requirements.scheme === "batch-settlement" && payment.payload.type === "refund") {
      const settlement = await settle("charge");
      return settlement.success ? { status: "operation", settlement } : ask(settlement.errorReason ?? "Payment settlement failed", settlement);
    }
    const recover = async (): Promise<void> => {
      if (context.flow === "escrow" && requirements.scheme === "auth-capture") {
        if (!await cancelDeferred()) await settle("cancel", "0");
      } else if (context.flow === "escrow" && requirements.scheme === "upto") {
        await settle("charge", "0");
      } else if (requirements.scheme === "batch-settlement" && verification?.extra?.pendingId) {
        if (!await cancelDeferred()) await settle("cancel", "0");
      }
    };
    let value: T;
    try {
      value = await run();
    } catch (error) {
      await recover();
      throw error;
    }
    if (context.flow === "upfront") return { status: "ok", value, settlement: first! };
    let shouldSettle: boolean;
    try { shouldSettle = options.shouldSettle?.(value) ?? true; }
    catch (error) { await recover(); throw error; }
    if (!shouldSettle) {
      if (context.flow === "escrow" && !await cancelDeferred()) {
        const refund = await settle(requirements.scheme === "auth-capture" ? "cancel" : "charge", "0");
        if (!refund.success) return ask(refund.errorReason ?? "Payment settlement failed", refund);
      }
      if (requirements.scheme === "batch-settlement" && verification?.extra?.pendingId) {
        const cancelled = await settle("cancel", "0");
        if (!cancelled.success) return ask(cancelled.errorReason ?? "Payment cancellation failed", cancelled);
      }
      return { status: "unsettled", value };
    }
    let amount: string | undefined;
    if (options.amount) {
      try {
        amount = await options.amount(value, requirements);
        if (!["upto", "batch-settlement", "auth-capture"].includes(requirements.scheme) || !isPaymentAmount(amount, requirements.network, requirements.asset) || compareAmounts(amount, requirements.amount) > 0) {
          throw new PaymentError("invalid_settlement_amount");
        }
      } catch (error) { await recover(); throw error; }
    }
    if (mechanism.deferSettlement && await mechanism.deferSettlement({
      ...context, payment, phase: "charge", ...(amount === undefined ? {} : { amount }),
    })) {
      if (!first) throw new PaymentError("invalid_payment_flow");
      return { status: "ok", value, settlement: first };
    }
    const settlement = await settle("charge", amount);
    if (!settlement.success) return ask(settlement.errorReason ?? "Payment settlement failed", settlement);
    return { status: "ok", value, settlement };
  }
}
