import { ChargedOperationError, PaymentError } from "./errors.js";
import { withoutBatchCorrection } from "./corrections.js";
import { boundPayment } from "./facilitator.js";
import { applyNearIntentsQuote, isNearIntents, matchesNearIntents } from "./near-intents.js";
import { matchesDynamicRequirements, withDynamicRequirements } from "./dynamic.js";
import { LegacyNetworks, toLegacyRequired } from "./legacy.js";
import { MechanismRegistry } from "./registry.js";
import { outcomeUnknown } from "./settlement-store.js";
import { alignDefaults, compareAmounts, equalRequirements, isPaymentAmount, parsePayment, parseRequired, dynamicExtensionFields, validateExtensionEcho } from "./validation.js";
import type {
  FacilitatorPort, HttpRequestEvidence, JsonObject, Mechanism, Network, PaymentMessage, PaymentPayload, PaymentRequired, PaymentRequirements,
  RequiredMessage, Settlement, SettlementPhase, VerifyResult,
} from "./types.js";

export interface ExecutionOptions<T> {
  version?: 1 | 2;
  requestEvidence?: HttpRequestEvidence;
  bindPayment?: (payment: PaymentPayload) => void | Promise<void>;
  amount?: (value: T, requirements: PaymentRequirements) => string | Promise<string>;
  shouldSettle?: (value: T) => boolean;
}

/**
 * `retry` marks terms the client is expected to answer with a corrected payment, such as a
 * quote or a channel correction. Without it, a submitted payment was refused.
 */
export type ExecutionResult<T> =
  | { status: "required"; required: RequiredMessage; settlement?: Settlement; retry?: true }
  | { status: "ok"; value: T; settlement: Settlement }
  | { status: "operation"; settlement: Settlement }
  | { status: "unsettled"; value: T };

export interface ResourceServerOptions {
  /** Receives facilitator extension outcomes. They are for the server only and never reach the buyer. Errors thrown here are ignored. */
  onExtensionResponses?: (responses: JsonObject, payment: PaymentPayload) => void;
  /** Extension `info` fields that change with every challenge, in addition to the built-in ones. */
  dynamicExtensionFields?: Readonly<Record<string, readonly string[]>>;
}

export class ResourceServer {
  readonly registry = new MechanismRegistry();
  private readonly extensionValidators: ((required: PaymentRequired, payment: PaymentPayload) => void)[] = [];
  private readonly dynamicFields: Readonly<Record<string, readonly string[]>>;
  private readonly onExtensionResponses: ResourceServerOptions["onExtensionResponses"];

  constructor(
    private readonly facilitator: FacilitatorPort, private readonly networks = new LegacyNetworks(),
    options: ResourceServerOptions = {},
  ) {
    this.dynamicFields = { ...dynamicExtensionFields, ...Object.fromEntries(Object.entries(options.dynamicExtensionFields ?? {})
      .map(([name, fields]) => [name, [...(dynamicExtensionFields[name] ?? []), ...fields]])) };
    this.onExtensionResponses = options.onExtensionResponses;
  }

  private withoutExtensionResponses<T extends { extensionResponses?: JsonObject }>(result: T, payment: PaymentPayload): Omit<T, "extensionResponses"> {
    const { extensionResponses, ...rest } = result;
    if (extensionResponses) {
      try { this.onExtensionResponses?.(extensionResponses, payment); } catch { /* A reporting hook must not change the payment result. */ }
    }
    return rest;
  }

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

  async prepareRequired(input: RequiredMessage): Promise<RequiredMessage> {
    if (input.x402Version !== 2) return input;
    const accepts = await Promise.all(input.accepts.map(async (item) => {
      const { mechanism } = this.registry.resolve(item);
      return await mechanism.prepareRequired?.(item) ?? item;
    }));
    return { ...input, accepts };
  }

  private bind(input: PaymentMessage, required: PaymentRequired): PaymentPayload {
    const parsed = parsePayment(input);
    if (parsed.x402Version === 2) {
      let payment = parsed;
      const match = required.accepts.find((item) => {
        const { mechanism } = this.registry.resolve(item);
        payment = { ...parsed, accepted: alignDefaults(parsed.accepted, item, mechanism) };
        return matchesNearIntents(payment, item) || matchesDynamicRequirements(payment.accepted, item, mechanism.dynamicExtra ?? []) ||
          equalRequirements(withoutBatchCorrection(item), withoutBatchCorrection(payment.accepted));
      });
      if (!match) throw new PaymentError("invalid_payment_requirements");
      if (payment.resource && payment.resource.url !== required.resource.url) throw new PaymentError("invalid_resource");
      validateExtensionEcho(required.extensions, payment.extensions, this.dynamicFields);
      for (const validate of this.extensionValidators) validate(required, payment);
      const { mechanism } = this.registry.resolve(match);
      const dynamic = mechanism.dynamicExtra ?? [];
      const accepted = dynamic.length ? withDynamicRequirements(match, payment.accepted, dynamic)
        : match.scheme === "batch-settlement" || isNearIntents(match) ? payment.accepted : match;
      mechanism.validateClientPayload?.(payment.payload);
      mechanism.validatePaymentBinding?.(payment, accepted);
      boundPayment(payment, match.scheme === "batch-settlement" ? accepted : match, isNearIntents(match), dynamic);
      return { ...payment, resource: required.resource, accepted };
    }
    const payment = parsed;
    const network = this.networks.normalize(payment.network);
    // A version 1 payment names only its scheme and network. The mechanism checks that it pays the first match.
    const match = required.accepts.find((item) => item.scheme === payment.scheme && item.network === network);
    if (!match) throw new PaymentError("invalid_payment_requirements");
    this.registry.resolve(match).mechanism.validateClientPayload?.(payment.payload);
    const bound: PaymentPayload = { x402Version: 2, resource: required.resource, accepted: match, payload: payment.payload };
    for (const validate of this.extensionValidators) validate(required, bound);
    return bound;
  }

  async execute<T>(
    required: PaymentRequired,
    input: PaymentMessage | undefined,
    run: () => T | Promise<T>,
    options: ExecutionOptions<T> = {},
  ): Promise<ExecutionResult<T>> {
    const version = options.version ?? 2;
    const ask = async (reason: string, settlement?: Settlement): Promise<ExecutionResult<T>> => ({
      status: "required",
      required: await this.prepareRequired(this.required(required, version, reason)),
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
    try {
      if (mechanism.requiresResourceBinding?.includes(context.method) && !options.bindPayment) {
        throw new PaymentError("request_binding_unavailable");
      }
      await options.bindPayment?.(payment);
    } catch (error) {
      if (error instanceof PaymentError) return ask(error.code);
      throw error;
    }
    let verification: VerifyResult | undefined;
    const networkName = (network: string): string => version === 1 ? this.networks.name(network as Network) : network;
    const settle = async (phase: SettlementPhase, amount?: string): Promise<Settlement> => {
      const terms = amount === undefined || requirements.scheme === "auth-capture" ? requirements : { ...requirements, amount };
      const refused = (error: unknown, transaction = ""): Settlement => {
        if (!(error instanceof PaymentError)) throw error;
        return { success: false, transaction, network: networkName(requirements.network), errorReason: error.code };
      };
      let prepared: PaymentPayload;
      try {
        prepared = await mechanism.prepareSettlement?.({
          ...context, payment, phase, ...(verification ? { verification } : {}), ...(amount === undefined ? {} : { amount }),
        }) ?? payment;
        boundPayment(prepared, requirements, isNearIntents(requirements), mechanism.dynamicExtra);
      } catch (error) { return refused(error); }
      const submit = async (): Promise<Settlement> => this.withoutExtensionResponses(await this.facilitator.settle(prepared, terms, {
        phase, version, ...(options.requestEvidence ? { requestEvidence: options.requestEvidence } : {}), ...(amount === undefined ? {} : { amount }),
      }), payment);
      let result = await submit();
      if (result.errorReason === "settlement_pending" && result.transaction) {
        // Facilitators answer a repeated request with the outcome of the transaction they already sent.
        const again = await submit().catch(() => undefined);
        if (again && (again.success || again.transaction === result.transaction)) result = again;
      }
      if (result.success && mechanism.validateSettlement) {
        try { await mechanism.validateSettlement({ ...context, payment: prepared, phase }, result); }
        catch (error) { return refused(error, result.transaction); }
      }
      return { ...result, network: networkName(result.network || requirements.network) };
    };
    const cancelDeferred = async (): Promise<boolean> => await mechanism.cancelSettlement?.({
      ...context, payment, phase: "cancel", amount: "0",
    }) ?? false;
    let first: Settlement | undefined;
    if (context.flow === "authorization") {
      const verified: VerifyResult = this.withoutExtensionResponses(await this.facilitator.verify(payment, requirements, version, options.requestEvidence), payment);
      if (!verified.isValid) {
        const reason = verified.invalidReason ?? "Payment verification failed";
        if (requirements.scheme === "batch-settlement" && verified.extra?.channelState && verified.extra.voucherState) {
          const corrected = { ...required, accepts: required.accepts.map((item) =>
            equalRequirements(withoutBatchCorrection(item), withoutBatchCorrection(requirements))
              ? { ...item, extra: { ...item.extra, channelState: verified.extra!.channelState, voucherState: verified.extra!.voucherState } } : item) };
          return { status: "required", required: this.required(corrected, version, reason), retry: true };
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
          }, version, "requirements_unresolved"), retry: true };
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
      if (context.flow === "upfront") throw new ChargedOperationError(first!, error);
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
    if (settlement.success) return { status: "ok", value, settlement };
    // The buyer gets a refused response, so return the deposit unless this charge, or an identical one, may still land.
    if (!["settlement_pending", "duplicate_settlement", outcomeUnknown].includes(settlement.errorReason ?? "")) {
      await recover().catch(() => { /* The refused charge is what the buyer needs to know. */ });
    }
    return ask(settlement.errorReason ?? "Payment settlement failed", settlement);
  }
}
