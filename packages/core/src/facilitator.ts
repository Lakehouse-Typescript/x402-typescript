import { PaymentError, errorCode, errorMessage } from "./errors.js";
import { matchesNearIntents } from "./near-intents.js";
import { matchesDynamicRequirements } from "./dynamic.js";
import { MechanismRegistry } from "./registry.js";
import {
  alignDefaults, canonical, compareAmounts, equalRequirements, isObject, isPaymentAmount, normalizeNetwork, parsePayment, parseRequirements, parseSettlement, parseVerify,
} from "./validation.js";
import type {
  FacilitatorPort, HttpRequestEvidence, JsonObject, Mechanism, Network, PaymentPayload, PaymentRequirements, Settlement, SettlementOptions,
  Supported, VerifyResult,
} from "./types.js";

export function boundPayment(payment: PaymentPayload, requirements: PaymentRequirements, allowAmountChange = false,
  dynamicExtra: readonly string[] = []): void {
  const parsed = parsePayment(payment);
  if (parsed.x402Version !== 2) throw new PaymentError("invalid_x402_version");
  const expected = parseRequirements(requirements);
  if (equalRequirements(parsed.accepted, expected)) return;
  if (matchesDynamicRequirements(parsed.accepted, expected, dynamicExtra)) return;
  if (allowAmountChange && matchesNearIntents(parsed, expected)) return;
  if (allowAmountChange && ["upto", "batch-settlement"].includes(expected.scheme) &&
      compareAmounts(expected.amount, parsed.accepted.amount) <= 0) {
    const charged = { ...parsed.accepted, amount: expected.amount };
    if (equalRequirements(charged, expected) || matchesDynamicRequirements(charged, expected, dynamicExtra)) return;
  }
  throw new PaymentError("invalid_payment_requirements");
}

function withDeclaredDefaults(payment: PaymentPayload, requirements: PaymentRequirements, mechanism: Mechanism): PaymentPayload {
  return isObject(payment?.accepted)
    ? { ...payment, accepted: alignDefaults(payment.accepted, requirements, mechanism) } : payment;
}

export type FacilitatorOperation = "verify" | "settle";

/** Processes an extension after a successful verification or settlement and reports the outcome to the resource server. */
export type ExtensionResponder = (
  payment: PaymentPayload, requirements: PaymentRequirements, operation: FacilitatorOperation,
) => object | undefined | Promise<object | undefined>;

export interface FacilitatorOptions {
  /** Receives every error behind a failed result, including the details that are withheld from the caller. */
  onError?: (error: unknown, operation: FacilitatorOperation, payment: PaymentPayload) => void;
}

export class PaymentFacilitator implements FacilitatorPort {
  readonly registry = new MechanismRegistry();
  private readonly extensions = new Map<string, ExtensionResponder | undefined>();
  private readonly signers: Record<string, string[]> = {};

  constructor(private readonly options: FacilitatorOptions = {}) {}

  register(mechanism: Mechanism, networks: readonly Network[]): this {
    if (!networks.length || networks.some((network) =>
      mechanism.network !== network && mechanism.network !== network.split(":")[0] + ":*")) {
      throw new PaymentError("invalid_network");
    }
    for (const network of networks) {
      this.registry.register({ ...mechanism, network });
      if (mechanism.signerAddresses?.length) {
        const family = network.split(":")[0] + ":*";
        this.signers[family] = [...new Set([...(this.signers[family] ?? []), ...mechanism.signerAddresses])];
      }
    }
    return this;
  }

  advertiseExtension(name: string, respond?: ExtensionResponder): this {
    this.extensions.set(name, respond);
    return this;
  }

  private report(error: unknown, operation: FacilitatorOperation, payment: PaymentPayload): void {
    try { this.options.onError?.(error, operation, payment); } catch { /* Logging must not change the payment result. */ }
  }

  private async respond(
    payment: PaymentPayload, requirements: PaymentRequirements, operation: FacilitatorOperation,
  ): Promise<{ extensionResponses?: JsonObject }> {
    const responses: JsonObject = {};
    for (const [name, respond] of this.extensions) {
      if (!respond) continue;
      try {
        const outcome = await respond(payment, requirements, operation);
        if (outcome === undefined) continue;
        if (!isObject(outcome)) throw new PaymentError("invalid_extension_response");
        canonical(outcome);
        responses[name] = outcome;
      } catch (error) { this.report(error, operation, payment); }
    }
    return Object.keys(responses).length ? { extensionResponses: responses } : {};
  }

  async supported(): Promise<Supported> {
    return {
      kinds: this.registry.list().flatMap((mechanism) =>
        Object.keys(mechanism.methods).map((method) => ({
          x402Version: 2,
          scheme: mechanism.scheme,
          network: mechanism.network as Network,
          ...((method === mechanism.defaultMethod && !mechanism.supportedExtra?.[method]) ? {} : {
            extra: { ...mechanism.supportedExtra?.[method], ...(method === mechanism.defaultMethod ? {} : { assetTransferMethod: method }) },
          }),
        }))),
      extensions: [...this.extensions.keys()],
      signers: structuredClone(this.signers),
    };
  }

  async verify(input: PaymentPayload, requirements: PaymentRequirements, _version: 1 | 2 = 2, requestEvidence?: HttpRequestEvidence): Promise<VerifyResult> {
    let payment = input;
    try {
      const { mechanism, context } = this.registry.resolve(requirements);
      payment = withDeclaredDefaults(input, requirements, mechanism);
      mechanism.validatePaymentBinding?.(payment, requirements);
      boundPayment(payment, requirements, false, mechanism.dynamicExtra);
      if (!mechanism.verify) throw new PaymentError("unsupported_scheme");
      const result = parseVerify(await mechanism.verify({ ...context, payment, ...(requestEvidence ? { requestEvidence } : {}) }));
      return result.isValid ? { ...result, ...await this.respond(payment, requirements, "verify") } : result;
    } catch (error) {
      this.report(error, "verify", payment);
      const message = errorMessage(error);
      return {
        isValid: false, invalidReason: errorCode(error, "unexpected_verify_error"),
        ...(message === undefined ? {} : { invalidMessage: message }),
      };
    }
  }

  async settle(input: PaymentPayload, requirements: PaymentRequirements, options: SettlementOptions = {}): Promise<Settlement> {
    let payment = input;
    try {
      const { mechanism, context } = this.registry.resolve(requirements);
      payment = withDeclaredDefaults(input, requirements, mechanism);
      mechanism.validatePaymentBinding?.(payment, requirements);
      if (mechanism.errorCodes?.amount && compareAmounts(options.amount ?? requirements.amount, payment.accepted.amount) > 0) {
        throw new PaymentError(mechanism.errorCodes.amount);
      }
      boundPayment(payment, requirements, true, mechanism.dynamicExtra);
      if (options.amount !== undefined && (!isPaymentAmount(options.amount, requirements.network, requirements.asset) ||
          compareAmounts(options.amount, payment.accepted.amount) > 0)) throw new PaymentError("invalid_payment_requirements");
      if (!mechanism.settle) throw new PaymentError("unsupported_scheme");
      const result = await mechanism.settle({
        ...context,
        payment,
        ...(options.requestEvidence ? { requestEvidence: options.requestEvidence } : {}),
        ...(options.amount === undefined ? {} : { amount: options.amount }),
        ...(options.phase === undefined ? {} : { phase: options.phase }),
      });
      const settlement = parseSettlement(result, requirements.network);
      if (!settlement.success) return { ...settlement, network: requirements.network };
      if (normalizeNetwork(settlement.network as Network) !== normalizeNetwork(requirements.network)) throw new PaymentError("invalid_settle_response");
      return { ...settlement, ...await this.respond(payment, requirements, "settle") };
    } catch (error) {
      this.report(error, "settle", payment);
      const message = errorMessage(error);
      return {
        success: false,
        errorReason: errorCode(error, "unexpected_settle_error"),
        ...(message === undefined ? {} : { errorMessage: message }),
        transaction: "",
        network: requirements.network,
      };
    }
  }
}
