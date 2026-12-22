import { PaymentError, errorCode } from "./errors.js";
import { matchesNearIntents } from "./near-intents.js";
import { MechanismRegistry } from "./registry.js";
import {
  canonical, compareAmounts, equalRequirements, isPaymentAmount, parsePayment, parseRequirements, parseSettlement, parseVerify,
} from "./validation.js";
import type {
  FacilitatorPort, Mechanism, Network, PaymentPayload, PaymentRequirements, Settlement, SettlementOptions,
  Supported, VerifyResult,
} from "./types.js";

export function boundPayment(payment: PaymentPayload, requirements: PaymentRequirements, allowAmountChange = false): void {
  const parsed = parsePayment(payment);
  if (parsed.x402Version !== 2) throw new PaymentError("invalid_x402_version");
  const expected = parseRequirements(requirements);
  if (equalRequirements(parsed.accepted, expected)) return;
  if (allowAmountChange && matchesNearIntents(parsed, expected)) return;
  if (allowAmountChange && ["upto", "batch-settlement"].includes(expected.scheme) &&
      compareAmounts(expected.amount, parsed.accepted.amount) <= 0 &&
      canonical({ ...parsed.accepted, amount: expected.amount }) === canonical(expected)) return;
  throw new PaymentError("invalid_payment_requirements");
}

export class PaymentFacilitator implements FacilitatorPort {
  readonly registry = new MechanismRegistry();
  private readonly extensions = new Set<string>();
  private readonly signers: Record<string, string[]> = {};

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

  advertiseExtension(name: string): this {
    this.extensions.add(name);
    return this;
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
      extensions: [...this.extensions],
      signers: structuredClone(this.signers),
    };
  }

  async verify(payment: PaymentPayload, requirements: PaymentRequirements): Promise<VerifyResult> {
    try {
      boundPayment(payment, requirements);
      const { mechanism, context } = this.registry.resolve(requirements);
      if (!mechanism.verify) throw new PaymentError("unsupported_scheme");
      return parseVerify(await mechanism.verify({ ...context, payment }));
    } catch (error) {
      return { isValid: false, invalidReason: errorCode(error, "unexpected_verify_error") };
    }
  }

  async settle(payment: PaymentPayload, requirements: PaymentRequirements, options: SettlementOptions = {}): Promise<Settlement> {
    try {
      boundPayment(payment, requirements, true);
      if (options.amount !== undefined && (!isPaymentAmount(options.amount, requirements.network, requirements.asset) ||
          compareAmounts(options.amount, payment.accepted.amount) > 0)) throw new PaymentError("invalid_payment_requirements");
      const { mechanism, context } = this.registry.resolve(requirements);
      if (!mechanism.settle) throw new PaymentError("unsupported_scheme");
      const result = await mechanism.settle({
        ...context,
        payment,
        ...(options.amount === undefined ? {} : { amount: options.amount }),
        ...(options.phase === undefined ? {} : { phase: options.phase }),
      });
      const settlement = parseSettlement(result);
      if (settlement.network !== requirements.network) throw new PaymentError("invalid_settle_response");
      return settlement;
    } catch (error) {
      return {
        success: false,
        errorReason: errorCode(error, "unexpected_settle_error"),
        transaction: "",
        network: requirements.network,
      };
    }
  }
}
