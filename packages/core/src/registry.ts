import { PaymentError } from "./errors.js";
import { isNetwork, normalizeNetwork, parseRequirements } from "./validation.js";
import type { Mechanism, PaymentContext, PaymentFlow, PaymentRequirements } from "./types.js";

const flows: readonly PaymentFlow[] = ["authorization", "upfront", "escrow"];

/** Ignoring splits would pay the whole amount to one recipient, so a mechanism has to state how many it accepts. */
function advertisesSplits(mechanism: Mechanism): boolean {
  return Object.values(mechanism.supportedExtra ?? {}).some((extra) => typeof extra.maxSplits === "number");
}

export class MechanismRegistry {
  private readonly mechanisms: Mechanism[] = [];

  register(mechanism: Mechanism): this {
    const pattern = mechanism.network;
    if ((!isNetwork(pattern) && !/^[-a-z0-9]{3,8}:\*$/.test(pattern)) ||
        !mechanism.scheme || !mechanism.methods[mechanism.defaultMethod] ||
        this.mechanisms.some((item) => item.scheme === mechanism.scheme && item.network === pattern &&
          item.deliveryMethod === mechanism.deliveryMethod)) {
      throw new PaymentError("invalid_mechanism_registration");
    }
    for (const definition of Object.values(mechanism.methods)) {
      if (!flows.includes(definition.defaultFlow) || !definition.flows.includes(definition.defaultFlow) ||
          definition.flows.some((flow) => !flows.includes(flow))) {
        throw new PaymentError("invalid_mechanism_registration");
      }
    }
    this.mechanisms.push(mechanism);
    return this;
  }

  resolve(requirements: PaymentRequirements): { mechanism: Mechanism; context: PaymentContext } {
    const parsed = parseRequirements(requirements);
    const req = { ...parsed, network: normalizeNetwork(parsed.network) };
    const delivery = req.extra?.assetDeliveryMethod;
    if (delivery !== undefined && typeof delivery !== "string") throw new PaymentError("unsupported_asset_delivery_method");
    const matches = (item: Mechanism) => item.scheme === req.scheme && item.deliveryMethod === delivery;
    const exact = this.mechanisms.find((item) => matches(item) && item.network === req.network);
    const family = req.network.split(":")[0] + ":*";
    const mechanism = exact ?? this.mechanisms.find((item) => matches(item) && item.network === family);
    if (!mechanism) throw new PaymentError(delivery ? "unsupported_asset_delivery_method" : "unsupported_scheme");
    if (req.scheme === "exact" && req.extra?.splits !== undefined && !advertisesSplits(mechanism) &&
        !(Array.isArray(req.extra.splits) && !req.extra.splits.length)) throw new PaymentError("unsupported_payment_splits");
    const selectedMethod = req.extra?.assetTransferMethod ?? mechanism.defaultMethod;
    if (typeof selectedMethod !== "string" || !Object.hasOwn(mechanism.methods, selectedMethod)) {
      const code = mechanism.errorCodes?.method ?? "unsupported_asset_transfer_method";
      throw new PaymentError(typeof code === "function" ? code(selectedMethod) : code);
    }
    const definition = mechanism.methods[selectedMethod]!;
    const flow = req.extra?.paymentFlow ?? definition.defaultFlow;
    if (typeof flow !== "string" || !definition.flows.includes(flow as PaymentFlow)) {
      throw new PaymentError(mechanism.errorCodes?.flow ?? "unsupported_payment_flow");
    }
    if (flow !== "authorization" && req.extra?.paymentFlow === undefined && !mechanism.implicitFlow) {
      throw new PaymentError(mechanism.errorCodes?.flow ?? "payment_flow_must_be_advertised");
    }
    return { mechanism, context: { requirements: req, method: selectedMethod, flow: flow as PaymentFlow } };
  }

  list(): readonly Mechanism[] {
    return [...this.mechanisms];
  }
}
