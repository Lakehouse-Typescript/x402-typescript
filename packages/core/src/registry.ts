import { PaymentError } from "./errors.js";
import { isNetwork, parseRequirements } from "./validation.js";
import type { Mechanism, PaymentContext, PaymentFlow, PaymentRequirements } from "./types.js";

const flows: readonly PaymentFlow[] = ["authorization", "upfront", "escrow"];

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
    const req = parseRequirements(requirements);
    const delivery = req.extra?.assetDeliveryMethod;
    if (delivery !== undefined && typeof delivery !== "string") throw new PaymentError("unsupported_asset_delivery_method");
    const matches = (item: Mechanism) => item.scheme === req.scheme && item.deliveryMethod === delivery;
    const exact = this.mechanisms.find((item) => matches(item) && item.network === req.network);
    const family = req.network.split(":")[0] + ":*";
    const mechanism = exact ?? this.mechanisms.find((item) => matches(item) && item.network === family);
    if (!mechanism) throw new PaymentError(delivery ? "unsupported_asset_delivery_method" : "unsupported_scheme");
    const selectedMethod = req.extra?.assetTransferMethod ?? mechanism.defaultMethod;
    if (typeof selectedMethod !== "string" || !Object.hasOwn(mechanism.methods, selectedMethod)) {
      throw new PaymentError("unsupported_asset_transfer_method");
    }
    const definition = mechanism.methods[selectedMethod]!;
    const flow = req.extra?.paymentFlow ?? definition.defaultFlow;
    if (typeof flow !== "string" || !definition.flows.includes(flow as PaymentFlow)) {
      throw new PaymentError("unsupported_payment_flow");
    }
    if (flow !== "authorization" && req.extra?.paymentFlow === undefined && !mechanism.implicitFlow) {
      throw new PaymentError("payment_flow_must_be_advertised");
    }
    return { mechanism, context: { requirements: req, method: selectedMethod, flow: flow as PaymentFlow } };
  }

  list(): readonly Mechanism[] {
    return [...this.mechanisms];
  }
}
