import { withoutBatchCorrection } from "./corrections.js";
import type { SpendBudget, SpendReservation } from "./budget.js";
import { PaymentError } from "./errors.js";
import { isNearIntents } from "./near-intents.js";
import { LegacyNetworks, legacyResource, normalizeLegacyRequirements, toLegacyPayment } from "./legacy.js";
import { MechanismRegistry } from "./registry.js";
import { canonical, compareAmounts, equalRequirements, isObject, isPaymentAmount, parseRequired } from "./validation.js";
import type {
  CreateContext, JsonObject, Mechanism, PaymentMessage, PaymentPayload, PaymentRequired, RequiredMessage, ResourceInfo, Settlement,
} from "./types.js";

export type PaymentPolicy = (context: Readonly<CreateContext>) => boolean | Promise<boolean>;

export interface ClientOptions {
  policy: PaymentPolicy;
  budget?: SpendBudget;
  legacyNetworks?: LegacyNetworks;
  onCreated?: (payment: PaymentMessage) => void | Promise<void>;
  enrichExtensions?: (extensions: JsonObject, context: CreateContext) => JsonObject | Promise<JsonObject>;
  combineExtensions?: (original: JsonObject, additions: JsonObject) => JsonObject;
  onReceiptError?: (error: unknown, payment: PaymentPayload, settlement: Settlement) => void | Promise<void>;
}

export function mergeExtensions(original: JsonObject, additions: JsonObject): JsonObject {
  const result = { ...original };
  for (const [key, value] of Object.entries(additions)) {
    if (!Object.hasOwn(original, key)) {
      Object.defineProperty(result, key, { value, enumerable: true, writable: true, configurable: true });
    } else if (isObject(original[key]) && isObject(value)) {
      result[key] = mergeExtensions(original[key], value);
    } else if (canonical(original[key]) !== canonical(value)) {
      throw new PaymentError("extension_declaration_changed");
    }
  }
  return result;
}

export class PaymentClient {
  readonly registry = new MechanismRegistry();
  private readonly networks: LegacyNetworks;
  private readonly reservations = new WeakMap<PaymentMessage, { reservation: SpendReservation; canDiscard: boolean }>();

  constructor(private readonly options: ClientOptions) {
    this.networks = options.legacyNetworks ?? new LegacyNetworks();
  }

  register(mechanism: Mechanism): this {
    this.registry.register(mechanism);
    return this;
  }

  /** The reservation for the original message returned by create, separate from its wire representation. */
  reservationFor(payment: PaymentMessage): SpendReservation | undefined {
    return this.reservations.get(payment)?.reservation;
  }

  /** Called by a transport that discarded a prepared payload before sending it. */
  discardUnsent(payment: PaymentMessage): void {
    const entry = this.reservations.get(payment);
    if (entry?.canDiscard) { entry.reservation.release(); }
  }

  async acceptSettlement(payment: PaymentMessage, settlement: Settlement): Promise<boolean> {
    if (payment.x402Version === 2) {
      try {
        const { mechanism } = this.registry.resolve(payment.accepted);
        await mechanism.acceptSettlement?.(payment, settlement);
      } catch (error) {
        await this.options.onReceiptError?.(error, payment, settlement);
        return false;
      }
    }
    const reservation = this.reservationFor(payment);
    if (reservation && settlement.success && settlement.network === reservation.network &&
        (settlement.asset === undefined || settlement.asset === reservation.asset)) {
      reservation.commit();
    }
    return true;
  }

  /**
   * Creates the payment that answers a refusal carrying the channel's current state. Returns nothing when the refusal
   * is about something else, changes the terms, or carries a correction that the mechanism cannot prove.
   * Transports call this at most once per request.
   */
  async correct(
    refused: PaymentMessage, required: RequiredMessage, verifiedRequestBindings?: readonly { profile: string; hash: string }[],
  ): Promise<PaymentMessage | undefined> {
    if (refused.x402Version !== 2 || required.x402Version !== 2 || refused.accepted.scheme !== "batch-settlement" ||
        !["deposit", "voucher"].includes(String(refused.payload.type)) ||
        (refused.resource && refused.resource.url !== required.resource.url)) return undefined;
    const original = withoutBatchCorrection(refused.accepted);
    const corrected = required.accepts.find((item) =>
      isObject(item.extra?.channelState) && equalRequirements(withoutBatchCorrection(item), original));
    if (!corrected) return undefined;
    try {
      return await this.create({ ...required, accepts: [corrected] }, verifiedRequestBindings);
    } catch (error) {
      if (error instanceof PaymentError) return undefined;
      throw error;
    }
  }

  async create(input: RequiredMessage | unknown, verifiedRequestBindings?: readonly { profile: string; hash: string }[]): Promise<PaymentMessage> {
    const required = parseRequired(input, { skipUnreadable: true });
    const candidates: { context: CreateContext; mechanism: Mechanism }[] = [], refusals = new Set<string>();
    for (const item of required.accepts) {
      try {
        const requirements = required.x402Version === 1
          ? normalizeLegacyRequirements(item as typeof required.accepts[number] & { maxAmountRequired: string; resource: string; description: string }, this.networks)
          : item as PaymentRequired["accepts"][number];
        const resource: ResourceInfo = required.x402Version === 1
          ? legacyResource(item as typeof required.accepts[number] & { maxAmountRequired: string; resource: string; description: string })
          : required.resource;
        const { mechanism, context } = this.registry.resolve(requirements);
        if (!mechanism.create) continue;
        candidates.push({
          mechanism,
          context: {
            ...context,
            resource,
            version: required.x402Version,
            ...(verifiedRequestBindings ? { verifiedRequestBindings } : {}),
            ...(required.x402Version === 2 && required.extensions !== undefined ? { extensions: required.extensions } : {}),
          },
        });
      } catch (error) {
        if (!(error instanceof PaymentError)) throw error;
        refusals.add(error.code);
      }
    }
    if (refusals.size === 1 && refusals.has("unsupported_payment_splits") && !candidates.length) throw new PaymentError("unsupported_payment_splits");
    candidates.sort((a, b) => Number(a.context.flow !== "authorization") - Number(b.context.flow !== "authorization"));
    for (const { context, mechanism } of candidates) {
      if (!await this.options.policy(context)) continue;
      const reservation = this.options.budget?.reserve(context.requirements, context.resource.url);
      if (this.options.budget && !reservation) { continue; }
      return this.createPayment(context, mechanism, reservation);
    }
    throw new PaymentError("no_acceptable_payment");
  }

  private async createPayment(
    context: CreateContext, mechanism: Mechanism, reservation?: SpendReservation,
  ): Promise<PaymentMessage> {
    let mayHavePaid = !mechanism.tracksSubmission;
    try {
      const created = await mechanism.create!(reservation ? {
        ...context,
        reportSubmission(status) {
          mayHavePaid = status !== "unpaid";
          if (status === "paid") { reservation.commit(); }
        },
      } : context);
      if (reservation && !mayHavePaid && created.payload.type === "quote" && isNearIntents(context.requirements)) {
        reservation.release();
      }
      let extensions = mergeExtensions(context.extensions ?? {}, created.extensions ?? {});
      if (this.options.enrichExtensions) {
        const additions = await this.options.enrichExtensions(structuredClone(extensions), context);
        extensions = (this.options.combineExtensions ?? mergeExtensions)(extensions, additions);
      }
      const payment: PaymentPayload = {
        x402Version: 2,
        resource: context.resource,
        accepted: context.requirements,
        payload: created.payload,
        ...(Object.keys(extensions).length ? { extensions } : {}),
      };
      const result = context.version === 1 ? toLegacyPayment(payment, this.networks) : payment;
      if (reservation) {
        this.reservations.set(result, { reservation, canDiscard: !mayHavePaid && !this.options.onCreated });
        // Once a callback or caller has the payload it can be used even if a later step throws.
        reservation.unresolved();
      }
      await this.options.onCreated?.(result);
      return result;
    } catch (error) {
      if (reservation?.state === "reserved") {
        if (mayHavePaid) { reservation.unresolved(); }
        else { reservation.release(); }
      }
      throw error;
    }
  }
}

export interface SpendLimit {
  network: string;
  asset: string;
  maximum: string;
}

export function spendLimits(limits: readonly SpendLimit[]): PaymentPolicy {
  const caps = limits.map((limit) => {
    if (!isPaymentAmount(limit.maximum, limit.network, limit.asset)) throw new PaymentError("invalid_spend_limit");
    return { ...limit };
  });
  return ({ requirements }) => caps.some((cap) =>
    cap.network === requirements.network && cap.asset === requirements.asset && compareAmounts(requirements.amount, cap.maximum) <= 0);
}
