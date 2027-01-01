import { PaymentError } from "./errors.js";
import { compareAmounts, isPaymentAmount } from "./validation.js";
import type { SpendLimit } from "./client.js";
import type { PaymentRequirements } from "./types.js";

export interface SpendReservation {
  readonly network: string;
  readonly asset: string;
  readonly amount: string;
  readonly payTo: string;
  readonly resource: string;
  readonly state: "reserved" | "unresolved" | "committed" | "released";
  /** Keep the amount held until the payment outcome can be established. */
  unresolved(): void;
  /** Count the authorized amount as spent. */
  commit(): void;
  /** Restore the amount once non-payment is established. */
  release(): void;
}

// Issued currencies on XRPL use decimal amounts. Align the decimal points before doing integer arithmetic.
function adjust(left: string, right: string, sign: bigint): string {
  const [a, af = ""] = left.split("."), [b, bf = ""] = right.split(".");
  const scale = Math.max(af.length, bf.length);
  const sum = BigInt(a + af.padEnd(scale, "0")) + sign * BigInt(b + bf.padEnd(scale, "0"));
  if (!scale) { return String(sum); }
  const digits = String(sum).padStart(scale + 1, "0");
  const fraction = digits.slice(-scale).replace(/0+$/, "");
  return digits.slice(0, -scale) + (fraction ? "." + fraction : "");
}

/** A cumulative spending limit shared by clients in one process. */
export class SpendBudget {
  private readonly accounts = new Map<string, { available: string; reserved: string; committed: string }>();
  private readonly pending = new Set<SpendReservation>();

  constructor(limits: readonly SpendLimit[]) {
    for (const { network, asset, maximum } of limits) {
      const key = JSON.stringify([network, asset]);
      if (this.accounts.has(key) || !isPaymentAmount(maximum, network, asset)) {
        throw new PaymentError("invalid_spend_limit");
      }
      this.accounts.set(key, { available: maximum, reserved: "0", committed: "0" });
    }
  }

  balance(network: string, asset: string) {
    const account = this.accounts.get(JSON.stringify([network, asset]));
    return account && { ...account };
  }

  /** Includes attempts that failed after submission but before a payment message was available. */
  get unresolved(): readonly SpendReservation[] {
    return [...this.pending];
  }

  reserve({ network, asset, amount, payTo }: PaymentRequirements, resource: string): SpendReservation | undefined {
    const account = this.accounts.get(JSON.stringify([network, asset]));
    if (!account || !isPaymentAmount(amount, network, asset) || compareAmounts(amount, account.available) > 0) {
      return undefined;
    }
    account.available = adjust(account.available, amount, -1n);
    account.reserved = adjust(account.reserved, amount, 1n);
    let state: SpendReservation["state"] = "reserved";
    const finish = (outcome: "committed" | "released") => {
      if (state === "committed" || state === "released") { return; }
      state = outcome;
      this.pending.delete(reservation);
      account.reserved = adjust(account.reserved, amount, -1n);
      const field = outcome === "committed" ? "committed" : "available";
      account[field] = adjust(account[field], amount, 1n);
    };
    const reservation: SpendReservation = Object.freeze({
      network, asset, amount, payTo, resource,
      get state() { return state; },
      unresolved: () => {
        if (state !== "reserved") { return; }
        state = "unresolved";
        this.pending.add(reservation);
      },
      commit: () => finish("committed"),
      release: () => finish("released"),
    });
    return reservation;
  }
}
