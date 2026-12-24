import { PaymentError, ResourceServer, isAtomicAmount, isObject, parsePayment } from "@x402-typescript/core";
import type {
  ExecutionOptions, ExecutionResult, FacilitatorPort, PaymentMessage, PaymentRequired,
} from "@x402-typescript/core";
import type { Address } from "viem";
import { batchContract, parseConfig, parseVoucher, u128 } from "./codec.js";
import { leaving, noteRefund } from "./storage.js";
import type { BatchRecord, BatchStore } from "./storage.js";

function amountString(value: unknown): string {
  if (isAtomicAmount(value)) { u128(value); return value; }
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  throw new PaymentError("invalid_batch_settlement_evm_channel_state");
}

export class BatchResourceServer extends ResourceServer {
  private readonly verified: Map<string, Record<string, unknown>>;
  private readonly active: Map<string, BatchRecord>;
  private readonly contract: Address;

  constructor(facilitator: FacilitatorPort, private readonly store: BatchStore, contract: Address = batchContract) {
    const verified = new Map<string, Record<string, unknown>>();
    const active = new Map<string, BatchRecord>();
    const local: FacilitatorPort = {
      supported: () => facilitator.supported(),
      async verify(payment, requirements, version, evidence) {
        const result = await facilitator.verify(payment, requirements, version, evidence);
        if (!result.isValid || requirements.scheme !== "batch-settlement" ||
            requirements.extra?.voucherManager === "facilitator" || !isObject(payment.payload.voucher)) return result;
        const voucher = parseVoucher(payment.payload.voucher);
        const key = requirements.network + ":" + voucher.channelId.toLowerCase();
        const record = active.get(key);
        // Version 1 payments carry no accepted terms, so no record was opened for them.
        if (!record || !result.extra) return { isValid: false, invalidReason: "invalid_batch_settlement_evm_channel_state" };
        if (record.chargeCount === 0 && !record.latest) record.charged = amountString(result.extra.totalClaimed);
        const expected = u128(record.charged) + (payment.payload.type === "refund" ? 0n : u128(requirements.amount));
        if (u128(voucher.maxClaimableAmount) !== expected) {
          return { isValid: false, invalidReason: "invalid_batch_settlement_evm_cumulative_amount_mismatch", extra: {
            channelState: { ...result.extra, chargedCumulativeAmount: record.charged },
            voucherState: record.latest ? { signedMaxClaimable: record.latest.voucher.maxClaimableAmount,
              signature: record.latest.voucher.signature } : {},
          } };
        }
        const refund = leaving(record, result.extra.refundNonce);
        if (!refund) delete record.refund;
        else if (payment.payload.type !== "refund" && expected + refund > u128(amountString(result.extra.balance))) {
          return { isValid: false, invalidReason: "invalid_batch_settlement_evm_cumulative_exceeds_balance", extra: result.extra };
        }
        verified.set(key, result.extra);
        return result;
      },
      async settle(payment, requirements, options) {
        if (requirements.scheme !== "batch-settlement" || requirements.extra?.voucherManager === "facilitator" ||
            !["deposit", "voucher", "refund"].includes(String(payment.payload.type))) return facilitator.settle(payment, requirements, options);
        const voucher = parseVoucher(payment.payload.voucher), key = requirements.network + ":" + voucher.channelId.toLowerCase();
        const state = verified.get(key), record = active.get(key);
        if (payment.payload.type === "refund") {
          const result = await facilitator.settle(payment, requirements, options);
          if (record) noteRefund(record, payment.payload.refundNonce, payment.payload.amount, result);
          return result;
        }
        if (!state || !record) throw new PaymentError("batch_verification_required");
        const settlement = payment.payload.type === "deposit" ? await facilitator.settle(payment, requirements, options)
          : { success: true, transaction: "", network: requirements.network, amount: "", payer: parseConfig(payment.payload.channelConfig).payer,
            extra: { channelState: state } };
        if (!settlement.success) return settlement;
        const channelState = isObject(settlement.extra?.channelState) ? settlement.extra.channelState : { channelId: voucher.channelId };
        return { ...settlement, extra: { ...settlement.extra, chargedAmount: requirements.amount, channelState: { ...channelState,
          chargedCumulativeAmount: (u128(record.charged) + u128(requirements.amount)).toString() } } };
      },
    };
    super(local);
    this.verified = verified;
    this.active = active;
    this.contract = contract;
  }

  override async execute<T>(
    required: PaymentRequired, input: PaymentMessage | undefined, run: () => T | Promise<T>, options: ExecutionOptions<T> = {},
  ): Promise<ExecutionResult<T>> {
    if (!input || input.x402Version !== 2 || input.accepted.scheme !== "batch-settlement" ||
        input.accepted.extra?.voucherManager === "facilitator") return super.execute(required, input, run, options);
    let payment: ReturnType<typeof parsePayment>;
    try { payment = parsePayment(input); } catch { return super.execute(required, input, run, options); }
    if (payment.x402Version !== 2 || !["deposit", "voucher", "refund"].includes(String(payment.payload.type))) {
      return super.execute(required, input, run, options);
    }
    let voucher: ReturnType<typeof parseVoucher>, config: ReturnType<typeof parseConfig>;
    try { voucher = parseVoucher(payment.payload.voucher); config = parseConfig(payment.payload.channelConfig); }
    catch { return super.execute(required, input, run, options); }
    const key = payment.accepted.network + ":" + this.contract.toLowerCase() + ":" + voucher.channelId.toLowerCase();
    const verifyKey = payment.accepted.network + ":" + voucher.channelId.toLowerCase();
    let entered = false;
    return this.store.update(key, async (stored) => {
      entered = true;
      const record: BatchRecord = stored ?? { charged: "0", chargeCount: 0 };
      this.active.set(verifyKey, record);
      try {
        const result = await super.execute(required, payment, run, options);
        if (result.status === "ok" && payment.payload.type !== "refund") {
          record.charged = (u128(record.charged) + u128(result.settlement.extra?.chargedAmount)).toString();
          record.chargeCount++;
          record.latest = { config, voucher };
          return { record, result };
        }
        return { ...(stored || record.refund ? { record } : {}), result };
      } finally { this.active.delete(verifyKey); this.verified.delete(verifyKey); }
    }).catch(async (error: unknown): Promise<ExecutionResult<T>> => {
      if (entered || !(error instanceof PaymentError)) throw error;
      return { status: "required", required: await this.prepareRequired(this.required(required, options.version ?? 2, error.code)) };
    });
  }
}
