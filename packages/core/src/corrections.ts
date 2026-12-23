import type { PaymentRequirements } from "./types.js";

/** Drops the per-request fields a server adds to channel terms, so that corrected terms still match the original ones. */
export function withoutBatchCorrection(requirements: PaymentRequirements): PaymentRequirements {
  if (requirements.scheme !== "batch-settlement" || !requirements.extra) return requirements;
  const { extra: declared, ...terms } = requirements;
  const { channelState: _channel, voucherState: _voucher, recentBlockhash: _blockhash,
    lastValidBlockHeight: _height, recentSlot: _slot, maxClaimChannels: _claims,
    maxSettleChannels: _settles, ...extra } = declared!;
  return Object.keys(extra).length ? { ...terms, extra } : terms;
}
