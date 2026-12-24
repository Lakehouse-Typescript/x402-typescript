import { isAtomicAmount, outcomeUnknown } from "@x402-typescript/core";
import type { Settlement } from "@x402-typescript/core";
import { JsonFileStore } from "@x402-typescript/storage";

export interface BatchRecord {
  charged: string;
  chargeCount: number;
  latest?: { config: ChannelConfig; voucher: Voucher };
  pending?: { id: string; fingerprint: string; expires: number };
  owner?: string;
  /** The last refund. Its amount may still leave the channel until the chain shows a later nonce. */
  refund?: { nonce: string; amount: string };
}
export interface ChannelConfig {
  payer: `0x${string}`; payerAuthorizer: `0x${string}`; receiver: `0x${string}`;
  receiverAuthorizer: `0x${string}`; token: `0x${string}`; withdrawDelay: number; salt: `0x${string}`;
}
export interface Voucher { channelId: `0x${string}`; maxClaimableAmount: string; signature: `0x${string}` }

/** The amount a refund may still take out of a channel whose current refund nonce is `nonce`. */
export function leaving({ refund }: BatchRecord, nonce: unknown): bigint {
  return refund && (nonce === undefined || String(nonce) === refund.nonce) ? BigInt(refund.amount) : 0n;
}
/** Records a refund until the chain shows it, also after a success, because the next read may reach a node that lags behind. */
export function noteRefund(record: BatchRecord, nonce: unknown, amount: unknown, result: Settlement): void {
  if (!isAtomicAmount(amount) || nonce === undefined) return;
  if (result.success || result.errorReason === "settlement_pending" || result.errorReason === outcomeUnknown) record.refund = { nonce: String(nonce), amount };
  else if (result.errorReason === "invalid_batch_settlement_evm_transaction_reverted") delete record.refund;
}

export interface BatchStore {
  update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T>;
}

export class MemoryBatchStore implements BatchStore {
  private readonly records = new Map<string, BatchRecord>();
  private readonly locks = new Map<string, Promise<void>>();
  async update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T> {
    const previous = this.locks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const turn = new Promise<void>((resolve) => { release = resolve; });
    const tail = previous.then(() => turn);
    this.locks.set(key, tail);
    await previous;
    try {
      const current = this.records.get(key);
      const { record, result } = await action(current && structuredClone(current));
      if (record) this.records.set(key, structuredClone(record)); else this.records.delete(key);
      return result;
    } finally { release(); if (this.locks.get(key) === tail) this.locks.delete(key); }
  }
}

export class FileBatchStore implements BatchStore {
  private readonly files: JsonFileStore<BatchRecord>;
  constructor(directory: string, lockTimeoutMs = 5000) {
    this.files = new JsonFileStore(directory, { suffix: ".json", busyCode: "invalid_batch_settlement_evm_channel_busy", lockTimeoutMs });
  }
  update<T>(key: string, action: (current: BatchRecord | undefined) => Promise<{ record?: BatchRecord; result: T }>): Promise<T> {
    return this.files.update(key, action);
  }
}
