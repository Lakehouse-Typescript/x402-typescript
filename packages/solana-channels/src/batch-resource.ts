import {
  PaymentError, ResourceServer, canonical, errorCode, isObject, parsePayment, randomHex, sha256,
  type ExecutionOptions, type ExecutionResult, type FacilitatorPort, type PaymentMessage,
  type PaymentRequired, type PaymentRequirements, type Settlement, type VerifyResult,
} from "@x402-typescript/core";
import { batchError, batchId, batchTerms, parseBatchAuthorization, parseBatchConfig, parseBatchVoucher,
  signBatchVoucher, type BatchChannelConfig, type BatchVoucher } from "./batch-codec.js";
import { publicKey, u64 } from "./codec.js";
import type { BatchChannelRecord, BatchChannelStore } from "./batch-store.js";
import type { MessageSigner } from "./transport.js";
import type { PublicKey } from "@solana/web3.js";

export interface SolanaBatchResourceOptions {
  network: `solana:${string}`;
  store: BatchChannelStore;
  receiverSigner?: MessageSigner;
  delegatedReceiver?: PublicKey;
  operatorSigner?: MessageSigner;
  now?: () => number;
}

export class SolanaBatchResourceServer extends ResourceServer {
  private readonly now: () => number;
  constructor(private readonly port: FacilitatorPort, private readonly options: SolanaBatchResourceOptions) {
    super(port);
    if (!options.receiverSigner && !options.delegatedReceiver) batchError("receiver_authorizer");
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  override async execute<T>(
    required: PaymentRequired, input: PaymentMessage | undefined, run: () => T | Promise<T>, options: ExecutionOptions<T> = {},
  ): Promise<ExecutionResult<T>> {
    if (!input) return super.execute(required, input, run, options);
    let payment: ReturnType<typeof parsePayment>;
    try { payment = parsePayment(input); } catch { return super.execute(required, input, run, options); }
    if ((payment.x402Version === 2 ? payment.accepted : payment).scheme !== "batch-settlement") return super.execute(required, input, run, options);
    // The accounting below needs the accepted terms, which a version 1 payment does not carry.
    if (payment.x402Version !== 2) {
      return { status: "required", required: await this.prepareRequired(this.required(required, options.version ?? 2, "invalid_x402_version")) };
    }
    const req = payment.accepted, p = payment.payload;
    let reservation: { key: string; id: string; config: BatchChannelConfig; channel: PublicKey; snapshot: Record<string, unknown> } | undefined;
    const store = this.options.store;
    // The charged watermark already rejects a replayed voucher, so only server-mode requests stay recorded.
    function finish(record: BatchChannelRecord, id: string): void {
      const pending = record.reservations[id], operation = pending?.requestId === undefined ? undefined : record.operations[pending.requestId];
      if (operation && operation.expiresAt > 0) operation.status = "done";
      else if (operation) delete record.operations[pending!.requestId!];
      delete record.reservations[id];
    }
    async function release() {
      if (!reservation) return;
      const { key, id } = reservation;
      await store.update(key, async (record) => {
        if (!record) return { result: undefined };
        if (record.reservations[id]?.type === "refund") delete record.closing;
        finish(record, id);
        return { record, result: undefined };
      });
      reservation = undefined;
    }
    const local: FacilitatorPort = {
      supported: () => this.port.supported(),
      verify: async (candidate, requirements, version): Promise<VerifyResult> => {
        try {
          const t = batchTerms(requirements, this.options.network);
          const receiver = this.options.receiverSigner?.address ?? this.options.delegatedReceiver;
          if (!receiver?.equals(t.receiverAuthorizer) || (t.operator && !this.options.operatorSigner?.address.equals(t.operator))) {
            return batchError("receiver_authorizer_mismatch");
          }
          const result = await this.port.verify(candidate, requirements, version);
          if (!result.isValid) return result;
          const config = parseBatchConfig(candidate.payload.channelConfig, requirements, this.options.network);
          const id = batchId(config, requirements, this.options.network), channel = id.toBase58();
          const type = candidate.payload.type;
          if (type !== "deposit" && type !== "voucher" && type !== "authorization" && type !== "refund") return batchError("payload_type");
          const snapshot = result.extra;
          if (!snapshot || snapshot.channelId !== channel) return batchError("channel_state");
          const balance = u64(snapshot.balance), claimed = u64(snapshot.totalClaimed);
          const capacity = type === "deposit" && isObject(candidate.payload.deposit) ? balance + u64(candidate.payload.deposit.amount) : balance;
          const voucher = !t.operator ? parseBatchVoucher(candidate.payload.voucher, id, publicKey(config.payerAuthorizer)) : undefined;
          const authorization = t.operator ? await parseBatchAuthorization(candidate.payload.authorization, config, id, t.operator,
            type === "refund" ? 0n : u64(requirements.amount), this.now()) : undefined;
          const operation = authorization ? await sha256(new TextEncoder().encode(authorization.requestId))
            : (type === "refund" ? "close:" : "v:") + voucher!.maxClaimableAmount;
          const key = this.options.network + ":" + channel;
          return await store.update<VerifyResult>(key, async (stored) => {
            if (!stored && (type !== "deposit" || balance !== 0n)) return batchError("channel_state");
            const record: BatchChannelRecord = stored ?? { config, charged: "0", count: 0, reservations: {}, operations: {} };
            // A reservation outlives its window only when the request that made it never finished.
            for (const [id, item] of Object.entries(record.reservations)) {
              if (item.expiresAt > this.now()) continue;
              if (item.type === "refund") delete record.closing;
              finish(record, id);
            }
            if (canonical(record.config) !== canonical(config) || record.closing) return batchError("close_state");
            if (u64(record.charged) < claimed || u64(record.charged) > capacity) return batchError("channel_state");
            for (const [id, op] of Object.entries(record.operations)) {
              if (op.expiresAt > 0 && op.expiresAt <= this.now() && op.status === "done") delete record.operations[id];
            }
            const prior = record.operations[operation];
            const ceiling = type === "refund" ? 0n : u64(requirements.amount);
            if (prior) {
              if (u64(prior.ceiling) !== ceiling) return batchError("operation_ceiling_changed");
              throw new PaymentError("duplicate_settlement");
            }
            const pending = Object.values(record.reservations);
            if ((type === "deposit" || type === "refund" || !t.operator) && pending.length) return batchError("channel_busy");
            if (pending.some((item) => item.type === "deposit" || item.type === "refund")) return batchError("channel_busy");
            const charged = u64(record.charged), reserved = pending.reduce((sum, item) => sum + u64(item.ceiling), 0n);
            const expected = charged + ceiling;
            if (voucher && u64(voucher.maxClaimableAmount) !== expected) {
              const latest = record.latest;
              return { record, result: { isValid: false, invalidReason: "invalid_batch_settlement_svm_cumulative_amount_mismatch",
                extra: { channelState: { ...snapshot, chargedCumulativeAmount: record.charged },
                  ...(latest ? { voucherState: { signedMaxClaimable: latest.maxClaimableAmount, expiresAt: 0, signature: latest.signature } } : {}) } } };
            }
            if (charged + reserved + ceiling > capacity) return batchError("cumulative_exceeds_deposit");
            if (type === "refund" && pending.length) return batchError("channel_busy");
            const pendingId = randomHex(16);
            const expiresAt = authorization?.expiresAt ?? this.now() + requirements.maxTimeoutSeconds;
            record.reservations[pendingId] = { ceiling: ceiling.toString(), expiresAt, type, requestId: operation };
            record.operations[operation] = { ceiling: ceiling.toString(), expiresAt: authorization?.expiresAt ?? 0, status: "running" };
            if (type === "refund") record.closing = true;
            let latest: BatchVoucher | undefined = record.latest;
            if (type === "refund" && t.operator && !latest) latest = await signBatchVoucher(this.options.operatorSigner!, id, charged);
            reservation = { key, id: pendingId, config, channel: id, snapshot };
            return { record, result: { ...result, extra: { ...snapshot, pendingId, ...(latest ? { voucher: latest } : {}) } } };
          });
        } catch (error) {
          return { isValid: false, invalidReason: errorCode(error, "unexpected_verify_error") };
        }
      },
      settle: async (candidate, requirements, settlementOptions = {}): Promise<Settlement> => {
        const active = reservation;
        if (!active) return batchError("pending_id");
        const t = batchTerms(candidate.accepted, this.options.network);
        if (settlementOptions.phase === "cancel") {
          await release();
          return { success: true, transaction: "", network: req.network, amount: "", extra: { chargedAmount: "0" } };
        }
        return store.update(active.key, async (record) => {
          if (!record) return batchError("pending_id");
          const pending = record.reservations[active.id];
          if (!pending) return batchError("pending_id");
          const amount = pending.type === "refund" ? 0n : u64(settlementOptions.amount ?? requirements.amount);
          if (amount > u64(pending.ceiling) || (!t.operator && pending.type !== "refund" && amount !== u64(pending.ceiling))) {
            return batchError("amount");
          }
          const next = u64(record.charged) + amount;
          let voucher: BatchVoucher | undefined;
          if (pending.type !== "refund") {
            voucher = t.operator ? await signBatchVoucher(this.options.operatorSigner!, active.channel, next)
              : parseBatchVoucher(candidate.payload.voucher, active.channel, publicKey(active.config.payerAuthorizer));
          }
          let result: Settlement;
          if (pending.type === "deposit" || pending.type === "refund") {
            result = await this.port.settle(candidate, candidate.accepted, settlementOptions);
            for (let i = 0; i < 2 && result.errorReason === "settlement_pending"; i++) {
              result = await this.port.settle(candidate, candidate.accepted, settlementOptions);
            }
            if (!result.success) {
              reservation = undefined;
              // A close that may still land keeps the channel shut until its transaction can no longer be accepted.
              if (pending.type === "refund" && result.errorReason === "settlement_pending") pending.expiresAt = Math.max(pending.expiresAt, this.now() + 120);
              else {
                if (pending.type === "refund") delete record.closing;
                finish(record, active.id);
              }
              return { record, result };
            }
          } else {
            result = { success: true, transaction: "", network: req.network, payer: active.config.payer, amount: "" };
          }
          if (voucher) { record.charged = next.toString(); record.latest = voucher; record.count++; }
          finish(record, active.id);
          const state = { ...active.snapshot,
            ...((isObject(result.extra?.channelState) ? result.extra.channelState : {}) as Record<string, unknown>),
            chargedCumulativeAmount: record.charged };
          reservation = undefined;
          return { record, result: { ...result, extra: { ...result.extra,
            ...(pending.type !== "refund" ? { commitmentId: active.channel.toBase58() + ":" + record.charged,
              chargedAmount: amount.toString(), ...(t.operator && voucher ? { voucher } : {}) } : {}),
            channelState: state } } };
        });
      },
    };
    const server = new ResourceServer(local);
    for (const mechanism of this.registry.list()) server.register(mechanism);
    try { return await server.execute(required, payment, run, options); }
    finally {
      const wasClosing = reservation && p.type === "refund";
      if (wasClosing) {
        const active = reservation!;
        await store.update(active.key, async (record) => {
          if (record) delete record.closing;
          return { ...(record ? { record } : {}), result: undefined };
        });
      }
      await release();
    }
  }
}
