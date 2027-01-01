import { PaymentError } from "./errors.js";
import { canonical, isObject } from "./validation.js";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentRequirements, SettleContext, Settlement, VerifyContext,
} from "./types.js";

export type ProofMode = "signature" | "commitment" | "instrument";

export interface ProofStore {
  claim(key: string, expiresAt: number): Promise<boolean>;
}

export interface ProofTransfer {
  asset: string;
  from: string;
  to: string;
  amount: string;
  memo?: string;
}

export interface ProofTransaction {
  state: "failed" | "pending" | "final";
  blockTime: number;
  transfers: ProofTransfer[];
  commitment?: string;
  submittedBy?: string;
}

export interface ProofSubmission {
  transactionId: string;
  payer: string;
}

export interface ProofNetwork {
  network: Network;
  modes: readonly ProofMode[];
  canonicalAddress(value: string): string;
  canonicalTransaction(value: string): string;
  canonicalMemo?(value: string): string;
  requiresMemo?: boolean;
  canonicalAsset(value: string): string;
  submit?(requirements: PaymentRequirements, commitment?: string): Promise<ProofSubmission>;
  sign?(bytes: Uint8Array): Promise<string>;
  verifySignature?(payer: string, bytes: Uint8Array, signature: string): Promise<boolean>;
  instrumentExpiry?(requirements: PaymentRequirements): Promise<number | undefined>;
  transaction(id: string, requirements: PaymentRequirements): Promise<ProofTransaction | undefined>;
  isOwnSubmission?(transaction: ProofTransaction): boolean;
}

export interface ProofOptions {
  network: ProofNetwork;
  store: ProofStore;
  maxTimeoutSeconds: number;
  skewSeconds?: number;
  now?: () => number;
}

const encoder = new TextEncoder();

export function randomHex(bytes = 32): string {
  const value = crypto.getRandomValues(new Uint8Array(bytes));
  return [...value].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function hexBytes(hex: string): Uint8Array<ArrayBuffer> {
  if (!/^(?:[0-9a-fA-F]{2})*$/.test(hex)) throw new PaymentError("invalid_hex");
  return Uint8Array.from(hex.match(/../g) ?? [], (part) => parseInt(part, 16));
}

export async function sha256(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return [...digest].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function proofBinding(
  requirements: PaymentRequirements,
  network: Pick<ProofNetwork, "canonicalAddress" | "canonicalAsset" | "canonicalTransaction">,
  identity?: ProofSubmission,
): Uint8Array<ArrayBuffer> {
  const requestHash = requirements.extra?.requestHash;
  const profile = requirements.extra?.requestBindingProfile;
  const params = requirements.extra?.requestBindingParams;
  if ([requestHash, profile, params].some((part) => part !== undefined) &&
      (typeof requestHash !== "string" || !/^[0-9a-f]{64}$/.test(requestHash) ||
       !["http:1", "mcp:1"].includes(String(profile)) || !isObject(params))) {
    throw new PaymentError("invalid_exact_transaction_proof_request_binding");
  }
  const binding = {
    domain: identity ? "x402:exact:transaction-proof:1" : "x402:exact:transaction-proof:commit:1",
    network: requirements.network,
    asset: network.canonicalAsset(requirements.asset),
    amount: requirements.amount,
    payTo: network.canonicalAddress(requirements.payTo),
    requestHash: requestHash ?? "",
    ...(identity ? {
      transactionId: network.canonicalTransaction(identity.transactionId),
      payer: network.canonicalAddress(identity.payer),
    } : {}),
  };
  return encoder.encode(canonical(binding));
}

async function commitment(requirements: PaymentRequirements, network: ProofNetwork, secret: string): Promise<string> {
  const binding = proofBinding(requirements, network);
  const bytes = hexBytes(secret);
  const combined = new Uint8Array(binding.length + bytes.length);
  combined.set(binding);
  combined.set(bytes, binding.length);
  return sha256(combined);
}

export function transactionProof(options: ProofOptions): Mechanism {
  const { network, store, maxTimeoutSeconds } = options;
  const skew = options.skewSeconds ?? 60;
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  if (!Number.isSafeInteger(maxTimeoutSeconds) || maxTimeoutSeconds < 1 || !Number.isSafeInteger(skew) || skew < 0) {
    throw new PaymentError("invalid_proof_configuration");
  }
  function mode(requirements: PaymentRequirements): ProofMode {
    const extra = requirements.extra;
    if (extra?.assetTransferMethod !== "transaction-proof" || extra.paymentFlow !== "upfront") {
      throw new PaymentError("invalid_exact_transaction_proof_payment_flow");
    }
    const selected = extra.bindingMode ?? "signature";
    if (typeof selected !== "string" || !network.modes.includes(selected as ProofMode)) {
      throw new PaymentError("invalid_exact_transaction_proof_binding_mode");
    }
    const memo = extra.depositMemo;
    if ((memo !== undefined && (selected !== "instrument" || typeof memo !== "string" || !network.canonicalMemo ||
        network.canonicalMemo(memo) !== memo)) || (selected === "instrument" && network.requiresMemo && memo === undefined)) {
      throw new PaymentError("invalid_exact_transaction_proof_credential");
    }
    if (selected !== "instrument" && requirements.maxTimeoutSeconds !== maxTimeoutSeconds) {
      throw new PaymentError("invalid_exact_transaction_proof_max_timeout");
    }
    proofBinding(requirements, network);
    return selected as ProofMode;
  }
  async function create({ requirements, reportSubmission }: CreateContext): Promise<{ payload: JsonObject }> {
    const selected = mode(requirements);
    if (!network.submit) throw new PaymentError("payment_wallet_unavailable");
    if (selected === "commitment") {
      const secret = randomHex();
      const digest = await commitment(requirements, network, secret);
      reportSubmission?.("pending");
      const result = await network.submit(requirements, digest);
      return { payload: { transactionId: network.canonicalTransaction(result.transactionId), secret } };
    }
    reportSubmission?.("pending");
    const result = await network.submit(requirements);
    const transactionId = network.canonicalTransaction(result.transactionId);
    if (selected === "instrument") return { payload: { transactionId } };
    if (!network.sign) throw new PaymentError("payment_wallet_unavailable");
    const payer = network.canonicalAddress(result.payer);
    const signature = await network.sign(proofBinding(requirements, network, { transactionId, payer }));
    return { payload: { transactionId, payer, signature } };
  }
  async function assess({ requirements, payment }: SettleContext, consume: boolean): Promise<Settlement> {
    const selected = mode(requirements);
    const payload = payment.payload;
    if (typeof payload.transactionId !== "string") throw new PaymentError("invalid_exact_transaction_proof_payload");
    const transactionId = network.canonicalTransaction(payload.transactionId);
    let payer: string | undefined;
    let expires: number | undefined;
    let expectedCommitment: string | undefined;
    if (selected === "signature") {
      if (typeof payload.payer !== "string" || typeof payload.signature !== "string" || !network.verifySignature) {
        throw new PaymentError("invalid_exact_transaction_proof_payload");
      }
      payer = network.canonicalAddress(payload.payer);
      if (!await network.verifySignature(payer, proofBinding(requirements, network, { transactionId, payer }), payload.signature)) {
        throw new PaymentError("invalid_exact_transaction_proof_signature");
      }
    } else if (selected === "commitment") {
      if (typeof payload.secret !== "string" || !/^[0-9a-f]{64}$/.test(payload.secret)) {
        throw new PaymentError("invalid_exact_transaction_proof_payload");
      }
      expectedCommitment = await commitment(requirements, network, payload.secret);
    } else {
      expires = await network.instrumentExpiry?.(requirements);
      if (expires === undefined || !Number.isSafeInteger(expires) || expires < now()) throw new PaymentError("invalid_exact_transaction_proof_credential");
    }
    const transaction = await network.transaction(transactionId, requirements);
    if (!transaction) throw new PaymentError("invalid_exact_transaction_proof_transaction_not_found");
    if (transaction.state === "failed") throw new PaymentError("invalid_exact_transaction_proof_transaction_failed");
    if (network.isOwnSubmission?.(transaction)) throw new PaymentError("duplicate_settlement");
    if (transaction.state === "pending") {
      return { success: false, errorReason: "settlement_pending", transaction: transactionId, network: requirements.network };
    }
    if (expectedCommitment !== undefined && transaction.commitment !== expectedCommitment) {
      throw new PaymentError("invalid_exact_transaction_proof_commitment");
    }
    const receiver = network.canonicalAddress(requirements.payTo);
    const asset = network.canonicalAsset(requirements.asset);
    const matching = transaction.transfers.filter((transfer) =>
      network.canonicalAsset(transfer.asset) === asset && network.canonicalAddress(transfer.to) === receiver &&
      (payer === undefined || network.canonicalAddress(transfer.from) === payer) &&
      (selected !== "instrument" || requirements.extra?.depositMemo === undefined ||
        (transfer.memo !== undefined && network.canonicalMemo!(transfer.memo) === requirements.extra.depositMemo)));
    if (!matching.length) throw new PaymentError("invalid_exact_transaction_proof_transfer_mismatch");
    const transfer = matching.find((item) => BigInt(item.amount) >= BigInt(requirements.amount));
    if (!transfer) throw new PaymentError("invalid_exact_transaction_proof_insufficient_amount");
    payer ??= network.canonicalAddress(transfer.from);
    if (selected !== "instrument") expires = transaction.blockTime + maxTimeoutSeconds + skew;
    if (!Number.isSafeInteger(transaction.blockTime) || transaction.blockTime > now() + skew ||
        expires === undefined || now() > expires) throw new PaymentError("invalid_exact_transaction_proof_expired");
    const key = selected === "instrument"
      ? [requirements.network, receiver, requirements.extra?.depositMemo].filter((part) => part !== undefined).join(":")
      : [requirements.network, transactionId, receiver, ...(selected === "signature" ? [payer] : [])].join(":");
    if (consume && !await store.claim(key, expires + skew + 1)) throw new PaymentError("duplicate_settlement");
    return { success: true, transaction: transactionId, network: requirements.network, payer };
  }
  return {
    scheme: "exact", network: network.network, defaultMethod: "transaction-proof",
    methods: { "transaction-proof": { defaultFlow: "upfront", flows: ["upfront"] } },
    supportedExtra: { "transaction-proof": { "transaction-proof": { bindingModes: [...network.modes], maxTimeoutSeconds } } },
    tracksSubmission: true,
    create,
    async verify(context: VerifyContext) {
      const result = await assess(context, false);
      return result.success ? { isValid: true, ...(result.payer ? { payer: result.payer } : {}) }
        : { isValid: false, ...(result.errorReason ? { invalidReason: result.errorReason } : {}) };
    },
    settle: (context) => assess(context, true),
  };
}
