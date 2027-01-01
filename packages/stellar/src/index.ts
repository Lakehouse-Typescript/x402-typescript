import {
  Account, Address, Keypair, Networks, Operation, StrKey, Transaction, TransactionBuilder,
  authorizeEntry, hash as sha256, inspectAuthEntry, nativeToScVal, rpc, scValToBigInt, xdr,
} from "@stellar/stellar-sdk";
import { MemorySettlementStore, PaymentError, isAtomicAmount } from "x402-typescript-core";
import type { Mechanism, Network, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";

export type StellarRpc = Pick<rpc.Server,
  "getNetwork" | "getLatestLedger" | "getAccount" | "simulateTransaction" | "sendTransaction" | "getTransaction">;

export interface StellarSigner {
  address: string;
  signAuthorization(entry: xdr.SorobanAuthorizationEntry, ledger: number, passphrase: string):
    Promise<xdr.SorobanAuthorizationEntry>;
}

export interface StellarFeePayer {
  address: string;
  sign(transaction: Transaction): void | Promise<void>;
}

export function stellarKeypairSigner(keypair: Keypair): StellarSigner {
  return {
    address: keypair.publicKey(),
    signAuthorization: (entry, ledger, passphrase) => authorizeEntry(entry, keypair, ledger, passphrase),
  };
}

export function stellarKeypairFeePayer(keypair: Keypair): StellarFeePayer {
  return { address: keypair.publicKey(), sign: (transaction) => transaction.sign(keypair) };
}

export interface StellarSubmissionLock {
  run<T>(operation: () => Promise<T>): Promise<T>;
}

export class LocalStellarSubmissionLock implements StellarSubmissionLock {
  private tail: Promise<void> = Promise.resolve();

  async run<T>(operation: () => Promise<T>): Promise<T> {
    const previous = this.tail;
    let release!: () => void;
    this.tail = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    try { return await operation(); } finally { release(); }
  }
}

export interface StellarOptions {
  network: Network;
  rpc: StellarRpc;
  signer?: StellarSigner;
  feePayer?: StellarFeePayer;
  sourceAccount?: string;
  estimatedLedgerSeconds?: () => number | Promise<number>;
  inclusionBufferStroops?: number;
  maxTransactionFeeStroops?: number;
  confirmationAttempts?: number;
  confirmationIntervalMs?: number;
  submissionLock?: StellarSubmissionLock;
  store?: SettlementStore;
}

function fail(reason: string): never {
  throw new PaymentError("invalid_exact_stellar_" + reason);
}

const simulationSource = StrKey.encodeEd25519PublicKey(new Uint8Array(32));

function account(value: unknown): string {
  if (typeof value !== "string" || !(StrKey.isValidEd25519PublicKey(value) || StrKey.isValidContract(value))) {
    return fail("address");
  }
  return value;
}

function terms(req: PaymentRequirements, network: Network): { asset: string; recipient: string; amount: bigint } {
  if (req.scheme !== "exact" || req.network !== network || req.extra?.areFeesSponsored !== true) return fail("requirements");
  if (Array.isArray(req.extra.splits) && req.extra.splits.length) throw new PaymentError("unsupported_payment_splits");
  if (!StrKey.isValidContract(req.asset) || !isAtomicAmount(req.amount)) return fail("asset_or_amount");
  const amount = BigInt(req.amount);
  const recipient = account(req.payTo);
  if (amount <= 0n || amount >= 1n << 127n) return fail("amount");
  return { asset: req.asset, recipient, amount };
}

function transferArgs(from: string, recipient: string, amount: bigint): xdr.ScVal[] {
  return [new Address(from).toScVal(), new Address(recipient).toScVal(), nativeToScVal(amount, { type: "i128" })];
}

function matchesCall(call: xdr.InvokeContractArgs, asset: string, from: string, recipient: string, amount: bigint): boolean {
  if (Address.fromScAddress(call.contractAddress).toString() !== asset ||
      new TextDecoder().decode(call.functionName.bytes) !== "transfer" || call.args.length !== 3) return false;
  const [a, b, c] = call.args;
  return a?.type === "scvAddress" && b?.type === "scvAddress" && c?.type === "scvI128" &&
    Address.fromScVal(a).toString() === from && Address.fromScVal(b).toString() === recipient && scValToBigInt(c) === amount;
}

function checkEntry(entry: xdr.SorobanAuthorizationEntry, call: xdr.InvokeContractArgs,
  payer: string, current: number, maxLedger: number, signed: boolean): void {
  const info = inspectAuthEntry(entry);
  if ((info.credentialType !== "address" && info.credentialType !== "addressV2") || info.address !== payer ||
      entry.rootInvocation.subInvocations.length || entry.rootInvocation.function.type !== "sorobanAuthorizedFunctionTypeContractFn" ||
      entry.rootInvocation.function.value.toXDR("base64") !== call.toXDR("base64")) return fail("authorization");
  if (signed && (!info.signed || info.signatureExpirationLedger === null ||
      info.signatureExpirationLedger <= current || info.signatureExpirationLedger > maxLedger)) return fail("expiration_or_signature");
}

function build(source: Account, passphrase: string, asset: string, args: xdr.ScVal[],
  auth: xdr.SorobanAuthorizationEntry[], fee: string, timeout: number): Transaction {
  const operation = Operation.invokeContractFunction({ contract: asset, function: "transfer", args, auth });
  return new TransactionBuilder(source, { fee, networkPassphrase: passphrase })
    .addOperation(operation).setTimeout(timeout).build();
}

function checkedOperation(transaction: Transaction): { call: xdr.InvokeContractArgs; auth: xdr.SorobanAuthorizationEntry[]; source?: string } {
  if (transaction.toEnvelope().type !== "envelopeTypeTx" || transaction.operations.length !== 1) return fail("operations");
  const operation = transaction.operations[0];
  if (!operation || operation.type !== "invokeHostFunction" ||
      operation.func.type !== "hostFunctionTypeInvokeContract") return fail("operations");
  return { call: operation.func.value, auth: operation.auth ?? [], ...(operation.source ? { source: operation.source } : {}) };
}

function transferEvent(simulation: rpc.Api.SimulateTransactionResponse, asset: string, from: string, to: string, amount: bigint): void {
  const events = rpc.inspectDiagnosticEvents(simulation)
    .filter((event) => event.inSuccessfulContractCall && event.type === "contract");
  if (events.length !== 1) return fail("balance_changes");
  const event = events[0]!;
  const data: unknown = event.data;
  const value = typeof data === "bigint" ? data :
    data && typeof data === "object" && "amount" in data ? (data as { amount: unknown }).amount : undefined;
  if (event.contractId !== asset || (event.topics.length !== 3 && event.topics.length !== 4) ||
      event.topics[0] !== "transfer" || event.topics[1] !== from || event.topics[2] !== to || value !== amount) {
    return fail("balance_changes");
  }
}

export function stellarExact(options: StellarOptions): Mechanism {
  const passphrase = options.network === "stellar:pubnet" ? Networks.PUBLIC :
    options.network === "stellar:testnet" ? Networks.TESTNET : fail("network");
  const buffer = options.inclusionBufferStroops ?? 100;
  const feeLimit = options.maxTransactionFeeStroops ?? 50_000;
  const attempts = options.confirmationAttempts ?? 30;
  const interval = options.confirmationIntervalMs ?? 1000;
  if (!Number.isSafeInteger(buffer) || buffer < 100 || !Number.isSafeInteger(feeLimit) || feeLimit < buffer ||
      !Number.isSafeInteger(attempts) || attempts < 1 || !Number.isSafeInteger(interval) || interval < 0) return fail("configuration");
  if (options.feePayer && !StrKey.isValidEd25519PublicKey(options.feePayer.address)) return fail("fee_payer");
  const lock = options.submissionLock ?? new LocalStellarSubmissionLock();
  const store = options.store ?? new MemorySettlementStore();

  async function ledger(timeout: number): Promise<{ current: number; max: number }> {
    const [network, latest, seconds] = await Promise.all([
      options.rpc.getNetwork(), options.rpc.getLatestLedger(), options.estimatedLedgerSeconds?.() ?? 5,
    ]);
    if (network.passphrase !== passphrase) return fail("network");
    if (!Number.isSafeInteger(seconds) || seconds < 1 || !Number.isSafeInteger(latest.sequence) ||
        latest.sequence < 1 || !Number.isSafeInteger(timeout) || timeout < 1) return fail("ledger");
    const max = latest.sequence + Math.ceil(timeout / seconds);
    if (max > 0xffffffff) return fail("ledger");
    return { current: latest.sequence, max };
  }

  async function source(address: string): Promise<Account> {
    if (!StrKey.isValidEd25519PublicKey(address)) return fail("source");
    const result = await options.rpc.getAccount(address);
    if (result.accountId() !== address) return fail("source");
    return new Account(address, result.sequenceNumber());
  }

  async function create(context: Parameters<NonNullable<Mechanism["create"]>>[0]) {
    const req = context.requirements;
    const { asset, recipient, amount } = terms(req, options.network);
    const signer = options.signer ?? fail("wallet_unavailable");
    const payer = account(signer.address);
    if (payer === recipient) return fail("self_transfer");
    const sourceAddress = options.sourceAccount ?? simulationSource;
    if (sourceAddress === payer) return fail("source");
    const limits = await ledger(req.maxTimeoutSeconds);
    const initial = options.sourceAccount ? await source(sourceAddress) : new Account(sourceAddress, "0");
    const sequence = initial.sequenceNumber();
    const args = transferArgs(payer, recipient, amount);
    const draft = build(initial, passphrase, asset, args, [], "100", req.maxTimeoutSeconds);
    const simulation = await options.rpc.simulateTransaction(draft, undefined, "record");
    if ("error" in simulation || "restorePreamble" in simulation || simulation.result?.auth.length !== 1) return fail("simulation");
    const entry = simulation.result.auth[0]!;
    const call = checkedOperation(draft).call;
    checkEntry(entry, call, payer, limits.current, limits.max, false);
    const signed = await signer.signAuthorization(entry, limits.max, passphrase);
    checkEntry(signed, call, payer, limits.current, limits.max, true);
    const transaction = build(new Account(sourceAddress, sequence), passphrase, asset, args, [signed], "100", req.maxTimeoutSeconds);
    return { payload: { transaction: transaction.toXDR() } };
  }

  async function offline(context: VerifyContext) {
    const req = context.requirements;
    const { asset, recipient, amount } = terms(req, options.network);
    const feePayer = options.feePayer ?? fail("fee_payer_unavailable");
    const encoded = context.payment.payload.transaction;
    if (typeof encoded !== "string" || encoded.length > 262144 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) {
      return fail("transaction");
    }
    let transaction: Transaction;
    try {
      transaction = new Transaction(encoded, passphrase);
      if (transaction.toXDR() !== encoded) return fail("transaction");
    } catch { return fail("transaction"); }
    const { call, auth, source: operationSource } = checkedOperation(transaction);
    const first = call.args[0];
    if (!first || first.type !== "scvAddress") return fail("transfer");
    const payer = account(Address.fromScVal(first).toString());
    if (!StrKey.isValidEd25519PublicKey(transaction.source) ||
        (operationSource !== undefined && !StrKey.isValidEd25519PublicKey(operationSource)) ||
        payer === recipient || payer === feePayer.address || transaction.source === feePayer.address ||
        operationSource === feePayer.address || auth.length !== 1) return fail("source");
    if (!matchesCall(call, asset, payer, recipient, amount)) return fail("transfer");
    const limits = await ledger(req.maxTimeoutSeconds);
    const key = "stellar:" + options.network + ":" + Buffer.from(sha256(auth[0]!.toXDR())).toString("hex");
    const now = Math.floor(Date.now() / 1000), pending = await store.isPending(key, now);
    checkEntry(auth[0]!, call, payer, pending ? 0 : limits.current, limits.max, true);
    return { asset, recipient, amount, payer, feePayer, auth, key, now, pending, timeout: req.maxTimeoutSeconds };
  }

  type Checked = Awaited<ReturnType<typeof offline>>;

  async function prepare({ asset, recipient, amount, payer, feePayer, auth, timeout }: Checked): Promise<Transaction> {
    const sponsor = await source(feePayer.address);
    const draft = build(sponsor, passphrase, asset, transferArgs(payer, recipient, amount), auth, String(buffer), timeout);
    const simulation = await options.rpc.simulateTransaction(draft, undefined, "enforce");
    if ("error" in simulation || "restorePreamble" in simulation || !simulation.result) return fail("simulation");
    transferEvent(simulation, asset, payer, recipient, amount);
    if (!/^[0-9]+$/.test(simulation.minResourceFee)) return fail("fee");
    const fee = BigInt(simulation.minResourceFee) + BigInt(buffer);
    if (fee > BigInt(feeLimit)) return fail("payload_fee_exceeds_maximum");
    const assembled = rpc.assembleTransaction(draft, simulation).build();
    if (BigInt(assembled.fee) !== fee) return fail("fee");
    return assembled;
  }

  async function confirm(checked: Checked, token: string, hash: string, limit: number) {
    const failed = (errorReason: string) => ({ success: false, transaction: hash, network: options.network, errorReason });
    for (let i = 0; i < limit; i++) {
      if (i) await new Promise<void>((resolve) => setTimeout(resolve, interval));
      try {
        const { status } = await options.rpc.getTransaction(hash);
        if (status === "SUCCESS") return { success: true, transaction: hash, network: options.network, payer: checked.payer, amount: String(checked.amount) };
        if (status === "FAILED") return failed("invalid_transaction_state");
      } catch { /* The outcome is still unknown. */ }
    }
    await store.markPending(checked.key, token, hash);
    return failed("settlement_pending");
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization"] } },
    ...(options.feePayer ? { signerAddresses: [options.feePayer.address], supportedExtra: { default: { areFeesSponsored: true } } } : {}),
    tracksSubmission: true,
    create,
    async verify(context) {
      const checked = await offline(context);
      if (checked.pending) {
        const hash = await store.reference(checked.key);
        if (hash && (await options.rpc.getTransaction(hash)).status === "FAILED") return fail("transaction");
      } else await prepare(checked);
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      return lock.run(async () => {
        const checked = await offline(context);
        const token = await store.claim(checked.key, checked.now, checked.now + 2 * checked.timeout + 600);
        if (!token) {
          const resumed = await store.resume(checked.key, checked.now), hash = await store.reference(checked.key);
          if (!resumed || !hash) throw new PaymentError("duplicate_settlement");
          return confirm(checked, resumed, hash, 1);
        }
        let transaction: Transaction, hash: string;
        try {
          transaction = await prepare(checked);
          hash = Buffer.from(transaction.hash()).toString("hex");
          await checked.feePayer.sign(transaction);
          if (Buffer.from(transaction.hash()).toString("hex") !== hash || !transaction.signatures.length) return fail("fee_payer_signature");
        } catch (error) {
          await store.release(checked.key, token);
          throw error;
        }
        const failed = (errorReason: string) => ({ success: false, transaction: hash, network: options.network, errorReason });
        let submitted: rpc.Api.SendTransactionResponse;
        try {
          submitted = await options.rpc.sendTransaction(transaction);
          if (submitted.status === "PENDING" && submitted.hash !== hash) throw new Error("Unexpected transaction hash");
        } catch {
          await store.markPending(checked.key, token, hash);
          return failed("settlement_pending");
        }
        if (submitted.status === "DUPLICATE") return failed("duplicate_settlement");
        if (submitted.status !== "PENDING") {
          await store.release(checked.key, token);
          return failed("settlement_submission_failed");
        }
        return confirm(checked, token, hash, attempts);
      });
    },
  };
}

export * from "./proof.js";
