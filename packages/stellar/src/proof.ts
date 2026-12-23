import { Account, Asset, FeeBumpTransaction, Keypair, Memo, Networks, Operation, StrKey, Transaction, TransactionBuilder } from "@stellar/stellar-sdk";
import type { rpc } from "@stellar/stellar-sdk";
import { PaymentError } from "@x402-typescript/core";
import type { Network, PaymentRequirements, ProofNetwork, ProofTransaction } from "@x402-typescript/core";

export interface StellarInstrumentSigner {
  address: string;
  sign(transaction: Transaction): void | Promise<void>;
}

export interface StellarInstrumentOptions {
  network: Network;
  rpc: Pick<rpc.Server, "getNetwork" | "getAccount" | "sendTransaction" | "getTransaction">;
  wallet?: StellarInstrumentSigner;
  memoType?: "text" | "id";
  feeStroops?: number;
  instrumentExpiry?: (requirements: PaymentRequirements) => Promise<number | undefined>;
}

export function stellarKeypairInstrumentSigner(keypair: Keypair): StellarInstrumentSigner {
  return { address: keypair.publicKey(), sign: (transaction) => transaction.sign(keypair) };
}

function invalid(): never { throw new PaymentError("invalid_exact_stellar_transaction_proof"); }
function address(value: string): string {
  if (typeof value !== "string" || !StrKey.isValidEd25519PublicKey(value)) return invalid();
  return value;
}
function asset(value: string): Asset {
  if (value === "native") return Asset.native();
  const parts = value.split(":");
  if (parts.length !== 2 || !/^[a-zA-Z0-9]{1,12}$/.test(parts[0]!)) return invalid();
  return new Asset(parts[0]!, address(parts[1]!));
}
function atomic(value: string): bigint {
  if (!/^[1-9][0-9]{0,18}$/.test(value)) return invalid();
  const n = BigInt(value);
  if (n > (1n << 63n) - 1n) return invalid();
  return n;
}
function decimal(n: bigint): string { return `${n / 10_000_000n}.${String(n % 10_000_000n).padStart(7, "0")}`; }
function fromDecimal(value: string): bigint {
  if (!/^[0-9]{1,12}(?:\.[0-9]{1,7})?$/.test(value)) return invalid();
  const [whole, fraction = ""] = value.split(".");
  return BigInt(whole!) * 10_000_000n + BigInt(fraction.padEnd(7, "0"));
}
function transactionId(value: string): string {
  if (!/^[a-fA-F0-9]{64}$/.test(value)) return invalid();
  return value.toLowerCase();
}

export function stellarInstrumentNetwork(options: StellarInstrumentOptions): ProofNetwork {
  const { network, wallet } = options;
  const passphrase = network === "stellar:pubnet" ? Networks.PUBLIC : network === "stellar:testnet" ? Networks.TESTNET : invalid();
  const fee = options.feeStroops ?? 100;
  if (!Number.isSafeInteger(fee) || fee < 100 || fee > 0xffffffff) return invalid();
  const memoType = options.memoType;
  if (memoType !== undefined && memoType !== "text" && memoType !== "id") return invalid();
  function memo(value: string): string {
    if (typeof value !== "string" || !value || !memoType) return invalid();
    if (memoType === "id") {
      if (!/^(0|[1-9][0-9]{0,19})$/.test(value) || BigInt(value) > (1n << 64n) - 1n) return invalid();
    } else {
      const bytes = new TextEncoder().encode(value);
      if (bytes.length > 28 || new TextDecoder("utf-8", { fatal: true }).decode(bytes) !== value) return invalid();
    }
    return value;
  }
  function requestedMemo(req: PaymentRequirements): string | undefined {
    if (req.network !== network) return invalid();
    const value = req.extra?.depositMemo;
    if (value === undefined) return memoType ? invalid() : undefined;
    return typeof value === "string" ? memo(value) : invalid();
  }
  async function checkNetwork() { if ((await options.rpc.getNetwork()).passphrase !== passphrase) return invalid(); }
  function decodeMemo(tx: Transaction): string | undefined {
    if (!memoType) return undefined;
    if (tx.memo.type !== memoType) return undefined;
    const value = tx.memo.value;
    try { return memo(typeof value === "string" ? value : new TextDecoder("utf-8", { fatal: true }).decode(value as Uint8Array)); }
    catch { return undefined; }
  }
  return {
    network, modes: ["instrument"], requiresMemo: memoType !== undefined,
    canonicalAddress: address, canonicalAsset: (value) => asset(value).toString(), canonicalTransaction: transactionId,
    ...(memoType ? { canonicalMemo: memo } : {}),
    ...(options.instrumentExpiry ? { instrumentExpiry: options.instrumentExpiry } : {}),
    ...(wallet ? { async submit(req) {
      const reference = requestedMemo(req), payer = address(wallet.address), recipient = address(req.payTo), token = asset(req.asset);
      const n = atomic(req.amount);
      if (payer === recipient || token.getIssuer() === recipient || !Number.isSafeInteger(req.maxTimeoutSeconds) || req.maxTimeoutSeconds < 1) return invalid();
      await checkNetwork();
      const account = await options.rpc.getAccount(payer);
      if (account.accountId() !== payer) return invalid();
      const builder = new TransactionBuilder(new Account(payer, account.sequenceNumber()), { fee: String(fee), networkPassphrase: passphrase })
        .addOperation(Operation.payment({ destination: recipient, asset: token, amount: decimal(n) }));
      if (reference !== undefined) builder.addMemo(memoType === "id" ? Memo.id(reference) : Memo.text(reference));
      const tx = builder.setTimeout(req.maxTimeoutSeconds).build();
      const id = Buffer.from(tx.hash()).toString("hex");
      await wallet.sign(tx);
      if (Buffer.from(tx.hash()).toString("hex") !== id || !tx.signatures.some((sig) => Keypair.fromPublicKey(payer).verify(tx.hash(), sig.signature))) return invalid();
      let submitted: rpc.Api.SendTransactionResponse;
      try { submitted = await options.rpc.sendTransaction(tx); }
      catch { return { transactionId: id, payer }; }
      if (submitted.hash !== id || !["PENDING", "DUPLICATE"].includes(submitted.status)) return invalid();
      return { transactionId: id, payer };
    } } : {}),
    async transaction(id, req): Promise<ProofTransaction | undefined> {
      const reference = requestedMemo(req), recipient = address(req.payTo), token = asset(req.asset), n = atomic(req.amount);
      if (token.getIssuer() === recipient) return invalid();
      await checkNetwork();
      const hash = transactionId(id), result = await options.rpc.getTransaction(hash);
      if (result.txHash && transactionId(result.txHash) !== hash) return invalid();
      if (result.status === "NOT_FOUND") return undefined;
      if (result.status === "FAILED") return { state: "failed", blockTime: result.createdAt, transfers: [] };
      if (!Number.isSafeInteger(result.createdAt)) return { state: "pending", blockTime: 0, transfers: [] };
      const outer = TransactionBuilder.fromXdr(result.envelopeXdr, passphrase);
      if (Buffer.from(outer.hash()).toString("hex") !== hash) return invalid();
      const tx = outer instanceof FeeBumpTransaction ? outer.innerTransaction : outer;
      const op = tx.operations[0];
      if (tx.operations.length !== 1 || !op || op.type !== "payment" || op.destination !== recipient ||
          !op.asset.equals(token) || fromDecimal(op.amount) < n || (reference !== undefined && decodeMemo(tx) !== reference)) {
        return { state: "final", blockTime: result.createdAt, transfers: [] };
      }
      const payer = address(op.source ?? tx.source);
      if (payer === recipient) return { state: "final", blockTime: result.createdAt, transfers: [] };
      const transfer = { asset: token.toString(), from: payer, to: recipient, amount: String(fromDecimal(op.amount)),
        ...(reference === undefined ? {} : { memo: reference }) };
      return { state: "final", blockTime: result.createdAt, transfers: [transfer], submittedBy: tx.source };
    },
  };
}
