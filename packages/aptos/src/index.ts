import * as codec from "./codec.js";
import * as native from "./mechanism.js";
import type { Mechanism, Network, PaymentRequirements, SettlementStore } from "@x402-typescript/core";
import type { AptosTransport } from "./transport.js";

export * from "./transport.js";

/** SDK-independent views of values exchanged with a wallet. */
export interface AptosSerializable {
  bcsToBytes(): Uint8Array;
}
export interface AptosSignedTransaction extends AptosSerializable {
  readonly raw_txn: AptosSerializable;
  readonly authenticator: AptosSerializable;
}
export const readSigned: (bytes: Uint8Array) => AptosSignedTransaction = codec.readSigned;
export const { senderAuth }: {
  senderAuth(tx: AptosSignedTransaction, feePayer?: string): AptosSerializable;
} = codec;
export interface AptosTransaction extends AptosSerializable {
  readonly rawTransaction: AptosSerializable;
  readonly feePayerAddress?: { toStringLong(): string } | undefined;
}

export interface AptosSigner {
  address: string;
  sign(transaction: AptosTransaction): AptosSerializable | Promise<AptosSerializable>;
}

export interface AptosOptions {
  network: Network;
  transport: AptosTransport;
  signer?: AptosSigner;
  sponsor?: AptosSigner;
  aptosConfig?: { readonly network: string };
  store?: SettlementStore;
  maxGasUnitPrice?: string;
  maxGasAmount?: string;
  minRemainingSeconds?: number;
  maxTimeoutSeconds?: number;
  confirmationAttempts?: number;
  confirmationIntervalMs?: number;
}

export const { aptosAccountSigner, aptosExact }: {
  aptosAccountSigner(account: {
    accountAddress: { toStringLong(): string };
    signTransactionWithAuthenticator(transaction: AptosTransaction): AptosSerializable;
  }): AptosSigner;
  aptosExact(options: AptosOptions): Mechanism;
} = native;
export const {
  address, amount, decode, encode, fail, hex, nodeAddress, paymentKey, primaryStore, readAddress, readU64,
  terms, transactionHash,
}: {
  address(value: unknown): string;
  amount(value: unknown): bigint;
  decode(value: unknown): Uint8Array;
  encode(bytes: Uint8Array): string;
  fail(reason: string): never;
  hex(bytes: Uint8Array): string;
  nodeAddress(value: unknown): string;
  paymentKey(raw: Uint8Array, feePayer?: string): string;
  primaryStore(owner: string, metadata: string): string;
  readAddress(bytes: Uint8Array): string;
  readU64(bytes: Uint8Array): bigint;
  terms(req: PaymentRequirements, network: string): {
    asset: string; recipient: string; amount: bigint; feePayer: string | undefined;
  };
  transactionHash(bytes: Uint8Array): string;
} = codec;
