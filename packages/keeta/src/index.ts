import type { Mechanism, Network, PaymentRequirements, SettlementStore } from "@x402-typescript/core";
import * as codec from "./codec.js";
import * as native from "./mechanism.js";
import type { KeetaSubmissionLock } from "./lock.js";

export const encode: (bytes: Uint8Array) => string = codec.encode;
export const fail: (reason: string) => never = codec.fail;
export interface KeetaAccount {
  readonly publicKeyString: { get(): string };
  isAccount(): boolean;
  isToken(): boolean;
}
export interface KeetaBlock {
  readonly hash: { toString(): string };
  readonly account: KeetaAccount;
  toBytes(): ArrayBuffer;
}
export interface KeetaTerms {
  networkId: bigint;
  recipient: KeetaAccount;
  token: KeetaAccount;
  value: bigint;
  external: string | undefined;
}
export const account: (value: unknown, kind: "account" | "token") => KeetaAccount = codec.account;
export const terms: (req: PaymentRequirements, network: string, maxTimeout?: number) => KeetaTerms = codec.terms;
export const decodeBlock: (value: unknown) => KeetaBlock = codec.decodeBlock;
export const { checkBlock }: { checkBlock(block: KeetaBlock, terms: KeetaTerms): KeetaBlock } = codec;
export * from "./lock.js";
export interface KeetaClient {
  getVoteStaple(hash: KeetaBlock["hash"]): Promise<{ blocks: readonly KeetaBlock[] } | null>;
  getHeadBlock(account: KeetaAccount | string): Promise<KeetaBlock | null>;
  getBalance(account: KeetaAccount | string, token: KeetaAccount | string): Promise<bigint>;
  listACLsByPrincipal(principal: KeetaAccount | string, accounts?: (KeetaAccount | string)[]): Promise<readonly object[]>;
}
export interface KeetaUserClient {
  readonly network: bigint;
  readonly account: KeetaAccount;
  readonly signer: object | null | undefined;
  readonly baseToken: KeetaAccount;
  initBuilder(): object;
  computeBuilderBlocks(builder: object): Promise<{ blocks: readonly KeetaBlock[] }>;
  transmit(blocks: KeetaBlock[], options: object): Promise<unknown>;
}
export interface KeetaSponsor {
  client: KeetaUserClient;
  maxFee: string;
  feeToken?: string;
}
export interface KeetaOptions {
  network: Network;
  client: KeetaClient;
  buyer?: KeetaUserClient;
  sponsors?: readonly KeetaSponsor[];
  store?: SettlementStore;
  lock?: KeetaSubmissionLock;
  maxTimeoutSeconds?: number;
  reconciliationSeconds?: number;
}
export const { keetaExact }: { keetaExact(options: KeetaOptions): Mechanism } = native;
