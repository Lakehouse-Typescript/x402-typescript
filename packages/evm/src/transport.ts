import {
  type Abi, type Account, type Address, type Hex, type LocalAccount, type PublicClient, type WalletClient,
  decodeEventLog, encodeFunctionData, keccak256, nonceManager, parseAbi, parseTransaction,
} from "viem";
import { prepareTransactionRequest, sendTransaction } from "viem/actions";
import { PaymentError, outcomeUnknown } from "@x402-typescript/core";
import type { PaymentRequirements, ProofTransaction } from "@x402-typescript/core";
import type { ApprovalQuote, ApprovalTransaction, AtomicApprovalRelay } from "./gas.js";

export interface TypedMessage {
  domain: { name: string; version?: string; chainId: number; verifyingContract: Address };
  types: Record<string, readonly { name: string; type: string }[]>;
  primaryType: string;
  message: Record<string, unknown>;
}

export interface EvmSigner {
  address: Address;
  signTypedData(data: TypedMessage): Promise<Hex>;
  signMessage(message: Uint8Array): Promise<Hex>;
  signApproval?(transaction: ApprovalTransaction): Promise<Hex>;
}

export function viemSigner(account: LocalAccount): EvmSigner {
  return {
    address: account.address,
    signTypedData: (data) => account.signTypedData(data as never),
    signMessage: (message) => account.signMessage({ message: { raw: message } }),
    ...(account.signTransaction ? { signApproval: (transaction: ApprovalTransaction) => account.signTransaction(transaction as never) } : {}),
  };
}

export interface ContractCall {
  address: Address;
  abi: Abi;
  functionName: string;
  args: readonly unknown[];
  gas?: bigint;
}

export interface EvmLog {
  address: Address;
  data: Hex;
  topics: readonly [Hex, ...Hex[]];
}

export interface EvmTransport {
  sender?: Address;
  chainId(): Promise<number>;
  read(call: ContractCall): Promise<unknown>;
  simulate(call: ContractCall): Promise<void>;
  /**
   * Throws only when the transaction was certainly not submitted. When that is unknown, it returns the hash to look for.
   * Without a hash, it throws a `PaymentError` with the code `settlement_outcome_unknown`.
   */
  send(call: ContractCall): Promise<Hex>;
  /** Waits for the outcome, and throws when it is still unknown. A transaction that can never land counts as reverted. */
  confirm(hash: Hex): Promise<"success" | "reverted">;
  verifyTyped(address: Address, data: TypedMessage, signature: Hex): Promise<boolean>;
  verifyMessage(address: Address, message: Uint8Array, signature: Hex): Promise<boolean>;
  code?(address: Address): Promise<Hex | undefined>;
  logs?(hash: Hex): Promise<readonly EvmLog[]>;
  approvalQuote?(address: Address): Promise<ApprovalQuote>;
  approvalRelay?: AtomicApprovalRelay;
  /** `confirmations` is the depth at which the transaction counts as final. */
  proofTransaction?(id: Hex, requirements: PaymentRequirements, confirmations?: number): Promise<ProofTransaction | undefined>;
  transfer?(requirements: PaymentRequirements): Promise<{ transactionId: string; payer: string }>;
}

const transferEvent = parseAbi(["event Transfer(address indexed from, address indexed to, uint256 value)"]);
const transferCall = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);
const native = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

type AnyMethod<Names extends string> = Record<Names, (...args: any[]) => any>;

/**
 * The parts of a viem public client that the transport uses. Chains such as Base add their own transaction types,
 * which makes a client for them incompatible with viem's default `PublicClient`, so those methods are typed loosely.
 */
export type ViemPublicClient =
  Pick<PublicClient, "getChainId" | "getCode" | "getBalance" | "getBlockNumber" | "getTransactionCount" | "verifyMessage" | "verifyTypedData"> &
  AnyMethod<"readContract" | "simulateContract" | "getBlock" | "getTransaction" | "getTransactionReceipt" | "waitForTransactionReceipt" | "estimateFeesPerGas">;
export type ViemWalletClient = { chain?: { id: number } | undefined } &
  AnyMethod<"sendTransaction" | "sendRawTransaction" | "prepareTransactionRequest" | "extend">;

export interface ViemTransportOptions {
  publicClient: ViemPublicClient;
  walletClient?: ViemWalletClient;
  /**
   * The account that submits transactions. A local account without a nonce manager gets viem's shared one, so that
   * concurrent payments work. Other processes must not submit from the same account at the same time.
   */
  account?: Account | Address;
  confirmations?: number;
  /**
   * How long to wait before an outcome counts as unknown. The default is 60 seconds, plus 15 for each confirmation after
   * the first, but at most 90, because the resource server is waiting for the answer. It asks again after that.
   */
  confirmationTimeoutMs?: number;
  approvalRelay?: AtomicApprovalRelay;
}

/** Finds a viem error in a chain of causes. It goes by name because the application may load its own copy of viem. */
export function viemError(error: unknown, ...names: string[]): Error | undefined {
  for (let cause = error; cause instanceof Error; cause = cause.cause) if (names.includes(cause.name)) return cause;
  return undefined;
}

/** Refusals that every node would give, because the transaction itself decides them. */
const refusals = /intrinsic gas|exceeds block gas limit|invalid (?:sender|signature|chain ?id)/i;
/** Refusals that depend on the settings or the state of one node, so another node may have accepted the transaction. */
const nodeRefusals = new RegExp(["insufficient ?funds", "enough funds", "exceeds (?:the )?(?:transaction sender )?(?:account )?balance", "underpriced", "fee ?too ?low", "tip too low", "gas price (?:too low|below)", "exceeds the configured cap",
  "(?:max)?fee ?(?:per ?gas|cap) .*(?:less than|too low|higher than|below)", "(?:priority fee|tip) .*higher than",
  "gas ?limit (?:reached|exceeded|too high)", "gas required exceeds", "execution reverted", "transaction type not (?:valid|supported)",
  "only replay-protected", "oversized data", "nonce ?too ?(?:low|high)", "old ?nonce", "nonce has max value", "nonce ?gap", "gapped-nonce",
  "in-flight transaction limit", "pool is full", "rate limit", "too many requests"].join("|"), "i");
/** Codes for a request that the node did not carry out: unknown, malformed, rejected, limited or declined. */
const refusalCodes = [-32700, -32600, -32601, -32602, -32003, -32004, -32005, -32010, 3, 4001, 4100, 4200];

/**
 * True when the node certainly turned the transaction down. A lost answer, a gateway error or an unknown message leaves
 * that open. With several nodes, only the last answer is visible, so it has to be one that every node would give.
 */
function refused(error: unknown, severalNodes: boolean): boolean {
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    const { code, status, details } = cause as { code?: unknown; status?: unknown; details?: unknown };
    const text = typeof details === "string" ? details : cause.message;
    if (refusals.test(text)) return true;
    if (!severalNodes && (nodeRefusals.test(text) || refusalCodes.includes(code as number) ||
        (typeof status === "number" && status >= 400 && status < 500 && status !== 408))) return true;
  }
  return false;
}

/** True when the transaction is in a block, whatever its result. */
export async function isMined(rpc: EvmTransport, hash: Hex): Promise<boolean> {
  try { return rpc.logs ? !!await rpc.logs(hash) : await rpc.confirm(hash) === "success"; } catch { return false; }
}

const lanes = new Map<string, Promise<unknown>>();
/** How far behind the newest block an account is read, so that every node behind a load balancer has seen it. */
const settledBlocks = 10n;
const nonceMemory = 4096;

/** Sends the transactions of one account in the order of their nonces, so that a refused one leaves no gap for the next. */
async function inOrder<T>(lane: string, send: () => Promise<T>): Promise<T> {
  const result = (lanes.get(lane) ?? Promise.resolve()).then(send), settled = result.then(() => {}, () => {});
  lanes.set(lane, settled);
  try { return await result; } finally { if (lanes.get(lane) === settled) lanes.delete(lane); }
}

export function viemTransport(options: ViemTransportOptions): EvmTransport {
  const publicClient = options.publicClient as PublicClient, walletClient = options.walletClient as WalletClient | undefined;
  const account = typeof options.account === "object" && options.account.type === "local" && !options.account.nonceManager
    ? { ...options.account, nonceManager } : options.account;
  const sender = typeof account === "string" ? account : account?.address;
  const confirmations = options.confirmations ?? 1;
  const accountArg = account === undefined ? {} : { account };
  const severalNodes = (walletClient as { transport?: { type?: string } } | undefined)?.transport?.type === "fallback";
  /** The nonces of the last transactions, by hash. */
  const nonces = new Map<Hex, number>();
  function remember(hash: Hex, serializedTransaction: Hex): void {
    let nonce: number | undefined;
    try { ({ nonce } = parseTransaction(serializedTransaction)); } catch { return; /* A type that only this chain has. */ }
    nonces.set(hash, nonce ?? 0);
    if (nonces.size > nonceMemory) nonces.delete(nonces.keys().next().value!);
  }
  /** True when another transaction took the nonce of one that the node does not know, so that it can never land. */
  async function superseded(hash: Hex): Promise<boolean> {
    const nonce = nonces.get(hash);
    if (nonce === undefined || !sender) return false;
    try {
      const block = await publicClient.getBlockNumber() - settledBlocks;
      if (block < 0n || await publicClient.getTransactionCount({ address: sender, blockNumber: block }) <= nonce) return false;
      return !await publicClient.getTransaction({ hash });
    } catch (error) { return viemError(error, "TransactionNotFoundError") !== undefined; }
  }
  // viem hands over the signed transaction here, so its hash is known even if the answer of the node gets lost.
  function hashKeeping(wallet: WalletClient, local: LocalAccount, chainId: number): WalletClient {
    return wallet.extend(() => ({
      async sendRawTransaction({ serializedTransaction }: { serializedTransaction: Hex }): Promise<Hex> {
        const hash = keccak256(serializedTransaction);
        remember(hash, serializedTransaction);
        try { return await wallet.sendRawTransaction({ serializedTransaction }); }
        catch (error) {
          if (await publicClient.getTransaction({ hash }).then(() => true, () => false)) return hash;
          if (refused(error, severalNodes) && !/already ?known|already imported|known transaction/i.test(String(error))) throw error;
          // If the transaction never arrived, the next one has to use its nonce again.
          local.nonceManager?.reset({ address: local.address, chainId });
          return hash;
        }
      },
    })) as WalletClient;
  }
  async function submit(transaction: { to: Address; data?: Hex; value?: bigint; gas?: bigint }): Promise<Hex> {
    if (!walletClient || !account) throw new PaymentError("payment_wallet_unavailable");
    const request = { ...transaction, ...accountArg, chain: walletClient.chain ?? null };
    if (typeof account !== "object" || account.type !== "local") {
      // The wallet signs and submits, so there is no hash to look for when its answer gets lost.
      let submitted = false;
      const wallet = { ...walletClient, request: (args: { method: string }, requestOptions?: unknown) => {
        submitted ||= ["eth_sendTransaction", "wallet_sendTransaction"].includes(args.method);
        return (walletClient.request as (...values: unknown[]) => Promise<unknown>)(args, requestOptions);
      } };
      try { return await sendTransaction(wallet as never, request as never); }
      catch (error) {
        if (!submitted || refused(error, severalNodes)) throw error;
        throw new PaymentError(outcomeUnknown, "The wallet did not say whether it submitted the transaction", { cause: error });
      }
    }
    // Some nodes fill in a nonce as well. Only the nonce manager knows which ones are taken.
    const { nonce: _nonce, ...prepared } = await prepareTransactionRequest(walletClient,
      { ...request, parameters: ["gas", "fees", "type", "chainId"] } as never) as Record<string, unknown>;
    const chainId = Number(prepared.chainId), client = hashKeeping(walletClient, account, chainId);
    return inOrder(account.address + ":" + chainId, () => sendTransaction(client, prepared as never));
  }
  function send({ address, abi, functionName, args, gas }: ContractCall): Promise<Hex> {
    return submit({ to: address, data: encodeFunctionData({ abi, functionName, args } as never), ...(gas === undefined ? {} : { gas }) });
  }
  return {
    ...(sender ? { sender } : {}),
    chainId: () => publicClient.getChainId(),
    read: (call) => publicClient.readContract(call as never),
    async simulate(call) {
      await publicClient.simulateContract({ ...call, ...accountArg } as never);
    },
    send,
    async confirm(hash) {
      let displaced = false;
      try {
        const receipt = await publicClient.waitForTransactionReceipt({ hash, confirmations,
          timeout: options.confirmationTimeoutMs ?? Math.min(90_000, 60_000 + 15_000 * Math.max(0, confirmations - 1)),
          onReplaced: ({ reason }) => { displaced = reason !== "repriced"; } });
        return displaced ? "reverted" : receipt.status;
      } catch (error) {
        if (await superseded(hash)) return "reverted";
        throw error;
      }
    },
    verifyTyped: (address, data, signature) => publicClient.verifyTypedData({ address, ...data, signature } as never),
    verifyMessage: (address, message, signature) => publicClient.verifyMessage({ address, message: { raw: message }, signature }),
    code: (address) => publicClient.getCode({ address }),
    async logs(hash) {
      const receipt = await publicClient.getTransactionReceipt({ hash });
      return receipt.logs.flatMap((log) => log.topics.length
        ? [{ address: log.address, data: log.data, topics: log.topics as readonly [Hex, ...Hex[]] }] : []);
    },
    async approvalQuote(address) {
      const [nonce, balance, fees, block] = await Promise.all([
        publicClient.getTransactionCount({ address, blockTag: "pending" }),
        publicClient.getBalance({ address, blockTag: "pending" }),
        publicClient.estimateFeesPerGas({ type: "eip1559", chain: publicClient.chain ?? null }),
        publicClient.getBlock(),
      ]);
      return { nonce, balance, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas,
        ...(block.baseFeePerGas === null ? {} : { baseFeePerGas: block.baseFeePerGas }) };
    },
    ...(options.approvalRelay ? { approvalRelay: options.approvalRelay } : {}),
    async transfer(requirements) {
      if (!walletClient || !account || !sender) throw new PaymentError("payment_wallet_unavailable");
      if (BigInt(await publicClient.getChainId()) !== BigInt(requirements.network.split(":")[1]!)) {
        throw new PaymentError("invalid_network");
      }
      const to = requirements.payTo as Address;
      const value = BigInt(requirements.amount);
      const transactionId = requirements.asset.toLowerCase() === native
        ? await submit({ to, value })
        : await send({ address: requirements.asset as Address, abi: transferCall, functionName: "transfer", args: [to, value] });
      return { transactionId, payer: sender };
    },
    async proofTransaction(id, _requirements, depth = options.confirmations ?? 12) {
      try {
        const tx = await publicClient.getTransaction({ hash: id });
        if (tx.blockNumber === null) return { state: "pending", blockTime: 0, transfers: [], submittedBy: tx.from };
        const receipt = await publicClient.getTransactionReceipt({ hash: id });
        const [block, head] = await Promise.all([
          publicClient.getBlock({ blockNumber: receipt.blockNumber }),
          publicClient.getBlockNumber(),
        ]);
        const transfers: ProofTransaction["transfers"] = [];
        if (tx.to && tx.value > 0n) {
          transfers.push({ asset: native, from: tx.from, to: tx.to, amount: tx.value.toString() });
        }
        for (const log of receipt.logs) {
          try {
            const event = decodeEventLog({ abi: transferEvent, data: log.data, topics: log.topics });
            transfers.push({ asset: log.address, from: event.args.from, to: event.args.to, amount: event.args.value.toString() });
          } catch {
            // Other events do not describe token transfers.
          }
        }
        return {
          state: receipt.status === "reverted" ? "failed" : head - receipt.blockNumber >= BigInt(depth) ? "final" : "pending",
          blockTime: Number(block.timestamp), transfers, submittedBy: tx.from,
        };
      } catch (error) {
        if (viemError(error, "TransactionNotFoundError", "TransactionReceiptNotFoundError")) return undefined;
        throw error;
      }
    },
  };
}
