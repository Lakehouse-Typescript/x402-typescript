import {
  type Abi, type Account, type Address, type Hex, type LocalAccount, type PublicClient, type WalletClient,
  decodeEventLog, parseAbi, TransactionNotFoundError, TransactionReceiptNotFoundError,
} from "viem";
import { PaymentError } from "@x402-typescript/core";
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
  send(call: ContractCall): Promise<Hex>;
  confirm(hash: Hex): Promise<"success" | "reverted">;
  verifyTyped(address: Address, data: TypedMessage, signature: Hex): Promise<boolean>;
  verifyMessage(address: Address, message: Uint8Array, signature: Hex): Promise<boolean>;
  code?(address: Address): Promise<Hex | undefined>;
  logs?(hash: Hex): Promise<readonly EvmLog[]>;
  approvalQuote?(address: Address): Promise<ApprovalQuote>;
  approvalRelay?: AtomicApprovalRelay;
  proofTransaction?(id: Hex, requirements: PaymentRequirements): Promise<ProofTransaction | undefined>;
  transfer?(requirements: PaymentRequirements): Promise<{ transactionId: string; payer: string }>;
}

const transferEvent = parseAbi(["event Transfer(address indexed from, address indexed to, uint256 value)"]);
const transferCall = parseAbi(["function transfer(address to, uint256 amount) returns (bool)"]);
const native = "0xeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

export interface ViemTransportOptions {
  publicClient: PublicClient;
  walletClient?: WalletClient;
  account?: Account | Address;
  confirmations?: number;
  approvalRelay?: AtomicApprovalRelay;
}

export function viemTransport(options: ViemTransportOptions): EvmTransport {
  const { publicClient, walletClient, account } = options;
  const sender = typeof account === "string" ? account : account?.address;
  const accountArg = account === undefined ? {} : { account };
  async function send(call: ContractCall): Promise<Hex> {
    if (!walletClient || !account) throw new PaymentError("payment_wallet_unavailable");
    return walletClient.writeContract({
      ...call, ...accountArg, chain: walletClient.chain ?? null,
    } as never);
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
      const receipt = await publicClient.waitForTransactionReceipt({ hash, confirmations: options.confirmations ?? 1 });
      return receipt.status;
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
      const [nonce, balance, fees] = await Promise.all([
        publicClient.getTransactionCount({ address, blockTag: "pending" }),
        publicClient.getBalance({ address, blockTag: "pending" }),
        publicClient.estimateFeesPerGas({ type: "eip1559", chain: publicClient.chain ?? null }),
      ]);
      return { nonce, balance, maxFeePerGas: fees.maxFeePerGas, maxPriorityFeePerGas: fees.maxPriorityFeePerGas };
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
        ? await walletClient.sendTransaction({ ...accountArg, chain: walletClient.chain ?? null, to, value } as never)
        : await send({ address: requirements.asset as Address, abi: transferCall, functionName: "transfer", args: [to, value] });
      return { transactionId, payer: sender };
    },
    async proofTransaction(id) {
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
          state: receipt.status === "reverted" ? "failed" : head - receipt.blockNumber >= BigInt(options.confirmations ?? 12) ? "final" : "pending",
          blockTime: Number(block.timestamp), transfers, submittedBy: tx.from,
        };
      } catch (error) {
        if (error instanceof TransactionNotFoundError || error instanceof TransactionReceiptNotFoundError) return undefined;
        throw error;
      }
    },
  };
}
