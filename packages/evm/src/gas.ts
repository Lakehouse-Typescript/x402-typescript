import {
  type Address, type Hex, decodeFunctionData, encodeFunctionData, parseAbi, parseSignature,
  parseTransaction, recoverTransactionAddress,
} from "viem";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { JsonObject, PaymentRequirements } from "@x402-typescript/core";
import { address, domain, hex, permit2, uint } from "./encoding.js";
import type { ContractCall, EvmSigner, EvmTransport, TypedMessage } from "./transport.js";

const tokenPermit = parseAbi(["function nonces(address owner) view returns (uint256)", "function approve(address spender,uint256 amount) returns (bool)"]);
export const permitTuple = "(uint256 value,uint256 deadline,bytes32 r,bytes32 s,uint8 v)";
const eq = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
function fail(code = "invalid_gas_sponsoring"): never { throw new PaymentError(code); }

export interface ApprovalQuote { nonce: number; maxFeePerGas: bigint; maxPriorityFeePerGas: bigint; balance: bigint; baseFeePerGas?: bigint }
export interface ApprovalTransaction {
  chainId: number; nonce: number; to: Address; data: Hex; value: bigint; gas: bigint;
  maxFeePerGas: bigint; maxPriorityFeePerGas: bigint; type: "eip1559";
}
export interface ApprovalBundle {
  signedTransaction: Hex; payer: Address; funding: bigint; settlement: ContractCall;
}
export interface AtomicApprovalRelay {
  simulate(bundle: ApprovalBundle): Promise<void>;
  /** Follows the same rules as `EvmTransport.send` when it cannot tell whether the bundle was submitted. */
  send(bundle: ApprovalBundle): Promise<Hex>;
}
export interface GasSponsoringOptions {
  eip2612?: boolean;
  approval?: { maxGas: bigint; maxFeePerGas: bigint };
}

export function gasSponsoringDeclaration(kind: "eip2612" | "approval"): JsonObject {
  const key = kind === "eip2612" ? "eip2612GasSponsoring" : "erc20ApprovalGasSponsoring";
  const fields = ["from", "asset", "spender", "amount", ...(kind === "eip2612" ? ["nonce", "deadline", "signature"] : ["signedTransaction"]), "version"];
  return { [key]: {
    info: { version: "1" },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema", type: "object",
      properties: Object.fromEntries(fields.map((field) => [field, { type: "string" }])), required: fields,
    },
  } };
}

function permitMessage(req: PaymentRequirements, owner: Address, value: bigint, nonce: bigint, deadline: bigint): TypedMessage {
  return {
    domain: domain(req), primaryType: "Permit", types: { Permit: [
      { name: "owner", type: "address" }, { name: "spender", type: "address" }, { name: "value", type: "uint256" },
      { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" },
    ] }, message: { owner, spender: permit2, value, nonce, deadline },
  };
}

export async function createGasSponsorship(
  req: PaymentRequirements, signer: EvmSigner, rpc: EvmTransport | undefined, extensions: JsonObject | undefined,
  options: GasSponsoringOptions | undefined, deadline: string,
): Promise<JsonObject | undefined> {
  if (!options || !rpc || !extensions) return undefined;
  const owner = address(signer.address), asset = address(req.asset);
  const allowance = await rpc.read({ address: asset, abi: parseAbi(["function allowance(address,address) view returns (uint256)"]), functionName: "allowance", args: [owner, permit2] });
  if (BigInt(allowance as bigint) >= uint(req.amount)) return undefined;
  if (options.eip2612 && isObject(extensions.eip2612GasSponsoring)) {
    const nonce = BigInt(await rpc.read({ address: asset, abi: tokenPermit, functionName: "nonces", args: [owner] }) as bigint);
    const signature = await signer.signTypedData(permitMessage(req, owner, uint(req.amount), nonce, uint(deadline)));
    return { eip2612GasSponsoring: { info: {
      from: owner, asset, spender: permit2, amount: req.amount, nonce: nonce.toString(), deadline, signature, version: "1",
    } } };
  }
  if (options.approval && signer.signApproval && rpc.approvalQuote && isObject(extensions.erc20ApprovalGasSponsoring)) {
    const quote = await rpc.approvalQuote(owner);
    if (quote.maxFeePerGas > options.approval.maxFeePerGas) return fail("approval_fee_exceeded");
    const signedTransaction = await signer.signApproval({
      chainId: Number(req.network.split(":")[1]), nonce: quote.nonce, to: asset, value: 0n, gas: options.approval.maxGas,
      data: encodeFunctionData({ abi: tokenPermit, functionName: "approve", args: [permit2, uint(req.amount)] }),
      maxFeePerGas: quote.maxFeePerGas, maxPriorityFeePerGas: quote.maxPriorityFeePerGas, type: "eip1559",
    });
    return { erc20ApprovalGasSponsoring: { info: { from: owner, asset, spender: permit2, amount: req.amount, signedTransaction, version: "1" } } };
  }
  return undefined;
}

export type GasPreparation =
  | { kind: "permit"; permit: { value: bigint; deadline: bigint; r: Hex; s: Hex; v: number } }
  | { kind: "approval"; signedTransaction: Hex; payer: Address; funding: bigint };

export async function prepareGasSponsorship(
  req: PaymentRequirements, payer: Address, extensions: JsonObject | undefined, rpc: EvmTransport,
  options: GasSponsoringOptions | undefined, now: number,
): Promise<GasPreparation | undefined> {
  const permitExt = extensions?.eip2612GasSponsoring, approvalExt = extensions?.erc20ApprovalGasSponsoring;
  const permit = isObject(permitExt) && isObject(permitExt.info) && permitExt.info.signature !== undefined ? permitExt.info : undefined;
  const approval = isObject(approvalExt) && isObject(approvalExt.info) && approvalExt.info.signedTransaction !== undefined ? approvalExt.info : undefined;
  if (permit && approval) return fail();
  const info = permit ?? approval;
  if (!info) return undefined;
  if (!options || info.version !== "1" || !eq(address(info.from), payer) || !eq(address(info.asset), req.asset) ||
      !eq(address(info.spender), permit2) || (permit ? uint(info.amount) !== uint(req.amount) : uint(info.amount) < uint(req.amount))) return fail();
  const asset = address(req.asset);
  if (permit) {
    if (!options.eip2612 || uint(info.deadline) < BigInt(now)) return fail();
    const nonce = BigInt(await rpc.read({ address: asset, abi: tokenPermit, functionName: "nonces", args: [payer] }) as bigint);
    if (nonce !== uint(info.nonce)) return fail("invalid_permit_nonce");
    const signature = hex(info.signature, 65);
    if (!await rpc.verifyTyped(payer, permitMessage(req, payer, uint(info.amount), nonce, uint(info.deadline)), signature)) return fail("invalid_permit_signature");
    const sig = parseSignature(signature);
    return { kind: "permit", permit: { value: uint(info.amount), deadline: uint(info.deadline), r: sig.r, s: sig.s, v: Number(sig.yParity) + 27 } };
  }
  if (!approval || !options.approval || !rpc.approvalQuote || !rpc.approvalRelay) return fail("atomic_approval_relay_required");
  const signedTransaction = hex(info.signedTransaction);
  let tx: ReturnType<typeof parseTransaction>;
  try { tx = parseTransaction(signedTransaction as never); } catch { return fail(); }
  if (tx.type !== "eip1559" || tx.chainId !== Number(req.network.split(":")[1]) || !tx.to || !eq(tx.to, asset) ||
      (tx.value ?? 0n) !== 0n || !tx.data || !tx.gas || tx.gas > options.approval.maxGas ||
      !tx.maxFeePerGas || tx.maxFeePerGas > options.approval.maxFeePerGas ||
      (tx.maxPriorityFeePerGas ?? 0n) > tx.maxFeePerGas ||
      (tx.accessList?.length ?? 0) !== 0) return fail();
  try {
    const decoded = decodeFunctionData({ abi: tokenPermit, data: tx.data });
    if (decoded.functionName !== "approve" || !decoded.args || !eq(decoded.args[0], permit2) || decoded.args[1] !== uint(info.amount) ||
        !eq(await recoverTransactionAddress({ serializedTransaction: signedTransaction as never }), payer)) return fail();
  } catch { return fail(); }
  const quote = await rpc.approvalQuote(payer);
  if (tx.nonce !== quote.nonce || tx.maxFeePerGas < (quote.baseFeePerGas ?? quote.maxFeePerGas)) return fail("invalid_approval_transaction");
  const cost = tx.gas * tx.maxFeePerGas;
  return { kind: "approval", signedTransaction, payer, funding: cost > quote.balance ? cost - quote.balance : 0n };
}
