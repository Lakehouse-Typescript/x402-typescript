import {
  type Address, type Hex, encodeAbiParameters, keccak256, parseAbi, parseAbiParameters, stringToHex, zeroAddress,
} from "viem";
import { PaymentError, isObject, randomHex } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";
import { address, chainId, hex, uint } from "@x402-typescript/evm";
import type { TypedMessage } from "@x402-typescript/evm";

export const deployments = {
  v11: { escrow: "0xf96815976523E00e65Be8f34cA5e64b4f41EB19c", eip3009: "0x8612dfdc421f80336cd14E8EF9cb1E765dB5ab88",
    permit2: "0xD69831Aed5bfe262067ec4c751f4F830EcdD446e", refund: "0x7a03443724d14798c4AB4622F1DAAcA761Fea486" },
  v10: { escrow: "0xBdEA0D1bcC5966192B070Fdf62aB4EF5b4420cff", eip3009: "0x0E3dF9510de65469C4518D7843919c0b8C7A7757",
    permit2: "0x992476B9Ee81d52a5BdA0622C333938D0Af0aB26", refund: "0x934907bffd0901b6A21e398B9C53A4A38F02fa5d" },
} as const;
export function fail(reason: string): never { throw new PaymentError("invalid_auth_capture_evm_" + reason); }
export const eq = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const tuple = "(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)";
const escrowErrors = [
  "error InvalidSender(address,address)", "error ZeroAmount()", "error AmountOverflow(uint256,uint256)", "error ExceedsMaxAmount(uint256,uint256)",
  "error AfterPreApprovalExpiry(uint48,uint48)", "error InvalidExpiries(uint48,uint48,uint48)", "error FeeBpsOverflow(uint16)",
  "error InvalidFeeBpsRange(uint16,uint16)", "error FeeBpsOutOfRange(uint16,uint16,uint16)", "error FeeAmountOutOfRange(uint256,uint256,uint256)",
  "error ZeroFeeReceiver()", "error InvalidFeeReceiver(address,address)", "error InvalidCollectorForOperation()", "error TokenCollectionFailed()",
  "error PaymentAlreadyCollected(bytes32)", "error AfterAuthorizationExpiry(uint48,uint48)", "error InsufficientAuthorization(bytes32,uint256,uint256)",
  "error ZeroAuthorization(bytes32)", "error AfterRefundExpiry(uint48,uint48)", "error RefundExceedsCapture(uint256,uint256)",
];
export const revertReasons: Readonly<Record<string, string>> = {
  AfterPreApprovalExpiry: "authorization_expired", InvalidExpiries: "deadline_ordering", ExceedsMaxAmount: "amount_mismatch",
  PaymentAlreadyCollected: "payment_already_collected", TokenCollectionFailed: "token_collection_failed", InvalidCollectorForOperation: "collector",
  InvalidSender: "operator_mismatch", ZeroAmount: "amount_mismatch", AmountOverflow: "amount_overflow", FeeBpsOverflow: "fee_bps",
  InvalidFeeBpsRange: "fee_bps_range", FeeBpsOutOfRange: "fee_bps_out_of_range", FeeAmountOutOfRange: "fee_bps_out_of_range",
  ZeroFeeReceiver: "zero_fee_receiver", InvalidFeeReceiver: "fee_receiver", AfterAuthorizationExpiry: "capture_deadline_expired",
  InsufficientAuthorization: "insufficient_authorization", ZeroAuthorization: "zero_authorization", AfterRefundExpiry: "refund_deadline_expired",
  RefundExceedsCapture: "refund_exceeds_capture",
};
export const escrowAbi = parseAbi([
  ...escrowErrors,
  `function authorize(${tuple} paymentInfo,uint256 amount,address tokenCollector,bytes collectorData)`,
  `function charge(${tuple} paymentInfo,uint256 amount,address tokenCollector,bytes collectorData,uint256 feeAmount,address feeReceiver)`,
  `function capture(${tuple} paymentInfo,uint256 amount,uint256 feeAmount,address feeReceiver)`,
  `function void(${tuple} paymentInfo)`,
  `function refund(${tuple} paymentInfo,uint256 amount,address tokenCollector,bytes collectorData)`,
  `function reclaim(${tuple} paymentInfo)`,
  "function paymentState(bytes32) view returns (bool hasCollectedPayment,uint120 capturableAmount,uint120 refundableAmount)",
  "function getHash(" + tuple + " paymentInfo) view returns (bytes32)",
] as string[]);
export const escrowV10Abi = parseAbi([
  ...escrowErrors,
  `function charge(${tuple} paymentInfo,uint256 amount,address tokenCollector,bytes collectorData,uint16 feeBps,address feeReceiver)`,
  `function capture(${tuple} paymentInfo,uint256 amount,uint16 feeBps,address feeReceiver)`,
] as string[]);

export interface Terms {
  escrow: Address; collector: Address; refundCollector: Address; legacy: boolean;
  operator: Address; authorizer: Address; captureDeadline: number; refundDeadline: number;
  minFeeBps: number; maxFeeBps: number; feeReceiver: Address; flow: "escrow" | "authorization"; deferred: boolean;
  operatorType: "delegated" | "custom";
}
export interface PaymentInfo {
  operator: Address; payer: Address; receiver: Address; token: Address; maxAmount: string;
  preApprovalExpiry: number; authorizationExpiry: number; refundExpiry: number;
  minFeeBps: number; maxFeeBps: number; feeReceiver: Address; salt: Hex;
}
function integer(value: unknown, max: number): number {
  if (!Number.isSafeInteger(value) || Number(value) < 0 || Number(value) > max) return fail("extra");
  return Number(value);
}
export function readTerms(req: PaymentRequirements): Terms {
  const x = req.extra ?? {}, network = req.network;
  chainId({ network } as PaymentRequirements);
  const operatorType = x.operatorType ?? "delegated";
  if (operatorType !== "delegated" && operatorType !== "custom") return fail("unsupported_operator_type");
  if (x.autoCapture === true) return fail("unsupported_payment_flow");
  if (req.scheme !== "auth-capture") return fail("scheme");
  if (typeof x.name !== "string" || !x.name || typeof x.version !== "string" || !x.version) return fail("extra");
  if (x.policy !== undefined && !eq(address(x.policy), zeroAddress)) return fail("policy");
  const legacy = x.authCaptureEscrow !== undefined && eq(address(x.authCaptureEscrow), deployments.v10.escrow);
  const set = legacy ? deployments.v10 : deployments.v11;
  if (x.authCaptureEscrow !== undefined && !eq(address(x.authCaptureEscrow), set.escrow)) return fail("extra");
  const method = x.assetTransferMethod ?? "eip3009";
  if (method !== "eip3009" && method !== "permit2") return fail("unsupported_asset_transfer_method");
  const flow = x.paymentFlow ?? "escrow";
  if (flow !== "escrow" && flow !== "authorization") return fail("unsupported_payment_flow");
  if (x.captureMode !== undefined && (flow !== "escrow" || !["sync", "deferred"].includes(String(x.captureMode)))) return fail("extra");
  const captureDeadline = integer(x.captureDeadline, 2 ** 48 - 1), refundDeadline = integer(x.refundDeadline, 2 ** 48 - 1);
  const minFeeBps = integer(x.minFeeBps, 10000), maxFeeBps = integer(x.maxFeeBps, 10000);
  const operator = address(x.captureAuthorizer), authorizer = x.receiverAuthorizer === undefined ? zeroAddress : address(x.receiverAuthorizer);
  const feeReceiver = address(x.feeRecipient);
  if (eq(operator, zeroAddress) || minFeeBps > maxFeeBps || (maxFeeBps > 0 && eq(feeReceiver, zeroAddress)) ||
      (flow === "escrow" && (eq(authorizer, zeroAddress) || operatorType === "custom") && x.captureMode !== "deferred")) return fail("extra");
  if (flow === "authorization" && eq(authorizer, zeroAddress)) return fail("missing_receiver_authorizer");
  if (refundDeadline < captureDeadline) return fail("deadline_ordering");
  const amount = uint(req.amount);
  if (!amount || amount >= 1n << 120n) return fail(amount ? "amount_overflow" : "amount_mismatch");
  address(req.asset); address(req.payTo);
  return { escrow: set.escrow, collector: set[method], refundCollector: set.refund, legacy, operator, authorizer,
    captureDeadline, refundDeadline, minFeeBps, maxFeeBps, feeReceiver, flow, deferred: x.captureMode === "deferred", operatorType };
}
const paymentTag = keccak256(stringToHex("PaymentInfo(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)"));
const bindingTag = keccak256(stringToHex("x402AuthCaptureSaltBinding(address receiverAuthorizer,address policy,uint256 saltNonce)"));
export function saltBinding(authorizer: Address, nonce: Hex): Hex {
  return keccak256(encodeAbiParameters(parseAbiParameters("bytes32,address,address,uint256"),
    [bindingTag, authorizer, zeroAddress, BigInt(hex(nonce, 32))]));
}
export function freshSalt(t: Terms): { salt: Hex; saltNonce?: Hex } {
  const nonce = ("0x" + randomHex()) as Hex;
  return eq(t.authorizer, zeroAddress) ? { salt: nonce } : { salt: saltBinding(t.authorizer, nonce), saltNonce: nonce };
}
export function checkSalt(t: Terms, salt: Hex, nonce: unknown): Hex | undefined {
  hex(salt, 32);
  if (eq(t.authorizer, zeroAddress)) {
    if (nonce !== undefined) return fail("payload_format");
    return undefined;
  }
  if (nonce === undefined) return fail("payload_format");
  const n = hex(nonce, 32);
  if (!eq(salt, saltBinding(t.authorizer, n))) return fail("salt_binding_mismatch");
  return n;
}
export function makeInfo(req: PaymentRequirements, t: Terms, payer: Address, expiry: number, salt: Hex): PaymentInfo {
  return { operator: t.operator, payer, receiver: address(req.payTo), token: address(req.asset), maxAmount: req.amount,
    preApprovalExpiry: integer(expiry, 2 ** 48 - 1), authorizationExpiry: t.captureDeadline, refundExpiry: t.refundDeadline,
    minFeeBps: t.minFeeBps, maxFeeBps: t.maxFeeBps, feeReceiver: t.feeReceiver, salt };
}
export function contractInfo(i: PaymentInfo) { return { ...i, maxAmount: uint(i.maxAmount), salt: BigInt(i.salt) }; }
export function infoHash(network: Network, escrow: Address, i: PaymentInfo, payer: Address = i.payer): Hex {
  const inner = keccak256(encodeAbiParameters(
    parseAbiParameters("bytes32,address,address,address,address,uint120,uint48,uint48,uint48,uint16,uint16,address,uint256"),
    [paymentTag, i.operator, payer, i.receiver, i.token, uint(i.maxAmount), i.preApprovalExpiry, i.authorizationExpiry,
      i.refundExpiry, i.minFeeBps, i.maxFeeBps, i.feeReceiver, BigInt(i.salt)]));
  return keccak256(encodeAbiParameters(parseAbiParameters("uint256,address,bytes32"),
    [BigInt(chainId({ network } as PaymentRequirements)), escrow, inner]));
}
export function parseInfo(value: unknown): PaymentInfo {
  if (!isObject(value)) return fail("payload_format");
  const maxAmount = value.maxAmount;
  if (uint(maxAmount) >= 1n << 120n) return fail("amount_overflow");
  return { operator: address(value.operator), payer: address(value.payer), receiver: address(value.receiver), token: address(value.token),
    maxAmount: maxAmount as string, preApprovalExpiry: integer(value.preApprovalExpiry, 2 ** 48 - 1),
    authorizationExpiry: integer(value.authorizationExpiry, 2 ** 48 - 1), refundExpiry: integer(value.refundExpiry, 2 ** 48 - 1),
    minFeeBps: integer(value.minFeeBps, 10000), maxFeeBps: integer(value.maxFeeBps, 10000),
    feeReceiver: address(value.feeReceiver), salt: hex(value.salt, 32) };
}
export function checkInfo(req: PaymentRequirements, t: Terms, i: PaymentInfo): void {
  const expected = makeInfo(req, t, i.payer, i.preApprovalExpiry, i.salt);
  for (const k of Object.keys(expected) as (keyof PaymentInfo)[]) {
    const a = expected[k], b = i[k];
    if (typeof a === "string" && typeof b === "string" ? !eq(a, b) : a !== b) return fail("payment_info_mismatch");
  }
  if (eq(i.payer, zeroAddress) || i.preApprovalExpiry > i.authorizationExpiry) return fail("payment_info_mismatch");
}
export function permitTransfer(req: PaymentRequirements, spender: Address, nonce: Hex, deadline: string): TypedMessage {
  return { domain: { name: "Permit2", chainId: chainId(req), verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" },
    primaryType: "PermitTransferFrom", types: {
      PermitTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" },
        { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }],
      TokenPermissions: [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }],
    }, message: { permitted: { token: address(req.asset), amount: uint(req.amount) }, spender, nonce: BigInt(nonce), deadline: uint(deadline) } };
}
export function authorizerData(req: PaymentRequirements, t: Terms, operation: "charge" | "capture" | "void" | "refund",
  id: Hex, values: Record<string, unknown> = {}): TypedMessage {
  const feeName = t.legacy ? "feeBps" : "feeAmount", feeType = t.legacy ? "uint16" : "uint256";
  const fields: { name: string; type: string }[] = [{ name: "paymentInfoHash", type: "bytes32" }];
  if (operation !== "void") fields.push({ name: "amount", type: "uint256" });
  if (operation === "charge" || operation === "refund") fields.push({ name: "tokenCollector", type: "address" });
  if (operation === "charge") fields.push({ name: "collectorDataHash", type: "bytes32" });
  if (operation === "charge" || operation === "capture") fields.push({ name: feeName, type: feeType }, { name: "feeReceiver", type: "address" });
  if (operation === "capture" || operation === "refund") fields.push(
    { name: "expectedCapturableAmount", type: "uint256" }, { name: "expectedRefundableAmount", type: "uint256" });
  const primaryType = operation[0]!.toUpperCase() + operation.slice(1);
  return { domain: { name: "x402 Auth Capture Operator", version: "1", chainId: chainId(req), verifyingContract: t.operator },
    primaryType, types: { [primaryType]: fields }, message: { paymentInfoHash: id, ...values } };
}
