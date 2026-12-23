import {
  type Address, type Hex, encodeAbiParameters, hashTypedData, keccak256, parseAbi, zeroAddress,
} from "viem";
import { PaymentError, isObject, randomHex } from "@x402-typescript/core";
import type { Network, PaymentRequirements } from "@x402-typescript/core";
import { address, chainId, hex, uint } from "@x402-typescript/evm";
import type { TypedMessage } from "@x402-typescript/evm";
import type { ChannelConfig, Voucher } from "./storage.js";

export const batchContract = "0x4020074e9dF2ce1deE5A9C1b5c3f541D02a10003" as Address;
export const erc3009Collector = "0x4020806089470a89826cB9fB1f4059150b550004" as Address;
export const permit2Collector = "0x4020425FAf3B746C082C2f942b4E5159887B0005" as Address;
const max128 = (1n << 128n) - 1n;
export const configFields = [
  { name: "payer", type: "address" }, { name: "payerAuthorizer", type: "address" },
  { name: "receiver", type: "address" }, { name: "receiverAuthorizer", type: "address" },
  { name: "token", type: "address" }, { name: "withdrawDelay", type: "uint40" }, { name: "salt", type: "bytes32" },
] as const;
const configTuple = "(address payer,address payerAuthorizer,address receiver,address receiverAuthorizer,address token,uint40 withdrawDelay,bytes32 salt)";
const claimTuple = `((${configTuple} channel,uint128 maxClaimableAmount) voucher,bytes signature,uint128 totalClaimed)`;
export const batchAbi = parseAbi([
  "function channels(bytes32) view returns (uint128 balance,uint128 totalClaimed)",
  "function pendingWithdrawals(bytes32) view returns (uint128 amount,uint40 initiatedAt)",
  "function refundNonce(bytes32) view returns (uint256)",
  `function deposit(${configTuple} config,uint128 amount,address collector,bytes collectorData)`,
  `function claim(${claimTuple}[] claims)`,
  `function claimWithSignature(${claimTuple}[] claims,bytes signature)`,
  `function refund(${configTuple} config,uint128 amount)`,
  `function refundWithSignature(${configTuple} config,uint128 amount,uint256 nonce,bytes signature)`,
  "function settle(address receiver,address token)",
  "function multicall(bytes[] data) returns (bytes[] results)",
] as string[]);

export const eq = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
export function fail(reason: string): never { throw new PaymentError("invalid_batch_settlement_evm_" + reason); }
export function u128(value: unknown): bigint { const n = uint(value); return n <= max128 ? n : fail("amount"); }
export function batchDomain(network: Network, contract: Address = batchContract): TypedMessage["domain"] {
  return { name: "x402 Batch Settlement", version: "1", chainId: chainId({ network } as PaymentRequirements), verifyingContract: contract };
}
export function channelId(network: Network, config: ChannelConfig, contract: Address = batchContract): Hex {
  return hashTypedData({ domain: batchDomain(network, contract), types: { ChannelConfig: configFields },
    primaryType: "ChannelConfig", message: config });
}
export function voucherData(network: Network, id: Hex, ceiling: string, contract: Address = batchContract): TypedMessage {
  return { domain: batchDomain(network, contract), primaryType: "Voucher",
    types: { Voucher: [{ name: "channelId", type: "bytes32" }, { name: "maxClaimableAmount", type: "uint128" }] },
    message: { channelId: id, maxClaimableAmount: u128(ceiling) } };
}
export function refundData(network: Network, id: Hex, nonce: string, amount: string, contract: Address = batchContract): TypedMessage {
  return { domain: batchDomain(network, contract), primaryType: "Refund",
    types: { Refund: [{ name: "channelId", type: "bytes32" }, { name: "nonce", type: "uint256" }, { name: "amount", type: "uint128" }] },
    message: { channelId: id, nonce: uint(nonce), amount: u128(amount) } };
}
export interface Claim { voucher: { channel: ChannelConfig; maxClaimableAmount: string }; signature: Hex; totalClaimed: string }
export function claimData(network: Network, claims: Claim[], contract: Address = batchContract): TypedMessage {
  return { domain: batchDomain(network, contract), primaryType: "ClaimBatch",
    types: {
      ClaimBatch: [{ name: "claims", type: "ClaimEntry[]" }],
      ClaimEntry: [{ name: "channelId", type: "bytes32" }, { name: "maxClaimableAmount", type: "uint128" }, { name: "totalClaimed", type: "uint128" }],
    },
    message: { claims: claims.map((c) => ({ channelId: channelId(network, c.voucher.channel, contract),
      maxClaimableAmount: u128(c.voucher.maxClaimableAmount), totalClaimed: u128(c.totalClaimed) })) } };
}
export function parseConfig(value: unknown): ChannelConfig {
  if (!isObject(value) || !Number.isSafeInteger(value.withdrawDelay)) return fail("channel_config");
  if (Number(value.withdrawDelay) < 900 || Number(value.withdrawDelay) > 2_592_000) return fail("withdraw_delay_out_of_range");
  return { payer: address(value.payer), payerAuthorizer: address(value.payerAuthorizer), receiver: address(value.receiver),
    receiverAuthorizer: address(value.receiverAuthorizer), token: address(value.token), withdrawDelay: Number(value.withdrawDelay), salt: hex(value.salt, 32) };
}
export function checkConfig(req: PaymentRequirements, config: ChannelConfig, serverAuthored = false): void {
  const extra = req.extra ?? {}, stated = (value: unknown) => !serverAuthored || value !== undefined;
  if (eq(config.payer, zeroAddress) || eq(config.receiverAuthorizer, zeroAddress)) return fail("channel_config");
  if (!eq(config.receiver, req.payTo)) return fail("receiver_mismatch");
  if (!eq(config.token, req.asset)) return fail("token_mismatch");
  if (stated(extra.receiverAuthorizer) && !eq(config.receiverAuthorizer, address(extra.receiverAuthorizer))) return fail("receiver_authorizer_mismatch");
  if (stated(extra.withdrawDelay) && config.withdrawDelay !== extra.withdrawDelay) return fail("withdraw_delay_mismatch");
  if (extra.voucherManager !== undefined && !["server", "facilitator"].includes(String(extra.voucherManager))) return fail("voucher_manager");
  if (extra.voucherManager === "facilitator" && extra.refundAuthorizer !== undefined &&
      !eq("0x" + config.salt.slice(-40), address(extra.refundAuthorizer))) return fail("refund_authorizer_mismatch");
}
export function parseVoucher(value: unknown): Voucher {
  if (!isObject(value)) return fail("voucher_payload");
  u128(value.maxClaimableAmount);
  return { channelId: hex(value.channelId, 32), maxClaimableAmount: value.maxClaimableAmount as string, signature: hex(value.signature) };
}
export function channelSalt(req: PaymentRequirements): Hex {
  const salt = randomHex();
  if (req.extra?.voucherManager === "facilitator" && req.extra.refundAuthorizer !== undefined) {
    return ("0x" + salt.slice(0, 24) + address(req.extra.refundAuthorizer).slice(2).toLowerCase()) as Hex;
  }
  return ("0x" + salt) as Hex;
}
export function depositNonce(id: Hex, salt: Hex): Hex {
  return keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }], [id, salt]));
}
export function depositWitness(req: PaymentRequirements, config: ChannelConfig, id: Hex, amount: string, nonce: string, deadline: string): TypedMessage {
  return { domain: { name: "Permit2", chainId: chainId(req), verifyingContract: "0x000000000022D473030F116dDEE9F6B43aC78BA3" },
    primaryType: "PermitWitnessTransferFrom", types: {
      PermitWitnessTransferFrom: [{ name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" },
        { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "witness", type: "DepositWitness" }],
      TokenPermissions: [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }],
      DepositWitness: [{ name: "channelId", type: "bytes32" }],
    }, message: { permitted: { token: config.token, amount: uint(amount) }, spender: permit2Collector,
      nonce: uint(nonce), deadline: uint(deadline), witness: { channelId: id } } };
}
