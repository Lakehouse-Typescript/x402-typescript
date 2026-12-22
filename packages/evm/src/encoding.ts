import {
  type Address, type Hex, encodeAbiParameters, getAddress, isAddress, isHex, keccak256, parseAbiParameters, stringToHex,
} from "viem";
import { PaymentError, isAtomicAmount, isObject } from "@x402-typescript/core";
import type { PaymentRequirements } from "@x402-typescript/core";
import type { TypedMessage } from "./transport.js";

export const permit2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3" as Address;
export const exactProxy = "0x402085c248EeA27D92E8b30b2C58ed07f9E20001" as Address;
export const uptoPermitProxy = "0x4020A4f3b7b90ccA423B9fabCc0CE57C6C240002" as Address;
export const upto3009Proxy = "0x4020ddd34dA855d0f7C1ab62f92C304015840006" as Address;
export const nativeAsset = "0xEeeeeEeeeEeEeeEeEeEeeEEEeeeeEeeeeeeeEEeE" as Address;

export function address(value: unknown): Address {
  if (typeof value !== "string" || !isAddress(value, { strict: false })) throw new PaymentError("invalid_evm_address");
  return getAddress(value);
}

export function hex(value: unknown, bytes?: number): Hex {
  if (typeof value !== "string" || !isHex(value, { strict: true }) || value.length % 2 !== 0 ||
      (bytes !== undefined && value.length !== 2 + bytes * 2)) throw new PaymentError("invalid_evm_payload");
  return value;
}

export function uint(value: unknown): bigint {
  if (!isAtomicAmount(value)) throw new PaymentError("invalid_evm_payload");
  const n = BigInt(value);
  if (n >= 1n << 256n) throw new PaymentError("invalid_evm_payload");
  return n;
}

export function permitNonce(value: unknown): bigint {
  if (typeof value === "string" && /^0x[0-9a-fA-F]{1,64}$/.test(value)) return BigInt(value);
  return uint(value);
}

export function chainId(requirements: PaymentRequirements): number {
  const match = /^eip155:([1-9][0-9]*)$/.exec(requirements.network);
  const id = match ? Number(match[1]) : NaN;
  if (!Number.isSafeInteger(id)) throw new PaymentError("invalid_network");
  return id;
}

export function domain(requirements: PaymentRequirements): TypedMessage["domain"] {
  const { name, version } = requirements.extra ?? {};
  if (typeof name !== "string" || !name || typeof version !== "string" || !version) {
    throw new PaymentError("invalid_payment_requirements");
  }
  return { name, version, chainId: chainId(requirements), verifyingContract: address(requirements.asset) };
}

export interface Authorization {
  from: Address;
  to: Address;
  value: string;
  validAfter: string;
  validBefore: string;
  nonce: Hex;
}

export function authorization(value: unknown): Authorization {
  if (!isObject(value)) throw new PaymentError("invalid_evm_payload");
  const from = address(value.from);
  const to = address(value.to);
  uint(value.value); uint(value.validAfter); uint(value.validBefore);
  return {
    from, to, value: value.value as string, validAfter: value.validAfter as string,
    validBefore: value.validBefore as string, nonce: hex(value.nonce, 32),
  };
}

const authorizationFields = [
  { name: "from", type: "address" }, { name: "to", type: "address" },
  { name: "value", type: "uint256" }, { name: "validAfter", type: "uint256" },
  { name: "validBefore", type: "uint256" }, { name: "nonce", type: "bytes32" },
] as const;

export function authorizationData(requirements: PaymentRequirements, auth: Authorization, receive: boolean): TypedMessage {
  const primaryType = receive ? "ReceiveWithAuthorization" : "TransferWithAuthorization";
  return {
    domain: domain(requirements), primaryType, types: { [primaryType]: authorizationFields },
    message: {
      ...auth, value: uint(auth.value), validAfter: uint(auth.validAfter), validBefore: uint(auth.validBefore),
    },
  };
}

export function uptoNonce(requirements: PaymentRequirements, salt: Hex): Hex {
  const tag = keccak256(stringToHex("x402UptoERC3009Nonce(uint256 chainId,address token,address payTo,address settler,bytes32 salt)"));
  return keccak256(encodeAbiParameters(parseAbiParameters("bytes32,uint256,address,address,address,bytes32"), [
    tag, BigInt(chainId(requirements)), address(requirements.asset), address(requirements.payTo),
    address(requirements.extra?.facilitatorAddress), salt,
  ]));
}

export interface PermitAuthorization {
  permitted: { token: Address; amount: string };
  from: Address;
  spender: Address;
  nonce: string;
  deadline: string;
  witness: { to: Address; validAfter: string; facilitator?: Address };
}

export function permitAuthorization(value: unknown): PermitAuthorization {
  if (!isObject(value) || !isObject(value.permitted) || !isObject(value.witness)) throw new PaymentError("invalid_evm_payload");
  uint(value.permitted.amount); permitNonce(value.nonce); uint(value.deadline); uint(value.witness.validAfter);
  return {
    permitted: { token: address(value.permitted.token), amount: value.permitted.amount as string },
    from: address(value.from), spender: address(value.spender), nonce: value.nonce as string, deadline: value.deadline as string,
    witness: {
      to: address(value.witness.to), validAfter: value.witness.validAfter as string,
      ...(value.witness.facilitator === undefined ? {} : { facilitator: address(value.witness.facilitator) }),
    },
  };
}

export function permitData(requirements: PaymentRequirements, permit: PermitAuthorization, upto: boolean): TypedMessage {
  return {
    domain: { name: "Permit2", chainId: chainId(requirements), verifyingContract: permit2 },
    primaryType: "PermitWitnessTransferFrom",
    types: {
      PermitWitnessTransferFrom: [
        { name: "permitted", type: "TokenPermissions" }, { name: "spender", type: "address" },
        { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint256" }, { name: "witness", type: "Witness" },
      ],
      TokenPermissions: [{ name: "token", type: "address" }, { name: "amount", type: "uint256" }],
      Witness: [
        { name: "to", type: "address" },
        ...(upto ? [{ name: "facilitator", type: "address" }] : []),
        { name: "validAfter", type: "uint256" },
      ],
    },
    message: {
      permitted: { token: permit.permitted.token, amount: uint(permit.permitted.amount) },
      spender: permit.spender, nonce: permitNonce(permit.nonce), deadline: uint(permit.deadline),
      witness: { ...permit.witness, validAfter: uint(permit.witness.validAfter) },
    },
  };
}
