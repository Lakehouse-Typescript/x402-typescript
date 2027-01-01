import {
  type Address, type Hex, encodeFunctionData, encodePacked, parseAbi, parseSignature, zeroAddress,
} from "viem";
import {
  MemorySettlementStore, PaymentError, SentTransactions, canonical, isObject, randomHex, sha256, transactionProof,
} from "x402-typescript-core";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentContext, ProofNetwork, ProofStore, SettleContext, Settlement, SettlementStore,
  VerifyContext,
} from "x402-typescript-core";
import {
  address, authorization, authorizationData, chainId, exactProxy, hex, nativeAsset, permit2,
  permitAuthorization, permitData, permitNonce, uint, upto3009Proxy, uptoNonce, uptoPermitProxy,
} from "./encoding.js";
import type { Authorization, PermitAuthorization } from "./encoding.js";
import { isMined } from "./transport.js";
import type { ContractCall, EvmSigner, EvmTransport } from "./transport.js";
import { createGasSponsorship, permitTuple, prepareGasSponsorship } from "./gas.js";
import type { ApprovalBundle, GasSponsoringOptions } from "./gas.js";

const tokenAbi = parseAbi([
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner,address spender) view returns (uint256)",
  "function authorizationState(address authorizer,bytes32 nonce) view returns (bool)",
  "function transfer(address to,uint256 amount) returns (bool)",
  "function transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,uint8 v,bytes32 r,bytes32 s)",
  "function transferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce,bytes signature)",
]);
const exactPermitAbi = parseAbi([
  "function settle(((address token,uint256 amount) permitted,uint256 nonce,uint256 deadline) permit,address owner,(address to,uint256 validAfter) witness,bytes signature)",
]);
const uptoPermitAbi = parseAbi([
  "function settle(((address token,uint256 amount) permitted,uint256 nonce,uint256 deadline) permit,uint256 amount,address owner,(address to,address facilitator,uint256 validAfter) witness,bytes signature)",
] as string[]);
const exactSponsoredAbi = parseAbi([
  `function settleWithPermit(${permitTuple} permit2612,((address token,uint256 amount) permitted,uint256 nonce,uint256 deadline) permit,address owner,(address to,uint256 validAfter) witness,bytes signature)`,
] as string[]);
const uptoSponsoredAbi = parseAbi([
  `function settleWithPermit(${permitTuple} permit2612,((address token,uint256 amount) permitted,uint256 nonce,uint256 deadline) permit,uint256 amount,address owner,(address to,address facilitator,uint256 validAfter) witness,bytes signature)`,
] as string[]);
const upto3009Abi = parseAbi([
  "function settle(address token,uint256 amount,(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce) authorization,(address payTo,address settler,bytes32 salt) paymentInfo,bytes signature)",
]);
const delegationAbi = parseAbi([
  "function redeemDelegations(bytes[] permissionContexts,bytes32[] modes,bytes[] executionCallDatas)",
]);

export interface EvmOptions {
  network: Network;
  scheme?: "exact" | "upto";
  signer?: EvmSigner;
  transport?: EvmTransport;
  /**
   * Remembers sent transactions whose outcome is unknown, so that a retry looks them up instead of sending them again.
   * The default lives in memory. Facilitators that run several processes should share one.
   */
  store?: SettlementStore;
  now?: () => number;
  delegation?: (context: CreateContext) => Promise<{ delegationManager: Address; permissionContext: Hex; delegator: Address }>;
  delegationGasLimit?: bigint;
  gasSponsoring?: GasSponsoringOptions;
  proof?: {
    maxTimeoutSeconds: number;
    store?: ProofStore;
    confirmations?: number;
    instrumentExpiry?: ProofNetwork["instrumentExpiry"];
    submissionAddresses?: readonly Address[];
  };
}

function fail(code: string): never { throw new PaymentError(code); }
/** Contract wallets also use this length for other proofs, such as a Safe's approved hash, whose `s` is zero. */
function ecdsa(signature: Hex) { try { return parseSignature(signature); } catch { return undefined; } }
function same(a: string, b: string): boolean { return a.toLowerCase() === b.toLowerCase(); }

export function evmProofNetwork(options: Pick<EvmOptions, "network" | "signer" | "transport" | "proof">): ProofNetwork {
  const id = chainId({ network: options.network } as PaymentContext["requirements"]);
  const rpc = () => options.transport ?? fail("payment_rpc_unavailable");
  return {
    network: options.network, modes: options.proof?.instrumentExpiry ? ["signature", "instrument"] : ["signature"],
    canonicalAddress: (value) => address(value).toLowerCase(),
    canonicalAsset: (value) => address(value).toLowerCase(),
    canonicalTransaction: (value) => hex(value, 32).toLowerCase(),
    ...(options.signer ? { sign: (bytes: Uint8Array) => options.signer!.signMessage(bytes) } : {}),
    ...(options.transport?.transfer ? { submit: async (req) => {
      if (req.extra?.bindingMode !== "instrument" &&
          (!options.signer || !options.transport?.sender || !same(options.signer.address, options.transport.sender))) {
        return fail("payment_wallet_mismatch");
      }
      return rpc().transfer!(req);
    } } : {}),
    ...(options.transport ? { verifySignature: (payer: string, bytes: Uint8Array, signature: string) =>
      rpc().verifyMessage(address(payer), bytes, hex(signature)) } : {}),
    ...(options.proof?.instrumentExpiry ? { instrumentExpiry: options.proof.instrumentExpiry } : {}),
    async transaction(tx, req) {
      const transport = rpc();
      if (await transport.chainId() !== id) return fail("invalid_network");
      if (!transport.proofTransaction) return fail("payment_rpc_unavailable");
      return transport.proofTransaction(hex(tx, 32), req, options.proof?.confirmations);
    },
    isOwnSubmission(tx) {
      const addresses = [...(options.proof?.submissionAddresses ?? []), ...(options.transport?.sender ? [options.transport.sender] : [])];
      return !!tx.submittedBy && addresses.some((item) => same(item, tx.submittedBy!));
    },
  };
}

export function evmInstrumentNetwork(options: Pick<EvmOptions, "network" | "signer" | "transport">): ProofNetwork {
  return { ...evmProofNetwork(options), modes: ["instrument"] };
}

/** How long a sent transaction with an unknown outcome is remembered. */
const pendingSeconds = 3600;
interface Sent { reference: string; transaction: Hex; amount: string; payer: Address }

export function evmMechanism(options: EvmOptions): Mechanism {
  const scheme = options.scheme ?? "exact";
  const sample = { network: options.network } as PaymentContext["requirements"];
  const id = chainId(sample);
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const sent = new SentTransactions(options.store ?? new MemorySettlementStore(), now);
  const upto = scheme === "upto";
  const proofNetwork = evmProofNetwork(options);
  const proof = !upto && options.proof ? transactionProof({
    network: proofNetwork, maxTimeoutSeconds: options.proof.maxTimeoutSeconds,
    store: options.proof.store ?? { async claim() { return fail("proof_store_required"); } },
  }) : undefined;

  function transport(): EvmTransport {
    return options.transport ?? fail("payment_rpc_unavailable");
  }
  async function checkChain(rpc: EvmTransport): Promise<void> {
    if (await rpc.chainId() !== id) fail("invalid_network");
  }
  function checkTerms(context: PaymentContext): void {
    const req = context.requirements;
    if (req.network !== options.network || req.scheme !== scheme) fail("invalid_network");
    address(req.asset); address(req.payTo); uint(req.amount);
    if (Array.isArray(req.extra?.splits) && req.extra.splits.length) fail("unsupported_payment_splits");
    if (context.method === "transaction-proof" && req.extra?.internalNativeTransfers === true) fail("invalid_payment_requirements");
  }
  function facilitatorAddress(req: PaymentContext["requirements"]): Address {
    return address(req.extra?.facilitatorAddress);
  }
  async function create(context: CreateContext): Promise<{ payload: JsonObject; extensions?: JsonObject }> {
    checkTerms(context);
    if (context.method === "transaction-proof") return proof?.create?.(context) ?? fail("unsupported_scheme");
    if (context.method === "erc7710") {
      if (!options.delegation) return fail("delegation_required");
      return { payload: await options.delegation(context) };
    }
    const signer = options.signer ?? fail("payment_wallet_unavailable");
    const req = context.requirements;
    const timestamp = now();
    const validBefore = String(timestamp + req.maxTimeoutSeconds);
    if (context.method === "eip3009") {
      const salt = ("0x" + randomHex()) as Hex;
      const auth: Authorization = {
        from: address(signer.address), to: upto ? upto3009Proxy : address(req.payTo), value: req.amount,
        validAfter: "0", validBefore, nonce: upto ? uptoNonce(req, salt) : salt,
      };
      const signature = await signer.signTypedData(authorizationData(req, auth, upto));
      return { payload: { signature, authorization: auth, ...(upto ? { salt } : {}) } };
    }
    if (context.method === "permit2") {
      const permit: PermitAuthorization = {
        permitted: { token: address(req.asset), amount: req.amount }, from: address(signer.address),
        spender: upto ? uptoPermitProxy : exactProxy, nonce: BigInt("0x" + randomHex()).toString(),
        deadline: validBefore, witness: {
          to: address(req.payTo), validAfter: "0", ...(upto ? { facilitator: facilitatorAddress(req) } : {}),
        },
      };
      const signature = await signer.signTypedData(permitData(req, permit, upto));
      const extensions = await createGasSponsorship(req, signer, options.transport, context.extensions, options.gasSponsoring, validBefore);
      return { payload: { signature, permit2Authorization: permit }, ...(extensions ? { extensions } : {}) };
    }
    return fail("unsupported_asset_transfer_method");
  }

  async function callFor(context: VerifyContext | SettleContext): Promise<{ call?: ContractCall; bundle?: ApprovalBundle; payer: Address; amount: string }> {
    checkTerms(context);
    const rpc = transport();
    await checkChain(rpc);
    const req = context.requirements;
    const payment = context.payment;
    const signedAmount = upto ? payment.accepted.amount : req.amount;
    const amount = req.amount;
    if (uint(amount) > uint(signedAmount)) return fail("invalid_upto_evm_payload_settlement_exceeds_amount");
    const payload = payment.payload;
    if (context.method === "erc7710") {
      if (!rpc.proofTransaction) return fail("payment_rpc_unavailable");
      const manager = address(payload.delegationManager);
      const delegator = address(payload.delegator);
      const permission = hex(payload.permissionContext);
      const [code, balance] = await Promise.all([rpc.code ? rpc.code(manager) : fail("payment_rpc_unavailable"),
        rpc.read({ address: address(req.asset), abi: tokenAbi, functionName: "balanceOf", args: [delegator] })]);
      if (!code || code === "0x") return fail("invalid_evm_payload");
      if (BigInt(balance as bigint) < uint(amount)) return fail("insufficient_funds");
      const transfer = encodeFunctionData({ abi: tokenAbi, functionName: "transfer", args: [address(req.payTo), uint(amount)] });
      const execution = encodePacked(["address", "uint256", "bytes"], [address(req.asset), 0n, transfer]);
      const mode = ("0x" + "00".repeat(32)) as Hex;
      return {
        payer: delegator, amount,
        call: { address: manager, abi: delegationAbi, functionName: "redeemDelegations",
          args: [[permission], [mode], [execution]], gas: options.delegationGasLimit ?? 1_000_000n },
      };
    }
    const signature = hex(payload.signature);
    if (context.method === "eip3009") {
      const auth = authorization(payload.authorization);
      if (upto) {
        if (signature.toLowerCase().endsWith("6492".repeat(16)) || !rpc.code) return fail("invalid_upto_evm_eip3009_erc6492_unsupported");
        const deployed = await rpc.code(auth.from);
        if ((!deployed || deployed === "0x") && signature.length !== 132) {
          return fail("invalid_upto_evm_eip3009_compact_signature_unsupported");
        }
      }
      const target = upto ? upto3009Proxy : address(req.payTo);
      if (!same(auth.to, target)) return fail("invalid_exact_evm_payload_recipient_mismatch");
      if (auth.value !== signedAmount) return fail("invalid_exact_evm_payload_authorization_value_mismatch");
      if (upto) {
        if (!rpc.sender || !same(rpc.sender, facilitatorAddress(req))) return fail("invalid_upto_evm_eip3009_facilitator_mismatch");
        if (!same(auth.nonce, uptoNonce(req, hex(payload.salt, 32)))) return fail("invalid_upto_evm_eip3009_nonce_mismatch");
      }
      if (!await rpc.verifyTyped(auth.from, authorizationData(req, auth, upto), signature)) {
        return fail("invalid_exact_evm_payload_signature");
      }
      if (upto && amount === "0") return { payer: auth.from, amount };
      const time = BigInt(now());
      if (uint(auth.validAfter) >= time) return fail("invalid_exact_evm_payload_authorization_valid_after");
      if (uint(auth.validBefore) <= time) return fail("invalid_exact_evm_payload_authorization_valid_before");
      const [balance, used] = await Promise.all([
        rpc.read({ address: address(req.asset), abi: tokenAbi, functionName: "balanceOf", args: [auth.from] }),
        rpc.read({ address: address(req.asset), abi: tokenAbi, functionName: "authorizationState", args: [auth.from, auth.nonce] }),
      ]);
      if (BigInt(balance as bigint) < uint(signedAmount)) return fail("insufficient_funds");
      if (used) return fail("invalid_transaction_state");
      const authTuple = {
        from: auth.from, to: auth.to, value: uint(auth.value), validAfter: uint(auth.validAfter),
        validBefore: uint(auth.validBefore), nonce: auth.nonce,
      };
      if (upto) {
        return { payer: auth.from, amount, call: {
          address: upto3009Proxy, abi: upto3009Abi, functionName: "settle",
          args: [address(req.asset), uint(amount), authTuple, { payTo: address(req.payTo), settler: facilitatorAddress(req), salt: hex(payload.salt, 32) }, signature],
        } };
      }
      const common = [auth.from, auth.to, uint(auth.value), uint(auth.validAfter), uint(auth.validBefore), auth.nonce];
      const parsed = signature.length === 132 && ["00", "01", "1b", "1c"].includes(signature.slice(-2).toLowerCase()) ? ecdsa(signature) : undefined;
      if (parsed) {
        const v = Number(parsed.yParity) + 27;
        return { payer: auth.from, amount, call: { address: address(req.asset), abi: tokenAbi, functionName: "transferWithAuthorization", args: [...common, v, parsed.r, parsed.s] } };
      }
      return { payer: auth.from, amount, call: { address: address(req.asset), abi: tokenAbi, functionName: "transferWithAuthorization", args: [...common, signature] } };
    }
    if (context.method === "permit2") {
      const permit = permitAuthorization(payload.permit2Authorization);
      const spender = upto ? uptoPermitProxy : exactProxy;
      if (!same(permit.spender, spender)) return fail("invalid_permit2_spender");
      if (!same(permit.permitted.token, address(req.asset)) || permit.permitted.amount !== signedAmount ||
          !same(permit.witness.to, address(req.payTo))) return fail("invalid_permit2_recipient_mismatch");
      if (upto && (!rpc.sender || !permit.witness.facilitator ||
          !same(permit.witness.facilitator, facilitatorAddress(req)) || !same(rpc.sender, permit.witness.facilitator))) {
        return fail("upto_facilitator_mismatch");
      }
      if (!upto && permit.witness.facilitator !== undefined) return fail("invalid_evm_payload");
      if (!await rpc.verifyTyped(permit.from, permitData(req, permit, upto), signature)) return fail("invalid_exact_evm_payload_signature");
      if (upto && amount === "0") return { payer: permit.from, amount };
      const time = BigInt(now());
      if (uint(permit.witness.validAfter) > time || uint(permit.deadline) < time) return fail("invalid_transaction_state");
      const [balance, allowance] = await Promise.all([
        rpc.read({ address: address(req.asset), abi: tokenAbi, functionName: "balanceOf", args: [permit.from] }),
        rpc.read({ address: address(req.asset), abi: tokenAbi, functionName: "allowance", args: [permit.from, permit2] }),
      ]);
      if (BigInt(balance as bigint) < uint(signedAmount)) return fail("insufficient_funds");
      const tuple = { permitted: { token: permit.permitted.token, amount: uint(permit.permitted.amount) }, nonce: permitNonce(permit.nonce), deadline: uint(permit.deadline) };
      const witness = { ...permit.witness, validAfter: uint(permit.witness.validAfter) };
      const args = upto ? [tuple, uint(amount), permit.from, witness, signature] : [tuple, permit.from, witness, signature];
      const call: ContractCall = { address: spender, abi: upto ? uptoPermitAbi : exactPermitAbi, functionName: "settle", args };
      if (BigInt(allowance as bigint) < uint(signedAmount)) {
        const sponsorship = await prepareGasSponsorship({ ...req, amount: signedAmount }, permit.from, payment.extensions, rpc, options.gasSponsoring, now());
        if (!sponsorship) return fail("PERMIT2_ALLOWANCE_REQUIRED");
        if (sponsorship.kind === "permit") {
          return { payer: permit.from, amount, call: {
            address: spender, abi: upto ? uptoSponsoredAbi : exactSponsoredAbi,
            functionName: "settleWithPermit", args: [sponsorship.permit, ...args],
          } };
        }
        return { payer: permit.from, amount, call, bundle: {
          signedTransaction: sponsorship.signedTransaction, payer: sponsorship.payer, funding: sponsorship.funding, settlement: call,
        } };
      }
      return { payer: permit.from, amount, call };
    }
    return fail("unsupported_asset_transfer_method");
  }

  /** The key names the authorization, which works once. The binding covers everything the payment says about it. */
  async function identify(context: VerifyContext): Promise<{ key: string; binding: string }> {
    const { accepted, payload } = context.payment;
    const binding = await sha256(new TextEncoder().encode(canonical({ accepted, payload })));
    let name = binding;
    if (context.method === "eip3009") {
      const { from, nonce } = authorization(payload.authorization);
      name = [accepted.asset, from, nonce].join(":").toLowerCase();
    } else if (context.method === "permit2") {
      const { from, nonce } = permitAuthorization(payload.permit2Authorization);
      name = [accepted.asset, from, permitNonce(nonce)].join(":").toLowerCase();
    }
    return { key: ["evm", options.network, scheme, context.method, name].join(":"), binding };
  }
  /** What was sent for this payment, unless a request already got its outcome. */
  async function sentBefore({ key, binding }: { key: string; binding: string }): Promise<Sent | undefined> {
    const reference = await sent.find(key);
    if (reference === undefined) return undefined;
    const [transaction, amount, payer, bound] = reference.split("|");
    return bound === binding ? { reference, transaction: transaction as Hex, amount: amount!, payer: payer as Address } : fail("duplicate_settlement");
  }

  async function verify(context: VerifyContext) {
    if (context.method === "transaction-proof") {
      checkTerms(context);
      return proof?.verify?.(context) ?? fail("unsupported_scheme");
    }
    // A malformed payment has no key. The checks in `callFor` name what is wrong with it.
    const slot = await identify(context).catch(() => undefined), before = slot && await sentBefore(slot);
    if (before) {
      // Once the authorization has expired, the operation may only run again if the payment is already on the chain.
      const { payload } = context.payment;
      const expiry = context.method === "eip3009" ? authorization(payload.authorization).validBefore
        : context.method === "permit2" ? permitAuthorization(payload.permit2Authorization).deadline : undefined;
      if (expiry !== undefined && uint(expiry) <= BigInt(now()) && !await isMined(transport(), before.transaction)) return fail("settlement_pending");
      return { isValid: true, payer: before.payer };
    }
    const { call, bundle, payer } = await callFor(context);
    if (!call) return fail("invalid_evm_payload");
    if (bundle) await transport().approvalRelay!.simulate(bundle);
    else await transport().simulate(call);
    return { isValid: true, payer };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    if (context.method === "transaction-proof") {
      checkTerms(context);
      return proof?.settle?.(context) ?? fail("unsupported_scheme");
    }
    const slot = await identify(context).catch(() => undefined), before = slot && await sentBefore(slot);
    if (before) return finish(context, slot.key, before);
    const { call, bundle, payer, amount } = await callFor(context);
    const rpc = transport();
    if (!call && upto && amount === "0") {
      return { success: true, transaction: "", network: options.network, payer, amount };
    }
    if (!call || !slot) return fail("invalid_evm_payload");
    if (bundle) await rpc.approvalRelay!.simulate(bundle);
    else await rpc.simulate(call);
    let transaction: Hex | undefined;
    const reference = await sent.send(slot.key, now() + pendingSeconds, async () => {
      transaction = bundle ? await rpc.approvalRelay!.send(bundle) : await rpc.send(call);
      return [transaction, amount, payer, slot.binding].join("|");
    });
    if (!reference || !transaction) return fail("duplicate_settlement");
    return finish(context, slot.key, { reference, transaction, amount, payer });
  }
  async function finish(context: SettleContext, key: string, record: Sent): Promise<Settlement> {
    const result = await outcome(context, record);
    if (result.errorReason === "settlement_pending") return result;
    // An authorization works once, so its key stays taken after a payment. A delegation can pay again.
    const first = await sent.collect(key, record.reference, !result.success || context.method === "erc7710").catch(() => undefined);
    if (!result.success || first) return result;
    // Without an answer from the store, another request may have reported this payment. It can be asked for again.
    if (first === undefined) return { success: false, transaction: record.transaction, network: options.network, errorReason: "settlement_pending" };
    return fail("duplicate_settlement");
  }
  async function outcome(context: SettleContext, { transaction, amount, payer }: Sent): Promise<Settlement> {
    const rpc = transport();
    try {
      const status = await rpc.confirm(transaction);
      if (status === "success" && context.method === "erc7710") {
        const receipt = await rpc.proofTransaction!(transaction, context.requirements);
        if (!receipt?.blockTime) return { success: false, transaction, network: options.network, errorReason: "settlement_pending" };
        const found = receipt.state !== "failed" && receipt.transfers.some((transfer) =>
          same(transfer.asset, context.requirements.asset) && same(transfer.from, payer) &&
          same(transfer.to, context.requirements.payTo) && BigInt(transfer.amount) >= BigInt(amount));
        if (!found) return { success: false, transaction, network: options.network, errorReason: "settlement_transfer_missing" };
      }
      return status === "success"
        ? { success: true, transaction, network: options.network, payer, amount }
        : { success: false, transaction, network: options.network, errorReason: "invalid_transaction_state" };
    } catch {
      return { success: false, transaction, network: options.network, errorReason: "settlement_pending" };
    }
  }

  const methods: Mechanism["methods"] = upto ? {
    permit2: { defaultFlow: "authorization", flows: ["authorization"] },
    eip3009: { defaultFlow: "authorization", flows: ["authorization"] },
  } : {
    eip3009: { defaultFlow: "authorization", flows: ["authorization", "upfront"] },
    permit2: { defaultFlow: "authorization", flows: ["authorization", "upfront"] },
    erc7710: { defaultFlow: "authorization", flows: ["authorization", "upfront"] },
    ...(proof ? { "transaction-proof": { defaultFlow: "upfront" as const, flows: ["upfront" as const] } } : {}),
  };
  return {
    tracksSubmission: true,
    scheme, network: options.network, defaultMethod: upto ? "permit2" : "eip3009", methods, create, verify, settle,
    ...(upto ? { errorCodes: { method: "invalid_upto_evm_unsupported_asset_transfer_method", amount: "invalid_upto_evm_payload_settlement_exceeds_amount" } } : {}),
    ...(options.transport?.sender ? { signerAddresses: [options.transport.sender] } : {}),
    ...(upto && options.transport?.sender ? { supportedExtra: Object.fromEntries(["permit2", "eip3009"].map((method) =>
      [method, { facilitatorAddress: options.transport!.sender! }])) } : {}),
    ...(proof ? { supportedExtra: { "transaction-proof": {
      "transaction-proof": { bindingModes: proofNetwork.modes, maxTimeoutSeconds: options.proof!.maxTimeoutSeconds, internalNativeTransfers: false },
    } } } : {}),
  };
}
