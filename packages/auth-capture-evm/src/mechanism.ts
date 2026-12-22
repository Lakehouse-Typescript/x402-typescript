import { type Address, type Hex, keccak256, zeroAddress } from "viem";
import { isObject, randomHex } from "@x402-typescript/core";
import type { CreateContext, JsonObject, Mechanism, Network, PaymentPayload, PaymentRequirements, SettleContext, VerifyContext } from "@x402-typescript/core";
import {
  address, authorization, authorizationData, chainId, hex, permit2, permitNonce, uint,
} from "@x402-typescript/evm";
import type { ContractCall, EvmSigner, EvmTransport } from "@x402-typescript/evm";
import {
  type PaymentInfo, type Terms, authorizerData, checkInfo, checkSalt, contractInfo, eq, escrowAbi, escrowV10Abi,
  fail, freshSalt, infoHash, makeInfo, parseInfo, permitTransfer, readTerms,
} from "./codec.js";

export interface AuthCaptureOptions {
  network: Network;
  payerSigner?: EvmSigner;
  transport?: EvmTransport;
  authorizerSigner?: EvmSigner;
  authenticateAuthorizerRequest?: () => Promise<boolean>;
  authorizeRefundFunding?: (info: PaymentInfo, amount: string) => Promise<boolean>;
  maxCaptureWindowSeconds?: number;
  allowed6492Factories?: readonly Address[];
  persistDeferred?: (record: { stage: "proposed" | "ready" | "cancelled"; info: PaymentInfo; saltNonce?: Hex; amount?: string }) => Promise<void>;
  now?: () => number;
}
interface Collected { info: PaymentInfo; nonce?: Hex; signature: Hex; collector: Address }
interface Action { calls: ContractCall[]; payer: Address; amount: string }

export function authCaptureEvm(options: AuthCaptureOptions): Mechanism {
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const chain = chainId({ network: options.network } as PaymentRequirements);
  const maxWindow = options.maxCaptureWindowSeconds ?? 86400;
  if (!Number.isSafeInteger(maxWindow) || maxWindow < 1) return fail("extra");
  function rpc(): EvmTransport { return options.transport ?? fail("rpc_unavailable"); }
  async function checkChain() { if (await rpc().chainId() !== chain) return fail("network"); }
  function terms(req: PaymentRequirements): Terms {
    if (req.network !== options.network) return fail("network");
    return readTerms(req);
  }
  function call(t: Terms, name: string, args: readonly unknown[]): ContractCall {
    const abi = t.legacy && ["charge", "capture"].includes(name) ? escrowV10Abi : escrowAbi;
    return { address: t.escrow, abi, functionName: name, args };
  }
  function checkDeadline(t: Terms, req: PaymentRequirements, expiry: number) {
    if (t.captureDeadline < now() + req.maxTimeoutSeconds || t.captureDeadline <= now() + 6 ||
        expiry <= now() + 6 || expiry > t.captureDeadline) return fail("deadline");
  }
  function collect(req: PaymentRequirements, p: JsonObject, checkTime: boolean): Collected {
    const t = terms(req), salt = hex(p.salt, 32), nonce = checkSalt(t, salt, p.saltNonce);
    const signature = hex(p.signature);
    if (signature === "0x") return fail("payload_format");
    let payer: Address, expiry: number, expected: Hex;
    if ((req.extra?.assetTransferMethod ?? "eip3009") === "eip3009") {
      if (p.permit2Authorization !== undefined) return fail("payload_format");
      const a = authorization(p.authorization);
      if (!eq(a.to, t.collector) || a.value !== req.amount || a.validAfter !== "0") return fail("payload_format");
      payer = a.from; expiry = Number(uint(a.validBefore)); expected = a.nonce;
    } else {
      if (p.authorization !== undefined || !isObject(p.permit2Authorization) || !isObject(p.permit2Authorization.permitted)) return fail("payload_format");
      const a = p.permit2Authorization, permitted = a.permitted as Record<string, unknown>;
      if (!eq(address(a.spender), t.collector) || !eq(address(permitted.token), address(req.asset)) ||
          permitted.amount !== req.amount || a.witness !== undefined) return fail("payload_format");
      payer = address(a.from); expiry = Number(uint(a.deadline)); expected = ("0x" + permitNonce(a.nonce).toString(16).padStart(64, "0")) as Hex;
    }
    if (!Number.isSafeInteger(expiry) || expiry >= 2 ** 48) return fail("deadline");
    if (checkTime) checkDeadline(t, req, expiry);
    const info = makeInfo(req, t, payer, expiry, salt);
    if (!eq(infoHash(req.network, t.escrow, info, zeroAddress), expected)) return fail("nonce_mismatch");
    return { info, signature, collector: t.collector, ...(nonce ? { nonce } : {}) };
  }
  async function verifyPayer(req: PaymentRequirements, p: JsonObject, data: Collected) {
    const t = terms(req), i = data.info, signature = data.signature;
    if (signature.toLowerCase().endsWith("6492".repeat(16))) {
      let factory: Address;
      try {
        const { decodeAbiParameters, parseAbiParameters } = await import("viem");
        [factory] = decodeAbiParameters(parseAbiParameters("address,bytes,bytes"), ("0x" + signature.slice(2, -64)) as Hex);
      } catch { return fail("payload_format"); }
      if (!options.allowed6492Factories?.some((a) => eq(a, factory))) return fail("factory_not_admitted");
    }
    const isPermit = (req.extra?.assetTransferMethod ?? "eip3009") === "permit2";
    const id = infoHash(req.network, t.escrow, i, zeroAddress);
    const typed = isPermit ? permitTransfer(req, t.collector, id, String(i.preApprovalExpiry)) :
      authorizationData(req, authorization(p.authorization), true);
    if (!await rpc().verifyTyped(i.payer, typed, signature)) return fail("payer_signature");
  }
  function fee(t: Terms, amount: bigint, p?: JsonObject) {
    const min = amount * BigInt(t.minFeeBps) / 10000n, max = amount * BigInt(t.maxFeeBps) / 10000n;
    const receiver = p?.feeReceiver === undefined ? t.feeReceiver : address(p.feeReceiver);
    let submitted: bigint;
    if (t.legacy) {
      if (p?.feeAmount !== undefined) return fail("payload_format");
      const bps = p?.feeBps === undefined ? t.minFeeBps : Number(p.feeBps);
      if (!Number.isSafeInteger(bps) || bps < t.minFeeBps || bps > t.maxFeeBps) return fail("fee");
      submitted = BigInt(bps);
    } else {
      if (p?.feeBps !== undefined) return fail("payload_format");
      submitted = p?.feeAmount === undefined ? min : uint(p.feeAmount);
      if (submitted < min || submitted > max) return fail("fee");
    }
    if ((!eq(t.feeReceiver, zeroAddress) && !eq(receiver, t.feeReceiver)) ||
        (submitted > 0n && eq(receiver, zeroAddress))) return fail("fee");
    return { receiver, submitted, name: t.legacy ? "feeBps" : "feeAmount" };
  }
  async function authorize(req: PaymentRequirements, t: Terms, type: "charge" | "capture" | "void" | "refund",
    info: PaymentInfo, values: Record<string, unknown>, signature: unknown): Promise<Hex> {
    if (eq(t.authorizer, zeroAddress)) return fail("missing_receiver_authorizer");
    const typed = authorizerData(req, t, type, infoHash(req.network, t.escrow, info), values);
    let sig: Hex;
    if (signature === undefined) {
      if (!options.authorizerSigner || !eq(options.authorizerSigner.address, t.authorizer) ||
          !await options.authenticateAuthorizerRequest?.()) return fail("unauthenticated_authorizer_request");
      sig = await options.authorizerSigner.signTypedData(typed);
    } else sig = hex(signature);
    if (!await rpc().verifyTyped(t.authorizer, typed, sig)) return fail("authorizer_signature");
    return sig;
  }
  async function state(info: PaymentInfo, req: PaymentRequirements, t: Terms) {
    const result = await rpc().read(call(t, "paymentState", [infoHash(req.network, t.escrow, info)]));
    if (!Array.isArray(result) || result.length < 3) return fail("payment_state");
    return { collected: Boolean(result[0]), capturable: BigInt(result[1] as bigint), refundable: BigInt(result[2] as bigint) };
  }
  async function actions(context: VerifyContext | SettleContext, settling: boolean): Promise<Action> {
    const req = context.requirements, t = terms(req), p = context.payment.payload;
    await checkChain();
    if (!rpc().sender || !eq(rpc().sender!, t.operator)) return fail("operator_not_admitted");
    if (p.type === undefined) {
      const data = collect(req, p, true);
      await verifyPayer(req, p, data);
      const has = ["amount", "feeAmount", "feeBps", "feeReceiver", "authorizerSignature"].some((k) => p[k] !== undefined);
      if (t.flow === "escrow") {
        if (has) return fail("payload_format");
        return { calls: [call(t, "authorize", [contractInfo(data.info), uint(req.amount), data.collector, data.signature])],
          payer: data.info.payer, amount: req.amount };
      }
      if (settling && !has) return fail("payload_format");
      if (has && (p.amount === undefined || p.feeReceiver === undefined ||
          (t.legacy ? p.feeBps === undefined || p.feeAmount !== undefined : p.feeAmount === undefined || p.feeBps !== undefined))) return fail("payload_format");
      const amount = has ? uint(p.amount) : uint(req.amount);
      if (!amount || amount > uint(req.amount)) return fail("amount");
      const f = fee(t, amount, has ? p : undefined);
      if (settling) await authorize(req, t, "charge", data.info, { amount, tokenCollector: data.collector,
        collectorDataHash: keccak256(data.signature), [f.name]: f.submitted, feeReceiver: f.receiver }, p.authorizerSignature);
      return { calls: [call(t, "charge", [contractInfo(data.info), amount, data.collector, data.signature, f.submitted, f.receiver])],
        payer: data.info.payer, amount: amount.toString() };
    }
    if (!["capture", "void", "refund"].includes(String(p.type)) || eq(t.authorizer, zeroAddress)) return fail("lifecycle_not_relayed");
    const type = p.type as "capture" | "void" | "refund";
    if (type !== "refund" && t.flow !== "escrow") return fail("payload_type");
    const info = parseInfo(p.paymentInfo);
    checkInfo(req, t, info); checkSalt(t, info.salt, p.saltNonce);
    const id = infoHash(req.network, t.escrow, info), s = await state(info, req, t);
    if (type === "void") {
      if (!s.capturable || p.voidAuthorizerSignature !== undefined || p.voidRemainder !== undefined) return fail("unexpected_payment_state");
      await authorize(req, t, type, info, {}, p.authorizerSignature);
      return { calls: [call(t, "void", [contractInfo(info)])], payer: info.payer, amount: "0" };
    }
    const amount = uint(p.amount), expectedC = uint(p.expectedCapturableAmount), expectedR = uint(p.expectedRefundableAmount);
    if (!amount || expectedC !== s.capturable || expectedR !== s.refundable) return fail("unexpected_payment_state");
    if (type === "refund") {
      if (p.voidAuthorizerSignature !== undefined || p.voidRemainder !== undefined || now() >= info.refundExpiry ||
          amount > s.refundable || !await options.authorizeRefundFunding?.(info, amount.toString())) return fail("refund_funding_unavailable");
      await authorize(req, t, type, info, { amount, tokenCollector: t.refundCollector,
        expectedCapturableAmount: expectedC, expectedRefundableAmount: expectedR }, p.authorizerSignature);
      return { calls: [call(t, "refund", [contractInfo(info), amount, t.refundCollector, "0x"])], payer: info.payer, amount: amount.toString() };
    }
    if (now() >= info.authorizationExpiry || amount > s.capturable ||
        (p.voidRemainder !== undefined && p.voidRemainder !== true) ||
        (p.voidRemainder !== undefined && (p.voidAuthorizerSignature !== undefined || p.authorizerSignature !== undefined)) ||
        ((p.voidRemainder || p.voidAuthorizerSignature !== undefined) && amount >= s.capturable)) return fail("unexpected_payment_state");
    const f = fee(t, amount, p);
    await authorize(req, t, type, info, { amount, [f.name]: f.submitted, feeReceiver: f.receiver,
      expectedCapturableAmount: expectedC, expectedRefundableAmount: expectedR }, p.authorizerSignature);
    const calls = [call(t, "capture", [contractInfo(info), amount, f.submitted, f.receiver])];
    if (p.voidRemainder || p.voidAuthorizerSignature !== undefined) {
      await authorize(req, t, "void", info, {}, p.voidAuthorizerSignature);
      calls.push(call(t, "void", [contractInfo(info)]));
    }
    void id;
    return { calls, payer: info.payer, amount: amount.toString() };
  }
  async function create({ requirements: req }: CreateContext) {
    const t = terms(req), signer = options.payerSigner ?? fail("wallet_unavailable");
    if (t.captureDeadline > now() + maxWindow || t.captureDeadline < now() + req.maxTimeoutSeconds ||
        t.captureDeadline <= now() + 6) return fail("deadline");
    const expiry = now() + req.maxTimeoutSeconds, salt = freshSalt(t);
    const info = makeInfo(req, t, signer.address, expiry, salt.salt);
    const nonce = infoHash(req.network, t.escrow, info, zeroAddress);
    let payload: JsonObject, typed;
    if ((req.extra?.assetTransferMethod ?? "eip3009") === "eip3009") {
      const a = { from: signer.address, to: t.collector, value: req.amount, validAfter: "0", validBefore: String(expiry), nonce };
      typed = authorizationData(req, a, true);
      payload = { ...salt, authorization: a };
    } else {
      const a = { from: signer.address, permitted: { token: address(req.asset), amount: req.amount }, spender: t.collector,
        nonce: BigInt(nonce).toString(), deadline: String(expiry) };
      typed = permitTransfer(req, t.collector, nonce, String(expiry));
      payload = { ...salt, permit2Authorization: a };
    }
    return { payload: { ...payload, signature: await signer.signTypedData(typed) } };
  }
  async function prepare(context: SettleContext): Promise<PaymentPayload> {
    const req = context.requirements, t = terms(req), p = context.payment.payload;
    if (p.type !== undefined) return context.payment;
    const data = collect(req, p, false), amount = context.amount ?? req.amount;
    if (context.phase === "deposit") {
      if (t.deferred) {
        if (!options.persistDeferred) return fail("deferred_store_required");
        await options.persistDeferred({ stage: "proposed", info: data.info, ...(data.nonce ? { saltNonce: data.nonce } : {}) });
      }
      return context.payment;
    }
    const n = uint(amount);
    if (n > uint(req.amount)) return fail("amount");
    const f = fee(t, n), id = infoHash(req.network, t.escrow, data.info);
    const feeFields = t.legacy ? { feeBps: Number(f.submitted) } : { feeAmount: f.submitted.toString() };
    const sign = async (op: "charge" | "capture" | "void", values: Record<string, unknown>) => {
      if (!options.authorizerSigner) return undefined;
      if (!eq(options.authorizerSigner.address, t.authorizer)) return fail("authorizer_signature");
      return options.authorizerSigner.signTypedData(authorizerData(req, t, op, id, values));
    };
    if (t.flow === "authorization") {
      if (!n) return fail("amount");
      const sig = await sign("charge", { amount: n, tokenCollector: data.collector, collectorDataHash: keccak256(data.signature),
        [f.name]: f.submitted, feeReceiver: f.receiver });
      return { ...context.payment, payload: { ...p, amount, ...feeFields, feeReceiver: f.receiver, ...(sig ? { authorizerSignature: sig } : {}) } };
    }
    const common = { paymentInfo: data.info, ...(data.nonce ? { saltNonce: data.nonce } : {}) };
    if (context.phase === "cancel" || n === 0n) {
      const sig = await sign("void", {});
      return { ...context.payment, payload: { type: "void", ...common, ...(sig ? { authorizerSignature: sig } : {}) } };
    }
    const expected = { expectedCapturableAmount: uint(req.amount), expectedRefundableAmount: 0n };
    const sig = await sign("capture", { amount: n, [f.name]: f.submitted, feeReceiver: f.receiver, ...expected });
    const voidSig = n < uint(req.amount) ? await sign("void", {}) : undefined;
    return { ...context.payment, payload: { type: "capture", ...common, amount, ...feeFields, feeReceiver: f.receiver,
      expectedCapturableAmount: req.amount, expectedRefundableAmount: "0", ...(sig ? { authorizerSignature: sig } : {}),
      ...(n < uint(req.amount) ? voidSig ? { voidAuthorizerSignature: voidSig } : { voidRemainder: true } : {}) } };
  }
  async function verify(context: VerifyContext) {
    const action = await actions(context, false);
    for (const c of action.calls) await rpc().simulate(c);
    return { isValid: true, payer: action.payer };
  }
  async function settle(context: SettleContext) {
    const action = await actions(context, true);
    for (const c of action.calls) await rpc().simulate(c);
    let transaction: Hex | undefined;
    const transactions: Hex[] = [];
    try {
      for (const c of action.calls) {
        transaction = await rpc().send(c); transactions.push(transaction);
        const result = await rpc().confirm(transaction);
        if (result !== "success") return { success: false, transaction, network: options.network, errorReason: "settlement_failed" };
      }
      return { success: true, transaction: transactions[0]!, network: options.network, payer: action.payer, amount: action.amount,
        ...(transactions.length > 1 ? { extra: { transactions } } : {}) };
    } catch {
      return { success: false, transaction: transaction ?? "", network: options.network, errorReason: "settlement_pending" };
    }
  }
  async function deferred(context: SettleContext, stage: "ready" | "cancelled"): Promise<boolean> {
    const t = terms(context.requirements);
    if (t.flow !== "escrow" || !t.deferred) return false;
    if (!options.persistDeferred) return fail("deferred_store_required");
    const data = collect(context.requirements, context.payment.payload, false);
    await options.persistDeferred({ stage, info: data.info, ...(data.nonce ? { saltNonce: data.nonce } : {}),
      amount: context.amount ?? context.requirements.amount });
    return true;
  }
  return { scheme: "auth-capture", network: options.network, defaultMethod: "eip3009", implicitFlow: true,
    methods: { eip3009: { defaultFlow: "escrow", flows: ["escrow", "authorization"] },
      permit2: { defaultFlow: "escrow", flows: ["escrow", "authorization"] } },
    ...(options.transport?.sender ? { signerAddresses: [options.transport.sender] } : {}),
    create, prepareSettlement: prepare, verify, settle,
    deferSettlement: (context) => deferred(context, "ready"), cancelSettlement: (context) => deferred(context, "cancelled") };
}
