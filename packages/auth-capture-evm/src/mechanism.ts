import { type Address, type ContractFunctionRevertedError, type Hex, keccak256, zeroAddress } from "viem";
import { MemorySettlementStore, PaymentError, SentTransactions, canonical, errorCode, isObject, sha256 } from "x402-typescript-core";
import type {
  CreateContext, JsonObject, Mechanism, Network, PaymentPayload, PaymentRequirements, Settlement, SettlementStore, SettleContext, VerifyContext,
} from "x402-typescript-core";
import {
  address, authorization, authorizationData, chainId, hex, isMined, permit2, permitNonce, uint, viemError,
} from "x402-typescript-evm";
import type { ContractCall, EvmSigner, EvmTransport } from "x402-typescript-evm";
import {
  type PaymentInfo, type Terms, authorizerData, checkInfo, checkSalt, contractInfo, eq, escrowAbi, escrowV10Abi,
  fail, freshSalt, infoHash, makeInfo, parseInfo, permitTransfer, readTerms, revertReasons,
} from "./codec.js";
import type { OperatorCollectExpectation, OperatorEvidence } from "./operator-evidence.js";

type Operation = "charge" | "capture" | "void" | "refund";
export interface AuthCaptureOptions {
  network: Network;
  payerSigner?: EvmSigner;
  transport?: EvmTransport;
  authorizerSigner?: EvmSigner;
  authenticateAuthorizerRequest?: (operation: Operation, info: PaymentInfo) => Promise<boolean>;
  authorizeRefundFunding?: (info: PaymentInfo, amount: string) => Promise<boolean>;
  maxCaptureWindowSeconds?: number;
  allowed6492Factories?: readonly Address[];
  customOperators?: readonly Address[];
  operatorEvidence?: OperatorEvidence;
  customGasLimit?: bigint;
  persistDeferred?: (record: { stage: "proposed" | "ready" | "cancelled"; info: PaymentInfo; saltNonce?: Hex; amount?: string }) => Promise<void>;
  now?: () => number;
  /**
   * Remembers what was sent, so that a repeated request gets its outcome and no authorizer signature is relayed twice.
   * It is kept in memory by default. Facilitators that run several processes, or that restart, need a shared one.
   */
  store?: SettlementStore;
}
interface Collected { info: PaymentInfo; nonce?: Hex; signature: Hex; collector: Address }
interface Action { calls: ContractCall[]; payer: Address; amount: string; expectation?: OperatorCollectExpectation; balances?: string }
/** One use of a payment. `until` is how long it stays taken. */
interface Slot { id: Hex; step: string; binding: string; info: PaymentInfo; until: number }
/** `charge` holds the fields that the resource server added to the buyer's payment. `remainder` is true when a void follows. */
interface Sent { transaction: Hex; binding: string; amount: string; charge?: JsonObject; remainder?: boolean }
const chargeFields = ["amount", "feeAmount", "feeBps", "feeReceiver", "authorizerSignature"];
/** How long an outcome can be asked for after the transaction can no longer land. */
const memory = 3600;

export function authCaptureEvm(options: AuthCaptureOptions): Mechanism {
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const chain = chainId({ network: options.network } as PaymentRequirements);
  const maxWindow = options.maxCaptureWindowSeconds ?? 86400;
  const customGas = options.customGasLimit ?? 1_000_000n;
  const operators = (options.customOperators ?? []).map((operator) => address(operator));
  if (!Number.isSafeInteger(maxWindow) || maxWindow < 1 || customGas < 21000n || customGas > 30_000_000n ||
      (operators.length && (!options.operatorEvidence || !options.transport?.sender ||
        !eq(options.operatorEvidence.sender, options.transport.sender)))) return fail("extra");
  function rpc(): EvmTransport { return options.transport ?? fail("rpc_unavailable"); }
  async function checkChain() { if (await rpc().chainId() !== chain) return fail("network"); }
  function terms(req: PaymentRequirements): Terms {
    if (req.network !== options.network) return fail("network_mismatch");
    return readTerms(req);
  }
  function call(t: Terms, name: string, args: readonly unknown[]): ContractCall {
    const abi = t.legacy && ["charge", "capture"].includes(name) ? escrowV10Abi : escrowAbi;
    return { address: t.escrow, abi, functionName: name, args };
  }
  function checkDeadline(t: Terms, req: PaymentRequirements, expiry: number) {
    if (t.captureDeadline <= now() + 6) return fail("capture_deadline_expired");
    if (t.captureDeadline < now() + req.maxTimeoutSeconds || expiry > t.captureDeadline) return fail("deadline_ordering");
    if (expiry <= now() + 6) return fail("authorization_expired");
  }
  function collect(req: PaymentRequirements, p: JsonObject, checkTime: boolean): Collected {
    const t = terms(req), salt = hex(p.salt, 32), nonce = checkSalt(t, salt, p.saltNonce);
    const signature = hex(p.signature);
    if (signature === "0x") return fail("payload_format");
    let payer: Address, expiry: number, expected: Hex;
    if ((req.extra?.assetTransferMethod ?? "eip3009") === "eip3009") {
      if (p.permit2Authorization !== undefined) return fail("payload_method_mismatch");
      const a = authorization(p.authorization);
      if (!eq(a.to, t.collector)) return fail("token_collector_mismatch");
      if (a.value !== req.amount) return fail("amount_mismatch");
      if (a.validAfter !== "0") return fail(uint(a.validAfter) > BigInt(now()) ? "authorization_not_yet_valid" : "payload_format");
      payer = a.from; expiry = Number(uint(a.validBefore)); expected = a.nonce;
    } else {
      if (p.authorization !== undefined) return fail("payload_method_mismatch");
      if (!isObject(p.permit2Authorization) || !isObject(p.permit2Authorization.permitted)) return fail("payload_format");
      const a = p.permit2Authorization, permitted = a.permitted as Record<string, unknown>;
      if (!eq(address(a.spender), t.collector)) return fail("token_collector_mismatch");
      if (!eq(address(permitted.token), address(req.asset))) return fail("token_mismatch");
      if (permitted.amount !== req.amount) return fail("amount_mismatch");
      if (a.witness !== undefined) return fail("payload_format");
      payer = address(a.from); expiry = Number(uint(a.deadline)); expected = ("0x" + permitNonce(a.nonce).toString(16).padStart(64, "0")) as Hex;
    }
    if (!Number.isSafeInteger(expiry) || expiry >= 2 ** 48) return fail("payload_format");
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
      if (!options.allowed6492Factories?.some((a) => eq(a, factory))) return fail("erc6492_factory_not_allowed");
    }
    const isPermit = (req.extra?.assetTransferMethod ?? "eip3009") === "permit2";
    const id = infoHash(req.network, t.escrow, i, zeroAddress);
    const typed = isPermit ? permitTransfer(req, t.collector, id, String(i.preApprovalExpiry)) :
      authorizationData(req, authorization(p.authorization), true);
    if (!await rpc().verifyTyped(i.payer, typed, signature)) return fail("signature");
  }
  function fee(t: Terms, amount: bigint, p?: JsonObject) {
    const min = amount * BigInt(t.minFeeBps) / 10000n, max = amount * BigInt(t.maxFeeBps) / 10000n;
    const receiver = p?.feeReceiver === undefined ? t.feeReceiver : address(p.feeReceiver);
    let submitted: bigint;
    if (t.legacy) {
      if (p?.feeAmount !== undefined) return fail("payload_format");
      const bps = p?.feeBps === undefined ? t.minFeeBps : Number(p.feeBps);
      if (!Number.isSafeInteger(bps) || bps < t.minFeeBps || bps > t.maxFeeBps) return fail("fee_bps_out_of_range");
      submitted = BigInt(bps);
    } else {
      if (p?.feeBps !== undefined) return fail("payload_format");
      submitted = p?.feeAmount === undefined ? min : uint(p.feeAmount);
      if (submitted < min || submitted > max) return fail("fee_bps_out_of_range");
    }
    if (!eq(t.feeReceiver, zeroAddress) && !eq(receiver, t.feeReceiver)) return fail("fee_receiver");
    if (submitted > 0n && eq(receiver, zeroAddress)) return fail("zero_fee_receiver");
    return { receiver, submitted, name: t.legacy ? "feeBps" : "feeAmount" };
  }
  async function authorize(req: PaymentRequirements, t: Terms, type: Operation,
    info: PaymentInfo, values: Record<string, unknown>, signature: unknown, code = "authorizer_signature"): Promise<Hex> {
    if (eq(t.authorizer, zeroAddress)) return fail("missing_receiver_authorizer");
    const typed = authorizerData(req, t, type, infoHash(req.network, t.escrow, info), values);
    let sig: Hex;
    if (signature === undefined) {
      if (!options.authorizerSigner || !eq(options.authorizerSigner.address, t.authorizer)) return fail(code);
      if (!await options.authenticateAuthorizerRequest?.(type, info)) return fail("unauthenticated_authorizer_request");
      sig = await options.authorizerSigner.signTypedData(typed);
    } else sig = hex(signature);
    if (!await rpc().verifyTyped(t.authorizer, typed, sig)) return fail(code);
    return sig;
  }
  async function state(info: PaymentInfo, req: PaymentRequirements, t: Terms) {
    const result = await rpc().read(call(t, "paymentState", [infoHash(req.network, t.escrow, info)]));
    if (!Array.isArray(result) || result.length < 3) return fail("payment_state");
    return { collected: Boolean(result[0]), capturable: BigInt(result[1] as bigint), refundable: BigInt(result[2] as bigint) };
  }
  /** With `sent`, the transaction is on its way, so only the request itself is checked and not what it would do now. */
  async function actions(context: VerifyContext | SettleContext, settling: boolean, sent = false): Promise<Action> {
    const req = context.requirements, t = terms(req), p = context.payment.payload;
    await checkChain();
    if (p.type !== undefined && (t.operatorType === "custom" || eq(t.authorizer, zeroAddress))) return fail("lifecycle_not_relayed");
    if (t.operatorType === "custom") {
      if (!rpc().sender || !options.operatorEvidence || !eq(options.operatorEvidence.sender, rpc().sender!) ||
          !operators.some((operator) => eq(operator, t.operator))) return fail("operator_not_admitted");
    } else if (!rpc().sender || !eq(rpc().sender!, t.operator)) return fail("operator_not_admitted");
    function collectCall(name: "authorize" | "charge", args: readonly unknown[], info: PaymentInfo,
      amount: bigint, feeAmount = 0n, feeReceiver?: Address): Action {
      const base = call(t, name, args);
      const target = t.operatorType === "custom" ? { ...base, address: t.operator, gas: customGas } : base;
      return { calls: [target], payer: info.payer, amount: amount.toString(),
        ...(t.operatorType === "custom" ? { expectation: { escrow: t.escrow, info, hash: infoHash(req.network, t.escrow, info),
          collector: t.collector, operation: name, amount, feeAmount, ...(feeReceiver ? { feeReceiver } : {}),
          legacy: t.legacy } } : {}) };
    }
    if (p.type === undefined) {
      const data = collect(req, p, !sent);
      await verifyPayer(req, p, data);
      const has = chargeFields.some((k) => p[k] !== undefined);
      if (t.flow === "escrow") {
        if (has) return fail("payload_format");
        return collectCall("authorize", [contractInfo(data.info), uint(req.amount), data.collector, data.signature], data.info, uint(req.amount));
      }
      if (settling && !has) return fail("payload_format");
      if (has && (p.amount === undefined || p.feeReceiver === undefined ||
          (t.legacy ? p.feeBps === undefined || p.feeAmount !== undefined : p.feeAmount === undefined || p.feeBps !== undefined))) return fail("payload_format");
      const amount = has ? uint(p.amount) : uint(req.amount);
      if (!amount || amount > uint(req.amount)) return fail("amount_mismatch");
      const f = fee(t, amount, has ? p : undefined);
      if (settling) await authorize(req, t, "charge", data.info, { amount, tokenCollector: data.collector,
        collectorDataHash: keccak256(data.signature), [f.name]: f.submitted, feeReceiver: f.receiver }, p.authorizerSignature);
      const feeAmount = t.legacy ? amount * f.submitted / 10000n : f.submitted;
      return collectCall("charge", [contractInfo(data.info), amount, data.collector, data.signature, f.submitted, f.receiver],
        data.info, amount, feeAmount, f.receiver);
    }
    if (!["capture", "void", "refund"].includes(String(p.type)) || (p.type !== "refund" && t.flow !== "escrow")) return fail("payload_type");
    const type = p.type as "capture" | "void" | "refund";
    if (type !== "capture" && p.voidAuthorizerSignature !== undefined) return fail("void_authorizer_signature");
    if (p.voidRemainder !== undefined && (type !== "capture" || p.voidRemainder !== true || p.voidAuthorizerSignature !== undefined ||
        p.authorizerSignature !== undefined)) return fail("payload_format");
    const info = parseInfo(p.paymentInfo);
    if (!eq(info.operator, t.operator)) return fail("operator_mismatch");
    checkSalt(t, info.salt, p.saltNonce); checkInfo(req, t, info);
    const found = sent ? undefined : await state(info, req, t);
    if (type === "void") {
      if (found && !found.capturable) return fail("unexpected_payment_state");
      await authorize(req, t, type, info, {}, p.authorizerSignature);
      return { calls: [call(t, "void", [contractInfo(info)])], payer: info.payer, amount: "0",
        ...(found ? { balances: found.capturable + ":" + found.refundable } : {}) };
    }
    const amount = uint(p.amount), expectedC = uint(p.expectedCapturableAmount), expectedR = uint(p.expectedRefundableAmount);
    const s = found ?? { capturable: expectedC, refundable: expectedR };
    if (!amount || expectedC !== s.capturable || expectedR !== s.refundable) return fail("unexpected_payment_state");
    const balances = expectedC + ":" + expectedR;
    if (type === "refund") {
      if (!sent && now() >= info.refundExpiry) return fail("refund_deadline_expired");
      if (amount > s.refundable) return fail("refund_exceeds_capture");
      if (!sent && !await options.authorizeRefundFunding?.(info, amount.toString())) return fail("refund_funding_unavailable");
      await authorize(req, t, type, info, { amount, tokenCollector: t.refundCollector,
        expectedCapturableAmount: expectedC, expectedRefundableAmount: expectedR }, p.authorizerSignature);
      return { calls: [call(t, "refund", [contractInfo(info), amount, t.refundCollector, "0x"])], payer: info.payer, amount: amount.toString(), balances };
    }
    if (!sent && now() >= info.authorizationExpiry) return fail("capture_deadline_expired");
    if (amount > s.capturable) return fail("insufficient_authorization");
    if ((p.voidRemainder || p.voidAuthorizerSignature !== undefined) && amount === s.capturable) return fail("void_remainder_full_capture");
    const f = fee(t, amount, p);
    await authorize(req, t, type, info, { amount, [f.name]: f.submitted, feeReceiver: f.receiver,
      expectedCapturableAmount: expectedC, expectedRefundableAmount: expectedR }, p.authorizerSignature);
    const calls = [call(t, "capture", [contractInfo(info), amount, f.submitted, f.receiver])];
    if (p.voidRemainder || p.voidAuthorizerSignature !== undefined) {
      await authorize(req, t, "void", info, {}, p.voidAuthorizerSignature, p.voidRemainder ? "authorizer_signature" : "void_authorizer_signature");
      calls.push(call(t, "void", [contractInfo(info)]));
    }
    return { calls, payer: info.payer, amount: amount.toString(), balances };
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
    if (p.type !== undefined) return fail("payload_type");
    const data = collect(req, p, false), amount = context.amount ?? req.amount;
    if (context.phase === "deposit") {
      if (t.deferred) {
        if (!options.persistDeferred) return fail("deferred_store_required");
        await options.persistDeferred({ stage: "proposed", info: data.info, ...(data.nonce ? { saltNonce: data.nonce } : {}) });
      }
      return context.payment;
    }
    const n = uint(amount);
    if (n > uint(req.amount)) return fail("amount_mismatch");
    const f = fee(t, n), id = infoHash(req.network, t.escrow, data.info);
    const feeFields = t.legacy ? { feeBps: Number(f.submitted) } : { feeAmount: f.submitted.toString() };
    const sign = async (op: "charge" | "capture" | "void", values: Record<string, unknown>) => {
      if (!options.authorizerSigner) return undefined;
      if (!eq(options.authorizerSigner.address, t.authorizer)) return fail("authorizer_signature");
      return options.authorizerSigner.signTypedData(authorizerData(req, t, op, id, values));
    };
    if (t.flow === "authorization") {
      if (!n) return fail("amount_mismatch");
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
  async function simulate(action: Action): Promise<void> {
    for (const c of action.calls) {
      try {
        if (action.expectation) await options.operatorEvidence!.simulate(c, action.expectation);
        else await rpc().simulate(c);
      } catch (error) {
        const reverted = viemError(error, "ContractFunctionRevertedError") as ContractFunctionRevertedError | undefined;
        if (!reverted) throw error;
        return fail(revertReasons[reverted.data?.errorName ?? ""] ?? "simulation_failed");
      }
    }
  }
  const store = options.store ?? new MemorySettlementStore(), relayed = new SentTransactions(store, now);
  const slotKey = (id: Hex, step: string): string => ["auth-capture", options.network, id, step].join(":");
  /**
   * A payment is collected once and voided once, and from each pair of balances one amount is captured or refunded.
   * The binding decides which request may ask for an outcome: the same one, or for a capture that leaves nothing on hold
   * and for a charge, also one with another amount. A resource server that runs the operation again may measure another amount.
   */
  async function slotOf(context: VerifyContext): Promise<Slot> {
    const req = context.requirements, p = context.payment.payload;
    const info = p.type === undefined ? collect(req, p, false).info : parseInfo(p.paymentInfo);
    const digest = (value: unknown): Promise<string> => sha256(new TextEncoder().encode(canonical(value)));
    const slot = async (step: string, content: unknown, expiry: number): Promise<Slot> => ({
      id: infoHash(req.network, terms(req).escrow, info), step, binding: await digest(content), info, until: Math.max(expiry, now()) + memory });
    if (p.type === undefined) {
      return slot("collect", Object.fromEntries(Object.entries(p).filter(([name]) => !chargeFields.includes(name))), info.authorizationExpiry);
    }
    if (p.type === "void") return slot("void", p, info.authorizationExpiry);
    const capturable = uint(p.expectedCapturableAmount), final = p.type === "capture" &&
      (p.voidRemainder === true || p.voidAuthorizerSignature !== undefined || uint(p.amount) === capturable);
    return slot(capturable + ":" + uint(p.expectedRefundableAmount), final ? "final capture" : p, p.type === "refund" ? info.refundExpiry : info.authorizationExpiry);
  }
  const readSent = (reference: string): Sent => JSON.parse(reference) as Sent;
  /** What was sent for this request, unless its outcome was already reported. */
  async function sentBefore(slot: Slot): Promise<{ reference: string; sent: Sent } | undefined> {
    const reference = await relayed.find(slotKey(slot.id, slot.step));
    if (reference === undefined) return undefined;
    const sent = readSent(reference);
    return sent.binding === slot.binding ? { reference, sent } : fail("unexpected_payment_state");
  }
  /**
   * The deposit of a payment whose capture has no reported outcome yet. The buyer sends it again to complete the purchase.
   * With a deferred capture, the purchase was complete after the deposit, and the capture is the merchant's own business.
   */
  async function depositedBefore(context: VerifyContext, slot: Slot): Promise<Sent | undefined> {
    if (slot.step !== "collect" || terms(context.requirements).deferred) return undefined;
    const capture = await relayed.find(slotKey(slot.id, uint(context.requirements.amount) + ":0"));
    if (capture === undefined || (now() >= slot.info.authorizationExpiry && !await isMined(rpc(), readSent(capture).transaction))) return undefined;
    const reference = await store.reference(slotKey(slot.id, "deposit")), sent = reference === undefined ? undefined : readSent(reference);
    return sent?.binding === slot.binding ? sent : undefined;
  }
  async function verify(context: VerifyContext) {
    // A malformed request has no slot. The checks in `actions` name what is wrong with it.
    const slot = await slotOf(context).catch(() => undefined);
    const before = slot && await sentBefore(slot);
    // Once the authorization has expired, the operation may only run again if the payment is already on the chain.
    if (before && slot.step === "collect" && now() >= slot.info.preApprovalExpiry && !await isMined(rpc(), before.sent.transaction)) {
      throw new PaymentError("settlement_pending");
    }
    if (before || (slot && await depositedBefore(context, slot))) return { isValid: true, payer: (await actions(context, false, true)).payer };
    const action = await actions(context, false);
    await simulate(action);
    return { isValid: true, payer: action.payer };
  }
  async function confirmed(action: Action, transaction: Hex): Promise<Settlement> {
    const base = { transaction, network: options.network, payer: action.payer };
    let result: "success" | "reverted";
    try { result = await rpc().confirm(transaction); } catch { return { ...base, success: false, errorReason: "settlement_pending" }; }
    if (result !== "success") return { ...base, success: false, errorReason: "invalid_auth_capture_evm_transaction_reverted" };
    if (action.expectation) {
      try { await options.operatorEvidence!.confirm(transaction, action.calls[0]!, action.expectation); }
      catch (error) {
        return { ...base, success: false, errorReason: errorCode(error, "") === "settlement_pending" ? "settlement_pending" : "invalid_auth_capture_evm_outcome" };
      }
    }
    return { ...base, success: true, amount: action.amount };
  }
  /** Its authorization was checked together with the capture, so a repeated request does not have to carry it again. */
  async function voidRemainder(remainder: ContractCall, result: Settlement): Promise<Settlement> {
    try {
      const transaction = await rpc().send(remainder);
      if (await rpc().confirm(transaction) === "success") return { ...result, extra: { transactions: [result.transaction, transaction] } };
    } catch { /* The capture already moved funds, so the open remainder is reported instead of a failure. */ }
    return { ...result, extra: { transactions: [result.transaction], remainderVoided: false } };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const slot = await slotOf(context).catch(() => undefined), before = slot && await sentBefore(slot);
    if (before) {
      let action = await actions(context, true, true);
      const { charge } = before.sent;
      if (charge) {
        const signed = Object.entries(context.payment.payload).filter(([name]) => !chargeFields.includes(name));
        action = await actions({ ...context, payment: { ...context.payment, payload: { ...Object.fromEntries(signed), ...charge } } }, true, true);
      }
      return finish(context.requirements, action, slot, before.reference, before.sent);
    }
    const deposit = slot && await depositedBefore(context, slot);
    if (deposit) {
      const { payer } = await actions(context, true, true);
      return { success: true, transaction: deposit.transaction, network: options.network, payer, amount: deposit.amount };
    }
    const action = await actions(context, true);
    if (!slot) return fail("payload_format");
    // Something else was already sent from the same balances, or the hold is being released.
    const other = slot.step === "void" ? action.balances : context.payment.payload.type === "capture" ? "void" : undefined;
    if (other !== undefined && await store.reference(slotKey(slot.id, other)) !== undefined) return fail("unexpected_payment_state");
    await simulate(action);
    const p = context.payment.payload, charge = Object.entries(p).filter(([name]) => chargeFields.includes(name));
    let sent: Sent | undefined;
    const reference = await relayed.send(slotKey(slot.id, slot.step), slot.until, async () => {
      sent = { transaction: await rpc().send(action.calls[0]!), binding: slot.binding, amount: action.amount,
        ...(action.calls.length > 1 ? { remainder: true } : {}), ...(slot.step === "collect" && charge.length ? { charge: Object.fromEntries(charge) as JsonObject } : {}) };
      return JSON.stringify(sent);
    });
    return reference && sent ? finish(context.requirements, action, slot, reference, sent) : fail("unexpected_payment_state");
  }
  async function finish(req: PaymentRequirements, action: Action, slot: Slot, reference: string, sent: Sent): Promise<Settlement> {
    const result = await confirmed(action, sent.transaction);
    if (result.errorReason === "settlement_pending") return result;
    const collected = slot.step === "collect";
    // The escrow contract collects a payment once, so its key can be freed. The deposit is kept for `depositedBefore`.
    if (result.success && collected) await relayed.send(slotKey(slot.id, "deposit"), slot.until, async () => reference).catch(() => undefined);
    const first = await relayed.collect(slotKey(slot.id, slot.step), reference, !result.success || collected).catch(() => undefined);
    if (!result.success) return result;
    // Without an answer from the store, another request may have reported this outcome. It can be asked for again.
    if (first === undefined) return { ...result, success: false, errorReason: "settlement_pending" };
    if (!first) return fail("unexpected_payment_state");
    const settled = { ...result, amount: sent.amount };
    return sent.remainder ? voidRemainder(call(terms(req), "void", [contractInfo(slot.info)]), settled) : settled;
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
  const supportedExtra = { ...(options.transport?.sender ? { captureAuthorizer: options.transport.sender } : {}),
    ...(operators.length ? { operators: operators.map((operator) => ({ address: operator, operatorType: "custom" })) } : {}) };
  return { scheme: "auth-capture", network: options.network, defaultMethod: "eip3009", implicitFlow: true,
    methods: { eip3009: { defaultFlow: "escrow", flows: ["escrow", "authorization"] },
      permit2: { defaultFlow: "escrow", flows: ["escrow", "authorization"] } },
    errorCodes: { method: "invalid_auth_capture_evm_unsupported_asset_transfer_method", flow: "invalid_auth_capture_evm_unsupported_payment_flow" },
    ...(options.transport?.sender ? { signerAddresses: [options.transport.sender] } : {}),
    ...(Object.keys(supportedExtra).length ? { supportedExtra: { eip3009: supportedExtra, permit2: supportedExtra } } : {}),
    // Captures, voids, and refunds are the merchant's to order. Signing one for a buyer would give the payment back.
    validateClientPayload: (payload) => { if (payload.type !== undefined) return fail("payload_type"); },
    tracksSubmission: true,
    create, prepareSettlement: prepare, verify, settle,
    deferSettlement: (context) => deferred(context, "ready"), cancelSettlement: (context) => deferred(context, "cancelled") };
}
