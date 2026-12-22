import { bytesToHex } from "@noble/hashes/utils.js";
import { MemorySettlementStore, PaymentError, randomHex } from "@x402-typescript/core";
import type { Mechanism, Network, PaymentRequirements, SettleContext, SettlementStore, VerifyContext } from "@x402-typescript/core";
import { address, casperAccount, casperExactDigest, casperUptoDigest, fail, hex, uint, verifyCasperSignature } from "./crypto.js";
import type { CasperAuthorization, CasperAuthorizationSigner, CasperPermit } from "./crypto.js";
import { casperAllowanceKey, casperBalanceKey, casperNonceKey } from "./chain.js";
import type { CasperCall, CasperChain, CasperContract, CasperSnapshot } from "./chain.js";

export interface CasperDeployment {
  network: Network;
  permit2: string;
  proxy: string;
}

export interface CasperOptions {
  network: Network;
  chain: CasperChain;
  signer?: CasperAuthorizationSigner;
  store?: SettlementStore;
  maxTimeoutSeconds?: number;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}

export interface CasperUptoOptions extends CasperOptions {
  deployment: CasperDeployment;
}

function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail("payload");
  return value as Record<string, unknown>;
}

function label(value: unknown): string {
  if (typeof value !== "string" || !value || value.length > 256) return fail("domain");
  return value;
}

function seconds(value: unknown): number {
  const result = uint(value, 64);
  if (result > BigInt(Number.MAX_SAFE_INTEGER - 120)) return fail("time");
  return Number(result);
}

function requirements(req: PaymentRequirements, network: Network, scheme: "exact" | "upto", maximum: number) {
  if (req.network !== network || req.scheme !== scheme || !Number.isSafeInteger(req.maxTimeoutSeconds) ||
      req.maxTimeoutSeconds < 1 || req.maxTimeoutSeconds > maximum) return fail("requirements");
  const asset = hex(req.asset, 32), recipient = address(req.payTo), amount = uint(req.amount);
  if (scheme === "exact" && amount === 0n) return fail("amount");
  if (scheme === "exact") return { asset, recipient, amount, name: label(req.extra?.name), version: label(req.extra?.version) };
  return { asset, recipient, amount, facilitator: address(req.extra?.facilitatorAddress, "00") };
}

function authFrom(value: unknown): CasperAuthorization {
  const a = object(value);
  return { from: address(a.from, "00"), to: address(a.to), value: String(uint(a.value)), validAfter: String(seconds(a.validAfter)),
    validBefore: String(seconds(a.validBefore)), nonce: hex(a.nonce, 32) };
}

function permitFrom(value: unknown): CasperPermit {
  const p = object(value), permitted = object(p.permitted), witness = object(p.witness);
  return { from: address(p.from, "00"), permitted: { token: address(permitted.token, "01"), amount: String(uint(permitted.amount)) },
    spender: address(p.spender, "01"), nonce: String(uint(p.nonce)), deadline: String(seconds(p.deadline)),
    witness: { to: address(witness.to), facilitator: address(witness.facilitator, "00"), validAfter: String(seconds(witness.validAfter)) } };
}

function requireKey(contract: CasperContract, key: string): string {
  const value = contract.namedKeys[key];
  if (!value) return fail("contract");
  return value;
}

function entries(contract: CasperContract, required: readonly string[]) {
  if (!required.every((name) => contract.entryPoints.includes(name))) return fail("contract");
}

function revertReason(reason: string): string {
  if (/nonce.?already.?used|40503/i.test(reason)) return "permit2_invalid_nonce";
  if (/unpaused|required.*paused|21001/i.test(reason)) return "invalid_upto_casper_permit2_paused";
  if (/insufficient.?balance/i.test(reason)) return "insufficient_funds";
  if (/allowance/i.test(reason)) return "permit2_allowance_required";
  return "invalid_transaction_state";
}

function makeCasper(options: CasperOptions, deployment?: CasperDeployment): Mechanism {
  const scheme = deployment ? "upto" : "exact";
  const maximum = options.maxTimeoutSeconds ?? 86_400;
  const timeout = options.confirmationTimeoutMs ?? 30_000, interval = options.pollIntervalMs ?? 1000;
  if (!/^casper:[-a-zA-Z0-9_]{1,32}$/.test(options.network) || options.chain.network !== options.network ||
      !Number.isSafeInteger(maximum) || maximum < 1 || !Number.isSafeInteger(timeout) || timeout < 1 ||
      !Number.isSafeInteger(interval) || interval < 1) return fail("configuration");
  if (deployment && deployment.network !== options.network) return fail("deployment");
  const pinned = deployment ? Object.freeze({ permit2: hex(deployment.permit2, 32), proxy: hex(deployment.proxy, 32) }) : undefined;
  if (pinned && pinned.permit2 === pinned.proxy) return fail("deployment");
  const store = options.store ?? new MemorySettlementStore();
  const wall = () => Math.floor(Date.now() / 1000);

  async function snapshot(): Promise<CasperSnapshot> {
    const state = await options.chain.snapshot();
    if (state.network !== options.network || !Number.isSafeInteger(state.time) || state.time < 1) return fail("network");
    hex(state.blockHash, 32); hex(state.stateRoot, 32);
    return state;
  }

  async function tokenContract(asset: string, state: CasperSnapshot): Promise<CasperContract> {
    return options.chain.contract(asset, state);
  }

  async function balance(contract: CasperContract, owner: string, state: CasperSnapshot): Promise<bigint> {
    const value = await options.chain.dictionary(requireKey(contract, "balances"), casperBalanceKey(owner), state);
    return value === undefined ? 0n : uint(value);
  }

  async function permitContracts(state: CasperSnapshot): Promise<CasperContract> {
    if (!pinned) return fail("deployment");
    const [permit, proxy] = await Promise.all([
      options.chain.contract(pinned.permit2, state), options.chain.contract(pinned.proxy, state),
    ]);
    if (!permit.locked || !proxy.locked) return fail("deployment");
    entries(permit, ["is_paused", "is_nonce_used", "chain_name", "permit_witness_transfer_from"]);
    entries(proxy, ["settle", "permit2"]);
    if (await options.chain.value(requireKey(permit, "chain_name"), state) !== options.network) return fail("deployment");
    const link = requireKey(proxy, "permit2");
    let linked: unknown = link;
    if (link.startsWith("uref-")) linked = await options.chain.value(link, state);
    const normalized = typeof linked === "string" && /^(?:01)[0-9a-fA-F]{64}$/.test(linked) ? linked.slice(2).toLowerCase()
      : typeof linked === "string" ? /^(?:hash|package|contract-package)-([0-9a-fA-F]{64})$/.exec(linked)?.[1]?.toLowerCase() : undefined;
    if (normalized !== pinned.permit2) return fail("deployment");
    return permit;
  }

  async function allowance(contract: CasperContract, owner: string, state: CasperSnapshot): Promise<bigint> {
    if (!pinned) return fail("deployment");
    const value = await options.chain.dictionary(requireKey(contract, "allowances"),
      casperAllowanceKey(owner, "01" + pinned.permit2), state);
    return value === undefined ? 0n : uint(value);
  }

  type Local = { payer: string; deadline: number; nonce: string; key: string; call: CasperCall; amount: bigint; max: bigint;
    asset: string; recipient: string; name?: string; version?: string; validAfter: number; exact?: CasperAuthorization; permit?: CasperPermit };

  function local(context: VerifyContext, settling: boolean, requested?: string): Local {
    const req = context.requirements, t = requirements(req, options.network, scheme, maximum);
    const payload = context.payment.payload, publicKey = payload.publicKey, signature = payload.signature;
    if (typeof publicKey !== "string" || typeof signature !== "string") return fail("signature");
    const payer = casperAccount(publicKey);
    const max = uint(context.payment.accepted.amount), amount = requested === undefined ? t.amount : uint(requested);
    if (scheme === "upto" && max === 0n) return fail("amount");
    if (amount > max || t.amount > max || (!settling && t.amount !== max) ||
        (requested !== undefined && t.amount !== max && amount !== t.amount)) {
      throw new PaymentError("invalid_upto_casper_payload_settlement_exceeds_amount");
    }
    if (scheme === "exact") {
      const exact = authFrom(payload.authorization);
      if (!("name" in t) || exact.from !== payer || exact.to !== t.recipient || uint(exact.value) !== t.amount ||
          amount !== t.amount || !verifyCasperSignature(publicKey, signature,
            casperExactDigest(options.network, t.asset, t.name!, t.version!, exact), exact.from)) return fail("signature");
      const deadline = seconds(exact.validBefore), validAfter = seconds(exact.validAfter);
      if (deadline <= validAfter || deadline - validAfter > req.maxTimeoutSeconds + 5) return fail("time");
      const key = "casper:exact:" + options.network + ":" + t.asset + ":" + payer + ":" + exact.nonce;
      return { payer, deadline, validAfter, nonce: exact.nonce, key, amount, max, asset: t.asset, recipient: t.recipient,
        name: t.name, version: t.version!, exact, call: { kind: "exact", asset: t.asset, authorization: exact, publicKey, signature } };
    }
    if (!pinned || !("facilitator" in t)) return fail("deployment");
    const permit = permitFrom(payload.permit2Authorization);
    if (permit.witness.facilitator !== options.chain.relayerAddress) throw new PaymentError("upto_facilitator_mismatch");
    if (permit.from !== payer || payer === t.recipient || permit.permitted.token !== "01" + t.asset ||
        permit.spender !== "01" + pinned.proxy || permit.witness.to !== t.recipient || permit.witness.facilitator !== t.facilitator ||
        uint(permit.permitted.amount) !== max || (!settling && t.amount !== max) ||
        !verifyCasperSignature(publicKey, signature, casperUptoDigest(options.network, pinned.permit2, permit).digest, payer)) return fail("permit");
    const deadline = seconds(permit.deadline), validAfter = seconds(permit.witness.validAfter);
    if (deadline < validAfter || deadline - validAfter > req.maxTimeoutSeconds + 5) return fail("time");
    const key = "casper:upto:" + options.network + ":" + pinned.permit2 + ":" + payer + ":" + permit.nonce;
    return { payer, deadline, validAfter, nonce: permit.nonce, key, amount, max, asset: t.asset, recipient: t.recipient, permit,
      call: { kind: "upto", proxy: pinned.proxy, permit, amount: String(amount), publicKey, signature } };
  }

  async function validate(value: Local, req: PaymentRequirements, state: CasperSnapshot): Promise<void> {
    const { time } = state;
    if (time > value.deadline || time < value.validAfter ||
        (scheme === "exact" && (time === value.validAfter || time === value.deadline)) ||
        value.deadline > time + req.maxTimeoutSeconds + 5) return fail("time");
    const token = await tokenContract(value.asset, state);
    entries(token, scheme === "exact" ? ["transfer_with_authorization", "balance_of"] : ["transfer_from", "balance_of", "allowance"]);
    if (scheme === "exact") {
      if (await options.chain.value(requireKey(token, "chain_name"), state) !== options.network ||
          await options.chain.value(requireKey(token, "name"), state) !== value.name) return fail("domain");
      if (token.namedKeys.version && await options.chain.value(token.namedKeys.version, state) !== value.version) return fail("domain");
    } else {
      if (!value.permit || !pinned) return fail("deployment");
      const permit = await permitContracts(state);
      if (value.permit.witness.facilitator !== options.chain.relayerAddress) throw new PaymentError("upto_facilitator_mismatch");
      const used = await options.chain.dictionary(requireKey(permit, "used_nonces"), casperNonceKey(value.payer, uint(value.nonce)), state);
      if (used !== undefined && used !== false) throw new PaymentError("permit2_invalid_nonce");
      if (await allowance(token, value.payer, state) < value.amount) throw new PaymentError("permit2_allowance_required");
    }
    if (scheme === "exact") {
      const used = await options.chain.dictionary(requireKey(token, "used_nonces"), casperNonceKey(value.payer, value.nonce), state);
      if (used !== undefined && used !== false) return fail("nonce_used");
    }
    if (await balance(token, value.payer, state) < value.amount) throw new PaymentError("insufficient_funds");
  }

  async function confirm(hash: string) {
    const deadline = Date.now() + timeout;
    for (;;) {
      try {
        const status = await options.chain.execution(hash);
        if (status.state !== "pending") return status;
      } catch { /* The node may still be indexing. */ }
      if (Date.now() >= deadline) return { state: "pending" as const };
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
  }

  function result(value: Local, hash: string, status: Awaited<ReturnType<typeof confirm>>) {
    if (status.state === "success") return { success: true, transaction: hash, network: options.network, payer: value.payer, amount: String(value.amount) };
    return { success: false, transaction: hash, network: options.network,
      errorReason: status.state === "pending" ? "settlement_pending" : revertReason(status.reason) };
  }

  async function simulate(prepared: Awaited<ReturnType<CasperChain["prepare"]>>, state: CasperSnapshot) {
    try { await options.chain.simulate(prepared, state); }
    catch (error) {
      if (error instanceof PaymentError && error.code === "casper_simulation_failed") {
        throw new PaymentError(revertReason(error.message));
      }
      throw error;
    }
  }

  return {
    scheme, network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization"] } },
    ...(pinned && options.chain.relayerAddress ? { signerAddresses: [options.chain.relayerAddress],
      supportedExtra: { default: { facilitatorAddress: options.chain.relayerAddress } } } : {}),
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const t = requirements(context.requirements, options.network, scheme, maximum), signer = options.signer;
      if (t.amount === 0n) return fail("amount");
      const payer = casperAccount(signer.publicKey), state = await snapshot();
      const deadline = String(state.time + context.requirements.maxTimeoutSeconds);
      let payload: Record<string, unknown>, digest: Uint8Array;
      if (pinned && "facilitator" in t) {
        if (payer === t.recipient) return fail("self_payment");
        await permitContracts(state);
        const token = await tokenContract(t.asset, state);
        if (await allowance(token, payer, state) < t.amount) throw new PaymentError("permit2_allowance_required");
        const permit: CasperPermit = { from: payer, permitted: { token: "01" + t.asset, amount: String(t.amount) },
          spender: "01" + pinned.proxy, nonce: String(BigInt("0x" + randomHex())), deadline,
          witness: { to: t.recipient, facilitator: t.facilitator, validAfter: String(Math.max(0, state.time - 1)) } };
        digest = casperUptoDigest(options.network, pinned.permit2, permit).digest;
        payload = { permit2Authorization: permit };
      } else if ("name" in t) {
        const auth: CasperAuthorization = { from: payer, to: t.recipient, value: String(t.amount),
          validAfter: String(Math.max(0, state.time - 1)), validBefore: deadline, nonce: randomHex() };
        digest = casperExactDigest(options.network, t.asset, t.name!, t.version!, auth);
        payload = { authorization: auth };
      } else return fail("requirements");
      const signature = bytesToHex(await signer.signDigest(digest));
      if (!verifyCasperSignature(signer.publicKey, signature, digest, payer)) return fail("signature");
      return { payload: { ...payload, publicKey: signer.publicKey.toLowerCase(), signature } };
    },
    async verify(context) {
      const value = local(context, false);
      if (await store.reference(value.key) !== undefined) throw new PaymentError("duplicate_settlement");
      const state = await snapshot();
      await validate(value, context.requirements, state);
      const prepared = await options.chain.prepare(value.call);
      await simulate(prepared, state);
      return { isValid: true, payer: value.payer };
    },
    async settle(context: SettleContext) {
      const value = local(context, true, context.amount);
      const until = Math.max(wall() + 1, value.deadline + 120);
      const claim = await store.claim(value.key, wall(), until);
      if (!claim) {
        const reference = await store.reference(value.key);
        if (!reference || reference === "zero") throw new PaymentError("duplicate_settlement");
        const resumed = await store.resume(value.key, wall());
        if (!resumed) throw new PaymentError("duplicate_settlement");
        const status = await confirm(hex(reference, 32));
        if (status.state === "pending") await store.markPending(value.key, resumed, reference);
        return result(value, reference, status);
      }
      if (scheme === "upto" && value.amount === 0n) {
        await store.markPending(value.key, claim, "zero");
        return { success: true, transaction: "", network: options.network, payer: value.payer, amount: "0" };
      }
      let prepared;
      try {
        const state = await snapshot();
        await validate(value, context.requirements, state);
        prepared = await options.chain.prepare(value.call);
        hex(prepared.hash, 32);
        await simulate(prepared, state);
      } catch (error) {
        await store.release(value.key, claim);
        throw error;
      }
      await store.markPending(value.key, claim, prepared.hash);
      try { await options.chain.submit(prepared); }
      catch { /* The transaction hash remains available for reconciliation. */ }
      const status = await confirm(prepared.hash);
      if (status.state !== "pending" && !await store.resume(value.key, wall())) throw new PaymentError("duplicate_settlement");
      return result(value, prepared.hash, status);
    },
  };
}

export function casperExact(options: CasperOptions): Mechanism { return makeCasper(options); }
export function casperUpto(options: CasperUptoOptions): Mechanism {
  if (!options.deployment) return fail("deployment");
  return makeCasper(options, options.deployment);
}
