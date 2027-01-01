import { createHash } from "node:crypto";
import { AccountId, Hbar, TransactionId, TransferTransaction } from "@hiero-ledger/sdk";
import { encodeFunctionData, keccak256, toBytes } from "viem";
import { canonical, MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, MethodDefinition, Network, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";
import { amount, chainIds, entity, fail, hbar, parseTransaction, terms, transferIntent, verifySignatures } from "./codec.js";
import type { HederaBody, HederaSigner } from "./codec.js";
import { hederaContractAddress, hederaTokenAddress } from "./transport.js";
import type { HederaRecord, HederaSubmission, HederaTransport } from "./transport.js";

const executorAbi = [{ type: "function", name: "executeTransfer", stateMutability: "nonpayable", inputs: [
  { name: "from", type: "address" }, { name: "asset", type: "address" }, { name: "to", type: "address" },
  { name: "amount", type: "uint256" }, { name: "authorization", type: "bytes" },
], outputs: [] }] as const;
const transferTopics = new Map([["Transfer(address,address,uint256)", 1], ["TransferSingle(address,address,address,uint256,uint256)", 2],
  ["TransferBatch(address,address,address,uint256[],uint256[])", 2]].map(([event, index]) => [keccak256(toBytes(event as string)).slice(2), index as number]));
const rewardAccount = "0.0.800";
export interface HederaAuthorization { payer: string; executor: string; authorization: string }
export interface HederaOptions {
  network: Network;
  feePayer?: string;
  signer?: HederaSigner;
  nodeAccountId?: string;
  authorize?: (requirements: PaymentRequirements) => Promise<HederaAuthorization>;
  executors?: readonly string[];
  controlledAccounts?: readonly string[];
  transport?: HederaTransport;
  store?: SettlementStore;
  maxFeeTinybars?: bigint;
  gasLimit?: bigint;
  now?: () => number;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}
function hash(value: string | Uint8Array): string { return createHash("sha256").update(value).digest("hex"); }
function auth(value: unknown): HederaAuthorization {
  if (typeof value !== "object" || !value) return fail("invalid_exact_hedera_payload_transfer_executor");
  const p = value as Record<string, unknown>;
  if (typeof p.authorization !== "string" || p.authorization.length > 32770 || !/^0x(?:[0-9a-fA-F]{2})*$/.test(p.authorization)) {
    return fail("invalid_exact_hedera_payload_authorization");
  }
  const id = (field: "payer" | "executor") => { try { return entity(p[field]); } catch { return fail("invalid_exact_hedera_payload_" + field); } };
  return { payer: id("payer"), executor: id("executor"), authorization: p.authorization.toLowerCase() };
}
function checkRecord(record: HederaRecord, id: string, t: ReturnType<typeof terms>, senders: Map<string, bigint>,
  feePayer: string, maxFee: bigint, controlled: readonly string[], addresses: readonly string[]): string | undefined {
  try {
    if (!record.success) return "settlement_status_not_success";
    if (record.id !== id || !/^[0-9]{1,20}$/.test(record.fee) || BigInt(record.fee) > maxFee) return "settlement_check_failed";
    const fee = BigInt(record.fee), changes = new Map<string, bigint>(), expected = new Map<string, bigint>();
    const add = (map: Map<string, bigint>, asset: string, account: string, value: bigint) => {
      const key = asset + ":" + account; map.set(key, (map.get(key) ?? 0n) + value);
    };
    for (const c of record.changes) {
      if (!/^-?(0|[1-9][0-9]{0,19})$/.test(c.amount)) return "settlement_check_failed";
      add(changes, entity(c.asset), entity(c.account), BigInt(c.amount));
    }
    if (t.method === "cryptoTransfer") for (const r of record.rewards ?? []) {
      add(changes, hbar, entity(r.account), -BigInt(r.amount)); add(changes, hbar, rewardAccount, BigInt(r.amount));
    }
    add(expected, t.asset, t.recipient, t.value);
    for (const [sender, debit] of senders) add(expected, t.asset, sender, -debit);
    add(expected, hbar, feePayer, -fee);
    const off = (asset: string, account: string) =>
      (changes.get(asset + ":" + account) ?? 0n) !== (expected.get(asset + ":" + account) ?? 0n);
    if (off(t.asset, t.recipient)) return "settlement_payee_credit_mismatch";
    const entries = [...changes].filter(([, delta]) => delta).map(([key, delta]) => {
      const split = key.lastIndexOf(":");
      return { key, delta, asset: key.slice(0, split), account: key.slice(split + 1) };
    });
    if (entries.some((x) => controlled.includes(x.account) && x.delta < 0n && x.delta < (expected.get(x.key) ?? 0n))) return "settlement_unexpected_transfer";
    for (const log of record.logs) {
      const index = transferTopics.get(log.topics[0]?.replace(/^0x/, "").toLowerCase() ?? "");
      if (index === undefined) continue;
      const from = log.topics[index]?.replace(/^0x/, "").toLowerCase();
      if (!from || !/^[0-9a-f]{64}$/.test(from)) return "settlement_check_failed";
      if (addresses.some((a) => a.slice(2) === from.slice(24))) return "settlement_unexpected_transfer";
    }
    for (const sender of senders.keys()) if (off(t.asset, sender)) return "settlement_payer_debit_mismatch";
    if (off(hbar, feePayer)) return "settlement_fee_payer_debit_mismatch";
    if (entries.some((x) => x.delta < 0n && x.account !== feePayer && !senders.has(x.account))) return "settlement_unexpected_debit";
    const extra = entries.filter((x) => !expected.has(x.key));
    if (record.nfts || extra.some((x) => x.asset !== hbar || x.delta < 0n) ||
        extra.reduce((sum, x) => sum + x.delta, 0n) !== fee) return "settlement_unexpected_transfer";
    return undefined;
  } catch { return "settlement_check_failed"; }
}
type Ref = { submission: HederaSubmission; binding: string };
function readRef(value: string): Ref {
  try {
    const r: unknown = JSON.parse(value);
    if (!r || typeof r !== "object") return fail("invalid_payload");
    const x = r as Partial<Ref>;
    if (!x.submission || typeof x.submission.id !== "string" || typeof x.submission.bytes !== "string" ||
        typeof x.binding !== "string" || !/^[a-f0-9]{64}$/.test(x.binding)) return fail("invalid_payload");
    return x as Ref;
  } catch { return fail("invalid_payload"); }
}
export function hederaExact(options: HederaOptions): Mechanism {
  const network = options.network, maxFee = options.maxFeeTinybars ?? 100_000_000n, gas = options.gasLimit ?? 300_000n;
  const wait = options.confirmationTimeoutMs ?? 20_000, interval = options.pollIntervalMs ?? 1000;
  if (!chainIds[network] || maxFee < 1n || maxFee >= 1n << 63n || gas < 1n || gas > BigInt(Number.MAX_SAFE_INTEGER) ||
      !Number.isSafeInteger(wait) || wait < 1 || !Number.isSafeInteger(interval) || interval < 1 ||
      (options.transport && options.transport.network !== network)) return fail("invalid_payment_requirements");
  const feePayer = options.feePayer ? entity(options.feePayer) : options.transport?.operator;
  if (feePayer && options.transport?.operator && feePayer !== options.transport.operator) return fail("invalid_payment_requirements");
  const executors = (options.executors ?? []).map((x) => x === "*" ? x : entity(x));
  const controlled = [...new Set([...(feePayer ? [feePayer] : []), ...(options.controlledAccounts ?? []).map(entity)])];
  const store = options.store ?? new MemorySettlementStore();
  const rpc = () => options.transport ?? fail("facilitator_unavailable");
  const now = options.now ?? (() => Math.floor(Date.now() / 1000));
  const clock = () => { const n = now(); if (!Number.isSafeInteger(n) || n < 1) return fail("invalid_payment_requirements"); return n; };
  const admitted = (x: string) => executors.includes("*") || executors.includes(x);
  function checked(context: VerifyContext) {
    const t = terms(context.requirements, network), p = context.payment.payload;
    if (context.payment.x402Version !== 2) return fail("invalid_x402_version");
    if (t.method === "cryptoTransfer") {
      if (!feePayer || t.feePayer !== feePayer) return fail("invalid_payment_requirements");
      const tx = parseTransaction(p.transaction), first = tx.bodies[0]!;
      const senders = transferIntent(first, t);
      for (const b of tx.bodies) {
        if (b.feePayer !== feePayer || b.maxFee < 1n || b.maxFee > maxFee ||
            b.duration > 180) return fail("invalid_payload");
        transferIntent(b, t);
      }
      return { t, tx, senders, key: "hedera:" + network + ":" + first.id,
        binding: hash(Buffer.concat([tx.bytes, Buffer.from(canonical(context.requirements))])) };
    }
    if (!feePayer) return fail("facilitator_unavailable");
    const a = auth(p);
    if (!admitted(a.executor) || (!t.executors.includes("*") && !t.executors.includes(a.executor)) ||
        (t.executors.includes("*") && !executors.includes("*"))) return fail("invalid_exact_hedera_executor_not_admitted");
    if (controlled.includes(a.payer) || a.payer === t.recipient) return fail("invalid_payload");
    if (t.recipient === feePayer) return fail("invalid_payment_requirements");
    const key = "hedera:executor:" + network + ":" + a.executor + ":" + a.payer + ":" + hash(a.authorization);
    return { t, authorization: a, senders: [a.payer], key, binding: hash(canonical({ a, requirements: context.requirements })) };
  }
  type Checked = ReturnType<typeof checked>;
  async function preflight(c: Checked) {
    const r = rpc();
    if (!feePayer || r.operator !== feePayer) return fail("facilitator_unavailable");
    if (c.t.asset !== hbar) {
      const token = await r.token(c.t.asset);
      if (!token.fungible || !Number.isSafeInteger(token.decimals)) return fail("invalid_payment_requirements");
      if (token.customFees) return fail("invalid_exact_hedera_custom_fee_asset");
      if ("tx" in c && c.tx.bodies.some((b) => b.decimals !== undefined && b.decimals !== token.decimals)) return fail("invalid_payload");
      const recipient = await r.account(c.t.recipient, c.t.asset);
      if ((!recipient.associated && !recipient.freeAssociation) || recipient.frozen || recipient.kyc === false) return fail("invalid_payment_requirements");
    } else {
      await r.account(c.t.recipient, hbar);
    }
    const accounts = await Promise.all(c.senders.map((id) => r.account(id, c.t.asset)));
    if ("tx" in c) {
      const time = BigInt(clock()) * 1_000_000_000n;
      for (const body of c.tx.bodies) {
        if (!r.nodes.includes(body.node) || body.start >= time || body.start + BigInt(body.duration) * 1_000_000_000n <= time + 2_000_000_000n) {
          return fail("invalid_exact_hedera_transaction_expired");
        }
        verifySignatures(body, accounts.map((a) => a.key));
      }
      for (let i = 0; i < accounts.length; i++) {
        const account = accounts[i]!, sender = c.senders[i]!;
        const debit = c.tx.bodies[0]!.changes.filter((x) => x.account === sender).reduce((n, x) => n - BigInt(x.amount), 0n);
        if ((c.t.asset === hbar ? account.balance : account.tokenBalance ?? 0n) < debit || account.frozen || account.kyc === false) {
          return fail("insufficient_funds");
        }
      }
      return undefined;
    }
    const a = c.authorization;
    if (!admitted(a.executor)) return fail("invalid_exact_hedera_executor_not_admitted");
    const [from, to, sender] = await Promise.all([r.resolve(a.payer), r.resolve(c.t.recipient), r.resolve(feePayer), controlledAddresses()]);
    const asset = c.t.asset === hbar ? "0x" + "0".repeat(40) : hederaTokenAddress(c.t.asset);
    const executor = hederaContractAddress(a.executor);
    const data = encodeFunctionData({ abi: executorAbi, functionName: "executeTransfer",
      args: [from as `0x${string}`, asset as `0x${string}`, to as `0x${string}`, c.t.value, a.authorization as `0x${string}`] });
    if (!(await r.simulate(executor, sender, data, gas))) return fail("simulation_reverted");
    return { data, executor: a.executor };
  }
  const controlledAddresses = async () => (await Promise.all(controlled.map(async (id) =>
    [await rpc().resolve(id), hederaContractAddress(id)]))).flat();
  async function observe(c: Checked, ref: string, token: string) {
    const saved = readRef(ref), transaction = saved.submission.id;
    const pending = async () => {
      await store.markPending(c.key, token, ref);
      return { success: false, transaction, network, errorReason: "settlement_pending" };
    };
    if (saved.binding !== c.binding || !feePayer || ("tx" in c && transaction !== c.tx.bodies[0]!.id)) {
      await store.markPending(c.key, token, ref);
      return fail("invalid_transaction_state");
    }
    const senders = new Map<string, bigint>();
    let addresses: string[] = [];
    if ("tx" in c) for (const x of c.tx.bodies[0]!.changes) { if (BigInt(x.amount) < 0n) senders.set(x.account, -BigInt(x.amount)); }
    else {
      senders.set(c.authorization.payer, c.t.value);
      try { addresses = await controlledAddresses(); } catch { return pending(); }
    }
    const end = Date.now() + wait;
    for (;;) {
      const record = await rpc().record(transaction).catch(() => undefined);
      if (record) {
        const errorReason = checkRecord(record, transaction, c.t, senders, feePayer, maxFee, controlled, addresses);
        if (errorReason) {
          await store.release(c.key, token);
          return { success: false, transaction, network, errorReason };
        }
        return { success: true, transaction, network,
          payer: "tx" in c ? feePayer : c.authorization.payer, amount: c.t.value.toString() };
      }
      if (Date.now() >= end) return pending();
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, end - Date.now())));
    }
  }
  const signed: MethodDefinition = { defaultFlow: "authorization", flows: ["authorization"] };
  const methods = { cryptoTransfer: signed,
    ...(!options.transport || options.authorize || executors.length ? { transferExecutor: signed } : {}) };
  return {
    scheme: "exact", network, defaultMethod: "cryptoTransfer", methods,
    errorCodes: { method: (method) => method === "transferExecutor"
      ? "invalid_exact_hedera_unsupported_asset_transfer_method" : "invalid_exact_hedera_asset_transfer_method" },
    supportedExtra: {
      cryptoTransfer: { assetTransferMethods: ["cryptoTransfer", ...(executors.length ? ["transferExecutor"] : [])],
        ...(feePayer ? { feePayer } : {}), ...(executors.length ? { executors } : {}) },
      ...(executors.length ? { transferExecutor: { executors } } : {}),
    },
    ...(feePayer ? { signerAddresses: [feePayer] } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2) return fail("invalid_x402_version");
      const t = terms(context.requirements, network);
      if (t.method === "transferExecutor") {
        if (!options.authorize) return fail("wallet_unavailable");
        const a = auth(await options.authorize(context.requirements));
        if (!t.executors.includes("*") && !t.executors.includes(a.executor)) return fail("invalid_exact_hedera_executor_not_admitted");
        return { payload: { ...a } };
      }
      const signer = options.signer, node = options.nodeAccountId ?? options.transport?.nodes[0];
      if (!signer || !node || !t.feePayer || signer.account === t.feePayer || signer.account === t.recipient) return fail("wallet_unavailable");
      const tx = new TransferTransaction().setTransactionId(TransactionId.generate(t.feePayer))
        .setNodeAccountIds([AccountId.fromString(entity(node))]).setRegenerateTransactionId(false)
        .setTransactionValidDuration(Math.min(120, context.requirements.maxTimeoutSeconds))
        .setMaxTransactionFee(Hbar.fromTinybars(maxFee.toString()));
      if (t.asset === hbar) tx.addHbarTransfer(signer.account, Hbar.fromTinybars((-t.value).toString()))
        .addHbarTransfer(t.recipient, Hbar.fromTinybars(t.value.toString()));
      else tx.addTokenTransfer(t.asset, signer.account, -t.value).addTokenTransfer(t.asset, t.recipient, t.value);
      tx.freeze();
      await signer.signTransaction(tx);
      const transaction = Buffer.from(tx.toBytes()).toString("base64"), parsed = parseTransaction(transaction);
      if (!transferIntent(parsed.bodies[0]!, t).includes(signer.account)) return fail("invalid_payload");
      return { payload: { transaction } };
    },
    async verify(context) {
      const c = checked(context), existing = await store.reference(c.key);
      // A buyer whose payment was pending sends it again. Settling it then reports the outcome.
      if (existing !== undefined) {
        if (readRef(existing).binding !== c.binding || !await store.isPending(c.key, clock())) throw new PaymentError("duplicate_settlement");
      } else await preflight(c);
      return { isValid: true, payer: "tx" in c ? c.senders[0]! : c.authorization.payer };
    },
    async settle(context) {
      const c = checked(context), time = clock(), activeKey = c.key + ":active";
      const active = await store.claim(activeKey, time, time + Math.ceil(wait / 1000) + 60);
      if (!active) throw new PaymentError("duplicate_settlement");
      try {
        const existing = await store.reference(c.key);
        if (existing !== undefined) {
          const saved = readRef(existing);
          if (saved.binding !== c.binding) throw new PaymentError("duplicate_settlement");
          const token = await store.resume(c.key, time);
          if (!token) throw new PaymentError("duplicate_settlement");
          return await observe(c, existing, token);
        }
        const claim = await store.claim(c.key, time, time + context.requirements.maxTimeoutSeconds + 600);
        if (!claim) throw new PaymentError("duplicate_settlement");
        let pending = false;
        try {
          const call = await preflight(c), r = rpc();
          let submission: HederaSubmission;
          if (c.tx) {
            const tx = c.tx, signed = await r.signFee(tx.bytes), parsed = parseTransaction(Buffer.from(signed).toString("base64"));
            if (parsed.bodies.length !== tx.bodies.length || parsed.bodies.some((b, i) =>
              !Buffer.from(b.signedBytes).equals(Buffer.from(tx.bodies[i]!.signedBytes)))) return fail("invalid_payload");
            const keys = await Promise.all([...c.senders, feePayer!].map((id) => r.account(id, c.t.asset)));
            for (const body of parsed.bodies) verifySignatures(body, keys.map((a) => a.key));
            submission = { id: tx.bodies[0]!.id, bytes: parsed.bytes.toString("base64") };
          } else {
            if (!call || !admitted(call.executor)) return fail("invalid_exact_hedera_executor_not_admitted");
            submission = await r.prepareContract(call.executor, call.data, gas, maxFee);
          }
          const ref = JSON.stringify({ submission, binding: c.binding });
          await store.markPending(c.key, claim, ref);
          const token = await store.resume(c.key, time);
          if (!token) throw new PaymentError("duplicate_settlement");
          pending = true;
          try { await r.broadcast(submission); } catch { /* Consensus may have accepted the transaction. */ }
          return await observe(c, ref, token);
        } catch (error) {
          if (!pending) await store.release(c.key, claim);
          throw error;
        }
      } finally { await store.release(activeKey, active); }
    },
  };
}
