import {
  type Address, type Hex, type PublicClient, decodeEventLog, decodeFunctionResult, encodeFunctionData, parseAbi,
  toEventSelector, toHex, zeroAddress,
} from "viem";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { ContractCall } from "@x402-typescript/evm";
import { type PaymentInfo, eq, fail } from "./codec.js";

export interface OperatorCollectExpectation {
  escrow: Address;
  info: PaymentInfo;
  hash: Hex;
  collector: Address;
  operation: "authorize" | "charge";
  amount: bigint;
  feeAmount: bigint;
  feeReceiver?: Address;
  legacy: boolean;
}

export interface OperatorEvidence {
  sender: Address;
  simulate(call: ContractCall, expected: OperatorCollectExpectation): Promise<void>;
  /**
   * Throws when the transaction did not do what was expected, which refuses the payment for good. When that could not be
   * checked, for example because the node did not answer, it has to throw a `PaymentError` with the code
   * `settlement_pending`, so that the outcome can be asked for again.
   */
  confirm(hash: Hex, call: ContractCall, expected: OperatorCollectExpectation): Promise<void>;
}

export interface ViemOperatorEvidenceOptions {
  publicClient: Pick<PublicClient, "request">;
  sender: Address;
  controlledAddresses?: readonly Address[];
}

const tuple = "(address operator,address payer,address receiver,address token,uint120 maxAmount,uint48 preApprovalExpiry,uint48 authorizationExpiry,uint48 refundExpiry,uint16 minFeeBps,uint16 maxFeeBps,address feeReceiver,uint256 salt)";
const events = (legacy: boolean) => parseAbi([
  `event PaymentAuthorized(bytes32 indexed paymentInfoHash,${tuple} paymentInfo,uint256 amount,address tokenCollector)`,
  `event PaymentCharged(bytes32 indexed paymentInfoHash,${tuple} paymentInfo,uint256 amount,address tokenCollector,${legacy ? "uint16 feeBps" : "uint256 feeAmount"},address feeReceiver)`,
] as string[]);
const transfers = parseAbi(["event Transfer(address indexed from,address indexed to,uint256 value)"]);
const transferTopic = toEventSelector("Transfer(address,address,uint256)");
const reads = parseAbi([
  "function paymentState(bytes32) view returns (bool hasCollectedPayment,uint120 capturableAmount,uint120 refundableAmount)",
  "function getTokenStore(address operator) view returns (address)",
  "function balanceOf(address owner) view returns (uint256)",
]);
const zero = ("0x" + "00".repeat(32)) as Hex;
const isHex = (v: unknown, bytes?: number): v is Hex => typeof v === "string" &&
  /^0x(?:[a-fA-F0-9]{2})*$/.test(v) && (bytes === undefined || v.length === 2 + bytes * 2);
const lower = (v: string) => v.toLowerCase();
function object(value: unknown): Record<string, unknown> { return isObject(value) ? value : fail("outcome"); }
function addr(value: unknown): Address { return isHex(value, 20) ? value as Address : fail("outcome"); }
function quantity(value: unknown): bigint {
  if (typeof value !== "string" || !/^0x[0-9a-fA-F]+$/.test(value)) return fail("outcome");
  return BigInt(value);
}
interface Log { address: Address; data: Hex; topics: [Hex, ...Hex[]] }
function log(value: unknown): Log {
  const x = object(value);
  if (!isHex(x.data) || !Array.isArray(x.topics) || !x.topics.length || x.topics.some((t) => !isHex(t, 32))) return fail("outcome");
  return { address: addr(x.address), data: x.data, topics: x.topics as [Hex, ...Hex[]] };
}
function traceLogs(value: unknown, controlled: ReadonlySet<string>): Log[] {
  const out: Log[] = [];
  let count = 0;
  function visit(raw: unknown, depth: number): void {
    if (++count > 10000 || depth > 128) return fail("outcome");
    const frame = object(raw);
    if (frame.error) return;
    if (frame.value !== undefined && quantity(frame.value) > 0n && typeof frame.from === "string" && controlled.has(lower(frame.from))) return fail("outcome");
    if (frame.logs !== undefined) {
      if (!Array.isArray(frame.logs)) return fail("outcome");
      for (const entry of frame.logs) { if (out.length >= 10000) return fail("outcome"); out.push(log(entry)); }
    }
    if (frame.calls !== undefined) {
      if (!Array.isArray(frame.calls)) return fail("outcome");
      for (const child of frame.calls) visit(child, depth + 1);
    }
  }
  visit(value, 0);
  return out;
}
function overrides(raw: unknown): [Record<string, unknown>, Record<string, unknown>] {
  const diff = object(raw), pre = object(diff.pre), post = object(diff.post);
  const before: Record<string, unknown> = {}, after: Record<string, unknown> = {};
  const accounts = new Set([...Object.keys(pre), ...Object.keys(post)]);
  if (accounts.size > 2048) return fail("outcome");
  let slots = 0;
  for (const account of accounts) {
    const address = addr(account), a = pre[account] === undefined ? {} : object(pre[account]);
    const b = post[account] === undefined ? {} : object(post[account]);
    const sa = a.storage === undefined ? {} : object(a.storage), sb = b.storage === undefined ? {} : object(b.storage);
    const keys = new Set([...Object.keys(sa), ...Object.keys(sb)]);
    const va: Record<string, Hex> = {}, vb: Record<string, Hex> = {};
    for (const key of keys) {
      if (++slots > 8192 || !isHex(key, 32) || (sa[key] !== undefined && !isHex(sa[key], 32)) ||
          (sb[key] !== undefined && !isHex(sb[key], 32))) return fail("outcome");
      va[key] = (sa[key] as Hex | undefined) ?? zero;
      vb[key] = (sb[key] as Hex | undefined) ?? zero;
    }
    if (keys.size) { before[address] = { stateDiff: va }; after[address] = { stateDiff: vb }; }
  }
  return [before, after];
}
function sameInfo(value: unknown, info: PaymentInfo): boolean {
  if (!isObject(value)) return false;
  return Object.entries(info).every(([key, expected]) => {
    const actual = value[key];
    if (typeof actual === "bigint" || typeof actual === "number") {
      try { return BigInt(actual) === BigInt(expected); } catch { return false; }
    }
    return typeof actual === "string" && typeof expected === "string" && lower(actual) === lower(expected);
  });
}
function unanswered(cause?: unknown): never {
  throw new PaymentError("settlement_pending", "The node did not provide the evidence of the transaction", { cause });
}
function encoded(call: ContractCall): Hex { return encodeFunctionData(call as never); }

export function viemOperatorEvidence(options: ViemOperatorEvidenceOptions): OperatorEvidence {
  const sender = addr(options.sender), controlled = new Set([sender, ...(options.controlledAddresses ?? [])].map((a) => lower(addr(a))));
  const request = options.publicClient.request as unknown as (args: { method: string; params: readonly unknown[] }) => Promise<unknown>;
  async function rpc(method: string, ...params: unknown[]): Promise<unknown> {
    return request.call(options.publicClient, { method, params });
  }
  async function read(address: Address, functionName: string, args: readonly unknown[], block: Hex, state?: Record<string, unknown>) {
    const data = encodeFunctionData({ abi: reads, functionName, args } as never);
    const result = await rpc("eth_call", { to: address, data }, block, ...(state ? [state] : []));
    if (!isHex(result)) return fail("outcome");
    return decodeFunctionResult({ abi: reads, functionName, data: result } as never) as unknown;
  }
  async function check(trace: unknown, diff: unknown, call: ContractCall, e: OperatorCollectExpectation, block: Hex, receiptLogs?: unknown): Promise<void> {
    const root = object(trace);
    if (root.error || !eq(addr(root.from), sender) || !eq(addr(root.to), e.info.operator) ||
        !isHex(root.input) || lower(root.input) !== lower(encoded(call)) || !call.gas || call.gas < 21000n ||
        !eq(call.address, e.info.operator) || controlled.has(lower(e.info.payer))) return fail("outcome");
    const logs = traceLogs(trace, controlled);
    for (const entry of logs) {
      if (lower(entry.topics[0]) === lower(transferTopic) && entry.topics[1] &&
          controlled.has("0x" + lower(entry.topics[1]).slice(-40))) return fail("outcome");
    }
    if (receiptLogs !== undefined) {
      if (!Array.isArray(receiptLogs)) return fail("outcome");
      const key = (entry: Log) => [lower(entry.address), lower(entry.data), ...entry.topics.map(lower)].join(":");
      if (receiptLogs.map(log).map(key).sort().join("|") !== logs.map(key).sort().join("|")) return fail("outcome");
    }
    const collect = logs.filter((entry) => eq(entry.address, e.escrow)).flatMap((entry) => {
      try {
        const decoded = decodeEventLog({ abi: events(e.legacy), data: entry.data, topics: entry.topics, strict: true });
        return [{ name: decoded.eventName, args: object(decoded.args) }];
      } catch { return []; }
    });
    if (collect.length !== 1) return fail("outcome");
    const { name, args } = collect[0]!;
    if (name !== (e.operation === "authorize" ? "PaymentAuthorized" : "PaymentCharged") ||
        typeof args.paymentInfoHash !== "string" || !eq(args.paymentInfoHash, e.hash) || !sameInfo(args.paymentInfo, e.info) ||
        args.amount !== e.amount || typeof args.tokenCollector !== "string" || !eq(args.tokenCollector, e.collector)) return fail("outcome");
    if (e.operation === "charge") {
      const submittedFee = call.args[4];
      if (args[e.legacy ? "feeBps" : "feeAmount"] !== submittedFee && String(args[e.legacy ? "feeBps" : "feeAmount"]) !== String(submittedFee)) return fail("outcome");
      if (typeof args.feeReceiver !== "string" || !e.feeReceiver || !eq(args.feeReceiver, e.feeReceiver)) return fail("outcome");
    }
    const store = addr(await read(e.escrow, "getTokenStore", [e.info.operator], block));
    const [before, after] = overrides(diff);
    const previous = await read(e.escrow, "paymentState", [e.hash], block, before);
    const next = await read(e.escrow, "paymentState", [e.hash], block, after);
    if (!Array.isArray(previous) || !Array.isArray(next) || previous[0] !== false || BigInt(previous[1]) !== 0n || BigInt(previous[2]) !== 0n ||
        next[0] !== true || BigInt(next[1]) !== (e.operation === "authorize" ? e.amount : 0n) ||
        BigInt(next[2]) !== (e.operation === "charge" ? e.amount : 0n)) return fail("outcome");
    const expected = new Map<string, bigint>();
    function delta(map: Map<string, bigint>, who: string, n: bigint) { const k = lower(who); map.set(k, (map.get(k) ?? 0n) + n); }
    delta(expected, e.info.payer, -e.amount);
    if (e.operation === "authorize") delta(expected, store, e.amount);
    else {
      delta(expected, e.info.receiver, e.amount - e.feeAmount);
      if (e.feeAmount) { if (!e.feeReceiver || eq(e.feeReceiver, zeroAddress)) return fail("outcome"); delta(expected, e.feeReceiver, e.feeAmount); }
    }
    const moved = new Map<string, bigint>();
    for (const entry of logs) {
      if (!eq(entry.address, e.info.token)) continue;
      try {
        const decoded = decodeEventLog({ abi: transfers, data: entry.data, topics: entry.topics, strict: true });
        const a = object(decoded.args), from = addr(a.from), to = addr(a.to);
        if (typeof a.value !== "bigint" || controlled.has(lower(from))) return fail("outcome");
        delta(moved, from, -a.value); delta(moved, to, a.value);
      } catch (error) {
        if (error instanceof Error && error.message.includes("invalid_auth_capture_evm_outcome")) throw error;
      }
    }
    const addresses = new Set([...expected.keys(), ...moved.keys(), ...controlled]);
    if (addresses.size > 128) return fail("outcome");
    for (const who of addresses) {
      const want = expected.get(who) ?? 0n;
      if ((moved.get(who) ?? 0n) !== want) return fail("outcome");
      const a = await read(e.info.token, "balanceOf", [who], block, before);
      const b = await read(e.info.token, "balanceOf", [who], block, after);
      if (typeof a !== "bigint" || typeof b !== "bigint" || b - a !== want) return fail("outcome");
    }
  }
  const traceOptions = { tracer: "callTracer", tracerConfig: { withLog: true } };
  const diffOptions = { tracer: "prestateTracer", tracerConfig: { diffMode: true } };
  return {
    sender,
    async simulate(call, expected) {
      if (!call.gas) return fail("outcome");
      const block = await rpc("eth_blockNumber");
      if (typeof block !== "string" || !/^0x[0-9a-fA-F]+$/.test(block)) return fail("outcome");
      const tx = { from: sender, to: call.address, data: encoded(call), gas: toHex(call.gas) };
      const [trace, diff] = await Promise.all([rpc("debug_traceCall", tx, block, traceOptions), rpc("debug_traceCall", tx, block, diffOptions)]);
      await check(trace, diff, call, expected, block as Hex);
    },
    async confirm(hash, call, expected) {
      if (!call.gas) return fail("outcome");
      const [rawTx, rawReceipt, trace, diff] = await Promise.all([
        rpc("eth_getTransactionByHash", hash), rpc("eth_getTransactionReceipt", hash),
        rpc("debug_traceTransaction", hash, traceOptions), rpc("debug_traceTransaction", hash, diffOptions),
      ]).catch(unanswered);
      if (rawTx === null || rawReceipt === null) return unanswered();
      const tx = object(rawTx), receipt = object(rawReceipt);
      if (!isHex(tx.hash, 32) || !eq(tx.hash, hash) || !eq(addr(tx.from), sender) || !eq(addr(tx.to), call.address) ||
          !isHex(tx.input) || lower(tx.input) !== lower(encoded(call)) || quantity(tx.value) !== 0n || quantity(tx.gas) > call.gas ||
          quantity(receipt.status) !== 1n || typeof receipt.blockNumber !== "string" || !/^0x[0-9a-fA-F]+$/.test(receipt.blockNumber)) return fail("outcome");
      await check(trace, diff, call, expected, receipt.blockNumber as Hex, receipt.logs)
        .catch((error: unknown) => { if (error instanceof PaymentError) throw error; return unanswered(error); });
    },
  };
}
