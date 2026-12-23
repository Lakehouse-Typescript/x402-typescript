import { Address, Cell, beginCell, loadMessage } from "@ton/core";
import type { Message, Transaction } from "@ton/core";
import { TonClient } from "@ton/ton";
import { isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";
import { address, cellFromBase64, fail, globalIds, raw } from "./codec.js";

export interface TonWalletState {
  state: "active" | "uninitialized" | "frozen";
  balance: bigint;
  code?: Cell;
  data?: Cell;
  publicKey?: Buffer;
  seqno?: number;
  signatureAllowed?: boolean;
}
export interface TonJettonData { balance: bigint; owner: Address; master: Address }
export interface TonMessage {
  source?: Address;
  destination: Address;
  body: Cell;
  value: bigint;
  bounced: boolean;
  createdLt: bigint;
  forwardFee?: bigint;
}
export interface TonStep {
  account: Address;
  hash: string;
  success: boolean;
  fees: bigint;
  incoming: TonMessage;
  outgoing: TonMessage[];
}
export interface TonSubmission { boc: string; id: string }
export interface TonPath { relay: Address; payer: Address; source: Address; destination: Address }
export interface TonTransport {
  network: Network;
  walletState(owner: Address): Promise<TonWalletState>;
  jettonWallet(master: Address, owner: Address): Promise<Address>;
  jettonData(wallet: Address): Promise<TonJettonData>;
  trace(submission: TonSubmission, path: TonPath): Promise<TonStep[] | undefined>;
  broadcast(submission: TonSubmission): Promise<void>;
}
export interface TonEmulator {
  network: Network;
  emulate(submission: TonSubmission, path: TonPath): Promise<TonStep[]>;
}
function message(m: Message): TonMessage | undefined {
  const i = m.info;
  if (i.type === "external-in") return { destination: i.dest, body: m.body, value: 0n, bounced: false, createdLt: 0n };
  if (i.type !== "internal") return undefined;
  return { source: i.src, destination: i.dest, body: m.body, value: i.value.coins, bounced: i.bounced, createdLt: i.createdLt,
    forwardFee: i.forwardFee };
}
function step(tx: Transaction, account: Address): TonStep | undefined {
  const incoming = tx.inMessage && message(tx.inMessage);
  if (!incoming || !incoming.destination.equals(account) || tx.address !== BigInt("0x" + account.hash.toString("hex"))) return undefined;
  const d = tx.description;
  const success = d.type === "generic" && !d.aborted && d.computePhase.type === "vm" && d.computePhase.success &&
    (!d.actionPhase || (d.actionPhase.success && d.actionPhase.valid && !d.actionPhase.noFunds && d.actionPhase.skippedActions === 0));
  return { account, hash: tx.hash().toString("hex"), success, fees: tx.totalFees.coins, incoming,
    outgoing: tx.outMessages.values().flatMap((m) => { const item = message(m); return item ? [item] : []; }) };
}
export function outgoingTo(s: TonStep, destination: Address): TonMessage | undefined {
  const matches = s.outgoing.filter((m) => !m.bounced && m.source?.equals(s.account) && m.destination.equals(destination));
  return matches.length === 1 ? matches[0] : undefined;
}
export function relayBody(submission: TonSubmission): Cell {
  try {
    const c = cellFromBase64(submission.boc);
    if (c.hash().toString("hex") !== submission.id) return fail("invalid_payload");
    const m = loadMessage(c.beginParse());
    if (m.info.type !== "external-in") return fail("invalid_payload");
    return m.body;
  } catch { return fail("invalid_payload"); }
}
export class TonRpc implements TonTransport {
  constructor(readonly network: Network, private readonly client: TonClient) {
    if (!globalIds[network]) return fail("invalid_network");
  }
  async walletState(owner: Address): Promise<TonWalletState> {
    const state = await this.client.getContractState(owner);
    if (state.state !== "active") return { state: state.state, balance: state.balance };
    if (!state.code || !state.data) return fail("unexpected_verify_error");
    const code = Cell.fromBoc(state.code), data = Cell.fromBoc(state.data);
    if (code.length !== 1 || data.length !== 1 || !code[0] || !data[0]) return fail("unexpected_verify_error");
    const [key, seq, allowed] = await Promise.all(["get_public_key", "seqno", "is_signature_allowed"].map((name) =>
      this.client.runMethod(owner, name)));
    if (!key || !seq || !allowed) return fail("unexpected_verify_error");
    const n = key.stack.readBigNumber();
    if (n < 0n || n >= 1n << 256n) return fail("unexpected_verify_error");
    return { state: "active", balance: state.balance, code: code[0], data: data[0],
      publicKey: Buffer.from(n.toString(16).padStart(64, "0"), "hex"), seqno: seq.stack.readNumber(), signatureAllowed: allowed.stack.readBoolean() };
  }
  async jettonWallet(master: Address, owner: Address): Promise<Address> {
    const result = await this.client.runMethod(master, "get_wallet_address",
      [{ type: "slice", cell: beginCell().storeAddress(owner).endCell() }]);
    return result.stack.readAddress();
  }
  async jettonData(wallet: Address): Promise<TonJettonData> {
    const { stack } = await this.client.runMethod(wallet, "get_wallet_data");
    const balance = stack.readBigNumber(), owner = stack.readAddress(), master = stack.readAddress();
    if (balance < 0n) return fail("invalid_payload");
    return { balance, owner, master };
  }
  async broadcast(submission: TonSubmission): Promise<void> {
    relayBody(submission);
    await this.client.sendFile(Buffer.from(submission.boc, "base64"));
  }
  async trace(submission: TonSubmission, path: TonPath): Promise<TonStep[] | undefined> {
    const body = relayBody(submission);
    let root: Transaction | undefined, cursor: Transaction | undefined;
    for (let page = 0; page < 10; page++) {
      const txs = await this.client.getTransactions(path.relay, { limit: 50, archival: true,
        ...(cursor ? { lt: cursor.lt.toString(), hash: cursor.hash().toString("base64"), inclusive: false } : {}) });
      root = txs.find((t) => t.inMessage?.info.type === "external-in" && t.inMessage.body.hash().equals(body.hash()));
      if (root || txs.length < 50) break;
      cursor = txs[txs.length - 1];
      if (!cursor) break;
    }
    if (!root) return undefined;
    const first = step(root, path.relay);
    if (!first) return fail("invalid_transaction_state");
    const steps = [first];
    for (const destination of [path.payer, path.source, path.destination]) {
      const parent = steps[steps.length - 1]!, outgoing = outgoingTo(parent, destination);
      if (!parent.success || !outgoing) return steps;
      let tx: Transaction;
      try { tx = await this.client.tryLocateResultTx(parent.account, destination, outgoing.createdLt.toString()); }
      catch { return undefined; }
      const next = step(tx, destination);
      if (!next || !next.incoming.source?.equals(parent.account) || !next.incoming.body.hash().equals(outgoing.body.hash()) ||
          next.incoming.createdLt !== outgoing.createdLt || next.incoming.bounced) return fail("invalid_transaction_state");
      steps.push(next);
    }
    return steps;
  }
}
function decimal(value: unknown): bigint {
  if (typeof value !== "string" || !/^[0-9]{1,40}$/.test(value)) return fail("unexpected_verify_error");
  return BigInt(value);
}
function apiCell(value: unknown): Cell {
  if (typeof value === "string" && /^b5ee9c72[0-9a-f]+$/i.test(value) && value.length % 2 === 0) {
    return cellFromBase64(Buffer.from(value, "hex").toString("base64"));
  }
  return cellFromBase64(value);
}
function apiMessage(value: unknown): TonMessage | undefined {
  if (!isObject(value) || typeof value.destination !== "string" || !isObject(value.message_content)) return undefined;
  const source = typeof value.source === "string" && value.source ? address(value.source) : undefined;
  return { ...(source ? { source } : {}), destination: address(value.destination), body: apiCell(value.message_content.body),
    value: decimal(value.value ?? "0"), bounced: value.bounced === true, createdLt: decimal(value.created_lt ?? "0"),
    forwardFee: decimal(value.fwd_fee ?? "0") };
}
function apiHash(value: string): string {
  return /^[A-Za-z0-9+/]{43}=$/.test(value) ? Buffer.from(value, "base64").toString("hex") : value.toLowerCase();
}
function apiStep(value: unknown): TonStep | undefined {
  if (!isObject(value) || typeof value.account !== "string" || typeof value.hash !== "string" ||
      !/^[0-9a-f]{64}$/.test(apiHash(value.hash)) || !isObject(value.description) || !isObject(value.description.compute_ph) ||
      !Array.isArray(value.out_msgs)) return undefined;
  const d = value.description, compute = d.compute_ph;
  if (!isObject(compute)) return undefined;
  const action = d.action, incoming = apiMessage(value.in_msg);
  if (!incoming || (action !== undefined && action !== null && !isObject(action))) return undefined;
  const outgoing = value.out_msgs.map(apiMessage);
  return { account: address(value.account), hash: apiHash(value.hash), fees: decimal(value.total_fees), incoming,
    success: d.aborted === false && compute.success === true && compute.skipped !== true &&
      (!isObject(action) || (action.success === true && action.valid === true && action.no_funds !== true && (action.skipped_actions ?? 0) === 0)),
    outgoing: outgoing.filter((m): m is TonMessage => !!m) };
}
export class TonCenterEmulator implements TonEmulator {
  constructor(readonly network: Network, private readonly url: string, private readonly apiKey?: string,
    private readonly fetcher: typeof fetch = fetch, private readonly timeoutMs = 20_000) {
    if (!globalIds[network] || !["https:", "http:"].includes(new URL(url).protocol) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
      return fail("invalid_payment_requirements");
    }
  }
  async emulate(submission: TonSubmission, path: TonPath): Promise<TonStep[]> {
    const response = await this.fetcher(this.url, { method: "POST", headers: { "content-type": "application/json",
      ...(this.apiKey ? { "x-api-key": this.apiKey } : {}) }, body: JSON.stringify({ boc: submission.boc, ignore_chksig: false }),
      signal: AbortSignal.timeout(this.timeoutMs) });
    const data: unknown = await response.json();
    if (!response.ok || !isObject(data) || data.is_incomplete === true || !isObject(data.trace)) return fail("simulation_failed");
    const transactions = isObject(data.transactions) ? data.transactions : {}, nodes: Record<string, unknown>[] = [];
    const transaction = (node: unknown) => isObject(node) ? node.transaction ?? transactions[String(node.tx_hash)] : undefined;
    let node: unknown = data.trace;
    for (const target of [path.relay, path.payer, path.source, path.destination]) {
      const tx = transaction(node);
      if (!isObject(node) || !isObject(tx) || !Array.isArray(node.children)) return fail("simulation_failed");
      if (typeof tx.account !== "string" || !address(tx.account).equals(target)) return fail("simulation_failed");
      nodes.push(tx);
      if (target.equals(path.destination)) break;
      const nextTarget = target.equals(path.relay) ? path.payer : target.equals(path.payer) ? path.source : path.destination;
      const children: unknown[] = node.children;
      const matching = children.filter((child) => {
        const tx = transaction(child);
        return isObject(tx) && typeof tx.account === "string" && address(tx.account).equals(nextTarget);
      });
      if (matching.length !== 1) return fail("simulation_failed");
      node = matching[0];
    }
    const result = nodes.map(apiStep);
    if (result.length !== 4 || result.some((s) => !s)) return fail("simulation_failed");
    return result as TonStep[];
  }
}
export function pathKey(path: TonPath): string {
  return [path.relay, path.payer, path.source, path.destination].map(raw).join(":");
}
