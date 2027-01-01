import { Args, CLTypeUInt8, CLValue, ContractCallBuilder, Key, PrivateKey, PublicKey } from "casper-js-sdk";
import { blake2b } from "@noble/hashes/blake2.js";
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { PaymentError, isObject } from "@x402-typescript/core";
import type { Network } from "@x402-typescript/core";
import { address, fail, hex, uint } from "./crypto.js";
import type { CasperAuthorization, CasperPermit, CasperSigningKey } from "./crypto.js";

export interface CasperSnapshot {
  network: Network;
  blockHash: string;
  stateRoot: string;
  time: number;
}

export interface CasperContract {
  locked: boolean;
  entryPoints: readonly string[];
  namedKeys: Readonly<Record<string, string>>;
}

export type CasperCall =
  | { kind: "exact"; asset: string; authorization: CasperAuthorization; publicKey: string; signature: string }
  | { kind: "upto"; proxy: string; permit: CasperPermit; amount: string; publicKey: string; signature: string }
  | { kind: "approve"; asset: string; spender: string; amount: string };

export interface CasperPrepared {
  hash: string;
  transaction: unknown;
}

export type CasperExecution = { state: "pending" } | { state: "success" } | { state: "failed"; reason: string };

export interface CasperChain {
  readonly network: Network;
  readonly relayerAddress?: string;
  snapshot(): Promise<CasperSnapshot>;
  contract(packageHash: string, snapshot: CasperSnapshot): Promise<CasperContract>;
  value(key: string, snapshot: CasperSnapshot): Promise<unknown>;
  dictionary(seed: string, item: string, snapshot: CasperSnapshot): Promise<unknown | undefined>;
  prepare(call: CasperCall): Promise<CasperPrepared>;
  simulate(transaction: CasperPrepared, snapshot: CasperSnapshot): Promise<void>;
  /** Throws a PaymentError only when the transaction was certainly not submitted. */
  submit(transaction: CasperPrepared): Promise<void>;
  execution(hash: string): Promise<CasperExecution>;
}

export function casperNonceKey(owner: string, nonce: string | bigint): string {
  const prefix = hexToBytes(address(owner));
  let encoded: Uint8Array;
  if (typeof nonce === "bigint") {
    if (nonce < 0n || nonce >= 1n << 256n) return fail("nonce");
    const bytes: number[] = [];
    while (nonce) { bytes.push(Number(nonce & 255n)); nonce >>= 8n; }
    encoded = Uint8Array.of(bytes.length, ...bytes);
  } else {
    const bytes = hexToBytes(hex(nonce, 32));
    encoded = concatBytes(Uint8Array.of(bytes.length, 0, 0, 0), bytes);
  }
  return bytesToHex(blake2b(concatBytes(prefix, encoded), { dkLen: 32 }));
}

/** Dictionary key of a plain field in the `state` dictionary of an Odra contract. */
export function casperStateKey(slot: number): string {
  return bytesToHex(blake2b(Uint8Array.of(0, 0, 0, slot), { dkLen: 32 }));
}

export function casperAllowanceKey(owner: string, spender: string): string {
  return bytesToHex(blake2b(concatBytes(hexToBytes(address(owner)), hexToBytes(address(spender))), { dkLen: 32 }));
}

export function casperBalanceKey(owner: string): string {
  let binary = "";
  for (const byte of hexToBytes(address(owner))) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function keyValue(value: string) {
  const key = address(value);
  return CLValue.newCLKey(Key.newKey((key.startsWith("00") ? "account-hash-" : "hash-") + key.slice(2)));
}

function bytesValue(value: string, length?: number) {
  if (length !== undefined) value = hex(value, length);
  const bytes = hexToBytes(value);
  return CLValue.newCLList(CLTypeUInt8, [...bytes].map((byte) => CLValue.newCLUint8(byte)));
}

// Preserve native keys and the SDK argument checks performed by Transaction.sign.
function sdkSigningKey(signer: CasperSigningKey): PrivateKey {
  if (signer instanceof PrivateKey) {
    return signer;
  }
  const adapter: Pick<PrivateKey, "publicKey" | "signAndAddAlgorithmBytes"> = {
    publicKey: PublicKey.fromHex(signer.publicKey.toHex()),
    signAndAddAlgorithmBytes: (message) => signer.signAndAddAlgorithmBytes(message),
  };
  return adapter as PrivateKey;
}

export function buildCasperTransaction(
  network: Network, signer: CasperSigningKey, call: CasperCall, paymentMotes = 5_000_000_000, ttlMs = 120_000,
): CasperPrepared {
  const match = /^casper:([-a-zA-Z0-9_]{1,32})$/.exec(network);
  if (!match || !Number.isSafeInteger(paymentMotes) || paymentMotes < 1 ||
      !Number.isSafeInteger(ttlMs) || ttlMs < 1000 || ttlMs > 1_800_000) return fail("configuration");
  let target: string, entry: string, args: Record<string, CLValue>;
  if (call.kind === "exact") {
    const a = call.authorization;
    target = hex(call.asset, 32);
    entry = "transfer_with_authorization";
    args = {
      from: keyValue(address(a.from, "00")), to: keyValue(a.to), value: CLValue.newCLUInt256(uint(a.value).toString()),
      valid_after: CLValue.newCLUint64(uint(a.validAfter, 64).toString()),
      valid_before: CLValue.newCLUint64(uint(a.validBefore, 64).toString()),
      nonce: bytesValue(a.nonce, 32), public_key: CLValue.newCLPublicKey(PublicKey.fromHex(call.publicKey)),
      signature: bytesValue(call.signature, 65),
    };
  } else if (call.kind === "upto") {
    const p = call.permit;
    target = hex(call.proxy, 32);
    entry = "settle";
    args = {
      token: keyValue(address(p.permitted.token, "01")), amount: CLValue.newCLUInt256(uint(p.permitted.amount).toString()),
      nonce: CLValue.newCLUInt256(uint(p.nonce).toString()), deadline: CLValue.newCLUint64(uint(p.deadline, 64).toString()),
      owner: keyValue(address(p.from, "00")), public_key: CLValue.newCLPublicKey(PublicKey.fromHex(call.publicKey)),
      signature: bytesValue(call.signature, 65), settlement_amount: CLValue.newCLUInt256(uint(call.amount).toString()),
      to: keyValue(p.witness.to), facilitator: keyValue(address(p.witness.facilitator, "00")),
      valid_after: CLValue.newCLUint64(uint(p.witness.validAfter, 64).toString()),
    };
  } else {
    target = hex(call.asset, 32);
    entry = "approve";
    args = { spender: keyValue(address(call.spender, "01")), amount: CLValue.newCLUInt256(uint(call.amount).toString()) };
  }
  const key = sdkSigningKey(signer);
  const tx = new ContractCallBuilder().from(key.publicKey).chainName(match[1]!).byPackageHash(target)
    .entryPoint(entry).runtimeArgs(Args.fromMap(args)).payment(paymentMotes).ttl(ttlMs).build();
  tx.sign(key);
  if (!tx.validate()) return fail("transaction");
  return { hash: tx.hash.toHex(), transaction: { Version1: tx.toJSON() } };
}

type RecordValue = Record<string, unknown>;
function record(value: unknown): RecordValue {
  if (!value || typeof value !== "object" || Array.isArray(value)) return fail("rpc_response");
  return value as RecordValue;
}
function array(value: unknown): unknown[] {
  if (!Array.isArray(value)) return fail("rpc_response");
  return value;
}
function string(value: unknown): string {
  if (typeof value !== "string") return fail("rpc_response");
  return value;
}

class RpcFailure extends Error {
  constructor(readonly code: number, message: string, readonly data: unknown) { super(message); }
}

function missing(error: unknown): boolean {
  if (!(error instanceof RpcFailure)) return false;
  const text = error.message + " " + (typeof error.data === "string" ? error.data : JSON.stringify(error.data));
  return /value.?(?:was )?not.?found|no such (?:key|value)|(?:key|value) not found|dictionary item not found/i.test(text);
}

function clValue(stored: unknown): unknown {
  const cl = record(record(stored).CLValue);
  const bytes = hexToBytes(string(cl.bytes));
  if (cl.cl_type === "Bool" && bytes.length === 1 && bytes[0]! <= 1) return bytes[0] === 1;
  if (cl.cl_type === "U256" && bytes.length >= 1 && bytes[0]! <= 32 && bytes.length === bytes[0]! + 1) {
    let value = 0n;
    for (let i = bytes.length - 1; i >= 1; i--) value = (value << 8n) | BigInt(bytes[i]!);
    return String(value);
  }
  if (cl.cl_type === "String" && bytes.length >= 4) {
    const size = bytes[0]! + bytes[1]! * 256 + bytes[2]! * 65536 + bytes[3]! * 16777216;
    if (size !== bytes.length - 4) return fail("rpc_response");
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes.slice(4));
  }
  if (isObject(cl.cl_type) && cl.cl_type.List === "U8" && bytes.length >= 4) {
    if (new DataView(bytes.buffer, bytes.byteOffset).getUint32(0, true) !== bytes.length - 4) return fail("rpc_response");
    return bytesToHex(bytes.slice(4));
  }
  if (cl.cl_type === "Key" && bytes.length === 33 && (bytes[0] === 0 || bytes[0] === 1)) return bytesToHex(bytes);
  return fail("rpc_response");
}

function hashFrom(value: unknown): string {
  const raw = string(value);
  const match = /^(?:(?:hash|package|contract|entity-contract|contract-package)-)?([0-9a-fA-F]{64})$/.exec(raw);
  if (!match) return fail("rpc_response");
  return match[1]!.toLowerCase();
}

function version(value: unknown): string {
  if (Array.isArray(value) && value.length === 2) return String(value[0]) + ":" + String(value[1]);
  const v = record(value);
  return String(v.protocol_version_major) + ":" + String(v.entity_version ?? v.contract_version);
}
function versionNumber(value: unknown): [number, number] {
  const parts = version(value).split(":").map(Number);
  if (parts.length !== 2 || parts.some((n) => !Number.isSafeInteger(n) || n < 0)) return fail("rpc_response");
  return [parts[0]!, parts[1]!];
}

function namedKeys(value: unknown): Record<string, string> {
  const result: Record<string, string> = Object.create(null) as Record<string, string>;
  for (const item of array(value)) {
    const entry = record(item), name = string(entry.name), key = string(entry.key);
    if (Object.hasOwn(result, name)) return fail("rpc_response");
    result[name] = key;
  }
  return result;
}

export interface CasperRpcOptions {
  network: Network;
  url: string;
  speculativeUrl?: string;
  relayer?: CasperSigningKey;
  paymentMotes?: number;
  ttlMs?: number;
  timeoutMs?: number;
  fetch?: typeof fetch;
}

export class CasperRpc implements CasperChain {
  readonly network: Network;
  readonly relayerAddress?: string;
  private readonly url: string;
  private readonly speculativeUrl: string;
  private readonly timeout: number;
  private readonly fetcher: typeof fetch;
  private sequence = 0;

  constructor(private readonly options: CasperRpcOptions) {
    if (!/^casper:[-a-zA-Z0-9_]{1,32}$/.test(options.network)) fail("network");
    const endpoint = (input: string) => {
      const url = new URL(input);
      if (!["https:", "http:"].includes(url.protocol) || url.username || url.password || url.hash) return fail("configuration");
      return url.toString();
    };
    this.network = options.network;
    this.url = endpoint(options.url);
    this.speculativeUrl = endpoint(options.speculativeUrl ?? options.url);
    this.timeout = options.timeoutMs ?? 15_000;
    if (!Number.isSafeInteger(this.timeout) || this.timeout < 1) fail("configuration");
    this.fetcher = options.fetch ?? fetch;
    if (options.relayer) {
      const { publicKey } = sdkSigningKey(options.relayer);
      this.relayerAddress = "00" + publicKey.accountHash().toHex().toLowerCase();
    }
  }

  private async rpc(method: string, params: RecordValue, url = this.url): Promise<RecordValue> {
    const id = ++this.sequence;
    const response = await this.fetcher(url, { method: "POST", redirect: "error", signal: AbortSignal.timeout(this.timeout),
      headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) });
    if (!response.ok) return fail("rpc");
    const reader = response.body?.getReader();
    if (!reader) return fail("rpc");
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      for (;;) {
        const part = await reader.read();
        if (part.done) break;
        size += part.value.length;
        if (size > 8_388_608) { await reader.cancel(); return fail("rpc_response"); }
        chunks.push(part.value);
      }
    } finally { reader.releaseLock(); }
    const body = record(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(concatBytes(...chunks))) as unknown);
    if (body.jsonrpc !== "2.0" || body.id !== id) return fail("rpc_response");
    if (body.error) {
      const error = record(body.error);
      throw new RpcFailure(Number(error.code), string(error.message), error.data);
    }
    return record(body.result);
  }

  async snapshot(): Promise<CasperSnapshot> {
    const status = await this.rpc("info_get_status", {});
    const block = record(status.last_added_block_info), chain = string(status.chainspec_name);
    const time = Math.floor(Date.parse(string(block.timestamp)) / 1000);
    if ("casper:" + chain !== this.network || !Number.isSafeInteger(time) || time < 1) return fail("network");
    return { network: this.network, blockHash: hex(block.hash, 32), stateRoot: hex(block.state_root_hash, 32), time };
  }

  private async query(key: string, snapshot: CasperSnapshot): Promise<RecordValue> {
    if (snapshot.network !== this.network) return fail("network");
    const result = await this.rpc("query_global_state", { state_identifier: { StateRootHash: snapshot.stateRoot }, key, path: [] });
    return record(result.stored_value);
  }

  async contract(packageHash: string, snapshot: CasperSnapshot): Promise<CasperContract> {
    const hash = hex(packageHash, 32);
    let stored: RecordValue;
    try { stored = await this.query("package-" + hash, snapshot); }
    catch (error) {
      if (!missing(error)) throw error;
      stored = await this.query("hash-" + hash, snapshot);
    }
    const isNew = !!stored.SmartContract;
    const pkg = record(isNew ? stored.SmartContract : stored.ContractPackage);
    const disabled = new Set(array(pkg.disabled_versions).map(version));
    const versions = array(pkg.versions).map(record).map((entry) => ({
      key: isNew ? entry.entity_version_key : { protocol_version_major: entry.protocol_version_major, contract_version: entry.contract_version },
      hash: isNew ? entry.entity_addr : entry.contract_hash,
    })).filter((entry) => !disabled.has(version(entry.key)));
    versions.sort((a, b) => {
      const [am, av] = versionNumber(a.key), [bm, bv] = versionNumber(b.key);
      return bm - am || bv - av;
    });
    const latest = versions[0];
    if (!latest) return fail("contract");
    const contractHash = hashFrom(latest.hash);
    let contract: RecordValue;
    if (isNew) {
      const response = await this.rpc("state_get_entity", {
        entity_identifier: { EntityAddr: "entity-contract-" + contractHash }, block_identifier: { Hash: snapshot.blockHash },
      });
      contract = record(record(response.entity).AddressableEntity);
    } else {
      contract = record((await this.query("hash-" + contractHash, snapshot)).Contract);
    }
    const entries = array(contract.entry_points).map((item) => {
      const entry = record(item);
      return string(entry.name ?? record(entry.entry_point).name);
    });
    return { locked: pkg.lock_status === "Locked", entryPoints: entries, namedKeys: namedKeys(contract.named_keys) };
  }

  async value(key: string, snapshot: CasperSnapshot): Promise<unknown> {
    return clValue(await this.query(key, snapshot));
  }

  async dictionary(seed: string, item: string, snapshot: CasperSnapshot): Promise<unknown | undefined> {
    if (!/^uref-[0-9a-fA-F]{64}-[0-7]{3}$/.test(seed) || item.length > 128 || snapshot.network !== this.network) return fail("dictionary");
    try {
      const result = await this.rpc("state_get_dictionary_item", { state_root_hash: snapshot.stateRoot,
        dictionary_identifier: { URef: { seed_uref: seed, dictionary_item_key: item } } });
      return clValue(result.stored_value);
    } catch (error) { if (missing(error)) return undefined; throw error; }
  }

  async prepare(call: CasperCall): Promise<CasperPrepared> {
    if (!this.options.relayer) return fail("relayer");
    return buildCasperTransaction(this.network, this.options.relayer, call, this.options.paymentMotes, this.options.ttlMs);
  }

  async simulate(transaction: CasperPrepared, snapshot: CasperSnapshot): Promise<void> {
    if (snapshot.network !== this.network) return fail("network");
    const result = await this.rpc("speculative_exec_txn", { transaction: transaction.transaction }, this.speculativeUrl);
    const execution = record(result.execution_result);
    if (!Array.isArray(execution.effects)) return fail("simulation");
    const reason = execution.error ?? execution.error_message;
    if (reason) throw new PaymentError("casper_simulation_failed", String(reason).slice(0, 256));
  }

  async submit(transaction: CasperPrepared): Promise<void> {
    let submitted: unknown;
    try { submitted = record((await this.rpc("account_put_transaction", { transaction: transaction.transaction })).transaction_hash).Version1; }
    catch (error) {
      if (error instanceof RpcFailure && error.code === -32016) throw new PaymentError("facilitator_unavailable", error.message);
      throw new Error("Casper submission is unconfirmed", { cause: error });
    }
    if (submitted !== transaction.hash) throw new Error("Unexpected Casper transaction hash");
  }

  async execution(hash: string): Promise<CasperExecution> {
    try {
      const result = await this.rpc("info_get_transaction", { transaction_hash: { Version1: hex(hash, 32) } });
      if (!result.execution_info) return { state: "pending" };
      const info = record(result.execution_info), raw = record(info.execution_result);
      const execution = raw.Version2 ? record(raw.Version2) : raw;
      if (execution.error_message) return { state: "failed", reason: String(execution.error_message).slice(0, 256) };
      if (Array.isArray(execution.effects)) return { state: "success" };
      if (raw.Version1) {
        const v1 = record(raw.Version1);
        if (v1.Failure) return { state: "failed", reason: String(record(v1.Failure).error_message ?? "invalid_transaction_state").slice(0, 256) };
        if (v1.Success) return { state: "success" };
      }
      return fail("execution");
    } catch (error) {
      if (error instanceof RpcFailure && /no such (?:transaction|deploy)|(?:transaction|deploy) not found/i.test(error.message)) return { state: "pending" };
      throw error;
    }
  }
}
