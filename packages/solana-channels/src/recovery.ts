import { type Connection, type PublicKey, type TransactionInstruction } from "@solana/web3.js";
import type { SolanaSigner } from "@x402-typescript/solana";
import { PaymentError, canonical } from "@x402-typescript/core";
import {
  CHANNEL_PROGRAM, OPEN_SLOT_WINDOW, channelAddress, channelError, checkChannel, decodeChannel, distributeInstruction,
  finalizeInstruction, reclaimInstruction, sealInstruction, type ChannelBinding, type ChannelState,
} from "./codec.js";
import { buildTransaction, checkMint, checkNetwork, getChannel, signAndSubmit, type ChannelConnection } from "./transport.js";

export type DiscoveryRole = "payer" | "payee" | "authorizer" | "rentPayer";
const offsets: Record<DiscoveryRole, number> = { payer: 88, payee: 120, authorizer: 152, rentPayer: 216 };
export interface DiscoveredChannel { address: PublicKey; state: ChannelState }

export async function discoverChannels(config: ChannelConnection, role: DiscoveryRole, owner: PublicKey): Promise<DiscoveredChannel[]> {
  await checkNetwork(config);
  const offset = offsets[role];
  if (offset === undefined) return channelError("discovery_role");
  const accounts = await config.connection.getProgramAccounts(CHANNEL_PROGRAM, {
    commitment: "confirmed", filters: [{ dataSize: 256 }, { memcmp: { offset, bytes: owner.toBase58() } }],
  });
  const result: DiscoveredChannel[] = [];
  for (const { pubkey, account } of accounts) {
    if (!account.owner.equals(CHANNEL_PROGRAM)) return channelError("state_owner");
    const state = decodeChannel(account.data);
    const field = role === "payee" ? state.feePayer : state[role];
    const expected = channelAddress(state.payer, state.feePayer, state.mint, state.authorizer, state.salt, state.slot);
    if (!field.equals(owner) || !pubkey.equals(expected)) return channelError("discovery_binding");
    result.push({ address: pubkey, state });
  }
  return result;
}

export interface RecoveryRecord {
  kind: "upto" | "batch";
  lastActivity: number;
  fingerprint?: string;
  expiresAt?: number;
}
export interface RecoveryStore {
  update<T>(key: string, action: (current: RecoveryRecord | undefined) => Promise<{ record: RecoveryRecord; result: T }>): Promise<T>;
}
export class MemoryRecoveryStore implements RecoveryStore {
  private readonly records = new Map<string, RecoveryRecord>();
  private readonly locks = new Map<string, Promise<void>>();
  async update<T>(key: string, action: (current: RecoveryRecord | undefined) => Promise<{ record: RecoveryRecord; result: T }>): Promise<T> {
    const previous = this.locks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const turn = new Promise<void>((resolve) => { release = resolve; });
    const tail = previous.then(() => turn); this.locks.set(key, tail); await previous;
    try {
      const current = this.records.get(key);
      const { record, result } = await action(current && structuredClone(current));
      this.records.set(key, structuredClone(record)); return result;
    } finally { release(); if (this.locks.get(key) === tail) this.locks.delete(key); }
  }
}
export function recoveryKey(network: string, channel: PublicKey): string { return network + ":" + channel.toBase58(); }
export async function recordUptoDeadline(store: RecoveryStore, network: string, id: PublicKey, expiresAt: number, now: number): Promise<void> {
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) return channelError("deadline");
  await store.update(recoveryKey(network, id), async (current) => {
    if (current && (current.kind !== "upto" || current.expiresAt !== expiresAt)) return channelError("deadline_binding");
    return { record: current ?? { kind: "upto", lastActivity: now, expiresAt }, result: undefined };
  });
}
function fingerprint(state: ChannelState): string {
  return canonical({ status: state.status, deposit: state.deposit.toString(), settled: state.settled.toString(),
    payout: state.payout.toString(), closing: state.closureStartedAt.toString() });
}
export interface RecoveryDestination { kind: "upto" | "batch"; receiver: PublicKey; tokenProgram: PublicKey; treasury: PublicKey }
export interface RecoveryOptions extends ChannelConnection {
  sponsor: SolanaSigner;
  store: RecoveryStore;
  kind: "upto" | "batch";
  maxChannelLifetimeSecs?: number;
  maxIdleSecs?: number;
  resolve: (channel: DiscoveredChannel) => Promise<RecoveryDestination | undefined>;
  now?: () => number;
}
export type RecoveryOutcome =
  | { channelId: string; status: "waiting" | "unresolved" | "complete" }
  | { channelId: string; status: "submitted" | "pending"; transaction: string }
  | { channelId: string; status: "failed"; reason: string };

export class ChannelRecovery {
  constructor(private readonly options: RecoveryOptions) {
    const { kind, maxChannelLifetimeSecs, maxIdleSecs } = options;
    if (kind === "upto" && (!Number.isSafeInteger(maxChannelLifetimeSecs) || Number(maxChannelLifetimeSecs) < 1)) return channelError("recovery_policy");
    if (maxIdleSecs !== undefined && (!Number.isSafeInteger(maxIdleSecs) || maxIdleSecs < 1)) return channelError("recovery_policy");
  }
  async scan(): Promise<DiscoveredChannel[]> {
    const { sponsor } = this.options;
    return discoverChannels(this.options, "rentPayer", sponsor.address);
  }
  async run(channel: PublicKey): Promise<RecoveryOutcome> {
    const { connection, network, sponsor, store, kind } = this.options;
    const channelId = channel.toBase58();
    const state = await getChannel(connection, channel);
    if (!state) return { channelId, status: "complete" };
    const derived = channelAddress(state.payer, state.feePayer, state.mint, state.authorizer, state.salt, state.slot);
    if (!derived.equals(channel) || !state.rentPayer.equals(sponsor.address) || !state.feePayer.equals(sponsor.address)) return channelError("recovery_binding");
    const destination = state.status === 3 ? undefined : await this.options.resolve({ address: channel, state });
    if (state.status !== 3 && (!destination || destination.kind !== kind)) return { channelId, status: "unresolved" };
    const now = this.options.now?.() ?? Math.floor(Date.now() / 1000);
    const stamp = fingerprint(state);
    const record = await store.update(recoveryKey(network, channel), async (current) => {
      if (current && current.kind !== kind) return channelError("recovery_kind");
      const next: RecoveryRecord = current ? { ...current } : { kind, lastActivity: now };
      if (next.fingerprint !== stamp) { next.fingerprint = stamp; next.lastActivity = Math.max(next.lastActivity, now); }
      if (kind === "upto" && next.expiresAt === undefined) {
        // A rediscovered channel receives a full lifetime before an abandoned close.
        next.expiresAt = now + this.options.maxChannelLifetimeSecs!;
      }
      return { record: next, result: next };
    });
    const slot = await connection.getSlot("confirmed"), chainTime = await connection.getBlockTime(slot);
    const safeNow = chainTime === null ? undefined : Math.min(now, chainTime);
    if (state.status === 0) {
      const deadline = kind === "upto" ? record.expiresAt : this.options.maxIdleSecs === undefined ? undefined : record.lastActivity + this.options.maxIdleSecs;
      if (deadline === undefined || safeNow === undefined || safeNow < deadline) return { channelId, status: "waiting" };
    }
    if (state.status === 2 && (safeNow === undefined || BigInt(safeNow) < state.closureStartedAt + BigInt(state.grace))) {
      return { channelId, status: "waiting" };
    }
    if (state.status === 3 && BigInt(slot) <= state.slot + OPEN_SLOT_WINDOW) return { channelId, status: "waiting" };
    const instructions: TransactionInstruction[] = [];
    if (state.status === 3) instructions.push(reclaimInstruction(channel, state.rentPayer));
    else if (destination) {
      const binding: ChannelBinding = { payer: state.payer, feePayer: state.feePayer, mint: state.mint, authorizer: state.authorizer,
        salt: state.salt, slot: state.slot, grace: state.grace, receiver: destination.receiver, tokenProgram: destination.tokenProgram };
      await checkChannel(state, binding);
      await checkMint(connection, state.mint, destination.tokenProgram);
      if (state.status === 0) instructions.push(sealInstruction(channel, sponsor.address, false));
      if (state.status === 2) instructions.push(finalizeInstruction(channel));
      instructions.push(distributeInstruction(binding, destination.treasury));
    }
    // Recheck immediately before signing because another worker may have advanced the channel.
    const fresh = await getChannel(connection, channel);
    if (!fresh || fingerprint(fresh) !== stamp) return { channelId, status: fresh ? "waiting" : "complete" };
    const tx = await buildTransaction(connection, sponsor.address, instructions);
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    const submitted = simulation.value.err ? undefined : await signAndSubmit(connection, sponsor, tx);
    if (!submitted || submitted.state === "failed") {
      const changed = await getChannel(connection, channel);
      if (!changed || fingerprint(changed) !== stamp) return { channelId, status: changed ? "waiting" : "complete" };
      return channelError(submitted ? "recovery_failed" : "recovery_simulation");
    }
    return { channelId, status: submitted.state === "confirmed" ? "submitted" : "pending", transaction: submitted.signature };
  }
  async runAll(): Promise<RecoveryOutcome[]> {
    const channels = await this.scan();
    const results: RecoveryOutcome[] = [];
    for (const { address } of channels) {
      try { results.push(await this.run(address)); }
      catch (error) {
        results.push({ channelId: address.toBase58(), status: "failed", reason: error instanceof PaymentError ? error.code : "invalid_svm_channel_recovery_failed" });
      }
    }
    return results;
  }
}
