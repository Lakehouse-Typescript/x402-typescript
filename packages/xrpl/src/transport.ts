import {
  type Client, type SubmittableTransaction, type Transaction, Wallet, hashes, rippleTimeToUnixTime, xrpToDrops,
} from "xrpl";
import { compareAmounts, isDecimalAmount, isObject } from "@x402-typescript/core";
import { currency, decodeBlob, drops, fail, hex, uint32 } from "./codec.js";

export interface XrplLedger {
  networkId: number;
  index: number;
  closeTime: number;
  reserveBase: string;
  reserveIncrement: string;
}

export interface XrplAccount {
  address: string;
  sequence: number;
  balance: string;
  flags: number;
  ownerCount: number;
  regularKey?: string;
  transferRate?: number;
}

export interface XrplChannel {
  account: string;
  destination: string;
  amount: string;
  balance: string;
  publicKey: string;
  settleDelay: number;
  cancelAfter?: number;
  expiration?: number;
}

export interface XrplSubmission {
  state: "success" | "failed" | "pending";
  hash: string;
  metadata?: unknown;
}

export interface XrplTransport {
  ledger(): Promise<XrplLedger>;
  account(address: string): Promise<XrplAccount | undefined>;
  tickets(address: string): Promise<number[]>;
  ticket(address: string, sequence: number): Promise<boolean>;
  channel(id: string): Promise<XrplChannel | undefined>;
  fee(): Promise<string>;
  simulate(blob: string): Promise<"success" | "failed" | "unavailable">;
  preflightPayment(transaction: Record<string, unknown>, ledger: XrplLedger): Promise<boolean>;
  /**
   * Submits signed bytes and looks up their result. The same bytes can be submitted again. The transaction is in none of
   * the ledgers before `firstLedger`, so when it is missing from there to `lastLedger`, it has failed for good.
   */
  submit(blob: string, lastLedger: number, firstLedger?: number): Promise<XrplSubmission>;
}

export interface XrplSigner {
  address: string;
  sign(transaction: Transaction): string | Promise<string>;
}

export interface XrplClaimSigner {
  publicKey: string;
  signClaim(channel: string, amount: string): string | Promise<string>;
}

export function xrplWalletSigner(wallet: Wallet): XrplSigner {
  return { address: wallet.classicAddress, sign: (transaction) => wallet.sign(transaction).tx_blob };
}

export function xrplWalletClaimSigner(wallet: Wallet): XrplClaimSigner {
  return {
    publicKey: wallet.publicKey,
    async signClaim(channel, amount) {
      const { signPaymentChannelClaim, dropsToXrp } = await import("xrpl");
      return signPaymentChannelClaim(channel, dropsToXrp(amount), wallet.privateKey);
    },
  };
}

function rpcError(error: unknown, names: readonly string[]): boolean {
  if (!isObject(error)) return false;
  const data = isObject(error.data) ? error.data : {};
  return [error.name, error.message, data.error, data.error_message]
    .some((value) => typeof value === "string" && names.some((name) => value.includes(name)));
}

function reserve(account: XrplAccount, ledger: XrplLedger): bigint {
  return drops(ledger.reserveBase, true) + BigInt(account.ownerCount) * drops(ledger.reserveIncrement, true);
}

function scaled(value: string): { n: bigint; scale: number } {
  if (!isDecimalAmount(value)) return fail("amount");
  const [whole = "", fraction = ""] = value.split(".");
  return { n: BigInt(whole + fraction), scale: fraction.length };
}

/** Nodes write very large and very small balances and limits in scientific notation. */
function plain(value: string): string {
  const match = /^(-?)([0-9]+)(?:\.([0-9]+))?e([+-]?[0-9]{1,3})$/i.exec(value);
  if (!match) return value;
  const [, sign = "", whole = "", fraction = "", exponent] = match, point = whole.length + Number(exponent);
  const digits = ("0".repeat(Math.max(0, 1 - point)) + whole + fraction).padEnd(point, "0"), split = Math.max(1, point);
  return sign + digits.slice(0, split).replace(/^0+(?=[0-9])/, "") + ("." + digits.slice(split)).replace(/\.?0*$/, "");
}

function rateAmount(value: string, rate: number): string {
  const { n, scale } = scaled(value);
  const digits = (n * BigInt(rate)).toString().padStart(scale + 10, "0");
  const position = digits.length - scale - 9;
  return (digits.slice(0, position).replace(/^0+(?=\d)/, "") + "." + digits.slice(position)).replace(/\.?0+$/, "") || "0";
}

export interface XrplClientOptions {
  networkId: number;
  confirmationAttempts?: number;
  confirmationIntervalMs?: number;
}

export function xrplClientTransport(client: Client, options: XrplClientOptions): XrplTransport {
  uint32(options.networkId, "network");
  const attempts = options.confirmationAttempts ?? 30, interval = options.confirmationIntervalMs ?? 1000;
  if (!Number.isSafeInteger(attempts) || attempts < 1 || !Number.isSafeInteger(interval) || interval < 0) return fail("configuration");

  async function ledger(): Promise<XrplLedger> {
    const [info, response] = await Promise.all([
      client.request({ command: "server_info" }),
      client.request({ command: "ledger", ledger_index: "validated", expand: true }),
    ]);
    const server = info.result.info;
    if (server.network_id !== options.networkId || !server.validated_ledger ||
        // Clio servers only serve validated ledgers and report no server_state.
        (server.server_state !== undefined && !["full", "validating", "proposing"].includes(server.server_state)) ||
        !response.result.validated) return fail("network");
    const data = response.result.ledger;
    return {
      networkId: options.networkId, index: response.result.ledger_index, closeTime: Math.floor(rippleTimeToUnixTime(data.close_time) / 1000),
      reserveBase: xrpToDrops(String(server.validated_ledger.reserve_base_xrp)),
      reserveIncrement: xrpToDrops(String(server.validated_ledger.reserve_inc_xrp)),
    };
  }

  async function account(address: string): Promise<XrplAccount | undefined> {
    try {
      const result = await client.request({ command: "account_info", account: address, ledger_index: "validated", strict: true });
      if (!result.result.validated) return fail("ledger");
      const a = result.result.account_data;
      return { address: a.Account, sequence: a.Sequence, balance: a.Balance, flags: a.Flags, ownerCount: a.OwnerCount,
        ...(a.RegularKey ? { regularKey: a.RegularKey } : {}), ...(a.TransferRate ? { transferRate: a.TransferRate } : {}) };
    } catch (error) {
      if (rpcError(error, ["actNotFound"])) return undefined;
      throw error;
    }
  }

  async function entry(key: { payment_channel: string } | { ticket: { owner: string; ticket_sequence: number } }) {
    try {
      const result = await client.request({ command: "ledger_entry", ledger_index: "validated", ...key });
      if (!result.result.validated) return fail("ledger");
      return result.result.node;
    } catch (error) {
      if (rpcError(error, ["entryNotFound"])) return undefined;
      throw error;
    }
  }

  async function line(address: string, issuer: string, code: string) {
    const response = await client.request({ command: "account_lines", account: address, peer: issuer, ledger_index: "validated" });
    if (!Number.isSafeInteger(response.result.ledger_index) || response.result.marker) return fail("trustline");
    const found = response.result.lines.find((item) => item.account === issuer && currency(item.currency) === code);
    return found && { ...found, balance: plain(found.balance), limit: plain(found.limit) };
  }

  async function simulate(blob: string): Promise<"success" | "failed" | "unavailable"> {
    // The simulate API refuses signed transactions.
    const { TxnSignature: _signature, SigningPubKey: _key, ...unsigned } = decodeBlob(blob);
    try {
      const response = await client.simulate(unsigned as unknown as SubmittableTransaction);
      return response.result.engine_result === "tesSUCCESS" ? "success" : "failed";
    }
    catch (error) {
      if (rpcError(error, ["unknownCmd", "notImpl", "unknown command", "not supported"])) return "unavailable";
      throw error;
    }
  }

  async function preflightPayment(tx: Record<string, unknown>, current: XrplLedger): Promise<boolean> {
    if (typeof tx.Account !== "string" || typeof tx.Destination !== "string" || typeof tx.Fee !== "string") return false;
    const [payer, destination] = await Promise.all([account(tx.Account), account(tx.Destination)]);
    if (!payer || (destination && (destination.flags & 0x01000000) !== 0) ||
        (destination && (destination.flags & 0x00020000) !== 0 && tx.DestinationTag === undefined)) return false;
    const available = drops(payer.balance, true) - reserve(payer, current) - drops(tx.Fee, true);
    const amount = tx.Amount ?? tx.DeliverMax;
    if (typeof amount === "string") {
      const value = drops(amount);
      if (!destination && value < drops(current.reserveBase, true)) return false;
      if (destination && (destination.flags & 0x00080000) !== 0) return false;
      return available >= value;
    }
    if (!isObject(amount) || typeof amount.issuer !== "string" || typeof amount.currency !== "string" ||
        typeof amount.value !== "string" || !isObject(tx.SendMax) || typeof tx.SendMax.value !== "string" || available < 0n || !destination) return false;
    const issuer = await account(amount.issuer);
    if (!issuer || (issuer.flags & 0x00400000) !== 0) return false;
    const code = currency(amount.currency);
    const [fromLine, toLine] = await Promise.all([
      payer.address === issuer.address ? undefined : line(payer.address, issuer.address, code),
      destination.address === issuer.address ? undefined : line(destination.address, issuer.address, code),
    ]);
    if ((payer.address !== issuer.address && (!fromLine || fromLine.freeze || fromLine.freeze_peer ||
        ((issuer.flags & 0x00040000) !== 0 && !fromLine.peer_authorized))) ||
        (destination.address !== issuer.address && (!toLine || toLine.freeze || toLine.freeze_peer ||
        ((issuer.flags & 0x00040000) !== 0 && !toLine.peer_authorized)))) return false;
    const rate = payer.address === issuer.address || destination.address === issuer.address ? 1000000000 : issuer.transferRate ?? 1000000000;
    const cost = rateAmount(amount.value, rate);
    if (fromLine && (fromLine.balance.startsWith("-") || compareAmounts(fromLine.balance, cost) < 0)) return false;
    if (toLine && (toLine.balance.startsWith("-") || compareAmounts(toLine.balance, toLine.limit) > 0)) return false;
    if (toLine) {
      const b = scaled(toLine.balance);
      const a = scaled(amount.value), limit = scaled(toLine.limit);
      const scale = Math.max(b.scale, a.scale, limit.scale);
      const shift = (n: bigint, from: number) => n * 10n ** BigInt(scale - from);
      if (shift(b.n, b.scale) + shift(a.n, a.scale) > shift(limit.n, limit.scale)) return false;
    }
    return compareAmounts(tx.SendMax.value, cost) >= 0;
  }

  return {
    ledger, account, simulate, preflightPayment,
    async tickets(address) {
      const found: number[] = [];
      let marker: string | undefined;
      for (let page = 0; page < 1000; page++) {
        const response = await client.request({ command: "account_objects", account: address, type: "ticket", ledger_index: "validated",
          ...(marker ? { marker } : {}) });
        if (!response.result.validated) return fail("ledger");
        for (const item of response.result.account_objects) {
          if (item.LedgerEntryType === "Ticket" && item.Account === address) found.push(item.TicketSequence);
        }
        marker = response.result.marker;
        if (!marker) return found.sort((a, b) => a - b);
      }
      return fail("tickets");
    },
    async ticket(address, sequence) {
      const node = await entry({ ticket: { owner: address, ticket_sequence: sequence } });
      return node?.LedgerEntryType === "Ticket" && node.Account === address && node.TicketSequence === sequence;
    },
    async channel(id) {
      const node = await entry({ payment_channel: hex(id, 32) });
      if (node?.LedgerEntryType !== "PayChannel") return undefined;
      return { account: node.Account, destination: node.Destination, amount: node.Amount, balance: node.Balance,
        publicKey: node.PublicKey, settleDelay: node.SettleDelay,
        ...(node.CancelAfter === undefined ? {} : { cancelAfter: node.CancelAfter }),
        ...(node.Expiration === undefined ? {} : { expiration: node.Expiration }) };
    },
    async fee() { return (await client.request({ command: "fee" })).result.drops.open_ledger_fee; },
    async submit(blob, lastLedger, firstLedger) {
      // A node searches at most 1000 ledgers, and says so when it has all of them.
      const range = firstLedger === undefined || lastLedger - firstLedger >= 1000 ? {} : { min_ledger: firstLedger, max_ledger: lastLedger };
      const hash = hashes.hashSignedTx(blob);
      try {
        const response = await client.submit(blob, { autofill: false });
        if (response.result.engine_result.startsWith("tem")) return { state: "failed", hash };
      } catch { /* The transaction may already have reached the network. */ }
      for (let i = 0; i < attempts; i++) {
        let expired = false;
        try {
          expired = await client.getLedgerIndex() > lastLedger;
          const tx = await client.request({ command: "tx", transaction: hash, binary: false, ...(expired ? range : {}) });
          if (tx.result.validated && tx.result.hash.toUpperCase() === hash.toUpperCase()) {
            const meta = tx.result.meta;
            if (!isObject(meta) || typeof meta.TransactionResult !== "string") return { state: "pending", hash };
            return { state: meta.TransactionResult === "tesSUCCESS" ? "success" : "failed", hash, metadata: meta };
          }
        } catch (error) {
          if (expired && rpcError(error, ["txnNotFound"])) {
            const complete = "min_ledger" in range && isObject(error) && isObject(error.data) && error.data.searched_all === true;
            return { state: complete ? "failed" : "pending", hash };
          }
        }
        if (i + 1 < attempts) await new Promise<void>((resolve) => setTimeout(resolve, interval));
      }
      return { state: "pending", hash };
    },
  };
}
