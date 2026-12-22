import {
  type Transaction, deriveAddress, encode, hashes, unixTimeToRippleTime, verifySignature,
} from "xrpl";
import {
  compareAmounts, isObject, PaymentError, ResourceServer,
} from "@x402-typescript/core";
import type {
  CreateContext, ExecutionOptions, ExecutionResult, Mechanism, Network, PaymentMessage, PaymentRequired,
  PaymentRequirements, SettleContext, VerifyContext,
} from "@x402-typescript/core";
import { channelTerms, classic, currency, decodeBlob, drops, exactTerms, fail, hex, invoice,
  issuedAmount, networkId, uint32, verifyClaim } from "./codec.js";
import { MemoryXrplSettlementStore } from "./store.js";
import type { XrplSettlementStore } from "./store.js";
import type { XrplAccount, XrplChannel, XrplClaimSigner, XrplLedger, XrplSigner, XrplTransport } from "./transport.js";

export interface XrplOptions {
  network: Network;
  transport: XrplTransport;
  scheme?: "exact" | "upto";
  signer?: XrplSigner;
  claimSigner?: XrplClaimSigner;
  existingChannel?: (requirements: PaymentRequirements) => Promise<string | undefined>;
  settlementSigner?: XrplSigner;
  store?: XrplSettlementStore;
  maxFeeDrops?: string;
  maxSendAmount?: (requirements: PaymentRequirements) => string | Promise<string>;
}

const disableMaster = 0x00100000;
const closeFlag = 0x00020000;
const landingMargin = 20;
const canonicalFlag = 0x80000000;

function txNetwork(id: number): { NetworkID?: number } {
  return id > 1024 ? { NetworkID: id } : {};
}

function checkNetwork(tx: Record<string, unknown>, id: number): void {
  if (id > 1024 ? tx.NetworkID !== id : tx.NetworkID !== undefined) return fail("network");
}

function fields(tx: Record<string, unknown>, allowed: readonly string[]): void {
  if (Object.keys(tx).some((key) => !allowed.includes(key))) return fail("transaction_fields");
}

function signed(blob: string, tx: Record<string, unknown>): string {
  const key = hex(tx.SigningPubKey);
  hex(tx.TxnSignature);
  try {
    if (!verifySignature(blob)) return fail("signature");
    return deriveAddress(key);
  } catch { return fail("signature"); }
}

function authorized(account: XrplAccount, signer: string): boolean {
  return (signer === account.address && (account.flags & disableMaster) === 0) || signer === account.regularKey;
}

function flags(tx: Record<string, unknown>, allowed: number): void {
  const value = tx.Flags === undefined ? 0 : uint32(tx.Flags, "flags");
  if ((value & ~(allowed | canonicalFlag)) !== 0 || (allowed && (value & allowed) !== allowed)) return fail("flags");
}

function window(seconds: number, margin: number): number {
  if (!Number.isSafeInteger(seconds) || seconds < 1 || seconds > 0x7fffffff) return fail("timeout");
  return Math.ceil(seconds / 5) + margin;
}

function lastLedger(tx: Record<string, unknown>, ledger: XrplLedger, seconds: number, margin: number): number {
  const last = uint32(tx.LastLedgerSequence, "last_ledger");
  if (last <= ledger.index || last > ledger.index + window(seconds, margin)) return fail("last_ledger");
  return last;
}

function amountObject(asset: string, issuer: string, value: string) {
  return { currency: asset, issuer, value };
}

function sameIssued(value: unknown, asset: string, issuer: string): value is { currency: string; issuer: string; value: string } {
  return isObject(value) && Object.keys(value).length === 3 && typeof value.currency === "string" &&
    currency(value.currency) === currency(asset) && value.issuer === issuer && typeof value.value === "string";
}

function delivery(metadata: unknown, recipient: string, fee: bigint): bigint | undefined {
  if (!isObject(metadata) || !Array.isArray(metadata.AffectedNodes)) return undefined;
  for (const node of metadata.AffectedNodes) {
    if (!isObject(node) || !isObject(node.ModifiedNode)) continue;
    const mod = node.ModifiedNode;
    if (mod.LedgerEntryType !== "AccountRoot" || !isObject(mod.FinalFields) || !isObject(mod.PreviousFields) ||
        mod.FinalFields.Account !== recipient || typeof mod.FinalFields.Balance !== "string" ||
        typeof mod.PreviousFields.Balance !== "string") continue;
    return drops(mod.FinalFields.Balance, true) - drops(mod.PreviousFields.Balance, true) + fee;
  }
  return undefined;
}

export function xrplMechanism(options: XrplOptions): Mechanism {
  const id = networkId(options.network), scheme = options.scheme ?? "exact";
  const feeLimit = drops(options.maxFeeDrops ?? "2000");
  const store = options.store ?? new MemoryXrplSettlementStore();
  const pending = new Map<string, { slot: string; until: number }>();
  let creationTail: Promise<void> = Promise.resolve();

  async function serialized<T>(operation: () => Promise<T>): Promise<T> {
    const previous = creationTail;
    let release!: () => void;
    creationTail = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    try { return await operation(); } finally { release(); }
  }

  async function ledger(): Promise<XrplLedger> {
    const result = await options.transport.ledger();
    if (result.networkId !== id || !Number.isSafeInteger(result.index) || result.index < 1 ||
        !Number.isSafeInteger(result.closeTime) || result.closeTime < 1) return fail("network");
    return result;
  }

  async function account(address: string): Promise<XrplAccount> {
    const result = await options.transport.account(classic(address));
    if (!result || result.address !== address) return fail("account");
    return result;
  }

  async function fee(): Promise<string> {
    const value = await options.transport.fee();
    if (drops(value) > feeLimit) return fail("fee");
    return value;
  }

  function unsigned(base: Record<string, unknown>, current: XrplLedger, sequence: number, feeValue: string,
    timeout: number, margin = 2): Transaction {
    return { ...base, Fee: feeValue, Sequence: sequence, LastLedgerSequence: current.index + window(timeout, margin),
      ...txNetwork(id) } as unknown as Transaction;
  }

  async function sign(signer: XrplSigner, transaction: Transaction): Promise<string> {
    const blob = hex(await signer.sign(transaction));
    const tx = decodeBlob(blob);
    if (tx.Account !== signer.address || !signed(blob, tx)) return fail("signature");
    const { TxnSignature: _signature, ...unsignedSigned } = tx;
    try {
      if (encode(unsignedSigned as never) !== encode({ ...transaction, SigningPubKey: tx.SigningPubKey } as never)) return fail("signature");
    } catch { return fail("signature"); }
    return blob;
  }

  async function exactCreate(context: CreateContext) {
    const req = context.requirements, terms = exactTerms(req);
    const signer = options.signer ?? fail("wallet_unavailable");
    return serialized(async () => {
      const current = await ledger();
      for (const [hash, record] of pending) if (record.until < current.index) pending.delete(hash);
      let payer = await account(signer.address);
      let sequence = payer.sequence;
      let ticket: number | undefined;
      if (terms.method === "sequence") {
        if ([...pending.values()].some((record) => record.slot === signer.address + ":sequence")) return fail("payment_pending");
      } else {
        const tickets = await options.transport.tickets(signer.address);
        ticket = tickets.find((value) => ![...pending.values()].some((record) => record.slot === signer.address + ":" + value));
        if (ticket === undefined) {
          const newTicket = payer.sequence + 1;
          const create = unsigned({ TransactionType: "TicketCreate", Account: signer.address, TicketCount: 1 },
            current, payer.sequence, await fee(), req.maxTimeoutSeconds);
          const blob = await sign(signer, create);
          const result = await options.transport.submit(blob, Number((create as unknown as Record<string, unknown>).LastLedgerSequence));
          if (result.state !== "success") {
            throw new Error("Ticket creation is pending or failed. Transaction " + hashes.hashSignedTx(blob));
          }
          ticket = newTicket;
          payer = await account(signer.address);
        }
        sequence = 0;
      }
      const amount = terms.issuer ? amountObject(req.asset, terms.issuer, req.amount) : req.amount;
      const sendMax = terms.issuer ? issuedAmount(await options.maxSendAmount?.(req) ?? req.amount) : undefined;
      if (sendMax && compareAmounts(sendMax, req.amount) < 0) return fail("send_max");
      const tx = unsigned({
        TransactionType: "Payment", Account: signer.address, Destination: terms.recipient, Amount: amount,
        ...(terms.issuer ? { SendMax: amountObject(req.asset, terms.issuer, sendMax!) } : {}),
        ...(terms.tag === undefined ? {} : { DestinationTag: terms.tag }),
        ...(terms.invoiceId === undefined ? {} : { InvoiceID: terms.invoiceId }),
        ...(ticket === undefined ? {} : { TicketSequence: ticket }),
      }, current, sequence, await fee(), req.maxTimeoutSeconds);
      const blob = await sign(signer, tx);
      const hash = hashes.hashSignedTx(blob);
      pending.set(hash, { slot: signer.address + ":" + (ticket ?? "sequence"),
        until: Number((tx as unknown as Record<string, unknown>).LastLedgerSequence) });
      return { payload: { signedTxBlob: blob } };
    });
  }

  async function exactValidate(context: VerifyContext) {
    const req = context.requirements, terms = exactTerms(req), blob = hex(context.payment.payload.signedTxBlob);
    const tx = decodeBlob(blob);
    fields(tx, ["TransactionType", "Account", "Destination", "Amount", "DeliverMax", "SendMax", "DestinationTag",
      "InvoiceID", "Fee", "Sequence", "TicketSequence", "LastLedgerSequence", "NetworkID", "Flags", "SigningPubKey", "TxnSignature"]);
    if (tx.TransactionType !== "Payment" || tx.Destination !== terms.recipient || tx.DestinationTag !== terms.tag ||
        (terms.invoiceId === undefined ? tx.InvoiceID !== undefined : hex(tx.InvoiceID, 32) !== terms.invoiceId) ||
        (tx.Amount === undefined) === (tx.DeliverMax === undefined)) return fail("payment");
    checkNetwork(tx, id);
    flags(tx, 0);
    const amount = tx.Amount ?? tx.DeliverMax;
    if (terms.issuer) {
      if (!sameIssued(amount, req.asset, terms.issuer) || compareAmounts(issuedAmount(amount.value), req.amount) !== 0 ||
          !sameIssued(tx.SendMax, req.asset, terms.issuer) || compareAmounts(issuedAmount(tx.SendMax.value), req.amount) < 0) return fail("amount");
    } else if (typeof amount !== "string" || drops(amount) !== drops(req.amount) || tx.SendMax !== undefined) return fail("amount");
    const feeValue = drops(tx.Fee);
    if (feeValue > feeLimit) return fail("fee");
    const payer = classic(tx.Account), signer = signed(blob, tx);
    if (payer === terms.recipient) return fail("self_payment");
    const current = await ledger();
    const last = lastLedger(tx, current, req.maxTimeoutSeconds, 2);
    const source = await account(payer);
    if (!authorized(source, signer)) return fail("signer");
    if (terms.method === "sequence") {
      if (tx.TicketSequence !== undefined || uint32(tx.Sequence, "sequence") !== source.sequence) return fail("sequence");
    } else {
      const ticket = uint32(tx.TicketSequence, "ticket");
      if (tx.Sequence !== 0 || !ticket || !await options.transport.ticket(payer, ticket)) return fail("ticket");
    }
    const simulation = await options.transport.simulate(blob);
    if (simulation === "failed" || (simulation === "unavailable" && !await options.transport.preflightPayment(tx, current))) return fail("simulation");
    return { blob, payer, last, current, hash: hashes.hashSignedTx(blob) };
  }

  function claimData(payload: Record<string, unknown>, req: PaymentRequirements) {
    const channel = hex(payload.channelId, 32), payer = classic(payload.payer), publicKey = hex(payload.publicKey);
    const signature = hex(payload.signature);
    if (payload.maxAmount !== req.amount || !verifyClaim(channel, req.amount, signature, publicKey)) return fail("claim");
    return { channelId: channel, payer, publicKey, signature };
  }

  async function channelState(req: PaymentRequirements, payload: Record<string, unknown>, settling: boolean) {
    const terms = channelTerms(req), data = claimData(payload, req), current = await ledger();
    const channel = await options.transport.channel(data.channelId);
    if (!channel || channel.account !== data.payer || channel.destination !== terms.recipient ||
        hex(channel.publicKey) !== data.publicKey || drops(channel.amount) < terms.maximum) return fail("channel");
    const balance = drops(channel.balance, true), now = unixTimeToRippleTime(current.closeTime * 1000);
    if (channel.cancelAfter === undefined || channel.cancelAfter < now + (settling ? landingMargin : req.maxTimeoutSeconds + landingMargin) ||
        (channel.expiration !== undefined && (!settling || channel.expiration < now + landingMargin)) ||
        (!settling && (balance !== 0n || current.closeTime < terms.validAfter)) ||
        channel.settleDelay < Math.max(req.maxTimeoutSeconds + landingMargin, terms.delay)) return fail("channel_time");
    return { ...data, channel, current, balance };
  }

  async function uptoCreate(context: CreateContext) {
    const req = context.requirements, terms = channelTerms(req);
    const signer = options.signer ?? fail("wallet_unavailable"), claimSigner = options.claimSigner ?? fail("claim_signer");
    const publicKey = hex(claimSigner.publicKey);
    return serialized(async () => {
      const existing = await options.existingChannel?.(req);
      let channel = existing ? hex(existing, 32) : undefined;
      let signature: string;
      if (!channel) {
        const current = await ledger(), source = await account(signer.address);
        channel = hashes.hashPaymentChannel(signer.address, terms.recipient, source.sequence);
        signature = hex(await claimSigner.signClaim(channel, req.amount));
        if (!verifyClaim(channel, req.amount, signature, publicKey)) return fail("claim");
        const delay = Math.max(req.maxTimeoutSeconds + landingMargin, terms.delay) + 10;
        const tx = unsigned({ TransactionType: "PaymentChannelCreate", Account: signer.address, Destination: terms.recipient,
          Amount: req.amount, SettleDelay: delay, PublicKey: publicKey,
          CancelAfter: unixTimeToRippleTime((current.closeTime + req.maxTimeoutSeconds + landingMargin + 60) * 1000) },
        current, source.sequence, await fee(), req.maxTimeoutSeconds);
        const blob = await sign(signer, tx);
        const result = await options.transport.submit(blob, Number((tx as unknown as Record<string, unknown>).LastLedgerSequence));
        if (result.state !== "success" || result.hash.toUpperCase() !== hashes.hashSignedTx(blob).toUpperCase()) {
          throw new PaymentError("channel_open_pending", hashes.hashSignedTx(blob));
        }
      } else {
        signature = hex(await claimSigner.signClaim(channel, req.amount));
      }
      const payload = { channelId: channel, maxAmount: req.amount, signature, publicKey, payer: signer.address };
      await channelState(req, payload, false);
      return { payload };
    });
  }

  async function prepare(context: SettleContext) {
    if (context.phase !== undefined && context.phase !== "charge") return context.payment;
    const req = context.payment.accepted, payload = context.payment.payload;
    if (payload.settlementTransaction !== undefined) throw new PaymentError("invalid_upto_xrpl_payload_unexpected_settlement_transaction");
    const signer = options.settlementSigner ?? fail("settlement_signer");
    if (signer.address !== req.payTo) return fail("settlement_signer");
    const amount = context.amount ?? req.amount;
    const actual = drops(amount, true), maximum = drops(req.amount);
    if (actual > maximum) throw new PaymentError("invalid_upto_xrpl_payload_settlement_exceeds_amount");
    const state = await channelState(req, payload, true);
    const source = await account(signer.address);
    const tx = unsigned({
      TransactionType: "PaymentChannelClaim", Account: signer.address, Channel: state.channelId,
      Flags: closeFlag, ...(actual > state.balance ? {
        Balance: amount, Amount: req.amount, Signature: state.signature, PublicKey: state.publicKey,
      } : {}),
    }, state.current, source.sequence, await fee(), req.maxTimeoutSeconds, 20);
    const blob = await sign(signer, tx);
    return { ...context.payment, payload: { ...payload, settlementTransaction: blob } };
  }

  async function uptoValidate(context: VerifyContext, settling: boolean) {
    const req = context.payment.accepted, payload = context.payment.payload;
    if (!settling && payload.settlementTransaction !== undefined) throw new PaymentError("invalid_upto_xrpl_payload_unexpected_settlement_transaction");
    const state = await channelState(req, payload, settling);
    if (!settling) return state;
    const actual = drops(context.requirements.amount, true);
    if (actual > drops(req.amount)) throw new PaymentError("invalid_upto_xrpl_payload_settlement_exceeds_amount");
    if (payload.settlementTransaction === undefined) throw new PaymentError("invalid_upto_xrpl_missing_settlement_transaction");
    const blob = hex(payload.settlementTransaction), tx = decodeBlob(blob);
    fields(tx, ["TransactionType", "Account", "Channel", "Balance", "Amount", "Signature", "PublicKey", "Flags", "Fee",
      "Sequence", "LastLedgerSequence", "NetworkID", "SigningPubKey", "TxnSignature"]);
    if (tx.TransactionType !== "PaymentChannelClaim" || tx.Account !== req.payTo || hex(tx.Channel, 32) !== state.channelId.toUpperCase()) {
      return fail("settlement_transaction_mismatch");
    }
    checkNetwork(tx, id); flags(tx, closeFlag);
    if (actual > state.balance) {
      if (tx.Balance !== context.requirements.amount || tx.Amount !== req.amount ||
          hex(tx.Signature) !== state.signature || hex(tx.PublicKey) !== state.publicKey) return fail("settlement_transaction_mismatch");
    } else if ([tx.Balance, tx.Amount, tx.Signature, tx.PublicKey].some((value) => value !== undefined)) {
      return fail("settlement_transaction_mismatch");
    }
    if (drops(tx.Fee) > feeLimit) return fail("fee");
    const last = lastLedger(tx, state.current, req.maxTimeoutSeconds, 20);
    const source = await account(req.payTo), signer = signed(blob, tx);
    if (!authorized(source, signer) || uint32(tx.Sequence, "sequence") !== source.sequence) return fail("settlement_signer");
    const simulation = await options.transport.simulate(blob);
    if (simulation === "failed" || (simulation === "unavailable" &&
        drops(source.balance, true) < drops(tx.Fee))) return fail("simulation");
    return { ...state, blob, last, actual, fee: drops(tx.Fee) };
  }

  async function verify(context: VerifyContext) {
    if (scheme === "exact") return { isValid: true, payer: (await exactValidate(context)).payer };
    const result = await uptoValidate(context, false);
    return { isValid: true, payer: result.payer };
  }

  async function settle(context: SettleContext) {
    if (scheme === "exact") {
      const result = await exactValidate(context), key = options.network + ":tx:" + result.hash.toUpperCase();
      if (!await store.claim(key, result.current.index, result.last)) throw new PaymentError("duplicate_settlement");
      let submitted;
      try { submitted = await options.transport.submit(result.blob, result.last); }
      catch { return { success: false, transaction: result.hash, network: options.network, errorReason: "settlement_pending" }; }
      return submitted.state === "success" && submitted.hash.toUpperCase() === result.hash.toUpperCase()
        ? { success: true, transaction: result.hash, network: options.network, payer: result.payer }
        : { success: false, transaction: result.hash, network: options.network,
          errorReason: submitted.state === "pending" ? "settlement_pending" : "transaction_failed" };
    }
    const result = await uptoValidate(context, true);
    if (!("blob" in result)) return fail("missing_settlement_transaction");
    const key = options.network + ":channel:" + result.channelId.toUpperCase();
    const token = await store.claim(key, result.current.index, result.last);
    if (!token) throw new PaymentError("duplicate_settlement");
    const hash = hashes.hashSignedTx(result.blob);
    let submitted;
    try { submitted = await options.transport.submit(result.blob, result.last); }
    catch { return { success: false, transaction: hash, network: options.network, errorReason: "settlement_pending" }; }
    if (submitted.state === "failed") {
      await store.release(key, token);
      return { success: false, transaction: hash, network: options.network, errorReason: "transaction_failed" };
    }
    if (submitted.state !== "success" || submitted.hash.toUpperCase() !== hash.toUpperCase()) {
      return { success: false, transaction: hash, network: options.network, errorReason: "settlement_pending" };
    }
    if (result.actual > result.balance && delivery(submitted.metadata, context.requirements.payTo, result.fee) !== result.actual - result.balance) {
      return { success: false, transaction: hash, network: options.network, errorReason: "settlement_transfer_missing" };
    }
    return { success: true, transaction: hash, network: options.network, payer: result.payer, amount: context.requirements.amount };
  }

  return {
    scheme, network: options.network, defaultMethod: scheme === "exact" ? "sequence" : "default",
    methods: scheme === "exact" ? {
      sequence: { defaultFlow: "authorization", flows: ["authorization"] },
      ticketSequence: { defaultFlow: "authorization", flows: ["authorization"] },
    } : { default: { defaultFlow: "authorization", flows: ["authorization"] } },
    create: scheme === "exact" ? exactCreate : uptoCreate, verify, settle,
    ...(scheme === "upto" ? { prepareSettlement: prepare } : {}),
    async acceptSettlement(payment, settlement) {
      if (scheme === "exact" && settlement.success && typeof payment.payload.signedTxBlob === "string") {
        pending.delete(hashes.hashSignedTx(payment.payload.signedTxBlob));
      }
    },
  };
}
