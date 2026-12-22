import type { ClientWithCoreApi, SuiClientTypes } from "@mysten/sui/client";
import { TransactionError } from "@mysten/sui/client";
import type { Signer } from "@mysten/sui/cryptography";
import { Transaction, TransactionDataBuilder } from "@mysten/sui/transactions";
import { fromBase58 } from "@mysten/sui/utils";
import { isValidTransactionSignature } from "@mysten/sui/verify";
import { canonical, PaymentError } from "@x402-typescript/core";
import type { Mechanism, Network, VerifyContext } from "@x402-typescript/core";
import { address, amount, checkSponsor, coinType, decode, encode, expiration, fail, SUI, terms } from "./codec.js";
import type { SuiTransactionData } from "./codec.js";
import { MemorySuiSettlementStore } from "./store.js";
import type { SuiSettlementStore } from "./store.js";

export type SuiSigner = Pick<Signer, "toSuiAddress" | "signTransaction">;
export type SuiExpiration = NonNullable<SuiTransactionData["expiration"]>;

export interface SuiGasStationRequest {
  url: string;
  transactionKind: string;
  sender: string;
  expiration: SuiExpiration;
}

export interface SuiOptions {
  network: Network;
  chainIdentifier: string;
  client: ClientWithCoreApi;
  signer?: SuiSigner;
  sponsor?: SuiSigner;
  maxSponsorGas?: string;
  maxSponsorGasPrice?: string;
  gasBudget?: string;
  gasStation?: (request: SuiGasStationRequest) => Promise<string>;
  authorizeSponsorGas?: (transaction: Uint8Array, gas: SuiTransactionData["gasData"]) => boolean | Promise<boolean>;
  store?: SuiSettlementStore;
  confirmationTimeoutMs?: number;
}

export function suiHttpGasStation(options: {
  allow: (url: URL) => boolean;
  fetch?: typeof fetch;
}): (request: SuiGasStationRequest) => Promise<string> {
  return async ({ url, ...body }) => {
    const target = new URL(url);
    if (!["https:", "http:"].includes(target.protocol) || target.username || target.password || !options.allow(target)) {
      return fail("gas_station");
    }
    const response = await (options.fetch ?? fetch)(target, {
      method: "POST", redirect: "error", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    if (!response.ok) return fail("gas_station");
    const result: unknown = await response.json();
    if (!result || typeof result !== "object" || !("transaction" in result) || typeof result.transaction !== "string") return fail("gas_station");
    return result.transaction;
  };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

function readTransaction(bytes: Uint8Array): SuiTransactionData {
  try {
    const transaction = Transaction.from(bytes);
    const data = transaction.getData();
    const rebuilt = TransactionDataBuilder.restore(data).build();
    if (!sameBytes(rebuilt, bytes)) return fail("transaction");
    return data;
  } catch { return fail("transaction"); }
}

function effects(result: SuiClientTypes.TransactionResult<{ balanceChanges: true }>, recipient: string, asset: string, expected: bigint): boolean {
  if (result.$kind !== "Transaction") return false;
  const transaction = result.Transaction;
  if (!transaction.status.success || !Array.isArray(transaction.balanceChanges)) return false;
  let total = 0n;
  for (const change of transaction.balanceChanges) {
    if (address(change.address) === recipient && coinType(change.coinType) === asset) {
      if (!/^-?(0|[1-9][0-9]*)$/.test(change.amount) || change.amount.length > 40) return false;
      total += BigInt(change.amount);
    }
  }
  return total === expected;
}

export function suiExact(options: SuiOptions): Mechanism {
  if (!/^sui:[-_a-zA-Z0-9]{1,32}$/.test(options.network)) return fail("network");
  try { if (fromBase58(options.chainIdentifier).length !== 32) return fail("chain"); } catch { return fail("chain"); }
  const sponsor = options.sponsor;
  const sponsorAddress = sponsor ? address(sponsor.toSuiAddress()) : undefined;
  const ceiling = amount(options.maxSponsorGas ?? "50000000");
  const priceCeiling = options.maxSponsorGasPrice === undefined ? undefined : amount(options.maxSponsorGasPrice);
  const defaultBudget = amount(options.gasBudget ?? "50000000");
  const timeout = options.confirmationTimeoutMs ?? 30_000;
  if (!Number.isSafeInteger(timeout) || timeout < 1) return fail("configuration");
  const store = options.store ?? new MemorySuiSettlementStore();

  async function state() {
    const [chain, system] = await Promise.all([
      options.client.core.getChainIdentifier(), options.client.core.getCurrentSystemState(),
    ]);
    const epoch = Number(system.systemState.epoch);
    if (chain.chainIdentifier !== options.chainIdentifier || !Number.isSafeInteger(epoch) || epoch < 0 ||
        epoch >= Number.MAX_SAFE_INTEGER - 2) return fail("network");
    return epoch;
  }

  async function coins(owner: string, type: string, needed: bigint): Promise<SuiClientTypes.Coin[]> {
    const selected: SuiClientTypes.Coin[] = [];
    const seen = new Set<string>(), cursors = new Set<string>();
    let sum = 0n, cursor: string | null = null;
    do {
      const page: SuiClientTypes.ListCoinsResponse = await options.client.core.listCoins({ owner, coinType: type, limit: 100, cursor });
      for (const coin of page.objects) {
        const id = address(coin.objectId);
        if (seen.has(id) || coin.owner.$kind !== "AddressOwner" || address(coin.owner.AddressOwner) !== owner ||
            !/^(0|[1-9][0-9]*)$/.test(coin.balance) ||
            coinType(coin.type) !== coinType("0x2::coin::Coin<" + type + ">")) return fail("coins");
        seen.add(id);
        const balance = BigInt(coin.balance);
        if (balance > 0n) { selected.push(coin); sum += balance; }
        if (sum >= needed) return selected;
        if (selected.length >= 256) return fail("insufficient_coins");
      }
      cursor = page.hasNextPage ? page.cursor : null;
      if (page.hasNextPage && (!cursor || cursors.has(cursor) || cursors.size >= 100)) return fail("coins");
      if (cursor) cursors.add(cursor);
    } while (cursor);
    return fail("insufficient_coins");
  }

  async function signature(bytes: Uint8Array, sig: string, owner: string): Promise<void> {
    try {
      if (!await isValidTransactionSignature(bytes, sig, { client: options.client, address: owner, checkAddressAliases: true })) return fail("signature");
    } catch { return fail("signature"); }
  }

  async function create(context: Parameters<NonNullable<Mechanism["create"]>>[0]) {
    if (context.version !== 2) return fail("version");
    const req = context.requirements, t = terms(req, options.network);
    const signer = options.signer ?? fail("wallet_unavailable");
    const sender = address(signer.toSuiAddress());
    if (sender === t.recipient) return fail("self_transfer");
    const epoch = await state();
    const random = new Uint32Array(1);
    crypto.getRandomValues(random);
    const exp: SuiExpiration = { $kind: "ValidDuring", ValidDuring: {
      minEpoch: String(epoch), maxEpoch: String(epoch + 1), minTimestamp: null, maxTimestamp: null,
      chain: options.chainIdentifier, nonce: random[0]!,
    } };
    const tx = new Transaction();
    tx.setSender(sender);
    tx.setExpiration(exp);
    if (t.nonce) tx.pure(t.nonce);
    const sponsored = !!(t.station || t.feePayer);
    const budget = t.maxGas && t.maxGas < defaultBudget ? t.maxGas : defaultBudget;
    if (!sponsored && t.asset === SUI) {
      const gasCoins = await coins(sender, SUI, t.value + budget);
      tx.setGasPayment(gasCoins.map(({ objectId, version, digest }) => ({ objectId, version, digest })));
      const [payment] = tx.splitCoins(tx.gas, [t.value]);
      tx.transferObjects([payment!], tx.pure.address(t.recipient));
    } else {
      const paymentCoins = await coins(sender, t.asset, t.value);
      const [first, ...rest] = paymentCoins;
      const source = tx.objectRef(first!);
      if (rest.length) tx.mergeCoins(source, rest.map((coin) => tx.objectRef(coin)));
      const [payment] = tx.splitCoins(source, [t.value]);
      tx.transferObjects([payment!], tx.pure.address(t.recipient));
      if (!sponsored) {
        const gasCoins = await coins(sender, SUI, budget);
        tx.setGasPayment(gasCoins.map(({ objectId, version, digest }) => ({ objectId, version, digest })));
      }
    }

    let bytes: Uint8Array;
    if (t.station) {
      if (!options.gasStation) return fail("gas_station");
      const kind = await tx.build({ onlyTransactionKind: true });
      const result = await options.gasStation({ url: t.station, transactionKind: encode(kind), sender, expiration: exp });
      bytes = decode(result, 196_608);
      const actual = readTransaction(bytes);
      const kindReturned = await Transaction.from(bytes).build({ onlyTransactionKind: true });
      if (!sameBytes(kind, kindReturned) || actual.sender !== sender ||
          canonical(actual.expiration) !== canonical(exp) || !actual.gasData.owner ||
          actual.gasData.owner === sender || (t.feePayer && actual.gasData.owner !== t.feePayer)) return fail("gas_station");
      expiration(actual, options.chainIdentifier, epoch);
      checkSponsor(actual, t.maxGas ?? defaultBudget, true);
    } else {
      const price = (await options.client.core.getReferenceGasPrice()).referenceGasPrice;
      amount(price);
      tx.setGasPrice(price);
      tx.setGasBudget(budget);
      tx.setGasOwner(t.feePayer ?? sender);
      if (t.feePayer) {
        if (t.feePayer === sender) return fail("sponsorship_rejected");
        tx.setGasPayment([]);
      }
      bytes = await tx.build();
    }
    const signed = await signer.signTransaction(bytes);
    await signature(bytes, signed.signature, sender);
    return { payload: { transaction: encode(bytes), signature: signed.signature } };
  }

  async function offline(context: VerifyContext) {
    const t = terms(context.requirements, options.network);
    const payload = context.payment.payload;
    const bytes = decode(payload.transaction, 196_608);
    const data = readTransaction(bytes);
    const sender = address(data.sender), owner = address(data.gasData.owner);
    if (sender === t.recipient || (t.feePayer && owner !== t.feePayer)) return fail("sponsorship_rejected");
    const epoch = await state();
    const maxEpoch = expiration(data, options.chainIdentifier, epoch);
    if (t.nonce && !data.inputs.some((input) => input.$kind === "Pure" && input.Pure.bytes === encode(t.nonce!))) return fail("nonce");
    const signatures = typeof payload.signature === "string" ? [payload.signature] : payload.signature;
    if (!Array.isArray(signatures) || signatures.some((value) => typeof value !== "string" || value.length > 16_384)) return fail("signature");
    const sponsored = !!sponsorAddress && owner === sponsorAddress && owner !== sender;
    if (sponsored) {
      checkSponsor(data, t.maxGas && t.maxGas < ceiling ? t.maxGas : ceiling, !!options.authorizeSponsorGas);
      const reference = priceCeiling ?? 2n * amount((await options.client.core.getReferenceGasPrice()).referenceGasPrice);
      if (amount(String(data.gasData.price)) > reference) return fail("sponsorship_rejected");
      if (data.gasData.payment?.length && !await options.authorizeSponsorGas?.(bytes, data.gasData)) {
        return fail("sponsorship_rejected");
      }
    }
    if (signatures.length !== (owner === sender || sponsored ? 1 : 2)) return fail("signature");
    await signature(bytes, signatures[0] as string, sender);
    if (owner !== sender && !sponsored) await signature(bytes, signatures[1] as string, owner);
    const digest = TransactionDataBuilder.getDigestFromBytes(bytes);
    return { ...t, bytes, sender, owner, signatures: signatures as string[], sponsored, epoch, maxEpoch, digest };
  }

  type Checked = Awaited<ReturnType<typeof offline>>;
  const key = (digest: string) => "sui:" + options.network + ":" + digest;

  async function lookup(digest: string): Promise<SuiClientTypes.TransactionResult<{ balanceChanges: true }> | undefined> {
    try {
      const result = await options.client.core.getTransaction({ digest, include: { balanceChanges: true } });
      const actual = result.$kind === "Transaction" ? result.Transaction : result.FailedTransaction;
      if (actual.digest !== digest) return fail("transaction");
      return result;
    } catch (error) {
      if (error instanceof TransactionError && error.reason === "notFound") return undefined;
      throw error;
    }
  }

  async function simulate(checked: Checked) {
    const result = await options.client.core.simulateTransaction({
      transaction: checked.bytes, include: { balanceChanges: true }, checksEnabled: true, doGasSelection: false,
    });
    if (result.gasPaymentMocked || !effects(result, checked.recipient, checked.asset, checked.value)) return fail("transfer_mismatch");
  }

  function settlement(checked: Checked, result: SuiClientTypes.TransactionResult<{ balanceChanges: true }>) {
    if (!effects(result, checked.recipient, checked.asset, checked.value)) {
      return { success: false, transaction: checked.digest, network: options.network, errorReason: "settlement_effects_mismatch" };
    }
    return { success: true, transaction: checked.digest, network: options.network, payer: checked.sender, amount: String(checked.value) };
  }

  async function pending(checked: Checked, token: string) {
    await store.markPending(key(checked.digest), token);
    return { success: false, transaction: checked.digest, network: options.network, errorReason: "settlement_pending" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(sponsorAddress ? { signerAddresses: [sponsorAddress], supportedExtra: { default: { feePayer: sponsorAddress, maxGasBudget: String(ceiling) } } } : {}),
    create,
    async verify(context) {
      const checked = await offline(context);
      const existing = await lookup(checked.digest);
      if (existing) {
        if (!await store.isPending(key(checked.digest), checked.epoch)) return fail("already_executed");
        if (!effects(existing, checked.recipient, checked.asset, checked.value)) return fail("transfer_mismatch");
      } else await simulate(checked);
      return { isValid: true, payer: checked.sender };
    },
    async settle(context) {
      const checked = await offline(context);
      const claimKey = key(checked.digest);
      const token = await store.claim(claimKey, checked.epoch, checked.maxEpoch + 1);
      if (!token) {
        const resumed = await store.resume(claimKey, checked.epoch);
        if (!resumed) throw new PaymentError("duplicate_settlement");
        try {
          const existing = await lookup(checked.digest);
          if (existing) return settlement(checked, existing);
        } catch { /* The node may still be indexing. */ }
        return pending(checked, resumed);
      }
      let signatures = checked.signatures;
      try {
        if (await lookup(checked.digest)) return fail("already_executed");
        await simulate(checked);
        if (checked.sponsored) {
          const payer = sponsor ?? fail("sponsor_rejected");
          const signed = await payer.signTransaction(checked.bytes);
          await signature(checked.bytes, signed.signature, checked.owner);
          signatures = [...signatures, signed.signature];
        }
      } catch (error) {
        await store.release(claimKey, token);
        throw error;
      }
      try {
        const submitted = await options.client.core.executeTransaction({
          transaction: checked.bytes, signatures, include: { balanceChanges: true },
        });
        const actual = submitted.$kind === "Transaction" ? submitted.Transaction : submitted.FailedTransaction;
        if (actual.digest !== checked.digest) throw new Error("Unexpected transaction digest");
        const final = await options.client.core.waitForTransaction({
          digest: checked.digest, include: { balanceChanges: true }, timeout,
        });
        const finalized = final.$kind === "Transaction" ? final.Transaction : final.FailedTransaction;
        if (finalized.digest !== checked.digest) throw new Error("Unexpected transaction digest");
        return settlement(checked, final);
      } catch {
        try {
          const existing = await lookup(checked.digest);
          if (existing) return settlement(checked, existing);
        } catch { /* The outcome is still unknown. */ }
        return pending(checked, token);
      }
    },
  };
}
