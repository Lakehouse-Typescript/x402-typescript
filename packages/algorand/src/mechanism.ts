import {
  SignedTransaction, assignGroupID, computeGroupID, decodeUnsignedTransaction, encodeMsgpack, encodeUnsignedTransaction,
  encodeAddress, makeAssetTransferTxnWithSuggestedParamsFromObject, makePaymentTxnWithSuggestedParamsFromObject, signTransaction,
} from "algosdk";
import type { SuggestedParams, Transaction } from "algosdk";
import { MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, Network, PaymentRequirements, SettlementStore, VerifyContext } from "x402-typescript-core";
import { address, base64, decodeGroup, fail, genesis, networkFor, same, terms } from "./codec.js";
import type { AlgorandTransport } from "./transport.js";

export interface AlgorandSigner {
  address: string;
  sign(transaction: Transaction): Promise<Uint8Array>;
}

export function algorandSecretKeySigner(secretKey: Uint8Array): AlgorandSigner {
  if (secretKey.length !== 64) return fail("key");
  const key = Uint8Array.from(secretKey), signer = encodeAddress(key.slice(32));
  return { address: signer, async sign(transaction) { return signTransaction(transaction, key).blob; } };
}

export interface AlgorandOptions {
  network: Network;
  genesisHash: string;
  transport: AlgorandTransport;
  signer?: AlgorandSigner;
  feeSigner?: AlgorandSigner;
  maxSponsorFee?: string;
  roundDurationMs?: number;
  store?: SettlementStore;
  confirmationTimeoutMs?: number;
  pollIntervalMs?: number;
}

function signedBy(original: Uint8Array, result: Uint8Array): SignedTransaction {
  try {
    const signed = decodeGroup([base64(result)])[0]!;
    if (!same(encodeUnsignedTransaction(signed.txn), original) ||
        !(signed.sig || signed.msig || signed.lsig || signed.pqsig)) return fail("signature");
    return signed;
  } catch { return fail("signature"); }
}

export function algorandExact(options: AlgorandOptions): Mechanism {
  const genesisBytes = genesis(options.genesisHash);
  const feeSigner = options.feeSigner;
  const feeAddress = feeSigner ? address(feeSigner.address) : undefined;
  const maxFee = options.maxSponsorFee ?? "10000";
  if (!/^(0|[1-9][0-9]{0,19})$/.test(maxFee) || BigInt(maxFee) >= 1n << 64n ||
      networkFor(genesisBytes) !== options.network) return fail("configuration");
  const roundDuration = options.roundDurationMs ?? 3300, timeout = options.confirmationTimeoutMs ?? 30_000;
  const interval = options.pollIntervalMs ?? 1000;
  if (!Number.isSafeInteger(roundDuration) || roundDuration < 1000 || !Number.isSafeInteger(timeout) || timeout < 1 ||
      !Number.isSafeInteger(interval) || interval < 1) return fail("configuration");
  const store = options.store ?? new MemorySettlementStore();
  const maxRounds = (req: PaymentRequirements) => Math.min(1000, Math.ceil(req.maxTimeoutSeconds * 1000 / roundDuration) + 2);

  async function params(): Promise<SuggestedParams> {
    const p = await options.transport.params();
    if (!same(p.genesisHash, genesisBytes)) return fail("network");
    return p;
  }

  async function sign(signer: AlgorandSigner, transaction: Transaction): Promise<SignedTransaction> {
    if (transaction.sender.toString() !== address(signer.address)) return fail("signer");
    const original = Uint8Array.from(encodeUnsignedTransaction(transaction));
    return signedBy(original, await signer.sign(transaction));
  }

  async function check(context: VerifyContext) {
    const req = context.requirements, t = terms(req, options.network), payload = context.payment.payload;
    const group = decodeGroup(payload.paymentGroup), index = payload.paymentIndex;
    if (typeof index !== "number" || !Number.isSafeInteger(index) || index < 0 || index >= group.length) return fail("index");
    const payment = group[index]!.txn, transfer = payment.assetTransfer;
    if (payment.type !== "axfer" || !transfer || transfer.assetIndex !== t.asset || transfer.amount !== t.value ||
        transfer.receiver.toString() !== t.recipient || transfer.assetSender || transfer.closeRemainderTo || payment.rekeyTo) return fail("transfer");
    if (t.feePayer && payment.sender.toString() === t.feePayer) return fail("fee_payer");
    const txid = payment.txID(), key = "algorand:" + options.network + ":" + txid;
    const previouslySubmitted = await store.reference(key) === txid;
    await params();
    const round = await options.transport.round();
    const ungrouped = group.map(({ txn }) => {
      const copy = decodeUnsignedTransaction(encodeUnsignedTransaction(txn));
      delete copy.group;
      return copy;
    });
    const groupId = computeGroupID(ungrouped);
    let totalFee = 0n;
    const feeIndexes: number[] = [];
    for (const [index, item] of group.entries()) {
      const tx = item.txn;
      if (!same(tx.genesisHash, genesisBytes) || tx.firstValid > round + 1n || (!previouslySubmitted && tx.lastValid < round) ||
          tx.lastValid < tx.firstValid || tx.lastValid - tx.firstValid > 1000n ||
          ((group.length > 1 || tx.group) && !same(tx.group, groupId))) return fail("group");
      const isSigned = !!(item.sig || item.msig || item.lsig || item.pqsig);
      if (tx.sender.toString() === feeAddress && t.feePayer !== feeAddress) return fail("fee_payer");
      if (t.feePayer && tx.sender.toString() === t.feePayer) {
        if (!feeSigner || feeAddress !== t.feePayer || isSigned || item.sgnr || tx.type !== "pay" || !tx.payment ||
            tx.payment.amount !== 0n || tx.payment.closeRemainderTo || tx.rekeyTo) return fail("fee_payer");
        totalFee += tx.fee;
        if (totalFee > BigInt(maxFee)) return fail("fee_payer");
        feeIndexes.push(index);
      } else {
        if (!isSigned) return fail("signature");
      }
    }
    async function signedGroup(): Promise<SignedTransaction[]> {
      const result = [...group];
      for (const index of feeIndexes) result[index] = await sign(feeSigner!, group[index]!.txn);
      return result;
    }
    const retention = Math.ceil(Math.max(0, Number(payment.lastValid - round) + 2) * roundDuration * 2 / 1000);
    return { signedGroup, txid, key, retention, payer: payment.sender.toString(), expired: group.some(({ txn }) => txn.lastValid < round) };
  }

  async function confirm(txid: string): Promise<"confirmed" | "pending" | "failed"> {
    const deadline = Date.now() + timeout;
    for (;;) {
      try {
        const status = await options.transport.status(txid);
        if (status !== "pending") return status;
      } catch { /* The node may still be indexing. */ }
      if (Date.now() >= deadline) return "pending";
      await new Promise<void>((resolve) => setTimeout(resolve, Math.min(interval, deadline - Date.now())));
    }
  }

  async function simulate(group: readonly SignedTransaction[]) {
    try { await options.transport.simulate(group); }
    catch (error) {
      if (error instanceof PaymentError) throw error;
      return fail("simulation");
    }
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(feeAddress ? { signerAddresses: [feeAddress], supportedExtra: { default: { feePayer: feeAddress } } } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.signer) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network), signer = options.signer, payer = address(signer.address);
      if (t.feePayer === payer) return fail("fee_payer");
      const p = await params(), rounds = BigInt(maxRounds(context.requirements));
      const first = BigInt(p.firstValid), suggested: SuggestedParams = { ...p, firstValid: first,
        lastValid: first + rounds };
      const transfer = makeAssetTransferTxnWithSuggestedParamsFromObject({ sender: payer, receiver: t.recipient,
        amount: t.value, assetIndex: t.asset, suggestedParams: t.feePayer ? { ...suggested, flatFee: true, fee: 0 } : suggested });
      if (!t.feePayer) {
        const signed = await sign(signer, transfer);
        return { payload: { paymentIndex: 0, paymentGroup: [base64(encodeMsgpack(signed))] } };
      }
      const fee = BigInt(p.minFee) * 2n;
      const feeTx = makePaymentTxnWithSuggestedParamsFromObject({ sender: t.feePayer, receiver: t.feePayer, amount: 0n,
        suggestedParams: { ...suggested, flatFee: true, fee } });
      assignGroupID([feeTx, transfer]);
      const signed = await sign(signer, transfer);
      return { payload: { paymentIndex: 1, paymentGroup: [
        base64(encodeMsgpack(new SignedTransaction({ txn: feeTx }))), base64(encodeMsgpack(signed)),
      ] } };
    },
    async verify(context) {
      const checked = await check(context);
      // A buyer whose payment was pending sends it again. Settling it then reports the outcome.
      if (await store.reference(checked.key) !== undefined) {
        if (!await store.isPending(checked.key, Math.floor(Date.now() / 1000))) throw new PaymentError("duplicate_settlement");
      } else await simulate(await checked.signedGroup());
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      const checked = await check(context), { key } = checked;
      const until = Math.floor(Date.now() / 1000) + Math.max(context.requirements.maxTimeoutSeconds, checked.retention) + 120;
      const claim = await store.claim(key, Math.floor(Date.now() / 1000), until);
      if (!claim) {
        const resumed = await store.resume(key, Math.floor(Date.now() / 1000));
        if (!resumed) throw new PaymentError("duplicate_settlement");
        const status = await confirm(checked.txid);
        if (status === "pending") await store.markPending(key, resumed, checked.txid);
        return status === "confirmed" ? { success: true, transaction: checked.txid, network: options.network, payer: checked.payer }
          : { success: false, transaction: checked.txid, network: options.network,
            errorReason: status === "pending" ? "settlement_pending" : "invalid_transaction_state" };
      }
      if (checked.expired) { await store.release(key, claim); return fail("group"); }
      let signed: SignedTransaction[];
      try { signed = await checked.signedGroup(); await simulate(signed); }
      catch (error) { await store.release(key, claim); throw error; }
      await store.markPending(key, claim, checked.txid);
      try { await options.transport.submit(signed.map((tx) => encodeMsgpack(tx))); }
      catch { /* The transaction may already have reached the node. */ }
      const status = await confirm(checked.txid);
      if (status !== "pending" && !await store.resume(key, Math.floor(Date.now() / 1000))) throw new PaymentError("duplicate_settlement");
      return status === "confirmed" ? { success: true, transaction: checked.txid, network: options.network, payer: checked.payer }
        : { success: false, transaction: checked.txid, network: options.network,
          errorReason: status === "pending" ? "settlement_pending" : "invalid_transaction_state" };
    },
  };
}
