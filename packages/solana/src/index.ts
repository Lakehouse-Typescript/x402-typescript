import {
  ComputeBudgetProgram, Connection, Keypair, PublicKey, SystemProgram,
  TransactionInstruction, TransactionMessage, VersionedTransaction,
} from "@solana/web3.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction, createTransferCheckedInstruction,
  associatedTokenAddress, hasTransferFee, mintDecimals,
} from "./token.js";
import { PaymentError, isObject, randomHex, sha256 } from "x402-typescript-core";
import type {
  CreateContext, Mechanism, Network, PaymentRequirements, ProofStore, Settlement, SettlementStore, SettleContext, VerifyContext,
} from "x402-typescript-core";
import { broadcast, landed, solanaSettlementStore } from "./settlement.js";
import { Buffer } from "buffer";
import bs58 from "bs58";
import nacl from "tweetnacl";

const memoProgram = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const lighthouse = new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95");
const maximum = (1n << 64n) - 1n;
const isolated = "invalid_exact_svm_payload_transaction_fee_payer_transferring_funds";
const budget = "invalid_exact_svm_payload_transaction_instructions_compute_";

export interface SolanaSigner {
  address: PublicKey;
  sign(transaction: VersionedTransaction): Promise<VersionedTransaction>;
}

export function keypairSigner(keypair: Keypair): SolanaSigner {
  return {
    address: keypair.publicKey,
    async sign(transaction) { transaction.sign([keypair]); return transaction; },
  };
}

export interface SolanaOptions {
  network: Network;
  connection: Connection;
  wallet?: SolanaSigner;
  sponsor?: SolanaSigner;
  store?: ProofStore | SettlementStore;
  maxSplits?: number;
  ataCreationSponsored?: boolean;
  authorizeAtaCreation?: (owner: string, mint: string) => Promise<boolean>;
  maxComputeUnits?: number;
  maxPriorityFeeMicroLamports?: bigint;
}

interface Leg { owner: PublicKey; amount: bigint; ata: boolean }

function fail(code: string): never { throw new PaymentError(code); }
function key(value: unknown): PublicKey {
  try { if (typeof value !== "string") throw new Error(); return new PublicKey(value); }
  catch { return fail("invalid_solana_address"); }
}
function amount(value: unknown): bigint {
  if (typeof value !== "string" || !/^[1-9][0-9]*$/.test(value)) return fail("invalid_exact_svm_splits_invalid");
  const n = BigInt(value);
  if (n > maximum) return fail("invalid_exact_svm_splits_invalid");
  return n;
}
function terms(req: PaymentRequirements, maxSplits: number, sponsored: boolean): { fee: PublicKey; legs: Leg[]; memo?: string } {
  const extra = req.extra ?? {};
  if (extra.feePayer === undefined) return fail("invalid_exact_svm_payload_missing_fee_payer");
  const fee = key(extra.feePayer);
  const total = amount(req.amount);
  const splits = extra.splits ?? [];
  if (!Array.isArray(splits) || splits.length > 8) return fail("invalid_exact_svm_splits_invalid");
  if (splits.length > maxSplits) return fail("split_count_exceeded");
  if (extra.ataCreationRequired !== undefined && typeof extra.ataCreationRequired !== "boolean") return fail("invalid_exact_svm_splits_invalid");
  const primary: Leg = { owner: key(req.payTo), amount: total, ata: extra.ataCreationRequired === true };
  const legs: Leg[] = [primary];
  for (const split of splits) {
    if (!isObject(split) || (split.ataCreationRequired !== undefined && typeof split.ataCreationRequired !== "boolean") ||
        (split.memo !== undefined && (typeof split.memo !== "string" || Buffer.byteLength(split.memo) > 566))) {
      return fail("invalid_exact_svm_splits_invalid");
    }
    let owner: PublicKey;
    try { owner = key(split.payTo); } catch { return fail("invalid_exact_svm_splits_invalid"); }
    if (legs.some((leg) => leg.owner.equals(owner))) return fail("invalid_exact_svm_splits_invalid");
    const n = amount(split.amount);
    primary.amount -= n;
    legs.push({ owner, amount: n, ata: split.ataCreationRequired === true });
  }
  if (primary.amount <= 0n) return fail("split_remainder_not_positive");
  if (!sponsored && legs.some((leg) => leg.ata)) return fail("split_ata_creation_not_authorized");
  if (extra.memo !== undefined && (typeof extra.memo !== "string" || Buffer.byteLength(extra.memo) > 256)) return fail("invalid_exact_svm_payload_memo");
  return { fee, legs, ...(typeof extra.memo === "string" ? { memo: extra.memo } : {}) };
}

export function solanaExact(options: SolanaOptions): Mechanism {
  const { connection, network, wallet, sponsor } = options;
  const store = options.store && solanaSettlementStore(options.store);
  if (!/^solana:[1-9A-HJ-NP-Za-km-z]{32}$/.test(network)) fail("invalid_network");
  const maxSplits = options.maxSplits ?? 0;
  const sponsored = options.ataCreationSponsored === true;
  const maxCompute = options.maxComputeUnits ?? 400_000;
  const maxPrice = options.maxPriorityFeeMicroLamports ?? 5_000_000n;
  if (!Number.isInteger(maxSplits) || maxSplits < 0 || maxSplits > 8 || maxCompute < 1 || maxCompute > 1_400_000 ||
      maxPrice < 0n || (sponsored && !options.authorizeAtaCreation) || (sponsor && !store)) fail("invalid_solana_configuration");

  async function chain(): Promise<void> {
    if ((await connection.getGenesisHash()).slice(0, 32) !== network.slice(7)) fail("invalid_network");
  }
  async function mintInfo(req: PaymentRequirements) {
    if (req.network !== network || req.scheme !== "exact") return fail("invalid_network");
    const mint = key(req.asset);
    const account = await connection.getAccountInfo(mint, "confirmed");
    if (!account) return fail("invalid_solana_mint");
    const program = account.owner;
    if (!program.equals(TOKEN_PROGRAM_ID) && !program.equals(TOKEN_2022_PROGRAM_ID)) return fail("invalid_solana_mint");
    const decimals = mintDecimals(account.data, program);
    if (hasTransferFee(account.data)) return fail("invalid_solana_mint");
    return { mint, program, decimals };
  }
  function ata(owner: PublicKey, mint: PublicKey, program: PublicKey): PublicKey {
    return associatedTokenAddress(mint, owner, program);
  }
  async function create({ requirements: req }: CreateContext) {
    if (!wallet) return fail("payment_wallet_unavailable");
    await chain();
    const parsed = terms(req, 8, true), versions = req.extra?.transactionVersions === undefined ? [0] : req.extra.transactionVersions;
    if (!Array.isArray(versions) || !versions.every((version) => version === 0 || version === 1) || !versions.includes(0)) return fail("unsupported_transaction_version");
    if (parsed.fee.equals(wallet.address)) return fail("invalid_exact_svm_payload_transaction_fee_payer_transferring_funds");
    const { mint, program, decimals } = await mintInfo(req);
    const source = ata(wallet.address, mint, program);
    const instructions: TransactionInstruction[] = [], memo = Buffer.from(parsed.memo ?? randomHex(16), "utf8");
    for (const leg of parsed.legs) {
      if (leg.ata && !(await connection.getAccountInfo(ata(leg.owner, mint, program), "confirmed"))?.owner.equals(program)) {
        instructions.push(createAssociatedTokenAccountIdempotentInstruction(
          parsed.fee, ata(leg.owner, mint, program), leg.owner, mint, program, ASSOCIATED_TOKEN_PROGRAM_ID,
        ));
      }
    }
    // The sponsor pays the priority fee on the requested limit, so request only what this payment needs.
    const units = 20_000 + 15_000 * (parsed.legs.length - 1) + 40_000 * instructions.length + 400 * Math.max(0, memo.length - 32);
    instructions.unshift(ComputeBudgetProgram.setComputeUnitLimit({ units: Math.min(units, maxCompute) }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: maxPrice < 1n ? maxPrice : 1n }));
    for (const leg of parsed.legs) instructions.push(createTransferCheckedInstruction(
      source, mint, ata(leg.owner, mint, program), wallet.address, leg.amount, decimals, [], program,
    ));
    instructions.push(new TransactionInstruction({ programId: memoProgram, keys: [], data: memo }));
    let blockhash: string | undefined;
    try { if (typeof req.extra?.recentBlockhash === "string") blockhash = key(req.extra.recentBlockhash).toBase58(); } catch { /* Fetch a current blockhash. */ }
    blockhash ??= (await connection.getLatestBlockhash("confirmed")).blockhash;
    const message = new TransactionMessage({ payerKey: parsed.fee, recentBlockhash: blockhash, instructions }).compileToV0Message();
    const tx = await wallet.sign(new VersionedTransaction(message));
    const bytes = tx.serialize();
    if (bytes.length > 1232) return fail("invalid_exact_svm_payload_transaction_size_exceeded");
    return { payload: { transaction: Buffer.from(bytes).toString("base64") } };
  }
  async function inspect({ requirements: req, payment }: VerifyContext) {
    if (!sponsor) return fail("payment_wallet_unavailable");
    await chain();
    const parsed = terms(req, maxSplits, sponsored);
    if (!parsed.fee.equals(sponsor.address)) return fail("invalid_exact_svm_fee_payer_not_managed_by_facilitator");
    const encoded = payment.payload.transaction, malformed = "invalid_exact_svm_payload_transaction_could_not_be_decoded";
    if (typeof encoded !== "string" || encoded.length > 5464 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return fail(malformed);
    const bytes = Buffer.from(encoded, "base64");
    if (bytes.toString("base64") !== encoded) return fail(malformed);
    // A version 1 transaction starts with its message; earlier formats put the signatures first.
    const prefix = bytes[0]! < 0x80 ? bytes[1 + bytes[0]! * 64] ?? 0 : bytes[0]!;
    if (prefix > 0x80) return fail("unsupported_transaction_version");
    if (bytes.length > 1232) return fail("invalid_exact_svm_payload_transaction_size_exceeded");
    let tx: VersionedTransaction;
    try { tx = VersionedTransaction.deserialize(bytes); } catch { return fail(malformed); }
    if (tx.version !== 0) return fail("unsupported_transaction_version");
    const message = tx.message;
    if (!message.staticAccountKeys[0]?.equals(parsed.fee)) return fail("invalid_exact_svm_fee_payer_mismatch");
    if (message.header.numRequiredSignatures > 2) return fail("invalid_exact_svm_payload_excessive_signers");
    const payer = message.staticAccountKeys[1] ?? fail(malformed);
    if (payer.equals(parsed.fee)) return fail(isolated);
    if (message.header.numRequiredSignatures !== 2 || !tx.signatures[0]?.every((byte) => byte === 0) || !tx.signatures[1] ||
        !nacl.sign.detached.verify(message.serialize(), tx.signatures[1], payer.toBytes())) {
      return fail("invalid_exact_svm_payload_signature_invalid");
    }
    const lookup = await Promise.all(message.addressTableLookups.map(async ({ accountKey }) => {
      const table = (await connection.getAddressLookupTable(accountKey)).value;
      return table ?? fail("smart_wallet_alt_resolution_not_available");
    }));
    const keys = message.getAccountKeys({ addressLookupTableAccounts: lookup });
    const { mint, program, decimals } = await mintInfo(req);
    const dests = parsed.legs.map((leg) => ata(leg.owner, mint, program));
    let stage = 0, transfers = 0, memoCount = 0;
    let source: PublicKey | undefined;
    const created = new Set<number>();
    for (const ix of message.compiledInstructions) {
      const programId = keys.get(ix.programIdIndex) ?? fail(malformed);
      const accounts = ix.accountKeyIndexes.map((index) => keys.get(index) ?? fail(malformed));
      const data = Buffer.from(ix.data);
      const hasFee = accounts.some((account) => account.equals(parsed.fee));
      if (programId.equals(parsed.fee)) return fail(isolated);
      if (programId.equals(ASSOCIATED_TOKEN_PROGRAM_ID)) {
        if (stage !== 2 || data.length !== 1 || data[0] !== 1 || accounts.length !== 6) return fail("split_ata_creation_not_authorized");
        const index = parsed.legs.findIndex((leg) => leg.owner.equals(accounts[2]!));
        if (index < 0 || !parsed.legs[index]!.ata || created.has(index) || !accounts[0]!.equals(parsed.fee) ||
            !accounts[1]!.equals(dests[index]!) || !accounts[3]!.equals(mint) ||
            !accounts[4]!.equals(SystemProgram.programId) || !accounts[5]!.equals(program)) return fail("split_ata_creation_not_authorized");
        if (accounts.slice(1).some((account, i) => account.equals(parsed.fee) && i !== 1)) return fail(isolated);
        created.add(index);
        continue;
      }
      if (hasFee) return fail(isolated);
      if (programId.equals(lighthouse)) {
        if (data.length < 1 || data[0]! < 2 || data[0]! > 17) return fail("invalid_exact_svm_payload_invalid_lighthouse_instruction");
        continue;
      }
      if (programId.equals(ComputeBudgetProgram.programId)) {
        if (stage === 0 && data.length === 5 && data[0] === 2 && accounts.length === 0) {
          const units = data.readUInt32LE(1);
          if (!units) return fail(budget + "limit_instruction");
          if (units > maxCompute) return fail(budget + "limit_instruction_too_high");
          stage = 1;
        } else if (stage === 1 && data.length === 9 && data[0] === 3 && accounts.length === 0) {
          if (data.readBigUInt64LE(1) > maxPrice) return fail(budget + "price_instruction_too_high");
          stage = 2;
        } else return fail("invalid_exact_svm_payload_transaction_instructions_order");
        continue;
      }
      if (programId.equals(program)) {
        if (data.length !== 10 || data[0] !== 12 || accounts.length !== 4) return fail("invalid_exact_svm_payload_unknown_instruction");
        if (transfers >= parsed.legs.length && transfers > 1) return fail("split_unexpected_transfer");
        if (stage < 2 || stage > 3 || transfers >= parsed.legs.length) return fail("invalid_exact_svm_payload_transaction_instructions_order");
        if (!accounts[1]!.equals(mint) || data[9] !== decimals) return fail("invalid_exact_svm_payload_mint_mismatch");
        if (!accounts[2]!.equals(dests[transfers]!)) return fail("invalid_exact_svm_payload_recipient_mismatch");
        if (!accounts[3]!.equals(payer)) return fail("invalid_exact_svm_payload_split_authority_mismatch");
        const value = data.readBigUInt64LE(1);
        if (transfers === 0 ? value < parsed.legs[0]!.amount : value !== parsed.legs[transfers]!.amount) return fail("invalid_exact_svm_payload_amount_mismatch");
        if (source && !source.equals(accounts[0]!)) return fail("invalid_exact_svm_payload_split_authority_mismatch");
        source ??= accounts[0];
        transfers++; stage = 3;
        continue;
      }
      if (programId.equals(memoProgram)) {
        if (stage < 3) return fail("invalid_exact_svm_payload_transaction_instructions_order");
        memoCount++; stage = 4;
        if (parsed.memo !== undefined && !data.equals(Buffer.from(parsed.memo))) return fail("invalid_exact_svm_payload_memo_mismatch");
        continue;
      }
      return fail("invalid_exact_svm_payload_unknown_instruction");
    }
    if (!transfers) return fail("invalid_exact_svm_payload_no_transfer_instruction");
    if (transfers !== parsed.legs.length) return fail("split_leg_unmatched");
    if (parsed.memo !== undefined && memoCount !== 1) return fail("invalid_exact_svm_payload_memo_count");
    async function admit(): Promise<void> {
      for (const index of created) {
        if (!await options.authorizeAtaCreation?.(parsed.legs[index]!.owner.toBase58(), mint.toBase58())) return fail("split_ata_creation_not_authorized");
      }
      const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
      if (simulation.value.err) return fail("invalid_exact_svm_transaction_simulation_failed");
    }
    return { tx, payer, dests, parsed, admit };
  }
  /** How long the outcome of a sent payment can be asked for. */
  const pendingSeconds = 3600;
  const claimKey = async (tx: VersionedTransaction) => `solana:payment:${await sha256(new Uint8Array(tx.message.serialize()))}`;
  /** True for a sent payment that has landed or still can. It may no longer simulate, and settling looks it up. */
  async function sentBefore(tx: VersionedTransaction): Promise<boolean> {
    const claim = await claimKey(tx);
    if (!await store?.isPending(claim, Math.floor(Date.now() / 1000))) return false;
    const signature = await store!.reference(claim);
    if (!signature) return false;
    try {
      if ((await connection.isBlockhashValid(tx.message.recentBlockhash, { commitment: "confirmed" })).value) return true;
      const { value } = await connection.getSignatureStatus(signature, { searchTransactionHistory: true });
      return !!value && !value.err;
    } catch { return true; }
  }
  async function verify(context: VerifyContext) {
    const { tx, payer, admit } = await inspect(context);
    if (!await sentBefore(tx)) await admit();
    return { isValid: true, payer: payer.toBase58() };
  }
  async function settle(context: SettleContext): Promise<Settlement> {
    const { tx, payer, dests, parsed, admit } = await inspect(context);
    if (!sponsor || !store) return fail("proof_store_required");
    const original = Buffer.from(tx.message.serialize()), now = Math.floor(Date.now() / 1000);
    const claim = await claimKey(tx);
    let token = await store.claim(claim, now, now + pendingSeconds), signature: string | undefined;
    if (token) {
      try {
        await admit();
        const signed = await sponsor.sign(tx);
        if (!original.equals(Buffer.from(signed.message.serialize())) || !signed.signatures[0] ||
            !nacl.sign.detached.verify(original, signed.signatures[0], sponsor.address.toBytes())) return fail("invalid_solana_signer");
        signature = bs58.encode(signed.signatures[0]);
        await store.markPending(claim, token, signature);
        if (!await broadcast(connection, signed.serialize())) return fail("invalid_exact_svm_transaction_failed");
      } catch (error) { await store.release(claim, token); throw error; }
      token = undefined;
    } else {
      token = await store.resume(claim, now); signature = token && await store.reference(claim);
      if (!token || !signature) return fail("duplicate_settlement");
    }
    const result = await landed(connection, signature, sponsor.address);
    if (result.state === "pending") {
      if (token) await store.markPending(claim, token, signature);
      return { success: false, errorReason: "settlement_pending", transaction: signature, network };
    }
    if (!token && !await store.resume(claim, now)) return fail("duplicate_settlement");
    if (result.state === "failed") return { success: false, errorReason: "invalid_exact_svm_transaction_failed", transaction: signature, network };
    const { meta, transaction: { message } } = result.transaction;
    const allKeys = message.getAccountKeys({ accountKeysFromLookups: meta?.loadedAddresses ?? null });
    for (let i = 0; i < dests.length; i++) {
      let index = -1;
      for (let j = 0; j < allKeys.length; j++) if (allKeys.get(j)?.equals(dests[i]!)) { index = j; break; }
      const before = meta?.preTokenBalances?.find((v) => v.accountIndex === index && v.mint === context.requirements.asset);
      const after = meta?.postTokenBalances?.find((v) => v.accountIndex === index && v.mint === context.requirements.asset);
      const delta = after ? BigInt(after.uiTokenAmount.amount) - BigInt(before?.uiTokenAmount.amount ?? "0") : 0n;
      if (i === 0 ? delta < parsed.legs[i]!.amount : delta !== parsed.legs[i]!.amount) {
        return { success: false, errorReason: "settlement_transfer_missing", transaction: signature, network };
      }
    }
    return { success: true, transaction: signature, network, payer: payer.toBase58() };
  }
  return {
    scheme: "exact", network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    supportedExtra: { default: { ...(sponsor ? { feePayer: sponsor.address.toBase58() } : {}), maxSplits, ataCreationSponsored: sponsored, transactionVersions: [0] } },
    ...(sponsor ? { signerAddresses: [sponsor.address.toBase58()] } : {}),
    dynamicExtra: ["recentBlockhash", "lastValidBlockHeight"],
    tracksSubmission: true,
    create, verify, settle,
  };
}

export { associatedTokenAddress, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, ASSOCIATED_TOKEN_PROGRAM_ID } from "./token.js";

export * from "./settlement.js";

export * from "./proof.js";
