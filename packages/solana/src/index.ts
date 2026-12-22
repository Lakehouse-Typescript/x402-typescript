import {
  ComputeBudgetProgram, Connection, Keypair, PublicKey, SystemProgram,
  TransactionInstruction, TransactionMessage, VersionedTransaction,
} from "@solana/web3.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, TOKEN_PROGRAM_ID,
  createAssociatedTokenAccountIdempotentInstruction, createTransferCheckedInstruction,
  associatedTokenAddress, mintDecimals,
} from "./token.js";
import { PaymentError, isObject, randomHex, sha256 } from "@x402-typescript/core";
import type { CreateContext, Mechanism, Network, PaymentRequirements, ProofStore, SettleContext, VerifyContext } from "@x402-typescript/core";
import { Buffer } from "buffer";
import bs58 from "bs58";
import nacl from "tweetnacl";

const memoProgram = new PublicKey("MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr");
const lighthouse = new PublicKey("L2TExMFKdjpN9kozasaurPirfHy9P8sbXoAN1qA3S95");
const maximum = (1n << 64n) - 1n;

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
  store?: ProofStore;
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
    const owner = key(split.payTo);
    if (legs.some((leg) => leg.owner.equals(owner))) return fail("invalid_exact_svm_splits_invalid");
    const n = amount(split.amount);
    primary.amount -= n;
    legs.push({ owner, amount: n, ata: split.ataCreationRequired === true });
  }
  if (primary.amount <= 0n) return fail("split_remainder_not_positive");
  if (!sponsored && legs.some((leg) => leg.ata)) return fail("split_ata_creation_not_authorized");
  if (extra.memo !== undefined && (typeof extra.memo !== "string" || Buffer.byteLength(extra.memo) > 256)) return fail("invalid_exact_svm_payload_memo");
  const versions = extra.transactionVersions ?? [0];
  if (!Array.isArray(versions) || !versions.length || versions.some((v) => v !== 0 && v !== 1) || !versions.includes(0)) {
    return fail("unsupported_transaction_version");
  }
  return { fee, legs, ...(typeof extra.memo === "string" ? { memo: extra.memo } : {}) };
}

export function solanaExact(options: SolanaOptions): Mechanism {
  const { connection, network, wallet, sponsor, store } = options;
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
    return { mint, program, decimals: mintDecimals(account.data, program) };
  }
  function ata(owner: PublicKey, mint: PublicKey, program: PublicKey): PublicKey {
    return associatedTokenAddress(mint, owner, program);
  }
  async function create({ requirements: req }: CreateContext) {
    if (!wallet) return fail("payment_wallet_unavailable");
    await chain();
    const parsed = terms(req, 8, true);
    if (parsed.fee.equals(wallet.address)) return fail("invalid_exact_svm_payload_fee_payer");
    const { mint, program, decimals } = await mintInfo(req);
    const source = ata(wallet.address, mint, program);
    const instructions: TransactionInstruction[] = [
      ComputeBudgetProgram.setComputeUnitLimit({ units: maxCompute }),
      ComputeBudgetProgram.setComputeUnitPrice({ microLamports: maxPrice }),
    ];
    for (const leg of parsed.legs) {
      if (leg.ata && !await connection.getAccountInfo(ata(leg.owner, mint, program), "confirmed")) {
        instructions.push(createAssociatedTokenAccountIdempotentInstruction(
          parsed.fee, ata(leg.owner, mint, program), leg.owner, mint, program, ASSOCIATED_TOKEN_PROGRAM_ID,
        ));
      }
    }
    for (const leg of parsed.legs) instructions.push(createTransferCheckedInstruction(
      source, mint, ata(leg.owner, mint, program), wallet.address, leg.amount, decimals, [], program,
    ));
    instructions.push(new TransactionInstruction({
      programId: memoProgram, keys: [], data: Buffer.from(parsed.memo ?? randomHex(16), "utf8"),
    }));
    let blockhash: string | undefined;
    try { if (typeof req.extra?.recentBlockhash === "string") blockhash = key(req.extra.recentBlockhash).toBase58(); } catch { /* Fetch a current blockhash. */ }
    blockhash ??= (await connection.getLatestBlockhash("confirmed")).blockhash;
    const message = new TransactionMessage({ payerKey: parsed.fee, recentBlockhash: blockhash, instructions }).compileToV0Message();
    const tx = await wallet.sign(new VersionedTransaction(message));
    const bytes = tx.serialize();
    if (bytes.length > 1232) return fail("invalid_exact_svm_payload_transaction_size");
    return { payload: { transaction: Buffer.from(bytes).toString("base64") } };
  }
  async function inspect({ requirements: req, payment }: VerifyContext) {
    if (!sponsor) return fail("payment_wallet_unavailable");
    await chain();
    const parsed = terms(req, maxSplits, sponsored);
    if (!parsed.fee.equals(sponsor.address)) return fail("invalid_exact_svm_payload_fee_payer");
    const encoded = payment.payload.transaction;
    if (typeof encoded !== "string" || encoded.length > 1644 || !/^[A-Za-z0-9+/]+={0,2}$/.test(encoded)) return fail("invalid_exact_svm_payload_transaction");
    const bytes = Buffer.from(encoded, "base64");
    if (bytes.length > 1232 || bytes.toString("base64") !== encoded) return fail("invalid_exact_svm_payload_transaction");
    let tx: VersionedTransaction;
    try { tx = VersionedTransaction.deserialize(bytes); } catch { return fail("invalid_exact_svm_payload_transaction"); }
    if (tx.version !== 0) return fail("unsupported_transaction_version");
    const message = tx.message;
    if (!message.staticAccountKeys[0]?.equals(parsed.fee) || message.header.numRequiredSignatures !== 2 ||
        !tx.signatures[0]?.every((byte) => byte === 0)) return fail("invalid_exact_svm_payload_fee_payer");
    const payer = message.staticAccountKeys[1] ?? fail("invalid_exact_svm_payload_transaction");
    if (payer.equals(parsed.fee)) return fail("invalid_exact_svm_payload_fee_payer");
    if (!tx.signatures[1] || !nacl.sign.detached.verify(message.serialize(), tx.signatures[1], payer.toBytes())) {
      return fail("invalid_exact_svm_payload_signature");
    }
    const lookup = await Promise.all(message.addressTableLookups.map(async ({ accountKey }) => {
      const table = (await connection.getAddressLookupTable(accountKey)).value;
      return table ?? fail("invalid_exact_svm_payload_lookup_table");
    }));
    const keys = message.getAccountKeys({ addressLookupTableAccounts: lookup });
    const { mint, program, decimals } = await mintInfo(req);
    const dests = parsed.legs.map((leg) => ata(leg.owner, mint, program));
    let stage = 0, transfers = 0, memoCount = 0;
    let source: PublicKey | undefined;
    const created = new Set<number>();
    for (const ix of message.compiledInstructions) {
      const programId = keys.get(ix.programIdIndex) ?? fail("invalid_exact_svm_payload_transaction");
      const accounts = ix.accountKeyIndexes.map((index) => keys.get(index) ?? fail("invalid_exact_svm_payload_transaction"));
      const data = Buffer.from(ix.data);
      const hasFee = accounts.some((account) => account.equals(parsed.fee));
      if (programId.equals(parsed.fee)) return fail("invalid_exact_svm_payload_fee_payer");
      if (programId.equals(ASSOCIATED_TOKEN_PROGRAM_ID)) {
        if (stage !== 2 || data.length !== 1 || data[0] !== 1 || accounts.length !== 6) return fail("split_ata_creation_not_authorized");
        const index = parsed.legs.findIndex((leg) => leg.owner.equals(accounts[2]!));
        if (index < 0 || !parsed.legs[index]!.ata || created.has(index) || !accounts[0]!.equals(parsed.fee) ||
            !accounts[1]!.equals(dests[index]!) || !accounts[3]!.equals(mint) ||
            !accounts[4]!.equals(SystemProgram.programId) || !accounts[5]!.equals(program)) return fail("split_ata_creation_not_authorized");
        if (accounts.slice(1).some((account, i) => account.equals(parsed.fee) && i !== 1)) return fail("invalid_exact_svm_payload_fee_payer");
        created.add(index);
        continue;
      }
      if (hasFee) return fail("invalid_exact_svm_payload_fee_payer");
      if (programId.equals(lighthouse)) {
        if (data.length < 1 || data[0]! < 2 || data[0]! > 17) return fail("invalid_exact_svm_payload_invalid_lighthouse_instruction");
        continue;
      }
      if (programId.equals(ComputeBudgetProgram.programId)) {
        if (stage === 0 && data.length === 5 && data[0] === 2 && accounts.length === 0) {
          const units = data.readUInt32LE(1);
          if (!units || units > maxCompute) return fail("invalid_exact_svm_payload_compute_budget");
          stage = 1;
        } else if (stage === 1 && data.length === 9 && data[0] === 3 && accounts.length === 0) {
          if (data.readBigUInt64LE(1) > maxPrice) return fail("invalid_exact_svm_payload_compute_budget");
          stage = 2;
        } else return fail("invalid_exact_svm_payload_transaction_instructions_order");
        continue;
      }
      if (programId.equals(program)) {
        if (stage < 2 || stage > 3 || transfers >= parsed.legs.length || data.length !== 10 || data[0] !== 12 ||
            accounts.length !== 4 || !accounts[1]!.equals(mint) || !accounts[2]!.equals(dests[transfers]!) ||
            !accounts[3]!.equals(payer) || data[9] !== decimals) return fail("invalid_exact_svm_payload_transfer");
        const value = data.readBigUInt64LE(1);
        if (transfers === 0 ? value < parsed.legs[0]!.amount : value !== parsed.legs[transfers]!.amount) return fail("invalid_exact_svm_payload_amount");
        if (source && !source.equals(accounts[0]!)) return fail("invalid_exact_svm_payload_split_authority_mismatch");
        source ??= accounts[0];
        transfers++; stage = 3;
        continue;
      }
      if (programId.equals(memoProgram)) {
        if (stage < 3 || accounts.length !== 0) return fail("invalid_exact_svm_payload_transaction_instructions_order");
        memoCount++; stage = 4;
        if (parsed.memo !== undefined && !data.equals(Buffer.from(parsed.memo))) return fail("invalid_exact_svm_payload_memo");
        continue;
      }
      return fail("invalid_exact_svm_payload_unknown_instruction");
    }
    if (transfers !== parsed.legs.length) return fail("split_leg_unmatched");
    if (memoCount < 1 || (parsed.memo !== undefined && memoCount !== 1)) return fail("invalid_exact_svm_payload_memo_count");
    for (const index of created) {
      if (!await options.authorizeAtaCreation?.(parsed.legs[index]!.owner.toBase58(), mint.toBase58())) return fail("split_ata_creation_not_authorized");
    }
    const simulation = await connection.simulateTransaction(tx, { sigVerify: false, commitment: "confirmed" });
    if (simulation.value.err) return fail("invalid_exact_svm_payload_simulation_failed");
    return { tx, payer, dests, parsed, mint, program };
  }
  async function verify(context: VerifyContext) {
    const { payer } = await inspect(context);
    return { isValid: true, payer: payer.toBase58() };
  }
  async function settle(context: SettleContext) {
    const { tx, payer, dests, parsed } = await inspect(context);
    if (!sponsor || !store) return fail("proof_store_required");
    const hash = await sha256(new Uint8Array(tx.message.serialize()));
    if (!await store.claim(`solana:payment:${hash}`, Math.floor(Date.now() / 1000) + 240)) return fail("duplicate_settlement");
    const original = Buffer.from(tx.message.serialize());
    const signed = await sponsor.sign(tx);
    if (!original.equals(Buffer.from(signed.message.serialize())) || !signed.signatures[0] ||
        !nacl.sign.detached.verify(original, signed.signatures[0], sponsor.address.toBytes())) return fail("invalid_solana_signer");
    const signature = bs58.encode(signed.signatures[0]);
    try {
      const submitted = await connection.sendRawTransaction(signed.serialize(), { skipPreflight: false, maxRetries: 2 });
      if (submitted !== signature) return { success: false, errorReason: "settlement_pending", transaction: signature, network };
      const confirmed = await connection.confirmTransaction(signature, "confirmed");
      if (confirmed.value.err) return { success: false, errorReason: "settlement_failed", transaction: signature, network };
      const landed = await connection.getTransaction(signature, { commitment: "confirmed", maxSupportedTransactionVersion: 0 });
      if (!landed || !landed.meta || landed.meta.err ||
          !original.equals(Buffer.from(landed.transaction.message.serialize()))) {
        return { success: false, errorReason: "settlement_pending", transaction: signature, network };
      }
      const allKeys = landed.transaction.message.getAccountKeys({ accountKeysFromLookups: landed.meta.loadedAddresses ?? null });
      for (let i = 0; i < dests.length; i++) {
        let index = -1;
        for (let j = 0; j < allKeys.length; j++) if (allKeys.get(j)?.equals(dests[i]!)) { index = j; break; }
        const before = landed.meta.preTokenBalances?.find((v) => v.accountIndex === index && v.mint === context.requirements.asset);
        const after = landed.meta.postTokenBalances?.find((v) => v.accountIndex === index && v.mint === context.requirements.asset);
        if (!after) return { success: false, errorReason: "settlement_transfer_missing", transaction: signature, network };
        const delta = BigInt(after.uiTokenAmount.amount) - BigInt(before?.uiTokenAmount.amount ?? "0");
        if (i === 0 ? delta < parsed.legs[i]!.amount : delta !== parsed.legs[i]!.amount) {
          return { success: false, errorReason: "settlement_transfer_missing", transaction: signature, network };
        }
      }
      return { success: true, transaction: signature, network, payer: payer.toBase58() };
    } catch {
      return { success: false, errorReason: "settlement_pending", transaction: signature, network };
    }
  }
  return {
    scheme: "exact", network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    supportedExtra: { default: { ...(sponsor ? { feePayer: sponsor.address.toBase58() } : {}), maxSplits, ataCreationSponsored: sponsored, transactionVersions: [0] } },
    ...(sponsor ? { signerAddresses: [sponsor.address.toBase58()] } : {}),
    create, verify, settle,
  };
}

export { associatedTokenAddress, TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, ASSOCIATED_TOKEN_PROGRAM_ID } from "./token.js";
