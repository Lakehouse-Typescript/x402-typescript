import {
  AccountAddress, AccountAuthenticatorEd25519, AccountAuthenticatorMultiEd25519, AccountAuthenticatorMultiKey,
  AccountAuthenticatorNoAccountAuthenticator, AccountAuthenticatorSingleKey, AptosConfig, ChainId, EntryFunction,
  Network as AptosNetwork, RawTransaction, SimpleTransaction, TransactionPayloadEntryFunction, TypeTagStruct, U64,
  generateSignedTransaction, generateSigningMessageForTransaction, parseTypeTag,
} from "@aptos-labs/ts-sdk";
import type { Account, AccountAuthenticator } from "@aptos-labs/ts-sdk";
import { MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, Network, SettlementStore, VerifyContext } from "x402-typescript-core";
import { address, decode, encode, fail, nodeAddress, paymentKey, primaryStore, readAddress, readSigned, readU64, senderAuth, terms, transactionHash } from "./codec.js";
import type { AptosAccountState, AptosEvent, AptosExecution, AptosTransport } from "./transport.js";

export interface AptosSigner {
  address: string;
  sign(transaction: SimpleTransaction): AccountAuthenticator | Promise<AccountAuthenticator>;
}

export function aptosAccountSigner(account: Pick<Account, "accountAddress" | "signTransactionWithAuthenticator">): AptosSigner {
  return {
    address: account.accountAddress.toStringLong(),
    sign: (transaction) => account.signTransactionWithAuthenticator(transaction),
  };
}

export interface AptosOptions {
  network: Network;
  transport: AptosTransport;
  signer?: AptosSigner;
  sponsor?: AptosSigner;
  aptosConfig?: AptosConfig;
  store?: SettlementStore;
  maxGasUnitPrice?: string;
  maxGasAmount?: string;
  minRemainingSeconds?: number;
  maxTimeoutSeconds?: number;
  confirmationAttempts?: number;
  confirmationIntervalMs?: number;
}

const one = "0x" + "0".repeat(63) + "1";
const primary = "primary_fungible_store";
const fungible = "fungible_asset";
const acceptedTags = new Map([
  ["primary", ["0x1::object::ObjectCore", "0x1::fungible_asset::Metadata"]],
  ["store", ["0x1::object::ObjectCore", "0x1::fungible_asset::FungibleStore"]],
]);
const tagBytes = new Map([...acceptedTags].map(([name, tags]) => [name, tags.map((tag) => parseTypeTag(tag).bcsToBytes())]));

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function positive(value: string, fallback: bigint): bigint {
  if (!/^[1-9][0-9]{0,19}$/.test(value)) return fail("configuration");
  const result = BigInt(value);
  if (result > fallback) return fail("configuration");
  return result;
}

async function verifyAuthenticator(auth: AccountAuthenticator, message: Uint8Array, account: AptosAccountState,
  config: AptosConfig): Promise<boolean> {
  try {
    if (auth instanceof AccountAuthenticatorEd25519) {
      return auth.public_key.authKey().toString().toLowerCase() === account.authenticationKey &&
        auth.public_key.verifySignature({ message, signature: auth.signature });
    }
    if (auth instanceof AccountAuthenticatorMultiEd25519) {
      return auth.public_key.authKey().toString().toLowerCase() === account.authenticationKey &&
        auth.public_key.verifySignature({ message, signature: auth.signature });
    }
    if (auth instanceof AccountAuthenticatorSingleKey) {
      return auth.public_key.authKey().toString().toLowerCase() === account.authenticationKey &&
        await auth.public_key.verifySignatureAsync({ aptosConfig: config, message, signature: auth.signature });
    }
    if (auth instanceof AccountAuthenticatorMultiKey) {
      return auth.public_keys.authKey().toString().toLowerCase() === account.authenticationKey &&
        await auth.public_keys.verifySignatureAsync({ aptosConfig: config, message, signature: auth.signatures });
    }
    return false;
  } catch { return false; }
}

function deposit(events: AptosEvent[], target: string, expected: bigint): boolean {
  let total = 0n;
  for (const event of events) {
    const parts = event.type.split("::");
    if (parts.length !== 3 || parts[1] !== fungible || parts[2] !== "Deposit") continue;
    try { if (AccountAddress.from(parts[0]!).toStringLong() !== one) continue; } catch { continue; }
    if (typeof event.data.store !== "string" || typeof event.data.amount !== "string") return false;
    if (nodeAddress(event.data.store) !== target) continue;
    if (!/^(0|[1-9][0-9]{0,19})$/.test(event.data.amount)) return false;
    total += BigInt(event.data.amount);
  }
  return total === expected;
}

export function aptosExact(options: AptosOptions): Mechanism {
  if (!["aptos:1", "aptos:2"].includes(options.network)) return fail("network");
  const chainId = Number(options.network.split(":")[1]);
  const config = options.aptosConfig ?? new AptosConfig({ network: chainId === 1 ? AptosNetwork.MAINNET : AptosNetwork.TESTNET });
  const sponsorAddress = options.sponsor ? address(options.sponsor.address) : undefined;
  const maxPrice = positive(options.maxGasUnitPrice ?? "100", (1n << 64n) - 1n);
  const maxGas = positive(options.maxGasAmount ?? "20000", (1n << 64n) - 1n);
  const minimum = options.minRemainingSeconds ?? 2, maxTimeout = options.maxTimeoutSeconds ?? 3600;
  const attempts = options.confirmationAttempts ?? 15, interval = options.confirmationIntervalMs ?? 1000;
  if (![minimum, maxTimeout, attempts, interval].every(Number.isSafeInteger) ||
      minimum < 0 || maxTimeout <= minimum || attempts < 1 || interval < 0) return fail("configuration");
  const store = options.store ?? new MemorySettlementStore();

  async function ledger(timeout: number) {
    if (!Number.isSafeInteger(timeout) || timeout <= minimum || timeout > maxTimeout) return fail("expiration");
    const result = await options.transport.ledger();
    if (result.chainId !== chainId || !Number.isSafeInteger(result.timestamp) || result.timestamp < 1 ||
        result.timestamp > Number.MAX_SAFE_INTEGER - maxTimeout - 120) return fail("network");
    return result.timestamp;
  }

  async function create(context: Parameters<NonNullable<Mechanism["create"]>>[0]) {
    if (context.version !== 2) return fail("version");
    const req = context.requirements, t = terms(req, options.network);
    const signer = options.signer ?? fail("wallet_unavailable");
    const sender = address(signer.address);
    if (sender === t.recipient || sender === t.feePayer) return fail("sender");
    const now = await ledger(req.maxTimeoutSeconds);
    const [account, price] = await Promise.all([options.transport.account(sender), options.transport.gasPrice()]);
    if (price < 1n || price > maxPrice) return fail("gas_price");
    const payload = new TransactionPayloadEntryFunction(EntryFunction.build("0x1::primary_fungible_store", "transfer",
      [parseTypeTag("0x1::object::ObjectCore")],
      [AccountAddress.from(t.asset), AccountAddress.from(t.recipient), new U64(t.amount)]));
    const raw = new RawTransaction(AccountAddress.from(sender), account.sequence, payload, maxGas, price,
      BigInt(now + req.maxTimeoutSeconds), new ChainId(chainId));
    const transaction = new SimpleTransaction(raw, t.feePayer ? AccountAddress.from(t.feePayer) : undefined);
    const original = paymentKey(raw.bcsToBytes(), t.feePayer);
    const auth = await signer.sign(transaction);
    if (paymentKey(transaction.rawTransaction.bcsToBytes(), transaction.feePayerAddress?.toStringLong()) !== original) return fail("transaction");
    if (!await verifyAuthenticator(auth, generateSigningMessageForTransaction(transaction), account, config)) return fail("signature");
    const bytes = generateSignedTransaction({ transaction, senderAuthenticator: auth,
      ...(t.feePayer ? { feePayerAuthenticator: new AccountAuthenticatorNoAccountAuthenticator() } : {}) });
    return { payload: { transaction: encode(bytes) } };
  }

  async function offline(context: VerifyContext) {
    const req = context.requirements, t = terms(req, options.network);
    const bytes = decode(context.payment.payload.transaction), signed = readSigned(bytes);
    const raw = signed.raw_txn, sender = raw.sender.toStringLong();
    if (raw.chain_id.chainId !== chainId || sender === t.recipient || sender === t.feePayer ||
        raw.gas_unit_price < 1n || raw.gas_unit_price > maxPrice ||
        raw.max_gas_amount < 1n || (t.feePayer && raw.max_gas_amount > maxGas)) return fail("transaction");
    if (t.feePayer && sponsorAddress !== t.feePayer) return fail("fee_payer");
    if (!(raw.payload instanceof TransactionPayloadEntryFunction)) return fail("function");
    const entry = raw.payload.entryFunction, module = entry.module_name;
    if (module.address.toStringLong() !== one || entry.function_name.identifier !== "transfer" ||
        entry.type_args.length !== 1 || entry.args.length !== 3) return fail("function");
    const mode = module.name.identifier === primary ? "primary" : module.name.identifier === fungible ? "store" : fail("function");
    const tag = entry.type_args[0]!;
    if (!(tag instanceof TypeTagStruct) || !tagBytes.get(mode)!.some((candidate) => equal(candidate, tag.bcsToBytes()))) return fail("type");
    const [a, b, c] = entry.args;
    const from = readAddress(a!.bcsToBytes()), to = readAddress(b!.bcsToBytes()), value = readU64(c!.bcsToBytes());
    if (value !== t.amount) return fail("amount");
    let recipientStore: string;
    if (mode === "primary") {
      if (from !== t.asset || to !== t.recipient) return fail("transfer");
      recipientStore = primaryStore(t.recipient, t.asset);
    } else {
      // Whoever created another store of the recipient may have kept the right to take it back.
      recipientStore = primaryStore(t.recipient, t.asset);
      const [source, destination] = await Promise.all([options.transport.store(from), options.transport.store(to)]);
      if (to !== recipientStore || source.owner !== sender || destination.owner !== t.recipient || source.asset !== t.asset ||
          destination.asset !== t.asset || from === to) return fail("transfer");
    }
    const auth = senderAuth(signed, t.feePayer);
    const now = await ledger(req.maxTimeoutSeconds);
    const expires = raw.expiration_timestamp_secs;
    const key = "aptos:" + options.network + ":" + paymentKey(raw.bcsToBytes(), t.feePayer);
    const pending = await store.isPending(key, now);
    if (expires > BigInt(now + req.maxTimeoutSeconds + 30) ||
        expires + (pending ? 120n : 0n) <= BigInt(now + (pending ? 0 : minimum))) return fail("expiration");
    const account = await options.transport.account(sender);
    if (!pending && raw.sequence_number !== account.sequence) return fail("sequence");
    const transaction = new SimpleTransaction(raw, t.feePayer ? AccountAddress.from(t.feePayer) : undefined);
    let valid = await verifyAuthenticator(auth, generateSigningMessageForTransaction(transaction), account, config);
    if (!valid && t.feePayer) {
      const zero = new SimpleTransaction(raw, AccountAddress.ZERO);
      valid = await verifyAuthenticator(auth, generateSigningMessageForTransaction(zero), account, config);
    }
    if (!valid) return fail("signature");
    return { ...t, raw, auth, transaction, sender, key, now, expires: Number(expires), recipientStore, pending, mode, from };
  }

  type Checked = Awaited<ReturnType<typeof offline>>;

  async function simulate(checked: Checked) {
    if (checked.mode === "primary" && await options.transport.balance(checked.sender, checked.asset) < checked.amount) {
      throw new PaymentError("insufficient_funds");
    }
    const dummy = new AccountAuthenticatorNoAccountAuthenticator();
    const bytes = generateSignedTransaction({ transaction: checked.transaction, senderAuthenticator: dummy,
      ...(checked.feePayer ? { feePayerAuthenticator: dummy } : {}) });
    const result = await options.transport.simulate(bytes);
    if (!result.success || !deposit(result.events, checked.recipientStore, checked.amount)) return fail("simulation");
  }

  function settled(checked: Checked, result: AptosExecution) {
    if (result.state !== "success" || !deposit(result.events, checked.recipientStore, checked.amount)) {
      return { success: false, transaction: result.hash, network: options.network, errorReason: "transaction_failed" };
    }
    return { success: true, transaction: result.hash, network: options.network, payer: checked.sender, amount: String(checked.amount) };
  }

  async function pending(checked: Checked, token: string, hash: string) {
    await store.markPending(checked.key, token, hash);
    return { success: false, transaction: hash, network: options.network, errorReason: "settlement_pending" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(sponsorAddress ? { signerAddresses: [sponsorAddress], supportedExtra: { default: { feePayer: sponsorAddress } } } : {}),
    tracksSubmission: true,
    create,
    async verify(context) {
      const checked = await offline(context);
      if (checked.pending) {
        const hash = await store.reference(checked.key);
        const result = hash ? await options.transport.transaction(hash) : undefined;
        if (result?.state === "failed" || (result?.state === "success" && !settled(checked, result).success)) return fail("transaction");
      } else await simulate(checked);
      return { isValid: true, payer: checked.sender };
    },
    async settle(context) {
      const checked = await offline(context);
      const token = await store.claim(checked.key, checked.now, checked.expires + 120);
      if (!token) {
        const resumed = await store.resume(checked.key, checked.now);
        if (!resumed) throw new PaymentError("duplicate_settlement");
        const hash = await store.reference(checked.key);
        if (!hash) { await store.release(checked.key, resumed); return fail("transaction"); }
        try {
          const result = await options.transport.transaction(hash);
          if (result && result.state !== "pending") return settled(checked, result);
        } catch { /* The transaction may still be indexing. */ }
        return pending(checked, resumed, hash);
      }
      let bytes: Uint8Array, hash: string;
      try {
        await simulate(checked);
        const sponsor = checked.feePayer ? options.sponsor ?? fail("fee_payer") : undefined;
        let feeAuth: AccountAuthenticator | undefined;
        if (sponsor) {
          feeAuth = await sponsor.sign(checked.transaction);
          if ("aptos:" + options.network + ":" + paymentKey(checked.transaction.rawTransaction.bcsToBytes(),
            checked.transaction.feePayerAddress?.toStringLong()) !== checked.key) return fail("transaction");
          const account = await options.transport.account(sponsor.address);
          if (!await verifyAuthenticator(feeAuth, generateSigningMessageForTransaction(checked.transaction), account, config)) return fail("fee_payer");
        }
        bytes = generateSignedTransaction({ transaction: checked.transaction, senderAuthenticator: checked.auth,
          ...(feeAuth ? { feePayerAuthenticator: feeAuth } : {}) });
        hash = transactionHash(bytes);
        if (await options.transport.transaction(hash)) return fail("already_executed");
      } catch (error) {
        await store.release(checked.key, token);
        throw error;
      }
      try {
        const submitted = await options.transport.submit(bytes);
        if (submitted !== hash) throw new Error("Unexpected transaction hash");
        for (let i = 0; i < attempts; i++) {
          const result = await options.transport.transaction(hash);
          if (result && result.state !== "pending") return settled(checked, result);
          if (i + 1 < attempts) await new Promise<void>((resolve) => setTimeout(resolve, interval));
        }
      } catch {
        try {
          const result = await options.transport.transaction(hash);
          if (result && result.state !== "pending") return settled(checked, result);
        } catch { /* The outcome is still unknown. */ }
      }
      return pending(checked, token, hash);
    },
  };
}
