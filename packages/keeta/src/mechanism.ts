import { lib } from "@keetanetwork/keetanet-client";
import type { Client, UserClient } from "@keetanetwork/keetanet-client";
import { MemorySettlementStore, PaymentError } from "x402-typescript-core";
import type { Mechanism, Network, SettlementStore, VerifyContext } from "x402-typescript-core";
import { account, checkBlock, decodeBlock, encode, fail, terms } from "./codec.js";
import { MemoryKeetaSubmissionLock } from "./lock.js";
import type { KeetaSubmissionLock } from "./lock.js";

export interface KeetaSponsor {
  client: UserClient;
  maxFee: string;
  feeToken?: string;
}

export interface KeetaOptions {
  network: Network;
  client: Client;
  buyer?: UserClient;
  sponsors?: readonly KeetaSponsor[];
  store?: SettlementStore;
  lock?: KeetaSubmissionLock;
  maxTimeoutSeconds?: number;
  reconciliationSeconds?: number;
}

function natural(value: unknown): bigint {
  if (typeof value !== "string" || !/^(0|[1-9][0-9]{0,77})$/.test(value)) return fail("fee");
  return BigInt(value);
}

export function keetaExact(options: KeetaOptions): Mechanism {
  const maximum = options.maxTimeoutSeconds ?? 86_400;
  const margin = options.reconciliationSeconds ?? 120;
  const match = /^keeta:(0|[1-9][0-9]{0,30})$/.exec(options.network);
  if (!match || !Number.isSafeInteger(maximum) || maximum < 1 || !Number.isSafeInteger(margin) || margin < 1) return fail("configuration");
  const networkId = BigInt(match[1]!);
  if (options.buyer && options.buyer.network !== networkId) return fail("network");
  const sponsors = (options.sponsors ?? []).map((sponsor) => {
    const client = sponsor.client;
    if (client.network !== networkId || !client.signer || !client.account.isAccount()) return fail("sponsor");
    const token = sponsor.feeToken === undefined ? client.baseToken : account(sponsor.feeToken, "token");
    return { client, token, maxFee: natural(sponsor.maxFee), address: client.account.publicKeyString.get() };
  });
  if (new Set(sponsors.map((sponsor) => sponsor.address)).size !== sponsors.length) return fail("sponsor");
  const store = options.store ?? new MemorySettlementStore();
  const lock = options.lock ?? new MemoryKeetaSubmissionLock();
  let next = 0;
  const now = () => Math.floor(Date.now() / 1000);
  const key = (hash: string) => "keeta:" + options.network + ":" + hash;

  async function offline(context: VerifyContext) {
    const t = terms(context.requirements, options.network, maximum);
    const block = checkBlock(decodeBlock(context.payment.payload.block), t);
    const hash = block.hash.toString();
    const created = Math.floor(block.date.getTime() / 1000);
    const expires = created + context.requirements.maxTimeoutSeconds;
    const pending = await store.isPending(key(hash), now());
    if (!Number.isSafeInteger(created) || created > now() + 5 || now() > expires + (pending ? margin : 0)) return fail("expired");
    return { ...t, block, hash, expires, pending, payer: block.account.publicKeyString.get() };
  }

  type Checked = Awaited<ReturnType<typeof offline>>;

  async function included(checked: Checked): Promise<boolean> {
    const staple = await options.client.getVoteStaple(checked.block.hash);
    if (!staple) return false;
    if (!staple.blocks.some((block) => block.hash.toString() === checked.hash)) return fail("settlement");
    return true;
  }

  async function simulate(checked: Checked): Promise<void> {
    const { block, token, value } = checked;
    const [head, balance] = await Promise.all([
      options.client.getHeadBlock(block.account), options.client.getBalance(block.account, token as Parameters<Client["getBalance"]>[1]),
    ]);
    const previous = head ? head.hash.toString() : lib.Block.getAccountOpeningHash(block.account).toString();
    if (block.previous.toString() !== previous) return fail("head");
    if (balance < value) throw new PaymentError("insufficient_funds");
    if (!block.account.comparePublicKey(block.principal)) {
      if (Array.isArray(block.signer)) return fail("permission");
      const rows = (await options.client.listACLsByPrincipal(block.principal, [block.account])).filter((grant) =>
        grant.principalType === "ACCOUNT" && grant.principal.comparePublicKey(block.principal) && grant.entity.comparePublicKey(block.account));
      const grant = rows.find((row) => row.target.comparePublicKey(token)) ?? rows.find((row) => row.target.comparePublicKey(block.account));
      if (!grant?.permissions.has(["SEND_ON_BEHALF"])) return fail("permission");
    }
  }

  function success(checked: Checked) {
    return { success: true, transaction: checked.hash, network: options.network, payer: checked.payer };
  }

  async function pending(checked: Checked, claim: string) {
    await store.markPending(key(checked.hash), claim, checked.hash);
    return { success: false, transaction: checked.hash, network: options.network, errorReason: "settlement_pending" };
  }

  return {
    scheme: "exact", network: options.network, defaultMethod: "default",
    methods: { default: { defaultFlow: "authorization", flows: ["authorization", "upfront"] } },
    ...(sponsors.length ? { signerAddresses: sponsors.map((sponsor) => sponsor.address) } : {}),
    tracksSubmission: true,
    async create(context) {
      if (context.version !== 2 || !options.buyer?.signer) return fail("wallet_unavailable");
      const t = terms(context.requirements, options.network, maximum);
      const buyer = options.buyer, builder = buyer.initBuilder();
      builder.send(t.recipient, t.value, t.token as Parameters<typeof builder.send>[2], t.external);
      const { blocks } = await buyer.computeBuilderBlocks(builder);
      if (blocks.length !== 1 || !blocks[0]!.account.comparePublicKey(buyer.account)) return fail("block");
      const block = checkBlock(blocks[0]!, t);
      return { payload: { block: encode(new Uint8Array(block.toBytes())) } };
    },
    async verify(context) {
      const checked = await offline(context);
      if (await included(checked)) {
        if (!checked.pending) return fail("already_executed");
      } else await simulate(checked);
      return { isValid: true, payer: checked.payer };
    },
    async settle(context) {
      const checked = await offline(context), claimKey = key(checked.hash);
      const claim = await store.claim(claimKey, now(), checked.expires + margin);
      if (!claim) {
        const resumed = await store.resume(claimKey, now());
        if (!resumed) throw new PaymentError("duplicate_settlement");
        try { if (await included(checked)) return success(checked); } catch { /* The outcome is still unknown. */ }
        return pending(checked, resumed);
      }
      const available = sponsors.filter((sponsor) => sponsor.address !== checked.payer);
      if (!available.length) {
        await store.release(claimKey, claim);
        return fail("sponsor");
      }
      const sponsor = available[next++ % available.length]!;
      let started = false;
      return lock.run(sponsor.address, async () => {
        started = true;
        try {
          if (now() > checked.expires) return fail("expired");
          if (await included(checked)) return fail("already_executed");
          await simulate(checked);
        } catch (error) {
          await store.release(claimKey, claim);
          throw error;
        }
        let feeRejected = false;
        try {
          const result = await sponsor.client.transmit([checked.block], {
            generateFeeBlock: async (staple) => {
              const fee = await sponsor.client.initBuilder().computeFeeBlock(staple, {
                feeToken: sponsor.token as NonNullable<NonNullable<Parameters<ReturnType<UserClient["initBuilder"]>["computeFeeBlock"]>[1]>["feeToken"]>,
              });
              if (fee.network !== networkId || fee.purpose !== lib.Block.Purpose.FEE ||
                  !fee.account.comparePublicKey(sponsor.client.account) || !fee.principal.comparePublicKey(sponsor.client.signer)) {
                feeRejected = true;
                return fail("fee");
              }
              let total = 0n;
              for (const op of fee.operations) {
                if (!lib.Block.Operation.SEND.isInstance(op) || !op.token.comparePublicKey(sponsor.token) ||
                    op.external !== undefined || op.amount < 0n) {
                  feeRejected = true;
                  return fail("fee");
                }
                total += op.amount;
              }
              if (total > sponsor.maxFee) {
                feeRejected = true;
                return fail("fee");
              }
              return fee;
            },
          });
          if (result.publish && result.voteStaple.blocks.some((block) => block.hash.toString() === checked.hash) &&
              await included(checked)) return success(checked);
        } catch { /* A submission can have succeeded before the response was lost. */ }
        if (feeRejected) {
          await store.release(claimKey, claim);
          throw new PaymentError("fee_rejected");
        }
        try { if (await included(checked)) return success(checked); } catch { /* The node may still be indexing. */ }
        return pending(checked, claim);
      }).catch(async (error: unknown) => {
        // Nothing was sent while the lock was held by someone else.
        if (!started) await store.release(claimKey, claim);
        throw error;
      });
    },
  };
}
