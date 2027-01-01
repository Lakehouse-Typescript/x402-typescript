# x402 TypeScript — HTTP and network integrations

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md)

[Check the payment terms](#check-the-payment-terms) · [Packages](#packages) · [Run your own facilitator](#run-your-own-facilitator) · [Check error types](#check-error-types) · [Check HTTP concurrency](#check-http-concurrency) · [Protocol and operations](#protocol-and-operations)

## Check the payment terms

With the [weather endpoint](../README.md#charge-for-an-endpoint) running, verify its challenge in a second terminal.

```sh
node --input-type=module <<'JS'
import assert from "node:assert/strict";

const response = await fetch("http://127.0.0.1:3000/weather");
assert.equal(response.status, 402);
assert.ok(response.headers.get("Payment-Required"));
await response.body?.cancel();
JS
```

Return `undefined` from the route function to serve a request for free. The handler runs after the payment is verified. The payment settles only when the handler answers with a status below 400.

The `spendLimits` policy applies to each payment. To cap the total across concurrent requests, share a `SpendBudget` among clients in one process.

```ts
import { PaymentClient, SpendBudget, spendLimits } from "x402-typescript/core";

const token = { network: "eip155:84532", asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" };
const budget = new SpendBudget([{ ...token, maximum: "3000" }]);
const client = new PaymentClient({
  policy: spendLimits([{ ...token, maximum: "1000" }]),
  budget,
});
```

The client reserves the advertised amount before creation. A confirmed payment commits the full authorized amount, including for metered payments. A confirmed refusal before submission restores the balance. Check `budget.balance(network, asset)` for available, reserved and committed amounts. A fresh budget starts a new accounting period.

Use `client.reservationFor(payment)` with the original message or inspect `budget.unresolved` after a lost response. Match the attempt to the wallet or provider record. Call `commit()` for a confirmed payment and `release()` only for confirmed non-payment. Keep uncertain amounts held. Persist your accounting separately when sharing limits across processes or restarts.

Custom mechanisms that only prepare a payload can set `tracksSubmission: true`. Mechanisms that submit funds during creation can set the same flag and call `context.reportSubmission?.("pending")` immediately before submission, followed by `"paid"` or `"unpaid"` once confirmed. The client holds the amount for reconciliation when a mechanism with unknown submission behavior throws.

## Packages

| Import subpath | Purpose |
| --- | --- |
| `x402-typescript/core` | Protocol types, validation, client, resource server, facilitator, and transaction proofs |
| `x402-typescript/http` | Fetch, Node, Express, Fastify, Hono, and Next.js adapters |
| `x402-typescript/mcp`, `x402-typescript/a2a` | MCP and A2A payment transports |
| `x402-typescript/extensions/identifier` | Payment identifiers and HTTP retries with the base install |
| `x402-typescript/extensions` | Discovery, identifiers, authentication hints, signed offers and receipts, and HTTP signatures |
| `x402-typescript/storage` | File-backed settlement, proof, and submission coordination |
| `x402-typescript/evm` | EIP-3009, Permit2, ERC-7710, transaction proofs, and gas sponsorship |
| `x402-typescript/auth-capture-evm` | Authorization, capture, void, refund, and traced custom operators |
| `x402-typescript/batch-evm` | EVM batch channels and vouchers |
| `x402-typescript/clearing` | Base clearing, signed states, and receipts |
| `x402-typescript/solana` | SPL Token and Token-2022 exact payments, plus deposit instruments |
| `x402-typescript/solana-channels` | Solana upto and batch channels, metering, and recovery |
| `x402-typescript/stellar` | Sponsored Soroban transfers and classic deposit instruments |
| `x402-typescript/xrpl` | XRP and issued-currency payments and XRP channels |
| `x402-typescript/sui`, `x402-typescript/aptos`, `x402-typescript/keeta`, `x402-typescript/casper` | Network-specific exact payments, sponsorship, and supported upto flows |
| `x402-typescript/algorand`, `x402-typescript/atto`, `x402-typescript/concordium`, `x402-typescript/hedera` | Exact payments and network-specific signing or sponsorship |
| `x402-typescript/near`, `x402-typescript/near-intents` | NEAR delegated payments and cross-network exact-output delivery |
| `x402-typescript/lnbtc` | Lightning BOLT11 invoices and payment preimages |
| `x402-typescript/cardano` | Native transfers, script payments, and Masumi payments |
| `x402-typescript/canton` | Canton transfer-factory payments and signed ledger submissions |
| `x402-typescript/starknet`, `x402-typescript/ton`, `x402-typescript/tron` | Network-specific exact payments |
| `x402-typescript/cloudflare` | Credit-backed batch payments with signed HTTP requests |

The build produces ESM, CommonJS, and TypeScript declarations for every public subpath. To work on the repository, run `npm ci`, `npm run check`, and `npm run verify:exports`.

For a clean local install check, run `npm run verify:consumer`. It packs the project, compiles ESM and CommonJS consumers, and exercises Solana address derivation with fresh and locked dependencies.

After building, run either benchmark locally.

- `node scripts/benchmark-idempotency.mjs` measures lookup throughput and p99 latency at 100 to 100,000 identifiers.
- `node scripts/benchmark-http.mjs` compares unrestricted and limited HTTP concurrency with 96 simultaneous orders, local EVM signatures, and simulated settlement.

## Run your own facilitator

The [EVM example](https://github.com/Lakehouse-Typescript/x402-typescript/blob/main/examples/evm/README.md) runs a paid endpoint, a facilitator in the same process, and a client on a test network. Configure its environment variables, then run these commands in separate terminals.

```sh
node examples/evm/server.mjs
node examples/evm/client.mjs
```

## Check error types

Import `isPaymentError` from `x402-typescript` or
`x402-typescript/errors` to narrow a caught value.
`isPaymentError(error, 'invalid_network')` checks the class and the exact
`code`. Pass several values to handle a group, or just the error to
match the whole class. Handle `ChargedOperationError` separately to retain its settlement receipt.

## Check HTTP concurrency

A request holds its slot until the response body finishes. The fixtures
verify per-origin queue order, cancellation while waiting and slot release
after a timeout or oversized response.

```sh
npm ci
npm run build
node --test test/http-concurrency.test.mjs
```

## Protocol and operations

The implementation follows the [pinned x402 specifications](https://github.com/x402-foundation/x402/tree/8d9eac76ccbb50105f4a3b0b13fd41b728c5a493/specs). The [coverage guide](coverage.md) maps schemes to packages. The [operations guide](operations.md) covers network configuration, persistence, and recovery.

Tests use deterministic fixtures and simulated network transports. Production acceptance also needs funded accounts, deployed contracts where applicable, and trusted network endpoints.
