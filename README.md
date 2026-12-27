# x402 TypeScript — HTTP payments for APIs

Send and accept HTTP payments with TypeScript clients, resource servers, and facilitators for the x402 protocol. This independent implementation includes transport adapters, extensions, and network integrations through focused imports from one npm package.

Node.js 22.12.0+ · [`x402-typescript` on npm][lh-pkg] · [Ecosystem][lh-hub]

[Quick start](#getting-started) · [Charge](#charge-for-an-endpoint) · [Pay](#pay-for-a-request) · [Features](https://github.com/Lakehouse-Typescript/x402-typescript/blob/main/FEATURES.md) · [Packages](#packages) · [Guides](#protocol-and-operations) · [License](LICENSE)

## Getting started

Use Node.js 22.12 or newer. Install the package with npm.

```sh
npm install x402-typescript
```

The package includes ESM, CommonJS, and TypeScript declarations. Import only the modules your application uses, such as `x402-typescript/core`, `x402-typescript/http`, and `x402-typescript/evm`.

Choose the [SDKs for your integrations](docs/integration-install.md). The examples below use EVM payments.

```sh
npm install viem
npx x402 doctor evm
```

The installed command is `x402`. Its aliases are `x402-ts` and
`x402-typescript`. Run `x402 doctor --help` for an example.

Look for `x402-typescript/evm: imports resolved`. This checks local SDK
imports before you set up a wallet. Pass several integration names to
`doctor` to get a single npm command for any missing packages.

## Charge for an endpoint

This server asks for 0.001 USDC on Base Sepolia before it answers. The facilitator checks and submits the payment, so the server runs keyless.
Replace `0xYourAddress` with your receiving address on Base Sepolia. Save
the server as `weather.mts`, run `node --experimental-strip-types weather.mts`,
and keep that terminal open. Stop the server with Ctrl+C.

```ts
import { createServer } from "node:http";
import { ResourceServer } from "x402-typescript/core";
import { evmMechanism } from "x402-typescript/evm";
import { HttpFacilitator, nodeRoute, paymentHandler } from "x402-typescript/http";

const network = "eip155:84532";
const facilitator = new HttpFacilitator("https://x402.org/facilitator");
const payments = new ResourceServer(facilitator).register(evmMechanism({ network }));

const handler = paymentHandler(payments, (request) => ({
  x402Version: 2,
  resource: { url: request.url, description: "Weather report", mimeType: "application/json" },
  accepts: [{
    scheme: "exact",
    network,
    amount: "1000", // atomic units
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
    payTo: "0xYourAddress",
    maxTimeoutSeconds: 60,
    extra: { name: "USDC", version: "2" },
  }],
}), () => Response.json({ weather: "sunny" }));

createServer(nodeRoute(handler, "http://127.0.0.1:3000")).listen(3000, "127.0.0.1");
```

Check the challenge first with `curl -i http://127.0.0.1:3000/weather`.
Expect HTTP 402 and a `Payment-Required` header. This request only reads
the payment terms.

To check the challenge in a local test, run the following in a second
terminal. It sends a plain GET and checks both the status and the header.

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

## Pay for a request

Open a second terminal in the project from [Getting started](#getting-started).
If the client lives in a separate project, install both packages there with
`npm install x402-typescript viem`. Use a dedicated Base Sepolia
test account funded with test USDC and set `CLIENT_KEY` through your local
secret manager. Save the example as `client.mts`. Running
`node --experimental-strip-types client.mts` authorizes a testnet payment.

`wrapFetch` answers a payment challenge and repeats the request. The policy sets the spending limits. The client signs only payments within those limits.

```ts
import { PaymentClient, spendLimits } from "x402-typescript/core";
import { evmMechanism, viemSigner } from "x402-typescript/evm";
import { wrapFetch } from "x402-typescript/http";
import { privateKeyToAccount } from "viem/accounts";

const network = "eip155:84532";
const account = privateKeyToAccount(process.env.CLIENT_KEY as `0x${string}`);
const client = new PaymentClient({
  policy: spendLimits([{ network, asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e", maximum: "1000" }]),
}).register(evmMechanism({ network, signer: viemSigner(account) }));

const fetchPaid = wrapFetch(client, {
  onSettlement: (settlement) => console.log("Paid in", settlement.transaction),
});
const response = await fetchPaid("http://127.0.0.1:3000/weather");
console.log(await response.json());
```

The spend limit applies to each payment. Use a policy function to enforce a budget over time.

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

The [EVM example](examples/evm/README.md) runs a paid endpoint, a facilitator in the same process, and a client on a test network. Configure its environment variables, then run these commands in separate terminals.

```sh
node examples/evm/server.mjs
node examples/evm/client.mjs
```

## Narrow caught errors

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

The implementation follows the [pinned x402 specifications](https://github.com/x402-foundation/x402/tree/8d9eac76ccbb50105f4a3b0b13fd41b728c5a493/specs). The [coverage guide](docs/coverage.md) maps schemes to packages. The [operations guide](docs/operations.md) covers network configuration, persistence, and recovery.

Tests use deterministic fixtures and simulated network transports. Production acceptance also needs funded accounts, deployed contracts where applicable, and trusted network endpoints.

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

[lh-pkg]: https://www.npmjs.com/package/x402-typescript
[lh-hub]: https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs
