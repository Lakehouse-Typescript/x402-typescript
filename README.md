# x402 TypeScript - Send and accept payments for HTTP API calls

Add a price to an HTTP endpoint or pay for a request with Fetch. The server replies with HTTP 402 and its payment terms. A facilitator verifies and settles the payment.

This independent x402 implementation includes TypeScript clients, server adapters and network integrations.

Node.js 22.12+ · [`x402-typescript` on npm](https://www.npmjs.com/package/x402-typescript) · [Quick start](#quick-start) · [Install from source](#install-from-source) · [CLI](#command-line) · [Features](https://github.com/Lakehouse-Typescript/x402-typescript/blob/main/FEATURES.md) · [HTTP and network integrations](docs/usage.md) · [Ecosystem](https://github.com/Lakehouse-Typescript/lakehouse-ecosystem-docs) · [Apache 2.0](LICENSE) · [Notices](NOTICE)

<a id="getting-started"></a>

## Quick start

Verify the EVM integration locally with `x402 doctor evm`. Install the package and `viem` for this check. Connect a wallet when you reach the payment step.

```sh
npm install x402-typescript viem
npx x402 doctor evm
```

The check prints `x402-typescript/evm: imports resolved`. The [integration guide](docs/integration-install.md) lists SDKs for other networks.

## Charge for an endpoint

This example requests 0.001 test USDC for a weather report on Base Sepolia. Replace `0xYourAddress` with your receiving address. Save the server as `weather.mts` and run `node --experimental-strip-types weather.mts`.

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

In a second terminal, read the payment terms.

```sh
curl -i http://127.0.0.1:3000/weather
```

The HTTP 402 response quotes the price in the `Payment-Required` header. This request only reads the terms. Keep the server running to try the testnet client, or press Ctrl+C to stop here.

## Pay for a request

<details>
<summary>Authorize a testnet payment with a per-request limit and shared budget</summary>

Use a dedicated Base Sepolia test account funded with test USDC. Set `CLIENT_KEY` through your local secret manager. Save this as `client.mts`. Running `node --experimental-strip-types client.mts` authorizes a testnet payment.

```ts
import { PaymentClient, SpendBudget, spendLimits } from "x402-typescript/core";
import { evmMechanism, viemSigner } from "x402-typescript/evm";
import { wrapFetch } from "x402-typescript/http";
import { privateKeyToAccount } from "viem/accounts";

const network = "eip155:84532";
const account = privateKeyToAccount(process.env.CLIENT_KEY as `0x${string}`);
const token = { network, asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e" };
const budget = new SpendBudget([{ ...token, maximum: "3000" }]);
const client = new PaymentClient({
  policy: spendLimits([{ ...token, maximum: "1000" }]),
  budget,
}).register(evmMechanism({ network, signer: viemSigner(account) }));

const fetchPaid = wrapFetch(client, {
  onSettlement: (settlement) => console.log("Paid in", settlement.transaction),
});
const response = await fetchPaid("http://127.0.0.1:3000/weather");
console.log(await response.json());
```

The client limits each payment to 1,000 atomic units. Reuse the same `budget` across clients in this process to cap concurrent spending at 3,000 units. The example prints the settlement transaction and weather report. Press Ctrl+C in the server terminal to finish.

</details>

## Command line

Run `npx x402 --help` to see available options. Run `npx x402 --version` to check the installed version.

Run `npx x402 doctor evm solana` to check both integrations in one pass. The output groups the required packages by integration so you can install the ones your endpoint uses.

[Import paths](docs/usage.md#packages) · [Run a facilitator](docs/usage.md#run-your-own-facilitator) · [Operations](docs/operations.md) · [Protocol coverage](docs/coverage.md)

## Install from source

### Run the local CLI

After `npm install` and `npm run build` in the repository root, use these commands to see the options and version for `x402`.

```sh
npm run --silent cli -- --help
npm run --silent cli -- --version
```

### Test the npm archive

Pack the checkout and install the archive in a temporary project. The final command prints the version of `x402` from that project.

```sh
npm install
app=$(mktemp -d)
npm pack --silent --pack-destination "$app"
npm --prefix "$app" install "$app"/*.tgz
"$app/node_modules/.bin/x402" --version
```
