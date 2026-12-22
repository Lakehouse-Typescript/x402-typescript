# x402-typescript

An independent TypeScript implementation of the x402 payment protocol, organized as scoped workspace packages. It includes client, resource server, facilitator, transport, extension, and chain integrations.

## Getting started

Use Node.js 22.12 or newer.

```sh
npm ci
npm run build
npm run check
npm run verify:exports
```

The build produces ESM, CommonJS, and TypeScript declarations for each package. The check command builds the workspace and runs the local test suite.

## Packages

| Package | Purpose |
| --- | --- |
| `@x402-typescript/core` | Protocol types, validation, payment lifecycle, client, facilitator, and resource server |
| `@x402-typescript/http` | Fetch, Node, Express, Fastify, Hono, and Next.js adapters |
| `@x402-typescript/mcp` | MCP tool payment transport |
| `@x402-typescript/a2a` | A2A payment transport |
| `@x402-typescript/extensions` | Discovery, payment identifiers, authentication hints, signatures, and receipts |
| `@x402-typescript/evm` | EVM exact and upto payments, transaction proofs, and gas sponsorship |
| `@x402-typescript/xrpl` | XRP Ledger exact and upto payments |
| `@x402-typescript/stellar` | Stellar Soroban exact payments |
| `@x402-typescript/sui` | Sui exact payments and sponsored transactions |
| `@x402-typescript/aptos` | Aptos fungible-asset payments and fee sponsorship |
| `@x402-typescript/keeta` | Keeta signed blocks and sponsored network fees |
| `@x402-typescript/casper` | Casper CEP-3009 and Permit2 payments |
| `@x402-typescript/solana` | Solana exact payments |
| `@x402-typescript/solana-channels` | Solana upto and batch settlement channels, including recovery |
| `@x402-typescript/auth-capture-evm` | EVM authorization and capture |
| `@x402-typescript/batch-evm` | EVM batch settlement |
| `@x402-typescript/clearing` | Base clearing |
| `@x402-typescript/storage` | Durable local replay protection, settlement state, and submission locks |

## Try the EVM HTTP example

The [example](examples/evm) runs a paid endpoint and a client against an EVM test network. Configure the variables listed in [the example guide](examples/evm/README.md), then start the server and client in separate terminals.

```sh
node examples/evm/server.mjs
node examples/evm/client.mjs
```

## Protocol coverage

The implementation follows the [pinned protocol specifications](https://github.com/x402-foundation/x402/tree/e710b4a4a2f586a35bc695bbe7434f4fb3415117/specs). See [coverage](docs/coverage.md) for supported bindings and remaining work. See [operations](docs/operations.md) for deployment and storage considerations.

## Development

Each package lives in `packages/`. The workspace build follows internal dependencies and generates both module formats. Tests live in `test/` and use deterministic fixtures and simulated network transports. Network-funded verification can be performed separately using the deployment guidance.

Licensed under Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
