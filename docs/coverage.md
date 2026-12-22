# Protocol coverage

The reference is the [x402 specification at commit e710b4a](https://github.com/x402-foundation/x402/tree/e710b4a4a2f586a35bc695bbe7434f4fb3415117/specs). This inventory describes the current workspace.

## Core and transports

| Area | Coverage |
| --- | --- |
| Protocol | Version 2 messages, version 1 compatibility, validation, capability discovery, verification, settlement, and configurable payment flows |
| HTTP | Fetch and Node adapters, Express, Fastify, Hono, Next.js, request binding, and facilitator endpoints |
| MCP and A2A | Payment transport adapters and message binding |
| Extensions | Bazaar, builder codes, payment identifiers, authentication hints, sign-in with X, offer and receipt, HTTP message signatures, and EVM gas sponsorship |
| Storage | Local file-backed replay protection and channel stores, with interfaces for shared deployments |

## Schemes

| Scheme | Binding | Status |
| --- | --- | --- |
| Exact | EVM | EIP-3009, Permit2, delegated execution, and transaction proofs |
| Exact | XRPL | XRP and issued currencies, sequence and ticket payments |
| Exact | Stellar | Sponsored Soroban token transfers |
| Exact | Sui | Coin transfers, sponsorship, validity windows, and settlement reconciliation |
| Exact | Aptos | Fungible-asset transfers, fee sponsorship, and settlement reconciliation |
| Exact | Keeta | Signed blocks, delegated permissions, sponsored fees, and settlement reconciliation |
| Exact | Casper | CEP-3009 authorizations, state checks, and signed relayer transactions |
| Exact | Solana | Versioned transactions, SPL Token, Token-2022, and supported splits |
| Upto | XRPL | XRP payment channels and destination-signed settlement |
| Upto | Casper | Permit2 witness authorizations, partial and zero settlement, and reconciliation |
| Upto | EVM | EIP-3009 and Permit2 |
| Upto | Solana | Escrow channels and recovery |
| Batch settlement | EVM | Client and facilitator voucher flows |
| Batch settlement | Solana | Channel opening, metering, redemption, closure, and recovery |
| Auth capture | EVM | Standard delegated authorization, capture, void, and refund |
| Clearing | Base | Signed states, receipts, roots, and reconciliation |

## Additional bindings

The following specification bindings remain to be implemented.

- Exact on Algorand, Atto, Canton, Cardano, Concordium, Hedera, Lightning BTC, NEAR, NEAR Intents, Starknet, TON, and TRON
- Cloudflare batch settlement
- Additional EVM auth-capture policy and custom contract configurations

## Runtime scope

The workspace targets Node.js 22.12 and newer. Core protocol and Fetch APIs can also be bundled for compatible browser and edge runtimes. Filesystem stores and Node cryptography require a Node-compatible runtime. Chain SDK support depends on the chosen runtime.

Local tests exercise protocol behavior using fixtures and simulated transports. Live network acceptance requires funded accounts, the relevant deployed contracts, and a trusted RPC endpoint.
