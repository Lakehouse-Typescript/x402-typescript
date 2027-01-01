# Protocol coverage

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

The reference is the [x402 specification at commit 8d9eac7](https://github.com/x402-foundation/x402/tree/8d9eac76ccbb50105f4a3b0b13fd41b728c5a493/specs). Each module is available from the matching `x402-typescript/<name>` subpath. Install the package once with `npm install x402-typescript`.

## Protocol and transports

| Area | Packages and behavior |
| --- | --- |
| Protocol | `core` handles v2 messages, v1 conversion, payment selection, verification, settlement, and configurable flows. |
| HTTP | `http` provides Fetch and Node handlers, framework adapters, facilitator endpoints, request binding, and the extension response sidechannel. Facilitator endpoints accept v1 and v2 messages and list both. |
| MCP and A2A | `mcp` and `a2a` carry payment messages across their respective transports. |
| Extensions | `extensions` includes discovery, builder codes, payment identifiers, authentication hints, sign-in with X, offers and receipts, HTTP signatures, and EVM gas sponsorship. |
| Persistence | `storage` and network packages provide file-backed replay protection, settlement records, and submission locks that recover when a process dies. |

## Schemes

| Scheme | Package | Coverage |
| --- | --- | --- |
| Exact | `evm` | EIP-3009, Permit2, ERC-7710, and transaction proofs |
| Exact | `solana` | SPL Token, Token-2022 mints without a transfer fee, sponsored fees, splits, and memos. Version 0 transactions only |
| Exact | `stellar` | Sponsored Soroban transfers and classic payment instruments |
| Exact | `xrpl`, `sui`, `aptos`, `keeta`, `casper` | Network-specific transfers and supported sponsorship or authorization flows |
| Exact | `algorand`, `atto`, `concordium`, `hedera` | Native or token transfers and network-specific authorization |
| Exact | `near`, `near-intents` | Delegated NEAR transfers and quoted exact-output delivery |
| Exact | `lnbtc` | BOLT11 invoices, request binding, and preimage verification |
| Exact | `cardano` | Native transfers, script payments, and Masumi escrow |
| Exact | `canton` | Transfer-factory validation, prepared transaction hashing, and ledger submission |
| Exact | `starknet`, `ton`, `tron` | Network-specific token payment flows |
| Upto | `evm`, `xrpl`, `casper`, `solana-channels` | Partial settlement, zero settlement, or channel recovery as defined by each binding |
| Batch settlement | `batch-evm`, `solana-channels` | Channel creation, voucher verification, redemption, refunds, and recovery. Claims are submitted by the application |
| Batch settlement | `cloudflare` | Credit-backed requests with signed HTTP evidence |
| Auth capture | `auth-capture-evm` | Delegated and admitted custom operators, both escrow deployments, and lifecycle handling |
| Clearing | `clearing` | Base states, signed receipts, roots, and reconciliation |

## Transaction proofs

EVM supports signature and allocated-instrument modes. Solana and Stellar expose instrument adapters for allocated deposits, including native memos where configured. NEAR Intents binds its quoted deposit to the resource and destination terms using an expiring credential. The core proof interface also supports commitment carriers on networks that define one.

## Operator configuration

EVM custom operators require an explicit allowlist and outcome evidence from a tracing RPC. The reserved future `policy` operator type is rejected until its contract interface is standardized. The EVM binding supports top-level native transfers and advertises this capability in discovery.

## Runtime scope

Node.js 22.12 and newer is the supported runtime. Core and Fetch APIs can be bundled for compatible browser and edge environments. Filesystem stores and Node cryptography require a Node-compatible runtime. Network SDKs have their own runtime requirements.

Local tests exercise deterministic fixtures and simulated network transports. Live acceptance requires funded accounts, the relevant deployed contracts, and trusted RPC endpoints.
