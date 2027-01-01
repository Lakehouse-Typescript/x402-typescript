# Integration SDKs

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

Install `x402-typescript` first, then add the SDKs for each subpath you import. The base install includes core, HTTP, storage, MCP, A2A, NEAR Intents and `x402-typescript/extensions/identifier`. The full `extensions` entry point uses the additional packages listed below.

## Check your installation

Run the check in the project where you installed the package. Both short names and full import paths work.

```sh
npx x402 doctor evm x402-typescript/solana
```

The command resolves SDK imports locally and leaves your installation unchanged. It prints one install command for any packages you need. Run that command, then repeat the check. Exit status `0` means the SDK imports resolve, `1` means at least one SDK import needs installation, and `2` indicates a usage error. Test network access and credentials separately.

## SDKs by integration

Both Solana entry points use the v1 `PublicKey` API. Install `@solana/web3.js@1` alongside `bs58` and `tweetnacl` to get the supported SDK family.

| Subpath | Additional packages |
| --- | --- |
| `algorand` | `npm install algosdk` |
| `aptos` | `npm install @aptos-labs/ts-sdk @noble/hashes` |
| `atto` | `npm install @noble/hashes` |
| `auth-capture-evm` | `npm install viem` |
| `batch-evm` | `npm install viem` |
| `canton` | `npm install @canton-network/core-ledger-proto @grpc/grpc-js @protobuf-ts/grpc-transport` |
| `cardano` | `npm install @emurgo/cardano-serialization-lib-nodejs @harmoniclabs/plutus-data @harmoniclabs/uplc cbor-x lz-string` |
| `casper` | `npm install @noble/curves @noble/hashes casper-js-sdk` |
| `clearing` | `npm install viem` |
| `cloudflare` | `npm install ajv bs58 tweetnacl viem` |
| `concordium` | `npm install @concordium/web-sdk` |
| `evm` | `npm install viem` |
| `extensions` | `npm install ajv bs58 tweetnacl viem` |
| `hedera` | `npm install @hiero-ledger/proto @hiero-ledger/sdk viem` |
| `keeta` | `npm install @keetanetwork/keetanet-client` |
| `lnbtc` | `npm install @noble/curves` |
| `near` | `npm install @near-js/crypto @near-js/transactions @near-js/utils` |
| `solana` | `npm install @solana/web3.js@1 bs58 tweetnacl` |
| `solana-channels` | `npm install @solana/web3.js@1 bs58 tweetnacl` |
| `starknet` | `npm install starknet` |
| `stellar` | `npm install @stellar/stellar-sdk` |
| `sui` | `npm install @mysten/sui` |
| `ton` | `npm install @ton/core @ton/crypto @ton/ton` |
| `tron` | `npm install tronweb viem` |
| `xrpl` | `npm install xrpl` |

## TypeScript adapter inputs

Use the types from the adapter entry point for application settings, such as
`AptosOptions`, `KeetaOptions`, `StarknetOptions` and `TronRpcOptions`. They
describe the operations the adapter uses. Pass the SDK objects from the
packages listed above at runtime. Import SDK-specific types directly from
the SDK when you need its wider API.

Payment requirements express `maxTimeoutSeconds` in whole seconds. For example,
use `60` for one minute. Cloudflare terms also accept an omitted window or
zero. Server-authored batch settlement operations can use zero.
