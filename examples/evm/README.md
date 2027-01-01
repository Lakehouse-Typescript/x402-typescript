# EVM HTTP example

[Project overview](../../README.md) · [Quick start](../../README.md#quick-start) · [CLI](../../README.md#command-line) · [Features](../../FEATURES.md) · [Guide](../../docs/usage.md)

This example uses an EIP-3009 token on a test network. Use a token contract that implements the authorization method and whose EIP-712 domain matches the configured name and version.

Build the workspace first with `npm run build`.

Set these environment variables in the server terminal.

| Variable | Value |
| --- | --- |
| `EVM_NETWORK` | CAIP-2 identifier such as `eip155:84532` |
| `EVM_RPC_URL` | Trusted RPC URL for that network |
| `EVM_FACILITATOR_KEY` | Funded fee-paying private key |
| `EVM_TOKEN` | Token contract address |
| `EVM_TOKEN_NAME` | EIP-712 token name |
| `EVM_TOKEN_VERSION` | EIP-712 token version |
| `EVM_PAY_TO` | Merchant payout address |
| `EVM_AMOUNT` | Price in token atomic units |
| `EVM_BUDGET` | Optional total for the client process in atomic units. Defaults to one payment. |

Run `node examples/evm/server.mjs`. In a second terminal set `EVM_NETWORK`, `EVM_TOKEN`, `EVM_AMOUNT`, and `EVM_CLIENT_KEY` to a funded client key, then run `node examples/evm/client.mjs`. The client defaults to `http://127.0.0.1:3000/paid`. Set `EVM_RESOURCE_URL` to change it.

Use test-network funds and a dedicated example wallet.
