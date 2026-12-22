# Operations

## Network configuration

Configure the chain identifier, asset, recipient, and payment method for each route. Use the token's published EIP-712 name and version for EVM authorization. Point facilitators at a trusted RPC endpoint for the configured network and fund the fee-paying account with the native asset.

Keep signing keys outside source control. Separate client spending keys, facilitator fee-paying keys, and merchant payout addresses. Configure explicit client spend limits for each accepted network and asset.

## Persistent state

Payment identifiers, transaction proofs, and payment channels need durable replay protection. The included file stores support local processes sharing a filesystem. Multi-host deployments should implement the corresponding store interfaces using a transactional shared database. Store methods that claim, reserve, or update records must be atomic.

For Solana channels, persist client identities and recovery records before broadcasting deposits. Run recovery with the trusted payout configuration used to create each channel. Review unresolved recovery records and pending channel operations before changing stored state. File stores use lock directories. After a process crash, check that no process owns a stale lock before removing it.

For XRPL, configure a trusted server for each network ID. Standard networks omit the signed NetworkID field, so use separate accounts across mainnet, testnet, and devnet. Share a settlement store across facilitator instances and use `XrplUptoResourceServer` with a shared work store for metered channels. The XRPL file store is available from `@x402-typescript/xrpl/file-store`. Keep the destination signing key on the resource server.

For Sui, configure the expected genesis checkpoint digest and a trusted Core API client. Share `FileSuiSettlementStore` or a transactional implementation across facilitators. Set a sponsor gas ceiling and authorize any reserved gas objects against the original station quote. The Sui validity window uses epochs, so `maxTimeoutSeconds` remains advisory.

For Aptos, configure a trusted full node and the sponsor account when fee sponsorship is offered. Set gas price and gas amount ceilings for the deployment. Share `FileSettlementStore` from `@x402-typescript/storage` across facilitators. Configure the Aptos SDK network for keyless signature verification when using a custom full node.

For Keeta, configure trusted network clients and fee-payer `UserClient` instances with explicit fee-token ceilings. Share a `FileSettlementStore` and a `FileSubmissionLock` from `@x402-typescript/storage` across processes using the same fee accounts. Use a distributed lock and store when fee accounts span hosts. Pending payments can be reconciled by retrying the same signed payload.

For Casper, configure a trusted node and a speculative-execution endpoint. Set the relayer's payment budget and share a `FileSettlementStore` across facilitators. Upto deployments use operator-pinned Permit2 and proxy package hashes. The facilitator checks their lock status, chain name, entry points, and proxy link. Clients approve the Permit2 package on the token before signing an upto authorization. `buildCasperTransaction` can construct the approval transaction for the client's signer.

## Settlement

Configure fee ceilings, confirmation requirements, and timeouts for the network and deployment. Monitor pending transactions and reconcile their hashes with the chain before retrying a payment. A payment response can arrive before finality on some networks.

## Verification

Run `npm run check` and `npm run verify:exports` before publishing. Exercise each deployed binding on its test network with funded accounts and verify the resulting transfers, fees, replay protection, and recovery behavior.
