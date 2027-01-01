# Operations

[Project overview](../README.md) · [Quick start](../README.md#quick-start) · [CLI](../README.md#command-line) · [Features](../FEATURES.md) · [Guide](usage.md)

## Network configuration

Configure the chain identifier, asset, recipient, and payment method for each route. Use the token's published EIP-712 name and version for EVM authorization. Point facilitators at a trusted RPC endpoint for the configured network and fund the fee-paying account with the native asset.

Keep signing keys outside source control. Separate client spending keys, facilitator fee-paying keys, and merchant payout addresses. Configure explicit client spend limits for each accepted network and asset.

## Choosing what to charge for

Attach the payment handler to the route it protects and return terms for every request it sees. If the handler covers a whole server and the function that returns the terms compares paths, it has to match paths the way the router does. Express ignores letter case and a trailing slash, and Fastify and Hono decode percent-encoded characters. A request that the function leaves out but the router still delivers is served for free.

For browser clients on another origin, set `cors` to a function that accepts the permitted origins. `allowHeaders` lists request headers that such clients may send in addition to `Content-Type` and the payment headers.

## Payment channels

`wrapFetch`, `wrapMcpClient`, and `a2aClient` recover from an out-of-date channel balance on their own. When the server refuses a voucher and returns the channel's current state, the client checks the proof, signs once more, and otherwise returns the refusal unchanged.

## Persistent state

Payment identifiers, transaction proofs, and payment channels need durable replay protection. The included file stores support local processes sharing a filesystem. Multi-host deployments should implement the corresponding store interfaces using a transactional shared database. Store methods that claim, reserve, or update records must be atomic.

For Solana channels, persist client identities and recovery records before broadcasting deposits. Run recovery with the trusted payout configuration used to create each channel. Review unresolved recovery records and pending channel operations before changing stored state.

When a client opens a Solana channel, save `payload.channelConfig` before sending the payment, and return that channel from `clientChannel`. Without the record, a client whose opening transaction stays unresolved may open a second channel.

File stores and submission locks keep a lock directory while they work. When the process holding a lock has died on the same machine, the next process takes the lock over. A lock left by another host, another container, an earlier boot, or a terminated worker thread requires manual verification. The store reports the lock as busy and includes its path. Confirm that its owner is gone before removing that directory. Stop every process that shares a store before upgrading from a version whose locks were empty directories.

File stores keep expired records on disk, so include their directories in capacity planning.

## Facilitators

`HttpFacilitator` waits 120 seconds for an answer because settlement can include on-chain confirmation. Set `timeoutMs` to change this, and keep it longer than the facilitator waits for a confirmation. A timeout leaves the outcome unknown, so reconcile the payment before asking for a new one.

`PaymentFacilitator` returns a general code for unexpected errors and keeps the cause private. Pass `onError` to log the cause.

```ts
const facilitator = new PaymentFacilitator({
  onError: (error, operation) => logger.error({ error, operation }),
});
```

A facilitator can process extensions after a successful verification or settlement. `advertiseExtension("bazaar", (payment) => catalog.ingest(payment))` lists paid resources in a `DiscoveryCatalog`. The catalog refuses schemas that would take too long to check, such as those with more than 1,000 nested objects or with regular expressions. Outcomes return to the resource server in the `EXTENSION-RESPONSES` header, reach the `onExtensionResponses` option of `ResourceServer`, and stay private to the resource server.

## HTTP concurrency

`wrapFetch` and `HttpFacilitator` send requests immediately by default. To limit simultaneous requests, reuse one instance of each and set a limit for each origin. Measure throughput and tail latency with your own RPC and confirmation times to choose a value.

```ts
const limits = { maxConcurrency: 24, maxQueueSize: 1000 };
const fetchPaid = wrapFetch(client, limits);
const facilitator = new HttpFacilitator(facilitatorUrl, limits);
```

Each instance queues requests in arrival order. With `maxConcurrency` set, up to 1,000 requests per origin can wait by default. A full queue rejects the next call with `http_queue_full`. Set `maxQueueSize: 0` for immediate backpressure. Aborting a waiting request frees its place.

`wrapFetch` releases a slot when the fetch returns headers, so the caller can stream the body. Each challenge and paid retry gets its own turn.

`HttpFacilitator` uses one deadline for queueing, preparing headers, sending the request and reading the JSON body. When `timeoutMs` expires, the call rejects with `TimeoutError` and frees its slot. A custom callback can keep running after the timeout. The client discards late headers before dispatch and cancels late response bodies. Custom fetch implementations should honor the supplied abort signal.

## HTTP header size

Payment challenges travel in the `PAYMENT-REQUIRED` header. Keep the encoded header below 8,190 bytes, since common proxies reject larger ones and Node.js clients refuse responses with more than 16 KB of headers. Offer fewer payment options or shorten extension schemas when a challenge grows beyond that.

## Settlement

Configure fee ceilings, confirmation requirements, and timeouts for the network and deployment. A payment response can arrive before finality on some networks.

`settlement_pending` means that a transaction was submitted, or may have been, and its outcome is unknown. The resource server asks the facilitator once more, and the facilitator looks that transaction up. If the outcome is still unknown, the buyer is refused and the receipt names the transaction. The buyer can send the same payment again. The operation then runs again, and the purchase completes once the transaction has landed. On EVM networks, Solana, and XRPL, a payment that expired without landing is refused before the operation runs. Check the hash on the chain before creating a new payment.

For Atto and Solana `upto`, reuse the original payment to check its status. Submit each payment only once. For a pending Atto payment, call `settle` with the original payment to check the outcome of that submission. A Solana `upto` claim closes the channel that a new verification needs, so look up the transaction that the receipt names.

The facilitator remembers such a payment for a limited time. On EVM networks, Solana, and XRPL that is one hour. For `authCaptureEvm` it is one hour after the capture deadline, or after the refund deadline for a refund. On other networks it ends some time after the payment itself expires. A payment that landed and is sent again later is refused, so reconcile it by its hash.

`settlement_outcome_unknown` means the signing wallet stopped responding before it returned a transaction hash. The facilitator needs that hash for lookup and blocks repeat submissions while it remembers the payment. Check the chain for the transfer.

With the `upfront` flow the buyer is charged before the handler runs. If the handler returns an error, the buyer receives the receipt with the error. Set `onChargedError` on the HTTP, MCP, or A2A handler to choose that response, for example to start a refund. Clients receive receipts through `onSettlement`, and `onReceiptError` reports receipt decoding errors.

A payment covers one address. For a paid request, `wrapFetch` returns any redirect directly to the caller and keeps the payment at the original address.

## Payment identifiers

Import `withPaymentIdempotency` and `MemoryIdempotencyStore` from `x402-typescript/extensions/identifier`. Wrap the paid handler and scope each identifier to a trusted merchant or authenticated account. Include headers that affect the result in the `headers` option.

For an identical request, a successful or charged response up to and including `maxBytes` (8 MiB by default) replays with its headers. A larger response streams to its first buyer. The store keeps a completion marker, so simultaneous and later repeats receive HTTP 409 with `idempotency_response_too_large` until expiry. If a charged stream fails during capture, the buyer keeps the receipt and repeats receive HTTP 409 with `idempotency_response_unavailable`. A changed request under the same identifier receives HTTP 409 with `idempotency_conflict`. A request body above the same limit receives HTTP 413.

Payment challenges and unpaid errors allow another attempt. The memory store holds up to 10,000 identifiers in one process by default. Each completed entry expires five minutes after completion. Pending operations keep their place until they finish. At capacity, existing identifiers still work and new ones receive HTTP 503 with `Retry-After`. For retries across processes or restarts, use a shared durable `IdempotencyStore`.

## EVM

`viemTransport` sends the transactions of one local account in order, so concurrent payments work within a process. Give each process its own account, because two processes would use the same nonces. A transaction is looked up for `confirmationTimeoutMs` before its outcome counts as unknown. The default is 60 seconds, plus 15 for each confirmation after the first, up to 90. Only an answer that rules a submission out, such as insufficient funds, counts as a refusal. After a gateway error, a timeout, or an unfamiliar message, the transaction is looked up instead. With several nodes behind viem's `fallback`, the lookup also covers mixed responses from different nodes. For a transaction absent from every node, a later transaction using its nonce confirms the original submission failed. With an account address instead of a local account, the node signs the transaction, and a lost answer leaves its hash unknown.

Pass `store` to `evmMechanism` and `authCaptureEvm` when several processes settle payments, or when a payment has to survive a restart. A transaction is recorded there as soon as it is sent, so a retry that reaches another process finds it, and only one request gets the outcome. Without a store, this holds only within the process that sent it.

`authCaptureEvm` signs captures, voids, and refunds for the merchant only when `authenticateAuthorizerRequest(operation, info)` returns true. When a capture succeeds and the remainder stays open after a void attempt, the receipt carries `extra.remainderVoided: false`, and the remainder stays held until it is voided or expires.

`batchEvm` requires `authorizeOperation` approval for `claim`, `settle`, and unsigned `refund` operations. Schedule claims yourself. Collect vouchers and submit `claim` before a payer's withdrawal delay ends. Keep each refund amount reserved until its outcome is known. `store` holds the charges, and `transactions` holds sent deposits and refunds whose outcome is unknown. Share both between the processes of one facilitator.

For `clearing`, `maxFee` is `"0"` by default, which refuses every operator fee. Set it to the highest fee the client may pay. A client keeps one unresolved payment at a time and calls `reconcile` before it pays again.

## Verification

Run `npm run check` and `npm run verify:exports` before publishing. Exercise each deployed binding on its test network with funded accounts and verify the resulting transfers, fees, replay protection, and recovery behavior.

Run `npm audit --omit=dev` and review upstream advisories as part of each release. Keep the lockfile current when updating network SDKs. Most ranges accept newer SDK versions, so a fresh install can resolve versions beyond those tested in the lockfile. Run `npm outdated` before a release. For an incompatible SDK release, document the compatible range in the consuming package and run `npm run sync:package`.

For TypeScript projects using NodeNext resolution, `skipLibCheck` accommodates the declarations shipped by the Keeta, TRON, and Aptos SDKs while preserving application type checking.

## Custom EVM operators

Configure `authCaptureEvm` with `customOperators`, a `viemOperatorEvidence` instance, and the same submitting account used by `viemTransport`. Include every facilitator-controlled address in `controlledAddresses`. The evidence adapter requires a trusted RPC with `callTracer`, `prestateTracer` in diff mode, and state overrides for `eth_call`.

```ts
const evidence = viemOperatorEvidence({
  publicClient,
  sender: account.address,
  controlledAddresses: [account.address],
});
const mechanism = authCaptureEvm({
  network,
  transport,
  customOperators: [operatorAddress],
  operatorEvidence: evidence,
  customGasLimit: 1_000_000n,
  persistDeferred: saveDeferredPayment,
});
```

Custom escrow routes use `captureMode: "deferred"`. Store the proposed, ready, and cancelled records durably and manage later lifecycle operations through the operator. The evidence check runs before submission and again against the confirmed transaction. Retain the transaction hash while waiting for evidence so the outcome can be reconciled.

## Network notes

Every facilitator that submits transactions needs a settlement store that survives a restart and is shared by all of its processes. The default stores keep state in memory and suit a single process or tests.

For Stellar, pass `store` as well as `submissionLock` when more than one process settles for the same fee payer. The store lets a payment that confirms late be completed instead of refused.

For XRPL, configure a trusted server for each network ID. Standard networks omit the signed NetworkID field, so use separate accounts across mainnet, testnet, and devnet. Share a settlement store across facilitator instances and use `XrplUptoResourceServer` with a shared work store for metered channels. The XRPL file store is available from `x402-typescript/xrpl/file-store`. Keep the destination signing key on the resource server. A payment whose outcome is unknown is remembered in memory by the facilitator, and for metered channels by the resource server too. Retry it with the same processes. After a restart, reconcile it by its hash. `XrplUptoResourceServer` answers `payment_pending` until `maxTimeoutSeconds` plus 20 seconds have passed.

For Solana, pass a shared settlement store such as `FileSettlementStore`. A plain proof store supports pending lookups for the lifetime of the process. Choose a fee-free mint so the merchant receives the full price. The facilitator rejects mints with a transfer fee.

For Sui, configure the expected genesis checkpoint digest and a trusted Core API client. Share `FileSuiSettlementStore` or a transactional implementation across facilitators. Set a sponsor gas ceiling and authorize any reserved gas objects against the original station quote. The Sui validity window uses epochs, so `maxTimeoutSeconds` remains advisory. Keep the Sui store separate from other networks' stores, which record expiry in seconds.

For Aptos, configure a trusted full node and the sponsor account when fee sponsorship is offered. Set gas price and gas amount ceilings for the deployment. Share `FileSettlementStore` from `x402-typescript/storage` across facilitators. Configure the Aptos SDK network for keyless signature verification when using a custom full node. Payloads are base64-encoded BCS, as the specification requires. Connect to peers that send this BCS format. The official TypeScript package currently uses a separate JSON format and requires an adapter for interoperability.

For Keeta, configure trusted network clients and fee-payer `UserClient` instances with explicit fee-token ceilings. Share a `FileSettlementStore` and a `FileSubmissionLock` from `x402-typescript/storage` across processes using the same fee accounts. Use a distributed lock and store when fee accounts span hosts. Pending payments can be reconciled by retrying the same signed payload. Use a single signer. The facilitator requires a verifiable quorum before submission and rejects multisig signers.

For Casper, configure a trusted node and a speculative-execution endpoint. Set the relayer's payment budget and share a `FileSettlementStore` across facilitators. Upto deployments use operator-pinned Permit2 and proxy package hashes. The facilitator checks their lock status, chain name, entry points, and proxy link. Clients approve the Permit2 package on the token before signing an upto authorization. `buildCasperTransaction` can construct the approval transaction for the client's signer.

For Hedera, set `mirrorUrl`. Settlement is confirmed from the mirror node's record, and token association, balance, freeze, and KYC state are read from it. A submitted transfer stays pending until you configure `mirrorUrl`. Records come from the consensus nodes for three minutes and from the mirror node after that. Look up each `transferExecutor` payment within those three minutes. Only the consensus records include transfers inside contract calls. Identify accounts by number. The payment format requires numeric IDs.

For TON, the relay attaches the emulated cost of each payment. `jettonGas` (0.03 TON by default) is what the client attaches to the transfer, and `maxRelayCost` (0.2 TON by default) caps what the facilitator spends on one payment, including any `forwardTonAmount` the merchant asks for. A relay settles one payment at a time.

For TRON, a payment is accepted only while it stays valid for the clock uncertainty (`clockUncertaintySeconds`, 2 by default), the inclusion margin (`inclusionMarginSeconds`, 6 by default), and `resourceProcessingSeconds` together. Chain time is refused when the latest block is older than `maxBlockAgeSeconds` (30 by default). Settlement counts as confirmed once the transaction is in a solidified block. Set `confirmation: "included"` on `TronRpc` to accept a receipt from the full node, which is faster and can still be reversed.

For Starknet, each executor account settles one payment at a time. Use several accounts for more throughput.

For NEAR, the relayer sends one transaction at a time per account. If a broadcast is lost, the next settlement sends the same signed transaction again before it continues.

For Concordium, implement `getBlockInfo` in your custom client. This lets the client release the account nonce when a payment expires before confirmation. Otherwise, the nonce stays locked for a day.

## Canton

Configure `CantonHttpLedger` with the Ledger API URL, network, and a short-lived token provider. Use `CantonTopologyKeys` for live signing-key resolution or `CantonStaticPartyKeys` for an explicitly managed key set. Configure `CantonHttpRegistry` with trusted registry URLs for non-Canton-Coin instruments.

`cantonExact` requires a `CantonPolicy` containing the exact trusted package, module, and template identifiers for transfer factories, approvals, and holdings. Pin these identifiers to the deployment, and after a package upgrade list both the old and the new identifiers: a new package may act on a contract created under the old one. For registry tokens, the approval template is `Utility.Registry.App.V0.Model.TransferPreapproval:TransferPreapproval`, and `infrastructure` must name every party other than the registrar that signs the transfer rule. Configure `feePayer`, permitted merchants, and a shared `FileSettlementStore` or transactional equivalent. Keep the ledger and topology endpoints on the same synchronizer. Set `recordTimeToleranceMs` only when the deployment has an agreed clock tolerance for resolving expired submissions.

## Cardano and Masumi

`BlockfrostTransport` accepts a network, endpoint URL, and project ID. It reads era and protocol parameters from the endpoint. Configure `cardanoExact` with a durable settlement store, a fee ceiling, and the desired confirmation policy. `cardanoKeySigner` and `cardanoCip30Signer` provide wallet integrations. `allowMempool` applies to facilitators: it accepts payments before they reach a block.

For Masumi, use `MasumiIssuer` with `FileMasumiIssuanceStore` or a transactional equivalent. Issue a challenge from the resource and its committed inputs. On a paid retry, restore the issued requirements with `issuer.restore(payment, resourceUrl)` and configure the HTTP handler’s `bindPayment` callback to call `issuer.bind(payment, actualInputs, buyerNonce, resourceUrl)`. The callback must derive `actualInputs` from the incoming request. Configure the registry resolver and deployment identifiers for the seller’s registered service.

## Lightning and signed HTTP payments

`lightningExact` accepts a receiver that creates BOLT11 invoices with the supplied payment preimage and description hash, and a payer that reports the settled invoice and preimage. It issues at most 60 invoices a minute; supplying `allowInvoice` replaces that limit with your own rule. Use a durable proof store and bind the challenge to the actual HTTP or MCP request.

`cloudflareBatch` accepts a trusted identity registry, a settlement store, and a durable commitment recorder. Signatures have to cover the request method and URL unless `allowAuthorityOnly` is set, which clients that sign only the components in the specification need. Use `cloudflareRequestSigner` with `wrapFetch`’s `signRequest` option. Forward request evidence through the HTTP handler and facilitator when they run separately.

## Allocated deposits and cross-network delivery

`solanaInstrumentNetwork` and `stellarInstrumentNetwork` provide deposit adapters for `nearIntents` and `transactionProof`. Solana accepts `native` or a mint address and can create the recipient associated token account when explicitly enabled. Stellar classic assets use `native` or `CODE:ISSUER`, with `memoType` set to `text` or `id` for memo-based deposits. Set `memoRequired` on Solana when the deposit service allocates memos.

Configure `OneClickHttp` with the trusted quote API endpoint and API key. Provide the origin and destination asset mappings, rotating credential keys, and a durable proof store to `nearIntents`. Persist the transaction identifier before retrying a pending delivery. The quoted refund deadline and operation token identify the delivery operation.
