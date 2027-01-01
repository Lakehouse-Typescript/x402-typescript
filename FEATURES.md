# x402 TypeScript features

[Project overview](README.md) · [Quick start](README.md#quick-start) · [CLI](README.md#command-line) · [Guide](docs/usage.md)

## Charge for an endpoint

- Return an HTTP 402 challenge with payment terms for a resource.
- Add payment handling to Node.js, Express, Fastify, Hono or Next.js routes.

## Pay from an application

- Use `wrapFetch` to answer a challenge and repeat the request with a payment.
- Set spending limits by network and asset and read the transaction ID from the settlement callback.

## Run a facilitator

- Verify and settle payments with the network integrations your service uses.
- Coordinate settlements, transaction proofs and submissions through file-backed storage.

[Charge for an endpoint](README.md#charge-for-an-endpoint) · [Pay for a request](README.md#pay-for-a-request) · [Run your own facilitator](docs/usage.md#run-your-own-facilitator) · [Network coverage](docs/coverage.md)
