import { PaymentClient, spendLimits } from "@x402-typescript/core";
import { evmMechanism, viemSigner } from "@x402-typescript/evm";
import { wrapFetch } from "@x402-typescript/http";
import { privateKeyToAccount } from "viem/accounts";
import { required } from "./config.mjs";

const network = required("EVM_NETWORK");
const client = new PaymentClient({
  policy: spendLimits([{ network, asset: required("EVM_TOKEN"), maximum: required("EVM_AMOUNT") }]),
}).register(evmMechanism({ network, signer: viemSigner(privateKeyToAccount(required("EVM_CLIENT_KEY"))) }));

const fetchPaid = wrapFetch(client);
const response = await fetchPaid(process.env.EVM_RESOURCE_URL ?? "http://127.0.0.1:3000/paid");
console.log(response.status, await response.text());
