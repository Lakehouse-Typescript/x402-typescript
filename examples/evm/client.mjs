import { PaymentClient, SpendBudget, spendLimits } from "x402-typescript/core";
import { evmMechanism, viemSigner } from "x402-typescript/evm";
import { wrapFetch } from "x402-typescript/http";
import { privateKeyToAccount } from "viem/accounts";
import { required } from "./config.mjs";

const network = required("EVM_NETWORK");
const token = { network, asset: required("EVM_TOKEN") };
const maximum = required("EVM_AMOUNT");
const budget = new SpendBudget([{ ...token, maximum: process.env.EVM_BUDGET ?? maximum }]);
const client = new PaymentClient({
  policy: spendLimits([{ ...token, maximum }]),
  budget,
}).register(evmMechanism({ network, signer: viemSigner(privateKeyToAccount(required("EVM_CLIENT_KEY"))) }));

const fetchPaid = wrapFetch(client);
const response = await fetchPaid(process.env.EVM_RESOURCE_URL ?? "http://127.0.0.1:3000/paid");
console.log(response.status, await response.text());
