import { createServer } from "node:http";
import { PaymentFacilitator, ResourceServer } from "@x402-typescript/core";
import { evmMechanism, viemTransport } from "@x402-typescript/evm";
import { nodeRequest, paymentHandler, writeNodeResponse } from "@x402-typescript/http";
import { createPublicClient, createWalletClient, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { required } from "./config.mjs";

const network = required("EVM_NETWORK");
const account = privateKeyToAccount(required("EVM_FACILITATOR_KEY"));
const rpc = http(required("EVM_RPC_URL"));
const publicClient = createPublicClient({ transport: rpc });
const walletClient = createWalletClient({ account, transport: rpc });
const transport = viemTransport({ publicClient, walletClient, account });
const facilitator = new PaymentFacilitator().register(evmMechanism({ network, transport }), [network]);
const server = new ResourceServer(facilitator).register(evmMechanism({ network }));
const origin = "http://127.0.0.1:3000";
const handler = paymentHandler(server, (request) => {
  if (new URL(request.url).pathname !== "/paid") return undefined;
  return {
    x402Version: 2,
    resource: { url: request.url, description: "A paid example", mimeType: "text/plain" },
    accepts: [{
      scheme: "exact", network, amount: required("EVM_AMOUNT"), asset: required("EVM_TOKEN"),
      payTo: required("EVM_PAY_TO"), maxTimeoutSeconds: 60,
      extra: { name: required("EVM_TOKEN_NAME"), version: required("EVM_TOKEN_VERSION") },
    }],
  };
}, () => new Response("Payment received.\n"));

createServer((request, response) => {
  void Promise.resolve().then(() => handler(nodeRequest(request, origin)))
    .then((result) => writeNodeResponse(result, response))
    .catch(() => {
      if (!response.headersSent) response.writeHead(500);
      response.end();
    });
}).listen(3000, "127.0.0.1", () => console.log(`Listening at ${origin}`));
