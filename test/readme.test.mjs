import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import ts from "typescript";

const facilitator = `
import { PaymentFacilitator } from "@x402-typescript/core";
import { evmMechanism, viemTransport } from "@x402-typescript/evm";
import { createPublicClient, createWalletClient, defineChain, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { chainConfig } from "viem/op-stack";
const account = privateKeyToAccount("0x"), transport = http();
const base = defineChain({ ...chainConfig, id: 8453, name: "Base", nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 }, rpcUrls: { default: { http: [""] } } });
export const onBase = viemTransport({ account, publicClient: createPublicClient({ chain: base, transport }),
  walletClient: createWalletClient({ chain: base, transport, account }) });
export const readOnly = viemTransport({ publicClient: createPublicClient({ transport }) });
// @ts-expect-error A client is required.
viemTransport({ publicClient: {} });
new PaymentFacilitator().register(evmMechanism({ network: "eip155:84532", transport: onBase }), ["eip155:84532"]);
`;

test("README examples and viem clients of every chain compile against the published types", () => {
  const root = resolve(import.meta.dirname, "..");
  const blocks = [...readFileSync(join(root, "README.md"), "utf8").matchAll(/```ts\n([\s\S]*?)```/g)].map((match) => match[1]);
  assert.equal(blocks.length, 2);
  const sources = new Map([...blocks, facilitator].map((text, i) => [join(root, `readme-example-${i}.ts`), text]));
  const options = {
    target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.NodeNext, moduleResolution: ts.ModuleResolutionKind.NodeNext,
    strict: true, noEmit: true, skipLibCheck: true, types: ["node"],
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (path) => sources.has(path) || fileExists(path);
  host.readFile = (path) => sources.get(path) ?? readFile(path);
  host.getSourceFile = (path, version, ...rest) => sources.has(path)
    ? ts.createSourceFile(path, sources.get(path), version, true) : getSourceFile(path, version, ...rest);
  const program = ts.createProgram([...sources.keys()], options, host);
  const messages = ts.getPreEmitDiagnostics(program).map((item) => ts.flattenDiagnosticMessageText(item.messageText, "\n"));
  assert.deepEqual(messages, []);
});
