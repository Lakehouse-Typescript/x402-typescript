import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import ts from "typescript";

const root = resolve(import.meta.dirname, "..");
const manifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));

/** Type-checks a source text as a file of a consumer, with the package resolved through its own exports. */
function check(name, text, module) {
  const path = join(root, name);
  const options = {
    target: ts.ScriptTarget.ES2022, lib: ["lib.es2023.d.ts", "lib.dom.d.ts", "lib.dom.iterable.d.ts"], module,
    moduleResolution: module === ts.ModuleKind.ESNext ? ts.ModuleResolutionKind.Bundler : undefined,
    strict: true, noEmit: true, skipLibCheck: true, types: [],
  };
  const host = ts.createCompilerHost(options);
  const { fileExists, readFile, getSourceFile } = host;
  host.fileExists = (file) => file === path || fileExists(file);
  host.readFile = (file) => file === path ? text : readFile(file);
  host.getSourceFile = (file, version, ...rest) => file === path
    ? ts.createSourceFile(path, text, version, true) : getSourceFile(file, version, ...rest);
  return ts.getPreEmitDiagnostics(ts.createProgram([path], options, host))
    .map((item) => ts.flattenDiagnosticMessageText(item.messageText, "\n"));
}

const source = `
import { PaymentError, type PaymentRequired } from "x402-typescript";
import { ResourceServer } from "x402-typescript/core";
import { HttpFacilitator, paymentHandler } from "x402-typescript/http";
import { FileSettlementStore } from "x402-typescript/storage";
const server = new ResourceServer(new HttpFacilitator("https://facilitator.test"));
declare const terms: PaymentRequired;
export const handler: (request: Request) => Promise<Response> = paymentHandler(server, () => terms, () => new Response());
export const code: string = new PaymentError("code").code;
export const store = new FileSettlementStore("/tmp");
// @ts-expect-error The declarations are typed, not any.
new PaymentError(1);
`;

test("ES module and CommonJS consumers compile under every module setting", () => {
  const { Node16, Node18, NodeNext, ESNext } = ts.ModuleKind;
  for (const module of [Node16, Node18, NodeNext]) {
    for (const name of ["consumer.mts", "consumer.cts"]) assert.deepEqual(check(name, source, module), [], `${name} with ${ts.ModuleKind[module]}`);
  }
  assert.deepEqual(check("consumer.ts", source, ESNext), []);
});

test("web3.js stays below the versions that lack the calls the Solana modules make", () => {
  // Version 3 has no synchronous `PublicKey.findProgramAddressSync`, so the modules fail on import. The lockfile hides that here.
  assert.match(manifest.peerDependencies["@solana/web3.js"], / <2\.0\.0$/);
});

test("the core installs independently of network SDKs", () => {
  assert.deepEqual(Object.keys(manifest.dependencies ?? {}), []);
  for (const name of Object.keys(manifest.peerDependencies)) {
    assert.equal(manifest.peerDependenciesMeta[name]?.optional, true, name);
  }
});

test("every subpath has declarations in the format of the code they describe", () => {
  for (const [subpath, conditions] of Object.entries(manifest.exports)) {
    if (subpath === "./package.json") {
      assert.equal(conditions, subpath);
      continue;
    }
    assert.match(conditions.import.default, /\.js$/, subpath);
    assert.match(conditions.import.types, /\.d\.ts$/, subpath);
    assert.match(conditions.require.default, /\.cjs$/, subpath);
    assert.equal(conditions.require.types, conditions.require.default.replace(/\.cjs$/, ".d.cts"), subpath);
    assert.deepEqual([Object.keys(conditions.import)[0], Object.keys(conditions.require)[0]], ["types", "types"], subpath);
  }
});
