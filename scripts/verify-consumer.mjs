// Run with npm run verify:consumer to exercise the tarball outside the workspace and its lockfile.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const cwd = mkdtempSync(join(tmpdir(), "x402-consumer-"));
const run = (args) => execFileSync(process.execPath, args, { cwd, stdio: "inherit" });
const npm = (...args) => run([process.env.npm_execpath, ...args, "--ignore-scripts", "--no-audit", "--no-fund"]);

function check(source) {
  for (const suffix of ["mts", "cts"]) writeFileSync(join(cwd, "consumer." + suffix), source);
  run([join(root, "node_modules/typescript/bin/tsc"), "--module", "NodeNext", "--target", "ES2022", "--strict",
    "--typeRoots", join(root, "node_modules/@types"), "--types", "node", "consumer.mts", "consumer.cts"]);
  for (const suffix of ["mjs", "cjs"]) run(["consumer." + suffix]);
}

function report(label) {
  const modules = join(cwd, "node_modules");
  const bytes = readdirSync(modules, { recursive: true, withFileTypes: true }).filter((file) => file.isFile())
    .reduce((sum, file) => sum + statSync(join(file.parentPath, file.name)).size, 0);
  console.log(`${label} on ${process.version}: ${(bytes / 1024 ** 2).toFixed(2)} MiB`);
}

try {
  const [packed] = JSON.parse(execFileSync(process.execPath, [process.env.npm_execpath, "pack", "--ignore-scripts",
    "--pack-destination", cwd, "--json"], { cwd: root, encoding: "utf8" }));
  writeFileSync(join(cwd, "package.json"), '{"private":true}');
  npm("install", "./" + packed.filename);
  const lock = JSON.parse(readFileSync(join(cwd, "package-lock.json"), "utf8"));
  assert.deepEqual(Object.keys(lock.packages).sort(), ["", "node_modules/x402-typescript"]);
  report("Base install");
  check(`
    import assert from "node:assert/strict";
    import { PaymentClient } from "x402-typescript";
    import { PaymentClient as CoreClient } from "x402-typescript/core";
    import { HttpFacilitator } from "x402-typescript/http";
    import { MemoryIdempotencyStore } from "x402-typescript/extensions/identifier";
    import "x402-typescript/storage";
    import "x402-typescript/mcp";
    import "x402-typescript/a2a";
    import "x402-typescript/near-intents";
    assert.equal(PaymentClient, CoreClient);
    assert.ok(new HttpFacilitator("https://example.test"));
    assert.ok(new MemoryIdempotencyStore());
  `);
  npm("install", "@solana/web3.js@1", "bs58", "tweetnacl");
  report("With Solana");
  const solana = `
    import assert from "node:assert/strict";
    import { PublicKey } from "@solana/web3.js";
    import { associatedTokenAddress, TOKEN_PROGRAM_ID } from "x402-typescript/solana";
    import { EVENT_AUTHORITY } from "x402-typescript/solana-channels";
    const mint = new PublicKey("So11111111111111111111111111111111111111112");
    assert.equal(associatedTokenAddress(mint, PublicKey.default, TOKEN_PROGRAM_ID).toBase58(),
      "aqxoAhCwpy3oB1BpNw9hL1HdLYLgPpbPjzxDrrQj3Fs");
    assert.equal(EVENT_AUTHORITY.toBase58(), "75c2huVzDW1Eq4kD86by5392sjdJzuAT195XNgP2f2tX");
  `;
  check(solana);
  npm("ci");
  for (const suffix of ["mjs", "cjs"]) run(["consumer." + suffix]);

  // These entry points describe the adapter boundary without loading vendor declaration trees.
  // Check assignment against the SDKs installed in the workspace. Several SDKs
  // have unrelated declaration errors. The isolated package check below stays strict.
  execFileSync(process.execPath, [join(root, "node_modules/typescript/bin/tsc"),
    "--module", "NodeNext", "--target", "ES2022", "--strict", "--exactOptionalPropertyTypes",
    "--noUncheckedIndexedAccess", "--noEmit", "--skipLibCheck", "--types", "node",
    "test/types/sdk-adapters.mts"], { cwd: root, stdio: "inherit" });
  const adapterTypes = `
    import type { CasperRpcOptions } from "x402-typescript/casper";
    import type { ArtifactTrust } from "x402-typescript/extensions";
    import type { AptosOptions } from "x402-typescript/aptos";
    import type { KeetaOptions } from "x402-typescript/keeta";
    import type { StarknetOptions } from "x402-typescript/starknet";
    import type { TronRpcOptions } from "x402-typescript/tron";
    export type Options = [CasperRpcOptions, ArtifactTrust, AptosOptions, KeetaOptions, StarknetOptions, TronRpcOptions];
    // @ts-expect-error A wallet needs a signer in addition to its address.
    const signer: AptosOptions["signer"] = { address: "0x1" };
    // @ts-expect-error A network name alone cannot transport a payment.
    const client: KeetaOptions["client"] = { network: "keeta:1" };
  `;
  npm("install", "viem");
  for (const suffix of ["mts", "cts"]) writeFileSync(join(cwd, "adapters." + suffix), adapterTypes);
  run([join(root, "node_modules/typescript/bin/tsc"), "--module", "NodeNext", "--target", "ES2022", "--strict",
    "--exactOptionalPropertyTypes", "--noUncheckedIndexedAccess", "--skipLibCheck", "false", "--noEmit",
    "--typeRoots", join(root, "node_modules/@types"), "--types", "node", "adapters.mts", "adapters.cts"]);
} finally {
  rmSync(cwd, { recursive: true, force: true });
}
