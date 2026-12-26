import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

function consumer(t) {
  const root = mkdtempSync(join(tmpdir(), "x402-consumer-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  for (const file of ["bin/x402-typescript.mjs", "dist/integrations.json"]) {
    mkdirSync(join(root, file.split("/")[0]));
    copyFileSync(new URL("../" + file, import.meta.url), join(root, file));
  }
  const check = (...names) => spawnSync(process.execPath, ["bin/x402-typescript.mjs", "doctor", ...names], {
    cwd: root, encoding: "utf8",
  });
  return { root, check };
}

test("doctor suggests one install command for shared and version-sensitive SDKs", (t) => {
  const { check } = consumer(t);
  const result = check("x402-typescript/evm", "auth-capture-evm", "solana");
  assert.equal(result.status, 1, result.stderr);
  assert.match(result.stdout, /evm: missing viem/);
  assert.equal(result.stdout.trim().split("\n").at(-1), "npm install @solana/web3.js@1 bs58 tweetnacl viem");
});

test("doctor checks nested exports without executing SDK code", (t) => {
  const { root, check } = consumer(t);
  const dir = join(root, "node_modules/viem");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "index.js"), 'throw new Error("SDK executed");');
  const manifest = join(dir, "package.json");
  writeFileSync(manifest, JSON.stringify({ exports: { ".": "./index.js" } }));
  assert.equal(check("evm").status, 1);
  writeFileSync(manifest, JSON.stringify({ exports: { ".": "./index.js", "./actions": "./index.js" } }));
  const result = check("evm");
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /imports resolved/);
});

test("standalone subpaths only check their own imports", (t) => {
  const { check } = consumer(t);
  const result = check("http", "extensions/identifier", "sui/file-store", "solana-channels/file-store");
  assert.equal(result.status, 0, result.stderr);
  assert.doesNotMatch(result.stdout, /npm install/);
  assert.equal(check("toString").status, 2);
  assert.equal(check().status, 2);
});

test("help and version work before integration metadata is generated", (t) => {
  const { root, check } = consumer(t);
  rmSync(join(root, "dist/integrations.json"));
  writeFileSync(join(root, "package.json"), JSON.stringify({ version: "1.2.3" }));
  const help = check("--help");
  assert.equal(help.status, 0, help.stderr);
  assert.match(help.stdout, /Usage: x402 doctor/);
  const version = spawnSync(process.execPath, ["bin/x402-typescript.mjs", "--version"], { cwd: root, encoding: "utf8" });
  assert.equal(version.status, 0, version.stderr);
  assert.equal(version.stdout.trim(), "1.2.3");
});

test("doctor validates the full request before printing results", (t) => {
  const { check } = consumer(t);
  const result = check("http", "unknown-integration");
  assert.equal(result.status, 2);
  assert.equal(result.stdout, "");
  assert.match(result.stderr, /x402: Unknown integration: unknown-integration/);
  assert.equal(check("http", "x402-typescript/http").stdout, check("http").stdout);
});
