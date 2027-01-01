#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";

const [command, ...paths] = process.argv.slice(2);
const invoked = process.argv[1]?.split(/[\\/]/).pop();
const cli = invoked === "x402-ts" || invoked === "x402-typescript" ? invoked : "x402";
const usage = `Usage: ${cli} doctor <integration> [integration ...]

Check which optional dependencies an integration needs.

Example:
  ${cli} doctor evm solana

Options:
  -h, --help  Show this help
  --version   Print the installed version`;

function installed(specifier) {
  try {
    return existsSync(new URL(import.meta.resolve(specifier)));
  } catch (error) {
    if (error.code === "ERR_MODULE_NOT_FOUND" || error.code === "ERR_PACKAGE_PATH_NOT_EXPORTED") return false;
    throw error;
  }
}

function diagnose(names) {
  const integrations = JSON.parse(readFileSync(new URL("../dist/integrations.json", import.meta.url), "utf8"));
  const paths = new Set();
  for (const name of names) {
    const path = name.replace(/^x402-typescript\//, "");
    if (!Object.hasOwn(integrations, path)) {
      console.error(`${cli}: Unknown integration: ${name}\nChoose from: ${Object.keys(integrations).join(", ")}`);
      return 2;
    }
    paths.add(path);
  }
  const missing = new Set();
  for (const path of paths) {
    const dependencies = integrations[path];
    const absent = Object.keys(dependencies).filter((dependency) => !dependencies[dependency].every(installed));
    console.log(`x402-typescript/${path}: ${absent.length ? "missing " + absent.join(", ") : "imports resolved"}`);
    for (const dependency of absent) missing.add(dependency === "@solana/web3.js" ? "@solana/web3.js@1" : dependency);
  }
  if (missing.size === 0) return 0;
  console.log("npm install " + [...missing].sort().join(" "));
  return 1;
}

if (command === "--version" && paths.length === 0) {
  const { version } = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8"));
  console.log(version);
} else if (!command || ["-h", "--help", "help"].includes(command) ||
    (command === "doctor" && paths.some((name) => name === "--help" || name === "-h"))) {
  console.log(usage);
} else if (command !== "doctor" || !paths.length) {
  const reason = command === "doctor" ? "Specify at least one integration" : `Unknown command "${command}"`;
  console.error(`${cli}: ${reason}. Run ${cli} --help for usage.`);
  process.exitCode = 2;
} else {
  try {
    process.exitCode = diagnose(paths);
  } catch (error) {
    console.error(`${cli}: ${error.message}`);
    process.exitCode = 1;
  }
}
