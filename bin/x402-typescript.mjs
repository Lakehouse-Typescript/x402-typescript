#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";

const [command, ...paths] = process.argv.slice(2);
const usage = "Usage: x402-typescript doctor <integration> [integration ...]\nExample: x402-typescript doctor evm solana";
const integrations = JSON.parse(readFileSync(new URL("../dist/integrations.json", import.meta.url), "utf8"));

function installed(specifier) {
  try {
    return existsSync(new URL(import.meta.resolve(specifier)));
  } catch (error) {
    if (error.code === "ERR_MODULE_NOT_FOUND" || error.code === "ERR_PACKAGE_PATH_NOT_EXPORTED") return false;
    throw error;
  }
}

function diagnose(names) {
  const missing = new Set();
  for (const name of names) {
    const path = name.replace(/^x402-typescript\//, "");
    if (!Object.hasOwn(integrations, path)) {
      console.error(`Unknown integration: ${name}\nChoose from: ${Object.keys(integrations).join(", ")}`);
      return 2;
    }
    const dependencies = integrations[path];
    const absent = Object.keys(dependencies).filter((dependency) => !dependencies[dependency].every(installed));
    console.log(`x402-typescript/${path}: ${absent.length ? "missing " + absent.join(", ") : "imports resolved"}`);
    for (const dependency of absent) missing.add(dependency === "@solana/web3.js" ? "@solana/web3.js@1" : dependency);
  }
  if (missing.size === 0) return 0;
  console.log("npm install " + [...missing].sort().join(" "));
  return 1;
}

if (command === "--help" || command === "-h") {
  console.log(usage);
} else if (command !== "doctor" || !paths.length) {
  console.error(usage);
  process.exitCode = 2;
} else {
  process.exitCode = diagnose(new Set(paths));
}
