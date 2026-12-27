import { existsSync, readFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = resolve(import.meta.dirname, "..");
const manifest = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
const entries = Object.entries(manifest.exports).filter(([key]) => key !== "./package.json").map(([subpath, conditions]) => ({
  name: `x402-typescript${subpath === "." ? "" : subpath.slice(1)}`,
  targets: [conditions.import, conditions.require].flatMap((format) => Object.values(format)).map((path) => resolve(root, path)),
}));

async function verify({ name, targets }) {
  for (const target of targets) if (!existsSync(target)) throw new Error(`${name} is missing ${target}`);
  await run(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(name)})`], { cwd: root });
  await run(process.execPath, ["-e", `require(${JSON.stringify(name)})`], { cwd: root });
  console.log(`Verified ${name}`);
}

const queue = entries.values();
await Promise.all(Array.from({ length: Math.min(4, availableParallelism()) }, async () => {
  for (const entry of queue) await verify(entry);
}));
