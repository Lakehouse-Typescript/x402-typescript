import { existsSync, readdirSync, readFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join, resolve } from "node:path";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const run = promisify(execFile);
const root = resolve(import.meta.dirname, "..");
const entries = readdirSync(join(root, "packages"), { withFileTypes: true }).filter((entry) => entry.isDirectory()).flatMap((entry) => {
  const directory = join(root, "packages", entry.name);
  const manifest = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
  return Object.entries(manifest.exports).map(([subpath, conditions]) =>
    ({ directory, name: manifest.name + (subpath === "." ? "" : subpath.slice(1)), conditions }));
});

async function verify({ directory, name, conditions }) {
  for (const { types, default: file } of Object.values(conditions)) {
    for (const target of [types, file]) if (!existsSync(join(directory, target))) throw new Error(`${name} is missing ${target}`);
  }
  // Each format loads in a process of its own, so a package cannot rely on what another one has already loaded.
  await run(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(name)})`], { cwd: root });
  await run(process.execPath, ["-e", `require(${JSON.stringify(name)})`], { cwd: root });
  console.log(`Verified ${name}`);
}

const queue = entries.values();
await Promise.all(Array.from({ length: Math.min(4, availableParallelism()) }, async () => {
  for (const entry of queue) await verify(entry);
}));
