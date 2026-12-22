import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { execFileSync } from "node:child_process";

const root = resolve(import.meta.dirname, "..");
for (const entry of readdirSync(join(root, "packages"), { withFileTypes: true })) {
  if (!entry.isDirectory()) continue;
  const directory = join(root, "packages", entry.name);
  const manifest = JSON.parse(readFileSync(join(directory, "package.json"), "utf8"));
  for (const [subpath, conditions] of Object.entries(manifest.exports)) {
    for (const target of Object.values(conditions)) {
      for (const file of [target.types, target.default]) {
        if (!existsSync(join(directory, file))) throw new Error(`${manifest.name} is missing ${file}`);
      }
    }
    const name = manifest.name + (subpath === "." ? "" : subpath.slice(1));
    execFileSync(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(name)})`], { cwd: root });
    execFileSync(process.execPath, ["-e", `require(${JSON.stringify(name)})`], { cwd: root });
  }
  console.log(`Verified ${manifest.name}`);
}
