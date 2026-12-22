import { build } from "esbuild";
import { execFileSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, relative, resolve } from "node:path";

const require = createRequire(import.meta.url);
const tsc = require.resolve("typescript/bin/tsc");
const root = resolve(import.meta.dirname, "..");
const directory = join(root, "packages");
const packages = readdirSync(directory, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && existsSync(join(directory, entry.name, "package.json")))
  .map((entry) => {
    const path = join(directory, entry.name);
    return { path, manifest: JSON.parse(readFileSync(join(path, "package.json"), "utf8")) };
  });
const byName = new Map(packages.map((pkg) => [pkg.manifest.name, pkg]));
const complete = new Set();
const visiting = new Set();
const ordered = [];

function visit(pkg) {
  const name = pkg.manifest.name;
  if (complete.has(name)) return;
  if (visiting.has(name)) throw new Error(`Circular workspace dependency: ${name}`);
  visiting.add(name);
  for (const dependency of Object.keys(pkg.manifest.dependencies ?? {})) {
    const local = byName.get(dependency);
    if (local) visit(local);
  }
  visiting.delete(name);
  complete.add(name);
  ordered.push(pkg);
}

function filesIn(path, predicate) {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => {
    const file = join(path, entry.name);
    return entry.isDirectory() ? filesIn(file, predicate) : predicate(file) ? [file] : [];
  });
}

for (const pkg of packages) visit(pkg);
for (const { path, manifest } of ordered) {
  console.log(`Building ${manifest.name}`);
  const dist = join(path, "dist");
  rmSync(dist, { recursive: true, force: true });
  execFileSync(process.execPath, [tsc, "-p", join(path, "tsconfig.json")], { cwd: root, stdio: "inherit" });
  const src = join(path, "src");
  const cjs = join(dist, "cjs");
  await build({
    entryPoints: filesIn(src, (file) => file.endsWith(".ts") && !file.endsWith(".d.ts")),
    outbase: src,
    outdir: cjs,
    bundle: false,
    format: "cjs",
    platform: "neutral",
    target: "es2022",
    sourcemap: true,
    logLevel: "warning",
  });
  const esm = join(dist, "esm");
  for (const file of filesIn(esm, (name) => name.endsWith(".d.ts") || name.endsWith(".d.ts.map"))) {
    const destination = join(cjs, relative(esm, file));
    mkdirSync(resolve(destination, ".."), { recursive: true });
    copyFileSync(file, destination);
  }
  writeFileSync(join(cjs, "package.json"), '{"type":"commonjs"}\n');
}
