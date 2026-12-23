import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const packagePath = join(root, "package.json");
const packageManifest = JSON.parse(readFileSync(packagePath, "utf8"));
const packageDirectory = join(root, "packages");
const workspaceDirectories = readdirSync(packageDirectory, { withFileTypes: true });
const workspaces = [];
for (const entry of workspaceDirectories) {
  if (!entry.isDirectory()) continue;
  const path = join(packageDirectory, entry.name);
  try {
    const manifest = JSON.parse(readFileSync(join(path, "package.json"), "utf8"));
    workspaces.push({ id: entry.name, path, manifest });
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

function lowerBound(range, name) {
  const version = /\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/.exec(range)?.[0];
  if (!version) throw new Error(`Cannot derive a lower bound for ${name}@${range}`);
  return version;
}

function compareVersions(left, right) {
  const a = left.split(/[.-]/).slice(0, 3).map(Number);
  const b = right.split(/[.-]/).slice(0, 3).map(Number);
  for (let index = 0; index < 3; index++) {
    if (a[index] !== b[index]) return a[index] - b[index];
  }
  return 0;
}

function normalizeRanges(manifest) {
  const result = { ...manifest, private: true };
  for (const field of ["dependencies", "devDependencies", "peerDependencies", "optionalDependencies"]) {
    if (!manifest[field]) continue;
    result[field] = Object.fromEntries(Object.entries(manifest[field]).map(([name, range]) =>
      [name, `>=${lowerBound(range, name)}`]));
  }
  return result;
}

function normalizeRangeMap(ranges) {
  return Object.fromEntries(Object.entries(ranges ?? {}).map(([name, range]) =>
    [name, `>=${lowerBound(range, name)}`]));
}

const privateNames = new Set(workspaces.map(({ manifest }) => manifest.name));
const runtimeDependencies = new Map();
for (const { manifest } of workspaces) {
  const all = { ...manifest.dependencies, ...manifest.peerDependencies, ...manifest.optionalDependencies };
  for (const [name, range] of Object.entries(all)) {
    if (privateNames.has(name)) continue;
    const version = lowerBound(range, name);
    const previous = runtimeDependencies.get(name);
    if (!previous || compareVersions(version, previous) > 0) runtimeDependencies.set(name, version);
  }
}

function exportTarget(workspace, relativeTarget, kind) {
  const prefix = kind === "types" ? "./dist/esm/" : `./dist/${kind}/`;
  if (!relativeTarget.startsWith(prefix)) {
    throw new Error(`${workspace.manifest.name} has an unsupported export target ${relativeTarget}`);
  }
  const path = relativeTarget.slice(prefix.length);
  if (kind === "types") return `./dist/types/${workspace.id}/${path}`;
    if (kind === "cjs") return `./dist/cjs/${workspace.id}/${path.replace(/\.js$/, ".cjs")}`;
  return `./dist/${kind}/${workspace.id}/${path}`;
}

const exports = {};
for (const workspace of workspaces) {
  for (const [subpath, conditions] of Object.entries(workspace.manifest.exports ?? {})) {
    const target = {
      types: exportTarget(workspace, conditions.import.types, "types"),
      import: exportTarget(workspace, conditions.import.default, "esm"),
      require: exportTarget(workspace, conditions.require.default, "cjs"),
    };
    target.default = target.import;
    const publicPath = `./${workspace.id}${subpath === "." ? "" : subpath.slice(1)}`;
    if (exports[publicPath]) throw new Error(`Duplicate public export ${publicPath}`);
    exports[publicPath] = target;
  }
}

if (!exports["./core"]) throw new Error("The core workspace is required for the root package entrypoint");
exports["."] = exports["./core"];
const orderedExports = Object.fromEntries([".", ...Object.keys(exports).filter((path) => path !== ".")]
  .map((path) => [path, exports[path]]));

const optionalDependencies = {
  ...Object.fromEntries(Object.entries(packageManifest.optionalDependencies ?? {}).map(([name, range]) =>
    [name, `>=${lowerBound(range, name)}`])),
};
const generatedManifest = {
  ...packageManifest,
  name: "x402-typescript",
  version: packageManifest.version ?? "0.1.0",
  description: "A TypeScript implementation of the x402 payment protocol",
  license: "Apache-2.0",
  homepage: "https://github.com/Lakehouse-Typescript/x402-typescript#readme",
  repository: { type: "git", url: "git+https://github.com/Lakehouse-Typescript/x402-typescript.git" },
  bugs: "https://github.com/Lakehouse-Typescript/x402-typescript/issues",
  type: "module",
  main: "./dist/cjs/core/index.cjs",
  module: "./dist/esm/core/index.js",
  types: "./dist/types/core/index.d.ts",
  exports: orderedExports,
  files: ["dist/", "README.md", "docs/", "LICENSE", "NOTICE"],
  sideEffects: false,
  engines: { node: ">=22.12.0" },
  publishConfig: { access: "public" },
  devDependencies: normalizeRangeMap(packageManifest.devDependencies),
  dependencies: Object.fromEntries([...runtimeDependencies].sort(([a], [b]) => a.localeCompare(b))
    .map(([name, version]) => [name, `>=${version}`])),
  ...(Object.keys(optionalDependencies).length ? { optionalDependencies } : {}),
};
delete generatedManifest.private;

const check = process.argv.includes("--check");
if (check) {
  for (const workspace of workspaces) {
    const expected = normalizeRanges(workspace.manifest);
    if (JSON.stringify(workspace.manifest) !== JSON.stringify(expected)) {
      throw new Error(`${workspace.manifest.name} must be private and use lower-bound dependency ranges. Run npm run sync:package.`);
    }
  }
  if (JSON.stringify(packageManifest) !== JSON.stringify(generatedManifest)) {
    throw new Error("The root npm package manifest is out of date. Run npm run sync:package.");
  }
  console.log(`Verified the x402-typescript manifest and ${Object.keys(exports).length} public subpaths`);
} else {
  for (const workspace of workspaces) {
    const expected = normalizeRanges(workspace.manifest);
    writeFileSync(join(workspace.path, "package.json"), `${JSON.stringify(expected, null, 2)}\n`);
  }
  writeFileSync(packagePath, `${JSON.stringify(generatedManifest, null, 2)}\n`);
  console.log(`Updated one public package with ${Object.keys(exports).length} subpaths and ${runtimeDependencies.size} runtime dependencies`);
}
