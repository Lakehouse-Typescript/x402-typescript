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

/** Ranges are open-ended, except where a package states the first version that it is known not to work with. */
function upperBound(range, name) {
  if (!range.includes("<")) return undefined;
  const version = /<\s*(\d+\.\d+\.\d+)$/.exec(range)?.[1];
  if (!version) throw new Error(`Cannot derive an upper bound for ${name}@${range}`);
  return version;
}

function formatRange({ lower, upper }) {
  return `>=${lower}${upper ? ` <${upper}` : ""}`;
}

function normalizeRange(range, name) {
  return formatRange({ lower: lowerBound(range, name), upper: upperBound(range, name) });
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
    result[field] = normalizeRangeMap(manifest[field]);
  }
  return result;
}

function normalizeRangeMap(ranges) {
  return Object.fromEntries(Object.entries(ranges ?? {}).map(([name, range]) => [name, normalizeRange(range, name)]));
}

const privateNames = new Set(workspaces.map(({ manifest }) => manifest.name));
const runtimeDependencies = new Map();
for (const { manifest } of workspaces) {
  const all = { ...manifest.dependencies, ...manifest.peerDependencies, ...manifest.optionalDependencies };
  for (const [name, range] of Object.entries(all)) {
    if (privateNames.has(name)) continue;
    const lower = lowerBound(range, name), upper = upperBound(range, name);
    const previous = runtimeDependencies.get(name);
    runtimeDependencies.set(name, {
      lower: previous && compareVersions(previous.lower, lower) > 0 ? previous.lower : lower,
      upper: previous?.upper && (!upper || compareVersions(previous.upper, upper) < 0) ? previous.upper : upper,
    });
  }
}

function exportTarget(workspace, relativeTarget, kind) {
  const prefix = kind === "types" ? "./dist/esm/" : `./dist/${kind}/`;
  if (!relativeTarget.startsWith(prefix)) {
    throw new Error(`${workspace.manifest.name} has an unsupported export target ${relativeTarget}`);
  }
  const path = relativeTarget.slice(prefix.length);
  if (kind === "cjs") return `./dist/cjs/${workspace.id}/${path.replace(/\.d\.ts$/, ".d.cts").replace(/\.js$/, ".cjs")}`;
  return `./dist/${kind}/${workspace.id}/${path}`;
}

const exports = {};
for (const workspace of workspaces) {
  for (const [subpath, conditions] of Object.entries(workspace.manifest.exports ?? {})) {
    // Each format needs its own declarations. TypeScript reads a .d.ts file of this package as an ES module, which
    // CommonJS sources cannot import under the node16 and node18 module settings.
    const target = {
      import: {
        types: exportTarget(workspace, conditions.import.types, "types"),
        default: exportTarget(workspace, conditions.import.default, "esm"),
      },
      require: {
        types: exportTarget(workspace, conditions.require.types, "cjs"),
        default: exportTarget(workspace, conditions.require.default, "cjs"),
      },
    };
    target.default = target.import.default;
    const publicPath = `./${workspace.id}${subpath === "." ? "" : subpath.slice(1)}`;
    if (exports[publicPath]) throw new Error(`Duplicate public export ${publicPath}`);
    exports[publicPath] = target;
  }
}

if (!exports["./core"]) throw new Error("The core workspace is required for the root package entrypoint");
if (!exports["./core/errors"]) throw new Error("The core workspace must export its error types");
const orderedExports = { ".": exports["./core"], "./errors": exports["./core/errors"], ...exports, "./package.json": "./package.json" };

const optionalDependencies = normalizeRangeMap(packageManifest.optionalDependencies);
const generatedManifest = {
  ...packageManifest,
  name: "x402-typescript",
  version: packageManifest.version ?? "0.1.0",
  description: packageManifest.description ?? "Send and accept HTTP payments in TypeScript using the x402 protocol.",
  license: "Apache-2.0",
  homepage: "https://github.com/Lakehouse-Typescript/x402-typescript#readme",
  repository: { type: "git", url: "git+https://github.com/Lakehouse-Typescript/x402-typescript.git" },
  bugs: { url: "https://github.com/Lakehouse-Typescript/x402-typescript/issues" },
  type: "module",
  main: "./dist/cjs/core/index.cjs",
  module: "./dist/esm/core/index.js",
  types: "./dist/types/core/index.d.ts",
  exports: orderedExports,
  bin: {
    x402: "bin/x402-typescript.mjs",
    "x402-ts": "bin/x402-typescript.mjs",
    "x402-typescript": "bin/x402-typescript.mjs",
  },
  files: ["dist/", "bin/x402-typescript.mjs", "README.md", "FEATURES.md", "docs/", "LICENSE", "NOTICE"],
  sideEffects: false,
  engines: { node: ">=22.12.0" },
  publishConfig: { access: "public" },
  devDependencies: normalizeRangeMap(packageManifest.devDependencies),
  peerDependenciesMeta: Object.fromEntries([...runtimeDependencies.keys()].sort().map(name => [name, { optional: true }])),
  peerDependencies: Object.fromEntries([...runtimeDependencies].sort(([a], [b]) => a.localeCompare(b))
    .map(([name, range]) => [name, formatRange(range)])),
  ...(Object.keys(optionalDependencies).length ? { optionalDependencies } : {}),
};
delete generatedManifest.private;
delete generatedManifest.dependencies;

const check = process.argv.includes("--check");
if (check) {
  for (const workspace of workspaces) {
    const expected = normalizeRanges(workspace.manifest);
    if (JSON.stringify(workspace.manifest) !== JSON.stringify(expected)) {
      throw new Error(`${workspace.manifest.name} must be private and use normalized dependency ranges. Run npm run sync:package.`);
    }
  }
  if (JSON.stringify(packageManifest) !== JSON.stringify(generatedManifest)) {
    throw new Error("The root npm package manifest is out of date. Run npm run sync:package.");
  }
  console.log(`Verified the x402-typescript manifest and ${Object.keys(orderedExports).length} public subpaths`);
} else {
  for (const workspace of workspaces) {
    const expected = normalizeRanges(workspace.manifest);
    writeFileSync(join(workspace.path, "package.json"), `${JSON.stringify(expected, null, 2)}\n`);
  }
  writeFileSync(packagePath, `${JSON.stringify(generatedManifest, null, 2)}\n`);
  console.log(`Updated one public package with ${Object.keys(orderedExports).length} subpaths and ${runtimeDependencies.size} optional integration peers`);
}
