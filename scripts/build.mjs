import { build } from "esbuild";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import ts from "typescript";

// Usage: node scripts/build.mjs [--force] [package ...]
// Builds the named packages and their workspace dependencies, or every package.
// Packages whose inputs have not changed since the last build are skipped unless --force is set.
const root = resolve(import.meta.dirname, "..");
const directory = join(root, "packages");
const cache = join(root, "node_modules", ".cache", "x402-build");
const args = process.argv.slice(2);
const force = args.includes("--force");
const requested = args.filter((arg) => arg !== "--force");

const packages = readdirSync(directory, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && existsSync(join(directory, entry.name, "package.json")))
  .map((entry) => {
    const path = join(directory, entry.name);
    return { id: entry.name, path, manifest: JSON.parse(readFileSync(join(path, "package.json"), "utf8")) };
  });
const byName = new Map(packages.map((pkg) => [pkg.manifest.name, pkg]));
for (const name of requested) {
  if (!packages.some((pkg) => pkg.id === name)) throw new Error(`Unknown package: ${name}`);
}

function localDependencies(pkg) {
  return Object.keys({ ...pkg.manifest.dependencies, ...pkg.manifest.peerDependencies })
    .map((name) => byName.get(name)).filter(Boolean);
}

const ordered = [];
const visiting = new Set();
function visit(pkg) {
  if (ordered.includes(pkg)) return;
  if (visiting.has(pkg)) throw new Error(`Circular workspace dependency: ${pkg.manifest.name}`);
  visiting.add(pkg);
  localDependencies(pkg).forEach(visit);
  visiting.delete(pkg);
  ordered.push(pkg);
}

function filesIn(path, predicate = () => true) {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => {
    const file = join(path, entry.name);
    return entry.isDirectory() ? filesIn(file, predicate) : predicate(file) ? [file] : [];
  });
}

const toolchain = createHash("sha256").update(ts.version);
for (const file of [import.meta.filename, join(root, "tsconfig.base.json"), join(root, "package-lock.json")]) {
  toolchain.update(readFileSync(file));
}
const toolchainDigest = toolchain.digest("hex");
const digests = new Map();
function inputDigest(pkg) {
  const hash = createHash("sha256").update(toolchainDigest);
  for (const file of [join(pkg.path, "package.json"), join(pkg.path, "tsconfig.json"), ...filesIn(join(pkg.path, "src")).sort()]) {
    hash.update(relative(root, file)).update("\0").update(readFileSync(file)).update("\0");
  }
  for (const dependency of localDependencies(pkg)) hash.update(digests.get(dependency));
  return hash.digest("hex");
}

// Every package uses the same compiler options, so parsed declarations from the
// DOM library and the network SDKs are shared instead of being parsed per package.
const sourceFiles = new Map();
const formatHost = {
  getCanonicalFileName: (name) => name, getCurrentDirectory: () => root, getNewLine: () => "\n",
};

function compile(pkg, outDir) {
  const config = join(pkg.path, "tsconfig.json");
  const parsed = ts.getParsedCommandLineOfConfigFile(config, { outDir }, {
    ...ts.sys, onUnRecoverableConfigFileDiagnostic: (diagnostic) => { throw new Error(ts.formatDiagnostic(diagnostic, formatHost)); },
  });
  const host = ts.createCompilerHost(parsed.options);
  const read = host.getSourceFile.bind(host);
  host.getSourceFile = (file, options, onError) => {
    if (file.startsWith(pkg.path + "/src/")) return read(file, options, onError);
    const key = `${file}\0${typeof options === "object" ? options.impliedNodeFormat : ""}`;
    if (!sourceFiles.has(key)) sourceFiles.set(key, read(file, options, onError));
    return sourceFiles.get(key);
  };
  const program = ts.createProgram({ rootNames: parsed.fileNames, options: parsed.options, host, configFileParsingDiagnostics: parsed.errors });
  const before = ts.getPreEmitDiagnostics(program);
  const { diagnostics, emitSkipped } = program.emit();
  const all = ts.sortAndDeduplicateDiagnostics([...before, ...diagnostics]);
  if (emitSkipped || all.some((item) => item.category === ts.DiagnosticCategory.Error)) {
    throw new Error(ts.formatDiagnosticsWithColorAndContext(all, formatHost));
  }
}

async function buildPackage(pkg) {
  const staging = join(pkg.path, "dist.tmp");
  rmSync(staging, { recursive: true, force: true });
  try {
    const src = join(pkg.path, "src");
    const esm = join(staging, "esm");
    const cjs = join(staging, "cjs");
    compile(pkg, esm);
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
    for (const file of filesIn(esm, (name) => name.endsWith(".d.ts") || name.endsWith(".d.ts.map"))) {
      const destination = join(cjs, relative(esm, file));
      mkdirSync(resolve(destination, ".."), { recursive: true });
      copyFileSync(file, destination);
    }
    writeFileSync(join(cjs, "package.json"), '{"type":"commonjs"}\n');
    // Swap only after everything succeeded, so a failed build keeps the previous output.
    const dist = join(pkg.path, "dist");
    rmSync(dist, { recursive: true, force: true });
    renameSync(staging, dist);
  } finally {
    rmSync(staging, { recursive: true, force: true });
  }
}

// Two builds writing the same dist directory would corrupt each other, so the second one waits.
async function lock() {
  const path = join(cache, "lock");
  for (;;) {
    try {
      writeFileSync(path, String(process.pid), { flag: "wx" });
      process.on("exit", () => rmSync(path, { force: true }));
      for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => process.exit(1));
      return;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
    }
    try {
      const owner = Number(readFileSync(path, "utf8"));
      if (owner) process.kill(owner, 0);
    } catch (error) {
      if (error.code === "ESRCH") rmSync(path, { force: true });
    }
    await delay(100);
  }
}

packages.filter((pkg) => !requested.length || requested.includes(pkg.id)).forEach(visit);
mkdirSync(cache, { recursive: true });
await lock();
let skipped = 0;
for (const pkg of ordered) {
  const started = performance.now();
  const digest = inputDigest(pkg);
  digests.set(pkg, digest);
  const stamp = join(cache, pkg.id);
  const complete = existsSync(join(pkg.path, "dist", "esm", "index.js")) && existsSync(join(pkg.path, "dist", "cjs", "package.json"));
  if (!force && complete && existsSync(stamp) && readFileSync(stamp, "utf8") === digest) {
    skipped++;
    continue;
  }
  rmSync(stamp, { force: true });
  try { await buildPackage(pkg); }
  catch (error) {
    console.error(`${pkg.manifest.name} failed to build\n${error.message}`);
    process.exit(1);
  }
  writeFileSync(stamp, digest);
  console.log(`Built ${pkg.manifest.name} in ${((performance.now() - started) / 1000).toFixed(1)}s`);
}
if (skipped) console.log(`Skipped ${skipped} unchanged ${skipped === 1 ? "package" : "packages"}`);
if (!requested.length) await import("./build-public-package.mjs");
