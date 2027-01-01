import { isBuiltin } from "node:module";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import ts from "typescript";
import { dirname, join, relative, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..");
const outputDirectory = join(root, "dist");
const publicManifest = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
const workspaces = readdirSync(join(root, "packages"), { withFileTypes: true })
  .filter((entry) => entry.isDirectory())
  .map((entry) => {
    const path = join(root, "packages", entry.name);
    const manifest = JSON.parse(readFileSync(join(path, "package.json"), "utf8"));
    return { id: entry.name, path, manifest };
  });

const publicPaths = new Map();
for (const { id, manifest } of workspaces) {
  for (const subpath of Object.keys(manifest.exports ?? {})) {
    const suffix = subpath === "." ? "" : subpath.slice(1);
    const publicPath = `./${id}${suffix}`;
    if (!publicManifest.exports[publicPath]) {
      throw new Error(`Missing public export ${publicPath}`);
    }
    publicPaths.set(manifest.name + suffix, publicPath);
  }
}

function filesIn(path) {
  return readdirSync(path, { withFileTypes: true }).flatMap((entry) => {
    const file = join(path, entry.name);
    return entry.isDirectory() ? filesIn(file) : [file];
  });
}

function copyTree(sourceDirectory, targetDirectory, workspaceId, kind) {
  if (!existsSync(sourceDirectory)) throw new Error(`Missing built output ${sourceDirectory}`);
  for (const source of filesIn(sourceDirectory)) {
    const relativePath = relative(sourceDirectory, source);
    const basename = relativePath.split(/[\\/]/).at(-1);
    if (basename.endsWith(".map")) continue;
    const declaration = basename.endsWith(".d.ts");
    if (kind === "types" ? !declaration : !basename.endsWith(".js") && !(kind === "cjs" && declaration)) continue;
    const outputRelativePath = kind === "cjs" ? relativePath.replace(/\.d\.ts$/, ".d.cts").replace(/\.js$/, ".cjs") : relativePath;
    const destination = join(targetDirectory, workspaceId, outputRelativePath);
    mkdirSync(dirname(destination), { recursive: true });
    let contents = readFileSync(source, "utf8");
    contents = contents.replace(/(["'])(x402-typescript-[^"']+)\1/g, (match, quote, specifier) => {
      const publicPath = publicPaths.get(specifier);
      if (!publicPath) {
        throw new Error(`${source} imports an unknown workspace path ${specifier}`);
      }
      if (kind !== "cjs") {
        return `${quote}${publicManifest.name}${publicPath.slice(1)}${quote}`;
      }
      const target = publicManifest.exports[publicPath].require.default;
      const path = relative(dirname(destination), resolve(root, target));
      return `${quote}${path.startsWith(".") ? path : `./${path}`}${quote}`;
    });
    if (kind === "cjs") {
      contents = contents.replace(/(["'])(\.{1,2}\/[^"']+)\.js\1/g, "$1$2.cjs$1");
    }
    contents = contents.replace(/^\s*\/\/# sourceMappingURL=.*$/gm, "");
    if (contents.includes("x402-typescript-")) {
      throw new Error(`${source} retains an internal workspace import`);
    }
    writeFileSync(destination, contents);
  }
}

rmSync(outputDirectory, { recursive: true, force: true });
for (const workspace of workspaces) {
  copyTree(join(workspace.path, "dist", "esm"), join(outputDirectory, "esm"), workspace.id, "esm");
  copyTree(join(workspace.path, "dist", "cjs"), join(outputDirectory, "cjs"), workspace.id, "cjs");
  copyTree(join(workspace.path, "dist", "esm"), join(outputDirectory, "types"), workspace.id, "types");
}

const modules = Object.entries(publicManifest.exports).filter(([key]) => key !== "./package.json");
for (const [subpath, conditions] of modules) {
  for (const format of ["import", "require"]) {
    for (const [key, path] of Object.entries(conditions[format])) {
      const target = resolve(root, path);
      if (!existsSync(target)) throw new Error(`${subpath} ${format} ${key} target is missing: ${target}`);
    }
  }
}

// Resolve only the modules reachable from each entry. The file stores and
// extensions/identifier share workspaces with SDKs they do not import.
const importsByFile = new Map();
function integrationImports(entry) {
  const visited = new Set();
  const peers = new Map();
  function visit(file) {
    if (visited.has(file)) return;
    visited.add(file);
    if (!importsByFile.has(file)) {
      importsByFile.set(file, ts.preProcessFile(readFileSync(file, "utf8"), true, true).importedFiles);
    }
    for (const { fileName: specifier } of importsByFile.get(file)) {
      if (specifier.startsWith(".")) {
        visit(resolve(dirname(file), specifier));
      } else if (specifier.startsWith("x402-typescript/")) {
        const key = "." + specifier.slice("x402-typescript".length);
        visit(resolve(root, publicManifest.exports[key].import.default));
      } else if (!isBuiltin(specifier)) {
        const name = specifier.split("/").slice(0, specifier.startsWith("@") ? 2 : 1).join("/");
        if (!Object.hasOwn(publicManifest.peerDependencies, name)) throw new Error(`Undeclared SDK import: ${specifier} in ${file}`);
        if (!peers.has(name)) peers.set(name, new Set());
        peers.get(name).add(specifier);
      }
    }
  }
  visit(resolve(root, entry));
  return Object.fromEntries([...peers].map(([name, paths]) => [name, [...paths].sort()]));
}

const integrations = Object.fromEntries(modules
  .filter(([key]) => key !== ".")
  .map(([key, entry]) => [key.slice(2), integrationImports(entry.import.default)]));
writeFileSync(join(outputDirectory, "integrations.json"), JSON.stringify(integrations) + "\n");

console.log(`Assembled ${workspaces.length} shared workspaces behind ${Object.keys(publicManifest.exports).length} public subpaths`);
