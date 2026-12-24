import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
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
    if (kind === "cjs") {
      contents = contents.replace(/(["'])(@x402-typescript\/[^"']+)\1/g, (match, quote, specifier) => {
        const publicPath = `./${specifier.slice("@x402-typescript/".length)}`;
        const target = publicManifest.exports[publicPath]?.require.default;
        if (!target) throw new Error(`${source} imports an unknown workspace path ${specifier}`);
        const path = relative(dirname(destination), resolve(root, target));
        return `${quote}${path.startsWith(".") ? path : `./${path}`}${quote}`;
      });
      contents = contents.replace(/(["'])(\.{1,2}\/[^"']+)\.js\1/g, "$1$2.cjs$1");
    } else {
      contents = contents.replaceAll("@x402-typescript/", "x402-typescript/");
    }
    contents = contents.replace(/^\s*\/\/# sourceMappingURL=.*$/gm, "");
    if (contents.includes("@x402-typescript/")) {
      throw new Error(`${source} retains an internal workspace import`);
    }
    writeFileSync(destination, contents);
  }
}

rmSync(outputDirectory, { recursive: true, force: true });
for (const workspace of workspaces) {
  const expectedSubpaths = Object.keys(workspace.manifest.exports ?? {}).map((subpath) =>
    `./${workspace.id}${subpath === "." ? "" : subpath.slice(1)}`);
  for (const subpath of expectedSubpaths) {
    if (!publicManifest.exports[subpath]) throw new Error(`Missing public export ${subpath}`);
  }
  copyTree(join(workspace.path, "dist", "esm"), join(outputDirectory, "esm"), workspace.id, "esm");
  copyTree(join(workspace.path, "dist", "cjs"), join(outputDirectory, "cjs"), workspace.id, "cjs");
  copyTree(join(workspace.path, "dist", "esm"), join(outputDirectory, "types"), workspace.id, "types");
}

for (const [subpath, conditions] of Object.entries(publicManifest.exports)) {
  for (const format of ["import", "require"]) {
    for (const [key, path] of Object.entries(conditions[format])) {
      const target = resolve(root, path);
      if (!existsSync(target)) throw new Error(`${subpath} ${format} ${key} target is missing: ${target}`);
    }
  }
}

console.log(`Assembled ${workspaces.length} shared workspaces behind ${Object.keys(publicManifest.exports).length} public subpaths`);
