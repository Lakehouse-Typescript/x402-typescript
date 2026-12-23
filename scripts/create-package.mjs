import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [name, description, raw = "{}"] = process.argv.slice(2);
if (!name || !/^[a-z][a-z0-9-]*$/.test(name) || !description) {
  throw new Error("Usage: node scripts/create-package.mjs <name> <description> [dependencies-json]");
}
const repository = "https://github.com/Lakehouse-Typescript/x402-typescript";
const root = resolve(import.meta.dirname, "..");
const directory = join(root, "packages", name);
if (existsSync(directory)) throw new Error(`Package already exists: ${name}`);
const suppliedDependencies = JSON.parse(raw);
const dependencies = Object.fromEntries(Object.entries(suppliedDependencies).map(([dependency, range]) => {
  const version = /\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/.exec(range)?.[0];
  if (!version) throw new Error(`Cannot derive a lower bound for ${dependency}@${range}`);
  return [dependency, `>=${version}`];
}));
mkdirSync(join(directory, "src"), { recursive: true });
const manifest = {
  name: `@x402-typescript/${name}`,
  private: true,
  version: "0.1.0",
  description,
  keywords: ["x402", "payments", name],
  license: "Apache-2.0",
  homepage: `${repository}#readme`,
  bugs: `${repository}/issues`,
  repository: { type: "git", url: `git+${repository}.git`, directory: `packages/${name}` },
  type: "module",
  main: "./dist/cjs/index.js",
  module: "./dist/esm/index.js",
  types: "./dist/esm/index.d.ts",
  exports: {
    ".": {
      import: { types: "./dist/esm/index.d.ts", default: "./dist/esm/index.js" },
      require: { types: "./dist/cjs/index.d.ts", default: "./dist/cjs/index.js" },
    },
  },
  files: ["dist", "LICENSE", "NOTICE"],
  sideEffects: false,
  engines: { node: ">=22.12.0" },
  publishConfig: { access: "public" },
  ...(Object.keys(dependencies).length ? { dependencies } : {}),
};
writeFileSync(join(directory, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
writeFileSync(join(directory, "tsconfig.json"), JSON.stringify({
  extends: "../../tsconfig.base.json",
  compilerOptions: { rootDir: "src", outDir: "dist/esm" },
  include: ["src/**/*.ts"],
}, null, 2) + "\n");
writeFileSync(join(directory, "README.md"), `# x402-typescript/${name}

${description.replace(/\.$/, "")}. Part of [x402-typescript](${repository}#readme), a TypeScript implementation of the x402 payment protocol.

\`\`\`sh
npm install x402-typescript
\`\`\`

Import this module from x402-typescript/${name}. See the [quick start](${repository}#charge-for-an-endpoint), the [coverage guide](${repository}/blob/main/docs/coverage.md), and the [operations guide](${repository}/blob/main/docs/operations.md).
`);
copyFileSync(join(root, "LICENSE"), join(directory, "LICENSE"));
copyFileSync(join(root, "NOTICE"), join(directory, "NOTICE"));
