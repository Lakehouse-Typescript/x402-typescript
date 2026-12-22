import { copyFileSync, existsSync, mkdirSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const [name, description, raw = "{}"] = process.argv.slice(2);
if (!name || !/^[a-z][a-z0-9-]*$/.test(name) || !description) {
  throw new Error("Usage: node scripts/create-package.mjs <name> <description> [dependencies-json]");
}
const root = resolve(import.meta.dirname, "..");
const directory = join(root, "packages", name);
if (existsSync(directory)) throw new Error(`Package already exists: ${name}`);
const dependencies = JSON.parse(raw);
mkdirSync(join(directory, "src"), { recursive: true });
const manifest = {
  name: `@x402-typescript/${name}`,
  version: "0.1.0",
  description,
  license: "Apache-2.0",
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
  engines: { node: ">=22.12.0" },
  ...(Object.keys(dependencies).length ? { dependencies } : {}),
};
writeFileSync(join(directory, "package.json"), JSON.stringify(manifest, null, 2) + "\n");
writeFileSync(join(directory, "tsconfig.json"), JSON.stringify({
  extends: "../../tsconfig.base.json",
  compilerOptions: { rootDir: "src", outDir: "dist/esm" },
  include: ["src/**/*.ts"],
}, null, 2) + "\n");
copyFileSync(join(root, "LICENSE"), join(directory, "LICENSE"));
copyFileSync(join(root, "NOTICE"), join(directory, "NOTICE"));
