import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { defineWorkspace } from "vitest/config";

const FRONTEND_ROOT = resolve(dirname(fileURLToPath(import.meta.url)));
const MANDATORY_GATES = ["tests/moduleBoundary.test.ts", "tests/navModuleCoverage.test.ts"];

function listFiles(folder: string): string[] {
  const root = resolve(FRONTEND_ROOT, folder);
  if (!existsSync(root)) return [];
  const out: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(name)) out.push(relative(FRONTEND_ROOT, full).split("\\").join("/"));
    }
  };
  walk(root);
  return out.sort();
}

function testsForProductModule(moduleId: "inventory" | "policy" | "operations" | "recovery"): string[] {
  const prefix = `product-modules/${moduleId}/`;
  const importPattern = /["']((?:\.\.\/)+src\/[^"']+)["']/g;
  const central = listFiles("tests")
    .filter((file) => /\.test\.(ts|tsx)$/.test(file))
    .filter((file) => {
      const source = readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8");
      return [...source.matchAll(importPattern)].some((match) => {
        const stem = match[1].replace(/^(\.\.\/)+src\//, "");
        return stem.startsWith(prefix);
      });
    });
  const colocated = `src/product-modules/${moduleId}/tests/**/*.test.{ts,tsx}`;
  return [...new Set([...MANDATORY_GATES, colocated, ...central])];
}

export default defineWorkspace([
  {
    extends: "./vite.config.ts",
    test: { name: "inventory", include: testsForProductModule("inventory") },
  },
  {
    extends: "./vite.config.ts",
    test: { name: "policy", include: testsForProductModule("policy") },
  },
  {
    extends: "./vite.config.ts",
    test: { name: "operations", include: testsForProductModule("operations") },
  },
  {
    extends: "./vite.config.ts",
    test: { name: "recovery", include: testsForProductModule("recovery") },
  },
  {
    extends: "./vite.config.ts",
    test: { name: "shell", include: ["tests/**/*.test.{ts,tsx}"] },
  },
]);
