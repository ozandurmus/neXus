// Frontend module ownership, read from ui2/MODULE_MAP.yaml (the `- {prefix: ui2/frontend/src/..., module: m}` rules)
// and product-module folders under src/product-modules/<M>/.
// Shared by tests/moduleFence.test.ts (the code-module import fence), tests/moduleBoundary.test.ts (§8.3 fence),
// and scripts/test-module.mjs (per-module test scope).
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const FRONTEND_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MAP_PATH = resolve(FRONTEND_ROOT, "..", "MODULE_MAP.yaml");

/** The shared folders every module may import: ui-kit, contracts, shared-domain, app-shell core, auth, theme, brand, assets. */
export const SHARED_FOLDERS = ["ui-kit", "contracts", "shared-domain", "app-shell", "auth", "theme", "brand", "assets"];

/** Product module names (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §1.1). */
export const PRODUCT_MODULES = ["inventory", "policy", "operations", "recovery", "change", "shell"];

/** Frontend prefix rules, longest prefix first: [{ prefix: "src/product-modules/policy/", module: "policy" }, ...]. */
export function readFrontendRules() {
  const rules = [];
  for (const line of readFileSync(MAP_PATH, "utf8").split("\n")) {
    const match = /^\s*-\s*\{prefix:\s*ui2\/frontend\/(src\/[^,}\s]+),\s*module:\s*([a-z-]+)/.exec(line);
    if (match) rules.push({ prefix: match[1], module: match[2] });
  }
  return rules.sort((a, b) => b.prefix.length - a.prefix.length);
}

/** The backend code module owning a frontend path relative to ui2/frontend (e.g. "src/product-modules/policy/PolicyScreen.tsx"). */
export function moduleOfPath(path, rules = readFrontendRules()) {
  const own = /^src\/modules\/([a-z-]+)\//.exec(path);
  if (own) return own[1];
  const hit = rules.find((rule) => path.startsWith(rule.prefix));
  return hit ? hit.module : "platform-shared";
}

/** The ProductModuleId owning a frontend path relative to ui2/frontend (§8.2). */
export function productModuleOfPath(path) {
  const pm = /^src\/product-modules\/([a-z-]+)\//.exec(path);
  if (pm) return pm[1];
  return "shell";
}

/** Every .ts/.tsx file under a folder (relative to ui2/frontend, forward slashes). */
export function listSourceFiles(folder) {
  const root = resolve(FRONTEND_ROOT, folder);
  if (!existsSync(root)) return [];
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(name)) out.push(relative(FRONTEND_ROOT, full).split("\\").join("/"));
    }
  };
  walk(root);
  return out.sort();
}
