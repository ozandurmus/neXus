// Frontend module ownership, read from ui2/MODULE_MAP.yaml (the `- {prefix: ui2/frontend/src/..., module: m}` rules).
// Shared by tests/moduleFence.test.ts (the import fence) and scripts/test-module.mjs (per-module test scope).
import { readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const FRONTEND_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const MAP_PATH = resolve(FRONTEND_ROOT, "..", "MODULE_MAP.yaml");

/** The shared folders every module may import: the kit, the shell, the session/auth layer, theme, brand, job words. */
export const SHARED_FOLDERS = ["ui-kit", "app-shell", "auth", "theme", "brand", "jobs", "assets", "components"];

/** Frontend prefix rules, longest prefix first: [{ prefix: "src/screens/Policy", module: "policy" }, ...]. */
export function readFrontendRules() {
  const rules = [];
  for (const line of readFileSync(MAP_PATH, "utf8").split("\n")) {
    const match = /^\s*-\s*\{prefix:\s*ui2\/frontend\/(src\/[^,}\s]+),\s*module:\s*([a-z-]+)/.exec(line);
    if (match) rules.push({ prefix: match[1], module: match[2] });
  }
  return rules.sort((a, b) => b.prefix.length - a.prefix.length);
}

/** The module owning a frontend path relative to ui2/frontend (e.g. "src/screens/PolicyScreen.tsx"). */
export function moduleOfPath(path, rules = readFrontendRules()) {
  const own = /^src\/modules\/([a-z-]+)\//.exec(path);
  if (own) return own[1];
  const hit = rules.find((rule) => path.startsWith(rule.prefix));
  return hit ? hit.module : "platform-shared";
}

/** Every .ts/.tsx file under a folder (relative to ui2/frontend, forward slashes). */
export function listSourceFiles(folder) {
  const out = [];
  const walk = (dir) => {
    for (const name of readdirSync(dir)) {
      const full = join(dir, name);
      if (statSync(full).isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(name)) out.push(relative(FRONTEND_ROOT, full).split("\\").join("/"));
    }
  };
  walk(resolve(FRONTEND_ROOT, folder));
  return out.sort();
}
