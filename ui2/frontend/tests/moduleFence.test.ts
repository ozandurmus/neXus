import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import baseline from "./moduleFence.baseline.json";
import { FRONTEND_ROOT, SHARED_FOLDERS, listSourceFiles, moduleOfPath, readFrontendRules } from "../scripts/moduleOwnership.mjs";

/**
 * Module import fence (PO_DECISION_RECORD_2026_12_07_OVERWATCH_MODULE_STRUCTURE.md, M2). A source file owned by one
 * feature module (ui2/MODULE_MAP.yaml, frontend prefix rules) may import: its own module, the shared folders (ui-kit,
 * app-shell, auth, theme, brand, jobs, assets, components), another module's declared public api file
 * (src/modules/<m>/api.ts), and the shared screens no module claims only through the baseline below.
 * `moduleFence.baseline.json` lists today's cross-module edges; the test is green while every edge is in the list, and
 * fails when a new edge appears or when a listed edge is gone (delete it: the count can only go down).
 */

const rules = readFrontendRules();
const importPattern = /(?:from|import|mock)\s*\(?\s*["'](\.{1,2}\/[^"']*)["']/g;
const candidates = ["", ".ts", ".tsx", ".css", "/index.ts", "/index.tsx"];

function resolveImport(importer: string, specifier: string): string | null {
  const base = decodeURIComponent(new URL(specifier, `file:///${importer}`).pathname.slice(1));
  for (const suffix of candidates) {
    const path = base + suffix;
    if (/\.(ts|tsx)$/.test(path) && existsSync(`${FRONTEND_ROOT}/${path}`)) return path;
  }
  return null;
}

const isPublicApi = (path: string) => /^src\/modules\/[a-z-]+\/api\.ts$/.test(path);
const sharedFolder = (path: string) => SHARED_FOLDERS.some((folder) => path.startsWith(`src/${folder}/`));

function crossModuleEdges(): string[] {
  const edges = new Set<string>();
  for (const file of listSourceFiles("src")) {
    const from = moduleOfPath(file, rules);
    if (from === "platform-shared") continue; // the composition root and shared screens may import any module
    const source = readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8");
    for (const match of source.matchAll(importPattern)) {
      const target = resolveImport(file, match[1]);
      if (!target || sharedFolder(target) || isPublicApi(target)) continue;
      const to = moduleOfPath(target, rules);
      if (to !== from) edges.add(`${file} -> ${target}`);
    }
  }
  return [...edges].sort();
}

describe("module import fence", () => {
  const edges = crossModuleEdges();

  it("every module-owned file imports only its own module, the shared folders or a module api file", () => {
    const allowed = new Set(baseline.edges);
    expect(edges.filter((edge) => !allowed.has(edge))).toEqual([]);
  });

  it("the baseline lists only edges that still exist, and its count matches", () => {
    const present = new Set(edges);
    expect(baseline.edges.filter((edge) => !present.has(edge))).toEqual([]);
    expect(baseline.count).toBe(baseline.edges.length);
    expect(baseline.edges).toEqual([...baseline.edges].sort());
  });

  it("reads module rules for every feature module of ui2/MODULE_MAP.yaml", () => {
    const names = new Set(rules.map((rule) => rule.module));
    for (const name of ["policy", "backup", "devices", "configuration", "compliance", "operations", "tools"]) {
      expect(names.has(name)).toBe(true);
    }
  });

  it("the shell split is real: no ui-kit file imports app-shell, contracts, shared-domain, or a product module", () => {
    for (const file of listSourceFiles("src/ui-kit")) {
      const source = readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8");
      for (const match of source.matchAll(importPattern)) {
        const target = resolveImport(file, match[1]);
        expect(
          target === null
            || (!target.startsWith("src/app-shell/")
              && !target.startsWith("src/product-modules/")
              && !target.startsWith("src/shared-domain/")
              && !target.startsWith("src/contracts/")),
        ).toBe(true);
      }
    }
  });
});
