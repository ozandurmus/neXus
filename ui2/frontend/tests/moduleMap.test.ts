import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as adminApi from "../src/auth/adminApi";

/**
 * Module step 3 (FABLE_MODULE_INDEPENDENCE_REVIEW_2026_12_02.md section 3.3): adminApi.ts is a re-export barrel over
 * src/auth/apiClient.ts and one src/modules/<module>/api.ts per module of ui2/MODULE_MAP.yaml. These checks keep the
 * module files, the map and the barrel in step, and keep each module file to the routes its module owns.
 */

interface MapModule {
  readonly name: string;
  readonly frontendApi: string;
  readonly routePrefixes: readonly string[];
}

/** Reads the `modules:` entries of ui2/MODULE_MAP.yaml (two-space module keys, `frontend_api`, `route_prefixes` items). */
function readModuleMap(): MapModule[] {
  const lines = readFileSync("../MODULE_MAP.yaml", "utf8").split("\n");
  const modules: { name: string; frontendApi: string; routePrefixes: string[] }[] = [];
  let inModules = false;
  let inPrefixes = false;
  for (const line of lines) {
    if (/^modules:\s*$/.test(line)) { inModules = true; continue; }
    if (!inModules || line.trim().startsWith("#") || line.trim() === "") continue;
    if (/^\S/.test(line)) { inModules = false; continue; }
    const moduleKey = /^ {2}([a-z_-]+):\s*$/.exec(line);
    if (moduleKey) { modules.push({ name: moduleKey[1], frontendApi: "", routePrefixes: [] }); inPrefixes = false; continue; }
    const current = modules[modules.length - 1];
    const api = /^ {4}frontend_api:\s*(\S+)\s*$/.exec(line);
    if (api) { current.frontendApi = api[1]; inPrefixes = false; continue; }
    if (/^ {4}route_prefixes:\s*$/.test(line)) { inPrefixes = true; continue; }
    const item = /^ {6}- "([^"]+)"\s*$/.exec(line);
    if (inPrefixes && item) { current.routePrefixes.push(item[1]); continue; }
    if (/^ {4}\S/.test(line)) inPrefixes = false;
  }
  return modules;
}

const segments = (path: string) => path.split("/").filter((segment) => segment !== "");

/** The module owning a path: the longest matching prefix, `*` matching one segment (the same rule as ModuleMapFile). */
function ownerOf(path: string, modules: readonly MapModule[]): string | null {
  const wanted = segments(path);
  let best: string | null = null;
  let bestLength = -1;
  for (const module of modules) {
    for (const prefix of module.routePrefixes) {
      const parts = segments(prefix);
      if (parts.length > wanted.length || parts.length <= bestLength) continue;
      if (parts.every((part, index) => part === "*" || part === wanted[index])) {
        best = module.name;
        bestLength = parts.length;
      }
    }
  }
  return best;
}

/** Route paths written as string or template literals; a `${...}` stands for one segment. */
function routeLiterals(source: string): string[] {
  const out: string[] = [];
  for (const match of source.matchAll(/["`](\/[a-z][^"`\s]*)/g)) {
    out.push(match[1].replace(/\$\{[^}]*\}?/g, "/x/").split("?")[0]);
  }
  return out;
}

const modules = readModuleMap();

describe("ui2/MODULE_MAP.yaml and the frontend module API files", () => {
  it("lists the modules, each with its own api.ts", () => {
    expect(modules.map((module) => module.name)).toEqual(
      ["policy", "backup", "devices", "configuration", "compliance", "operations", "tools", "sanitizer", "reporting",
        "change", "platform-shared"]);
    for (const module of modules) {
      expect(module.frontendApi).toBe(`ui2/frontend/src/modules/${module.name}/api.ts`);
      expect(existsSync(module.frontendApi.replace("ui2/frontend/", ""))).toBe(true);
    }
    const folders = Object.keys(import.meta.glob("../src/modules/*/*.ts")).map((key) => key.split("/")[3]);
    expect([...new Set(folders)].sort()).toEqual(modules.map((module) => module.name).sort());
  });

  it("keeps adminApi.ts a re-export barrel over every module file", () => {
    const barrel = readFileSync("src/auth/adminApi.ts", "utf8").replace(/\/\*\*[\s\S]*?\*\//g, "");
    const statements = barrel.split(";").map((statement) => statement.trim()).filter(Boolean);
    for (const statement of statements) expect(statement).toMatch(/^export (type )?(\*|\{[^}]*\}) from "[^"]+"$/s);
    for (const module of modules) expect(barrel).toContain(`export * from "../modules/${module.name}/api";`);
  });

  it("still exports the names callers import from adminApi", () => {
    for (const name of ["call", "apiCall", "getSessionStatus", "resetSharedApiCache", "listDevices", "getPolicyHygiene",
      "listFleetBackups", "getComplianceOverview", "listCpFailoverUnits", "listPacketCases", "globalSearch",
      "getDeviceConfiguration", "getSanitizerInfo", "getReportCatalogue", "listCredentials", "getEventTriggerStatus",
      "listTargetSummaries", "targetSummaryAsDevice"]) {
      expect(typeof (adminApi as Record<string, unknown>)[name], name).toBe("function");
    }
  });

  it("puts every route a module file calls in that module's prefixes", () => {
    const misplaced: string[] = [];
    for (const module of modules) {
      const source = readFileSync(module.frontendApi.replace("ui2/frontend/", ""), "utf8");
      for (const path of routeLiterals(source)) {
        const owner = ownerOf(path, modules);
        if (owner !== module.name) misplaced.push(`${module.name}: ${path} belongs to ${owner}`);
      }
    }
    expect(misplaced).toEqual([]);
  });

  it("owns a route by its longest prefix", () => {
    expect(ownerOf("/devices/x/backups", modules)).toBe("backup");
    expect(ownerOf("/devices/x/inventory", modules)).toBe("devices");
    expect(ownerOf("/api/v2/devices/x/support-bundles", modules)).toBe("operations");
    expect(ownerOf("/api/v2/search", modules)).toBe("platform-shared");
  });

  it("gives the sanitizer and the reports their own modules and the administration routes to platform-shared", () => {
    expect(ownerOf("/api/v2/sanitize/jobs", modules)).toBe("sanitizer");
    expect(ownerOf("/api/v2/reports/catalogue", modules)).toBe("reporting");
    expect(ownerOf("/api/v2/change/rule-lists/resolve", modules)).toBe("change");
    expect(ownerOf("/api/v2/packet-analysis/cases", modules)).toBe("tools");
    expect(ownerOf("/api/v2/event-trigger/status", modules)).toBe("platform-shared");
    expect(ownerOf("/credentials", modules)).toBe("platform-shared");
    expect(ownerOf("/devices/x/delete", modules)).toBe("platform-shared");
    expect(ownerOf("/devices/x/secrets/export_passphrase", modules)).toBe("platform-shared");
    expect(ownerOf("/api/v2/targets/summary", modules)).toBe("platform-shared");
  });
});
