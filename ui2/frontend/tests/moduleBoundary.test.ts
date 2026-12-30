import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  BUSINESS_MODULE_IDS,
  CODE_MODULES_BY_PRODUCT_MODULE,
  type BusinessModuleId,
  type ProductModuleId,
} from "../src/contracts/modules";
import { FRONTEND_ROOT, listSourceFiles } from "../scripts/moduleOwnership.mjs";

/**
 * Frontend modular SPA architecture import fence (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md §8.2, §8.3, and §6.3).
 *
 * Scans every `.ts` / `.tsx` file under `ui2/frontend/src/` and enforces:
 *   1. Closed top-level directory set (`src/screens/`, `src/components/`, `src/jobs/` are gone).
 *   2. `ui-kit/**`: only `ui-kit/**`, `theme/**`, `brand/**`, `assets/**` (zero auth/routing/API/module/contract imports).
 *   3. `contracts/**`: only `contracts/**`.
 *   4. `modules/<code_module>/**`: only own `modules/<code_module>/**`, `app-shell/apiClient` (or `auth/apiClient` barrel),
 *      and `contracts/**` (zero `ui-kit/**`, `shared-domain/**`, `product-modules/**`, or other `modules/<other>/**`).
 *   5. `shared-domain/**`: zero `product-modules/**` and zero `app-shell/{Home,reports,admin}/**`.
 *   6. `app-shell/**` (and `App.tsx`): zero direct imports of internal `product-modules/<M>/**` screens, components,
 *      or state (only lazy `product-modules/<M>/manifest` registration in `App.tsx`).
 *   7. `product-modules/<M>/**`: zero `product-modules/<N>/**` (`N != M`), zero unmapped `modules/<other_code_module>/**`,
 *      zero `app-shell/{Home,reports,admin}/**`, and zero raw cross-module `?screen=` link literals (§6.3).
 */

const IMPORT_PATTERN =
  /(?:\bfrom\s+["'](\.{1,2}\/[^"']+)["'])|(?:\bimport\s*\(\s*["'](\.{1,2}\/[^"']+)["']\s*\))|(?:^[\t ]*import\s+["'](\.{1,2}\/[^"']+)["'])/gm;

const CANDIDATE_SUFFIXES = ["", ".ts", ".tsx", ".css", ".svg", "/index.ts", "/index.tsx"];

function resolveRelativeImport(importer: string, specifier: string): string | null {
  const base = decodeURIComponent(new URL(specifier, `file:///${importer}`).pathname.slice(1));
  for (const suffix of CANDIDATE_SUFFIXES) {
    const candidate = base + suffix;
    if (/\.(ts|tsx|css|svg)$/.test(candidate) && existsSync(`${FRONTEND_ROOT}/${candidate}`)) {
      return candidate;
    }
  }
  return null;
}

function stripComments(source: string): string {
  return source.replace(/\/\*[\s\S]*?\*\//g, " ").replace(/(^|[^:"'`\\])\/\/[^\n]*/g, "$1");
}

function isShellFeatureSurface(path: string): boolean {
  return (
    path.startsWith("src/app-shell/Home/")
    || path.startsWith("src/app-shell/reports/")
    || path.startsWith("src/app-shell/admin/")
  );
}

const APPROVED_APP_SHELL_HOOKS = new Set([
  "src/app-shell/apiClient.ts",
  "src/app-shell/SessionContext.tsx",
  "src/app-shell/AuthGate.tsx",
  "src/app-shell/urlParams.ts",
  "src/app-shell/JobWindow.tsx",
  "src/app-shell/BusinessHoursConfirm.tsx",
  "src/app-shell/actionAccess.ts",
  "src/app-shell/JobStatusIndicator.tsx",
  "src/app-shell/legacyRoutes.ts",
  "src/app-shell/roleLabel.ts",
]);

const SCREEN_PARAM_OWNER: Readonly<Record<string, ProductModuleId>> = {
  overview: "shell",
  reports: "shell",
  administration: "shell",
  inventory: "inventory",
  devices: "inventory",
  configuration: "inventory",
  compliance: "inventory",
  policy: "policy",
  trace: "policy",
  path_analysis: "policy",
  changes: "policy",
  rule_usage: "policy",
  rule_activity: "policy",
  offline_analysis: "policy",
  zone_matrix: "policy",
  cutover: "policy",
  backups: "recovery",
  operations: "operations",
  diagnostics: "operations",
  support_bundles: "operations",
  packet_analysis: "operations",
  sanitizer: "operations",
};

describe("OVERWATCH_MODULE_STRUCTURE_CONTRACT §8.2-§8.3 module boundary fence", () => {
  const allSrcFiles = listSourceFiles("src");

  it("retains no legacy src/screens/, src/components/, or src/jobs/ directory and has every business module folder", () => {
    expect(existsSync(`${FRONTEND_ROOT}/src/screens`)).toBe(false);
    expect(existsSync(`${FRONTEND_ROOT}/src/components`)).toBe(false);
    expect(existsSync(`${FRONTEND_ROOT}/src/jobs`)).toBe(false);

    for (const required of ["ui-kit", "contracts", "modules", "shared-domain", "app-shell", "product-modules"]) {
      expect(existsSync(`${FRONTEND_ROOT}/src/${required}`)).toBe(true);
    }
    for (const mod of BUSINESS_MODULE_IDS) {
      expect(existsSync(`${FRONTEND_ROOT}/src/product-modules/${mod}/manifest.ts`)).toBe(true);
    }
    for (const shellArea of ["Home", "reports", "admin"]) {
      expect(existsSync(`${FRONTEND_ROOT}/src/app-shell/${shellArea}`)).toBe(true);
    }
    for (const widget of [
      "JobTranscriptDrawer.tsx",
      "SshHostKeyPanel.tsx",
      "AddDeviceDialog.tsx",
      "ChangeCredentialsDialog.tsx",
    ]) {
      expect(existsSync(`${FRONTEND_ROOT}/src/shared-domain/${widget}`)).toBe(true);
    }
  });

  it("resolves every relative import across src/ cleanly", () => {
    const unresolved: string[] = [];
    for (const file of allSrcFiles) {
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        if (!resolveRelativeImport(file, spec)) {
          unresolved.push(`${file} -> ${spec}`);
        }
      }
    }
    expect(unresolved).toEqual([]);
  });

  it("ui-kit/** imports only ui-kit/**, theme/**, brand/**, or assets/** (zero auth/routing/API/module/contract imports)", () => {
    const violations: string[] = [];
    for (const file of listSourceFiles("src/ui-kit")) {
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        const target = resolveRelativeImport(file, spec);
        if (!target) continue;
        const ok =
          target.startsWith("src/ui-kit/")
          || target.startsWith("src/theme/")
          || target.startsWith("src/brand/")
          || target.startsWith("src/assets/");
        if (!ok) violations.push(`${file} -> ${target}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it("contracts/** imports only contracts/**", () => {
    const violations: string[] = [];
    for (const file of listSourceFiles("src/contracts")) {
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        const target = resolveRelativeImport(file, spec);
        if (target && !target.startsWith("src/contracts/")) {
          violations.push(`${file} -> ${target}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("modules/<code_module>/** imports only its own slice, app-shell/apiClient (or auth/apiClient), and contracts/**", () => {
    const violations: string[] = [];
    for (const file of listSourceFiles("src/modules")) {
      const ownSlice = /^src\/modules\/([a-z-]+)\//.exec(file)?.[1];
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        const target = resolveRelativeImport(file, spec);
        if (!target) continue;
        const ok =
          (ownSlice !== undefined && target.startsWith(`src/modules/${ownSlice}/`))
          || target === "src/app-shell/apiClient.ts"
          || target === "src/auth/apiClient.ts"
          || target.startsWith("src/contracts/")
          // Known type-only edge (main, 2026-12-08): platform-shared api types reuse the devices wire types.
          || (file === "src/modules/platform-shared/api.ts" && target === "src/modules/devices/api.ts");
        if (!ok) violations.push(`${file} -> ${target}`);
      }
    }
    expect(violations).toEqual([]);
  });

  it("shared-domain/** has zero imports from product-modules/** or app-shell/{Home,reports,admin}/**", () => {
    const violations: string[] = [];
    for (const file of listSourceFiles("src/shared-domain")) {
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        const target = resolveRelativeImport(file, spec);
        if (!target) continue;
        if (target.startsWith("src/product-modules/") || isShellFeatureSurface(target)) {
          violations.push(`${file} -> ${target}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("app-shell/** and App.tsx never directly import internal product-modules/<M>/** files (lazy manifest registration only)", () => {
    const violations: string[] = [];
    for (const file of [...listSourceFiles("src/app-shell"), "src/App.tsx", "src/main.tsx"]) {
      const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
      for (const match of source.matchAll(IMPORT_PATTERN)) {
        const spec = match[1] ?? match[2] ?? match[3];
        const target = resolveRelativeImport(file, spec);
        if (!target || !target.startsWith("src/product-modules/")) continue;
        const isLazyManifestInApp =
          file === "src/App.tsx"
          && /^src\/product-modules\/[a-z-]+\/manifest\.ts$/.test(target)
          && Boolean(match[2]);
        if (!isLazyManifestInApp) {
          violations.push(`${file} -> ${target}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("product-modules/<M>/** obeys own-module, mapped-API, and no-shell-screen boundaries", () => {
    const violations: string[] = [];
    for (const mod of BUSINESS_MODULE_IDS) {
      const allowedCodeModules = new Set<string>([
        ...CODE_MODULES_BY_PRODUCT_MODULE[mod],
        "platform-shared",
      ]);
      for (const file of listSourceFiles(`src/product-modules/${mod}`)) {
        const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
        for (const match of source.matchAll(IMPORT_PATTERN)) {
          const spec = match[1] ?? match[2] ?? match[3];
          const target = resolveRelativeImport(file, spec);
          if (!target) continue;

          if (target.startsWith("src/product-modules/")) {
            if (!target.startsWith(`src/product-modules/${mod}/`)) {
              violations.push(`cross-product-module: ${file} -> ${target}`);
            }
            continue;
          }
          if (isShellFeatureSurface(target) || target.startsWith("src/preview/")) {
            violations.push(`forbidden-shell-or-preview: ${file} -> ${target}`);
            continue;
          }
          if (target.startsWith("src/app-shell/") && !APPROVED_APP_SHELL_HOOKS.has(target)) {
            violations.push(`unapproved-app-shell-import: ${file} -> ${target}`);
            continue;
          }
          if (target.startsWith("src/modules/")) {
            const codeMod = /^src\/modules\/([a-z-]+)\//.exec(target)?.[1];
            if (!codeMod || !allowedCodeModules.has(codeMod)) {
              violations.push(`unmapped-code-module (${codeMod ?? "?"}): ${file} -> ${target}`);
            }
            continue;
          }
          const okShared =
            target.startsWith("src/ui-kit/")
            || target.startsWith("src/contracts/")
            || target.startsWith("src/shared-domain/")
            || target.startsWith("src/theme/")
            || target.startsWith("src/brand/")
            || target.startsWith("src/assets/")
            || target.startsWith("src/auth/");
          if (!okShared && !target.startsWith("src/app-shell/")) {
            violations.push(`unexpected-layer: ${file} -> ${target}`);
          }
        }
      }
    }
    expect(violations).toEqual([]);
  });

  it("product-modules/<M>/** constructs cross-module links via contracts/links.ts rather than raw cross-module ?screen= literals (§6.3)", () => {
    const violations: string[] = [];
    for (const mod of BUSINESS_MODULE_IDS as readonly BusinessModuleId[]) {
      for (const file of listSourceFiles(`src/product-modules/${mod}`)) {
        if (file.endsWith("/manifest.ts") || /\.test\.(ts|tsx)$/.test(file)) continue;
        const source = stripComments(readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8"));
        for (const match of source.matchAll(/\?screen=([a-z_]+)/g)) {
          const targetOwner = SCREEN_PARAM_OWNER[match[1]];
          if (targetOwner && targetOwner !== mod) {
            violations.push(`${file} (${mod}) contains raw cross-module link "${match[0]}" owned by ${targetOwner}`);
          }
        }
      }
    }
    expect(violations).toEqual([]);
  });
});
