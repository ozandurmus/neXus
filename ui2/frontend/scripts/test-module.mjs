// Runs only the vitest files that exercise one module plus the mandatory architecture boundary tests (§8.4):
//   `npm run test:module -- inventory` (or policy, operations, recovery, shell, or a MODULE_MAP.yaml code module).
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import {
  FRONTEND_ROOT,
  PRODUCT_MODULES,
  listSourceFiles,
  moduleOfPath,
  productModuleOfPath,
  readFrontendRules,
} from "./moduleOwnership.mjs";

const wanted = process.argv[2];
if (!wanted) {
  console.error("usage: npm run test:module -- <inventory|policy|operations|recovery|shell|code-module>");
  process.exit(2);
}

const rules = readFrontendRules();
const allSources = listSourceFiles("src").filter((file) => !/\.test\.(ts|tsx)$/.test(file));
const isProductModule = PRODUCT_MODULES.includes(wanted) && wanted !== "policy" && wanted !== "operations";

const owned = allSources.filter((file) => {
  if (wanted === "policy") {
    return productModuleOfPath(file) === "policy" || moduleOfPath(file, rules) === "policy";
  }
  if (wanted === "operations") {
    return productModuleOfPath(file) === "operations" || moduleOfPath(file, rules) === "operations";
  }
  if (isProductModule) {
    return productModuleOfPath(file) === wanted;
  }
  return moduleOfPath(file, rules) === wanted;
});

if (owned.length === 0) {
  console.error(`no frontend source file belongs to module "${wanted}"`);
  process.exit(2);
}

const ownedStems = new Set(owned.map((file) => file.replace(/^src\//, "").replace(/\.(ts|tsx)$/, "")));
const importPattern = /["']((?:\.\.\/)+src\/[^"']+)["']/g;

const matchingCentralTests = listSourceFiles("tests")
  .filter((file) => /\.test\.(ts|tsx)$/.test(file))
  .filter((file) => {
    const source = readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8");
    return [...source.matchAll(importPattern)].some((match) => {
      const stem = match[1].replace(/^(\.\.\/)+src\//, "").replace(/\.(ts|tsx)$/, "");
      return ownedStems.has(stem);
    });
  });

const colocatedTests = PRODUCT_MODULES.includes(wanted) && wanted !== "shell"
  ? listSourceFiles(`src/product-modules/${wanted}/tests`).filter((file) => /\.test\.(ts|tsx)$/.test(file))
  : [];

const mandatoryBoundaryTests = ["tests/moduleBoundary.test.ts", "tests/navModuleCoverage.test.ts"];
const tests = [...new Set([...mandatoryBoundaryTests, ...colocatedTests, ...matchingCentralTests])].sort();

if (colocatedTests.length === 0 && matchingCentralTests.length === 0) {
  console.error(`no test file imports a source file of module "${wanted}"`);
  process.exit(2);
}

console.log(`${wanted}: ${owned.length} source files, ${tests.length} test files (incl. mandatory boundary/coverage gates)`);
const run = spawnSync("npx", ["vitest", "run", ...tests], { cwd: FRONTEND_ROOT, stdio: "inherit" });
process.exit(run.status ?? 1);
