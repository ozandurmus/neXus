// Runs only the vitest files that exercise one module: `npm run test:module -- policy`.
// The module's source files come from ui2/MODULE_MAP.yaml; the test files that import one of them directly (tests/**/*.test.ts[x]) are run. Modules: see `modules:` in ui2/MODULE_MAP.yaml (policy, backup, devices, configuration, compliance,
// operations, tools); `platform-shared` selects the files no module rule claims.
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { listSourceFiles, moduleOfPath, readFrontendRules, FRONTEND_ROOT } from "./moduleOwnership.mjs";

const wanted = process.argv[2];
if (!wanted) {
  console.error("usage: npm run test:module -- <module>");
  process.exit(2);
}
const rules = readFrontendRules();
const owned = listSourceFiles("src").filter((file) => moduleOfPath(file, rules) === wanted);
if (owned.length === 0) {
  console.error(`no frontend source file belongs to module "${wanted}"`);
  process.exit(2);
}
const ownedStems = owned.map((file) => file.replace(/^src\//, "").replace(/\.(ts|tsx)$/, ""));
const importPattern = /["']((?:\.\.\/)+src\/[^"']+)["']/g;
const tests = listSourceFiles("tests").filter((file) => /\.test\.(ts|tsx)$/.test(file)).filter((file) => {
  const source = readFileSync(`${FRONTEND_ROOT}/${file}`, "utf8");
  return [...source.matchAll(importPattern)].some((match) => {
    const stem = match[1].replace(/^(\.\.\/)+src\//, "").replace(/\.(ts|tsx)$/, "");
    return ownedStems.includes(stem);
  });
});
if (tests.length === 0) {
  console.error(`no test file imports a source file of module "${wanted}"`);
  process.exit(2);
}
console.log(`${wanted}: ${owned.length} source files, ${tests.length} test files`);
const run = spawnSync("npx", ["vitest", "run", ...tests], { cwd: FRONTEND_ROOT, stdio: "inherit" });
process.exit(run.status ?? 1);
