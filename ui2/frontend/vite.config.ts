import { defineConfig } from "vitest/config";
import react from "@vitejs/plugin-react";
import { PRODUCT_NAME } from "./src/brand/product";

// Test workers (docs/design/TEST_SPEED_2026_12_02.md). UI2_VITEST_WORKERS caps the pool at that many workers: a ui2-test
// pod sets it to its CPU limit (vitest's own default counts the host's cores, not the pod's). UI2_VITEST_POOL picks the
// pool kind (forks, the vitest default, or threads). Unset, both stay vitest's defaults. Every test file keeps its own
// isolated module graph either way (isolate stays on).
const vitestWorkers = (() => {
  const raw = Number.parseInt(process.env.UI2_VITEST_WORKERS ?? "", 10);
  return Number.isInteger(raw) && raw > 0 ? raw : undefined;
})();
const vitestPool = process.env.UI2_VITEST_POOL === "threads" ? "threads" : "forks";

// `vitest related` (the daytime check, tools/delivery/related_scope.py) walks every test's imports and drops the query of
// each: a file a test reads as text ("../index.html?raw") is then loaded as a script and the whole run stops before the
// first test. In that mode only, the bare file is an empty module; the test itself still reads the real text by its query.
const relatedMode = process.argv.includes("related");
const TEXT_ONLY = /\.(?:html|txt|md|ya?ml|sql|csv)$/;

// UI 2.0 frontend: build-time only (contract DIR-8). This config emits
// static assets consumed by the `service` module; it never runs as a
// long-lived Node process in production.
export default defineConfig({
  plugins: [
    react(),
    ...(relatedMode
      ? [{
          name: "related-text-files",
          enforce: "pre" as const,
          load: (id: string) => (TEXT_ONLY.test(id) ? "export default \"\";" : undefined),
        }]
      : []),
    {
      name: "product-title",
      transformIndexHtml(html) {
        return html.replace(/<title>.*?<\/title>/, `<title>${PRODUCT_NAME}</title>`);
      },
    },
  ],
  cacheDir: ".cache/vite",
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      output: {
        // Heavy vendor libraries get their own long-lived chunks so a screen change does not invalidate them.
        manualChunks(id: string) {
          if (!id.includes("node_modules")) return undefined;
          if (id.includes("/echarts/") || id.includes("/zrender/")) return "vendor-echarts";
          if (id.includes("/@xyflow/") || id.includes("/d3-")) return "vendor-xyflow";
          if (id.includes("/@mui/") || id.includes("/@emotion/")) return "vendor-mui";
          if (id.includes("/react/") || id.includes("/react-dom/") || id.includes("/scheduler/")) return "vendor-react";
          return undefined;
        },
      },
    },
  },
  test: {
    include: ["tests/**/*.test.{ts,tsx}", "src/product-modules/*/tests/**/*.test.{ts,tsx}"],
    environment: "jsdom",
    globals: true,
    setupFiles: ["./tests/setup.ts"],
    pool: vitestPool,
    isolate: true,
    poolOptions: vitestWorkers
      ? {
          threads: { maxThreads: vitestWorkers, minThreads: 1 },
          forks: { maxForks: vitestWorkers, minForks: 1 },
        }
      : {},
    // One suite-wide limit, generous because several lanes and the ship pretest share the test host; no per-test overrides
    // and no own `timeout` on waitFor/findBy (a shorter one is what breaks first on a busy host). It only decides how long
    // a hanging test may block; a passing test is no slower. 30 s was too little on 2026-12-24: five ships failed on one
    // slow screen test each while up to six test pods of 8 workers shared the host's 16 cores.
    testTimeout: 180000,
    hookTimeout: 180000,
  },
});
