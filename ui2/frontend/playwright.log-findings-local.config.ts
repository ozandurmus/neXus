import { defineConfig } from "@playwright/test";

// Standalone, synthetic browser checks for the device's log findings list (measured heights, overlap, screenshots under
// the output directory). No deployment or session credentials are used. Needs a built bundle (`dist`).
export default defineConfig({
  testDir: "./e2e", testMatch: "log-findings.spec.ts", workers: 1, retries: 0,
  reporter: "list", outputDir: ".cache/log-findings-e2e-results",
  use: { baseURL: "http://127.0.0.1:4175", channel: "chrome", serviceWorkers: "block", screenshot: "off", trace: "off", video: "off" },
  webServer: {
    command: "node_modules/.bin/vite preview --host 127.0.0.1 --port 4175 --strictPort",
    url: "http://127.0.0.1:4175", reuseExistingServer: false,
  },
});
