// @vitest-environment node
/// <reference types="vite/client" />
import { describe, expect, it } from "vitest";

import { buildDisabledLabels, formatViolation, lintDisabledClicks } from "./lint/disabledClickLint";

// Ship failure class 20: this is the frontend check the harness already runs (vitest). A test that clicks a control the
// application can disable must first await its enabled state; see tests/lint/disabledClickLint.ts for the rule.
const appSources = import.meta.glob("../src/**/*.tsx", { query: "?raw", import: "default", eager: true }) as Record<string, string>;
const testSources = import.meta.glob(["./**/*.test.{ts,tsx}", "!./lint/**"], { query: "?raw", import: "default", eager: true }) as Record<string, string>;

describe("disabled-click lint over the frontend tests", () => {
  it("no test clicks a control the application can disable without first awaiting its enabled state", () => {
    const labels = buildDisabledLabels(appSources);
    expect(labels.exact.size).toBeGreaterThan(50); // the index is real, not empty
    const violations = Object.entries(testSources).flatMap(([file, text]) => lintDisabledClicks(file.replace("./", "tests/"), text, labels));
    expect(violations.map(formatViolation)).toEqual([]);
  });
});
