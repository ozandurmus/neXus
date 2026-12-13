import { cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { CoverageTab } from "../src/product-modules/policy/zonematrix/CoverageTab";
import { runCountsLine } from "../src/product-modules/policy/zonematrix/zoneMatrixRunCounts";
import type {
  SummaryHeadline, SummaryPolicy, SummaryRun, SummaryRunCounts, ZoneMatrixCan, ZoneMatrixSummaryResponse,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";
import type { ZoneSummaryHandle } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";

/**
 * Zone matrix Coverage tab, run counts (ZONE_MATRIX_CONTRACT.md 5.4, 7.1; ZM-6, ZM-26, ZM-35; Amendment 2026-12-13, coverage run
 * counts). Synthetic values only; the clock is pinned because the run cells print an age.
 */
const HASH = "a".repeat(64);
const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const CAN: ZoneMatrixCan = { view_blocks: false, edit: false, publish: false, confirm_reference: false, evaluate: false };

const COUNTS: SummaryRunCounts = { violation: 3, compliant: 41, not_evaluable: 2, unknown: 1, not_applicable: 7, findings: 6 };

const makeRun = (over: Partial<SummaryRun> = {}): SummaryRun => ({
  run_id: "run-1",
  state: "COMPLETE",
  failure_reason: null,
  version_id: "v-active",
  version_number: 3,
  content_sha256: HASH,
  started_at: "2026-11-25T07:00:00Z",
  finished_at: "2026-11-25T07:05:00Z",
  snapshot_collected_at: "2026-11-25T06:00:00Z",
  coverage: "COMPLETE",
  counts: COUNTS,
  ...over,
} as SummaryRun);

const makePolicy = (over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: "pol-1",
  policy_name: "POLICY-ALFA",
  vendor: "check_point",
  source_id: "src-1",
  source_name: "FW-TANGO-04",
  container_id: null,
  container_name: null,
  collected_at: "2026-11-25T06:00:00Z",
  rule_count: 12,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 5400, snapshot_age_known: true },
  coverage: "COMPLETE",
  coverage_items: [],
  collection_failures: 0,
  has_complete_run: true,
  latest_complete_run: makeRun(),
  latest_run: makeRun(),
  ...over,
});

const headline: SummaryHeadline = {
  version_id: "v-active", version_number: 3, distinct_violating_rules: 3, violated_zone_pairs: 1, critical_rules: 0,
  covered_by_earlier_rule: 0, conditional_rules: 0, outside_headline_ordered_layer: 0, not_evaluable_findings: 0, unknown_findings: 0,
  became_undecided_findings: 0, stale_policies: 0, incomplete_policies: 0, older_version_policies: 0, not_evaluated_policies: 0,
  resolved_by_version_change_last_7_days: 0, exact: true, count_text: "3 violating rules in 1 policy",
  text: "3 rules violate the zone matrix", outside_headline_text: null,
  staleness_headline: { count: 0, exact: true, text: "All evaluated policies are current" },
};

const makeSummary = (policies: readonly SummaryPolicy[]): ZoneMatrixSummaryResponse => ({
  can: CAN,
  evaluated_at: "2026-11-25T08:00:00Z",
  state: "READY",
  state_text: "findings of the latest complete run of each policy",
  masked: false,
  policy_names_masked: false,
  witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline,
  headline_absent_reason: null,
  policies,
  not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 },
  unfiltered_findings: 0,
  total_findings: 0,
  returned: 0,
  more: 0,
  capped: false,
  findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
} as unknown as ZoneMatrixSummaryResponse);

function handle(policies: readonly SummaryPolicy[]): ZoneSummaryHandle {
  return {
    data: makeSummary(policies), error: null, rawError: null, loading: false, params: {},
    setParams: vi.fn(), ensure: vi.fn(), reload: vi.fn(),
  } as ZoneSummaryHandle;
}

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date("2026-11-25T08:00:00Z"));
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("Coverage tab: the rule counts of each policy's runs", () => {
  it("prints all five figures of a complete run, the not applicable one labelled counted, not findings", () => {
    // Latest run is a different run id than the latest complete run: each cell carries its own line.
    const latest = makeRun({ run_id: "run-2", counts: { violation: 0, compliant: 9, not_evaluable: 0, unknown: 0, not_applicable: 4, findings: 0 } });
    render(<CoverageTab summary={handle([makePolicy({ latest_run: latest })])} />);
    const lines = screen.getAllByTestId("run-counts");
    expect(lines).toHaveLength(2);
    expect(lines[0]).toHaveTextContent(
      "Rules in this run: 0 violation, 9 allowed by the matrix, 0 not evaluable, 0 outcome unknown, 4 not applicable (counted, not findings)");
    expect(lines[1]).toHaveTextContent(
      "Rules in this run: 3 violation, 41 allowed by the matrix, 2 not evaluable, 1 outcome unknown, 7 not applicable (counted, not findings)");
    expect(screen.queryByTestId("run-counts-same")).toBeNull();
  });

  it("prints the line once when the latest run and the latest complete run are the same run", () => {
    render(<CoverageTab summary={handle([makePolicy()])} />);
    expect(screen.getAllByTestId("run-counts")).toHaveLength(1);
    const cells = screen.getAllByTestId("run-cell");
    expect(cells).toHaveLength(2);
    expect(within(cells[0]).getByTestId("run-counts-same")).toHaveTextContent("Same run as the latest complete run");
    expect(within(cells[0]).queryByTestId("run-counts")).toBeNull();
    expect(within(cells[1]).getByTestId("run-counts")).toHaveTextContent("3 violation");
  });

  it("reads UNKNOWN, never 0, when the run carries no counts", () => {
    render(<CoverageTab summary={handle([makePolicy({ latest_complete_run: makeRun({ counts: null }), latest_run: makeRun({ counts: null }) })])} />);
    const line = screen.getByTestId("run-counts");
    expect(line).toHaveTextContent("Rules in this run: UNKNOWN (run state: Complete)");
    expect(line.textContent).not.toMatch(/\b0\b/);
  });

  it("reads UNKNOWN for a figure that is missing and keeps the others", () => {
    const partial = { violation: 5, compliant: 1, not_evaluable: 0, unknown: 0, findings: 5 } as unknown as SummaryRunCounts;
    expect(runCountsLine({ state: "COMPLETE", counts: partial }, "Complete"))
      .toBe("Rules in this run: 5 violation, 1 allowed by the matrix, 0 not evaluable, 0 outcome unknown, UNKNOWN not applicable (counted, not findings)");
    const negative = { ...COUNTS, violation: -1 };
    expect(runCountsLine({ state: "COMPLETE", counts: negative }, "Complete")).toContain("UNKNOWN violation");
  });

  it("shows UNKNOWN with the state word for a FAILED run, even if the answer carries counts, and counts for the complete run", () => {
    const failed = makeRun({ run_id: "run-9", state: "FAILED", failure_reason: "POOL_SATURATED", finished_at: "2026-11-25T07:30:00Z" });
    render(<CoverageTab summary={handle([makePolicy({ latest_run: failed })])} />);
    const lines = screen.getAllByTestId("run-counts");
    expect(lines[0]).toHaveTextContent("Rules in this run: UNKNOWN (run state: Failed)");
    expect(lines[0].textContent).not.toContain("allowed by the matrix");
    expect(lines[1]).toHaveTextContent("3 violation");
  });

  it("shows UNKNOWN with the state word for a RUNNING run", () => {
    const running = makeRun({ run_id: "run-8", state: "RUNNING", finished_at: null, counts: null });
    render(<CoverageTab summary={handle([makePolicy({ latest_run: running })])} />);
    expect(screen.getAllByTestId("run-counts")[0]).toHaveTextContent("Rules in this run: UNKNOWN (run state: Running)");
  });

  it("carries no ok or success tone: no pill, no status role, no green marker inside the line", () => {
    render(<CoverageTab summary={handle([makePolicy({ latest_run: makeRun({ run_id: "run-2" }) })])} />);
    for (const line of screen.getAllByTestId("run-counts")) {
      expect(line.querySelector("[data-pill]")).toBeNull();
      expect(line.querySelector("[role='status'], [role='alert']")).toBeNull();
      expect(line.className).not.toMatch(/success|ok|green/i);
      expect(line.textContent).not.toMatch(/\b(ok|success|clean|pass(ed)?)\b/i);
    }
  });

  it("uses masked synthetic names only", () => {
    render(<CoverageTab summary={handle([makePolicy()])} />);
    expect(screen.getByText(/FW-TANGO-04/)).toBeInTheDocument();
  });
});
