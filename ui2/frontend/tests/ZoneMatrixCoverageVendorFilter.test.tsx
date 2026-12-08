import { fireEvent, render, screen, within } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { CoverageTab } from "../src/product-modules/policy/zonematrix/CoverageTab";
import {
  KNOWN_COVERAGE_ITEM_CODES, coverageItemText, coverageItemWords,
} from "../src/product-modules/policy/zonematrix/coverageItemWords";
import { coverageVendorOptions, matchesCoverageVendor } from "../src/product-modules/policy/zonematrix/coverageVendorFilter";
import { UNKNOWN_VENDOR_VALUE } from "../src/product-modules/policy/zonematrix/violationFilters";
import type {
  SummaryNotEvaluated, SummaryPolicy, ZoneMatrixCan, ZoneMatrixSummaryResponse,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";
import type { ZoneSummaryHandle } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";

/** Zone matrix delivery step AFD-4 (A.5 step 4): Coverage tab vendor filter and coverage item words. Synthetic values only. */
const HASH = "b".repeat(64);
const CAN: ZoneMatrixCan = { view_blocks: false, edit: false, publish: false, confirm_reference: false, evaluate: false };
const RUN = {
  run_id: "run-1", state: "COMPLETE", failure_reason: null, version_id: "v-1", version_number: 3, content_sha256: HASH,
  started_at: "2026-11-30T07:00:00Z", finished_at: "2026-11-30T07:05:00Z", snapshot_collected_at: "2026-11-30T06:00:00Z",
  coverage: "COMPLETE", counts: null,
};

const policy = (id: string, vendor: string, over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: id, policy_name: `POLICY-${id}`, vendor, source_id: `src-${id}`, source_name: "FW-TANGO-04", container_id: null,
  container_name: null, collected_at: "2026-11-30T06:00:00Z", rule_count: 4,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 600, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: RUN, latest_run: RUN, ...over,
});

const notEvaluated = (id: string, vendor: string): SummaryNotEvaluated => ({
  id, name: `NOTEVAL-${id}`, vendor, source_id: `src-${id}`, source_name: "FW-JULIET-06", reason: "not evaluated: policy not collected",
});

const summary = (policies: SummaryPolicy[], notEval: SummaryNotEvaluated[] = []): ZoneMatrixSummaryResponse => ({
  can: CAN, evaluated_at: "2026-11-30T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim" },
  active_version: { version_id: "v-1", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: null, headline_absent_reason: "none",
  policies, not_evaluated: notEval,
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0,
  capped: false, findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
} as unknown as ZoneMatrixSummaryResponse);

const handle = (data: ZoneMatrixSummaryResponse): ZoneSummaryHandle => ({
  data, error: null, rawError: null, loading: false, params: {}, setParams: vi.fn(), ensure: vi.fn(), reload: vi.fn(),
});

const ASA_CODES = [
  "ASA_SECURITY_LEVEL_DEFAULT_ALLOW_NOT_EVALUATED", "ASA_ACL_NOT_ANALYSED", "ASA_ACL_NOT_BOUND", "ASA_ACL_USE_UNKNOWN", "ASA_NAT_UNPARSED",
];
const FGT_CODES = [
  "FGT_ZONE_INTRAZONE_ALLOW_NOT_EVALUATED", "FGT_POLICY_TABLES_NOT_ANALYSED", "FGT_NAT_NOT_ANALYSED", "FGT_DEFAULT_SETTING_UNPROVEN",
];

describe("Coverage item words (AFD-4)", () => {
  it("explains every ASA and FortiGate coverage code the engine can emit, with the code beside the sentence", () => {
    for (const code of [...ASA_CODES, ...FGT_CODES, "SNAPSHOT_COLLECTION_INCOMPLETE", "POLICY_NOT_COLLECTED", "VENDOR_NOT_EVALUATED_IN_PHASE"]) {
      const words = coverageItemWords(code);
      expect(words, code).not.toBeNull();
      expect(words!.sentence.length).toBeGreaterThan(20);
      expect(coverageItemText(code)).toBe(`${words!.sentence} (${code})`);
    }
    expect(KNOWN_COVERAGE_ITEM_CODES).toEqual(expect.arrayContaining([...ASA_CODES, ...FGT_CODES]));
  });

  it("never reads an item as fine: each sentence says what is not evaluated, not analysed, not read, unknown or incomplete", () => {
    for (const code of KNOWN_COVERAGE_ITEM_CODES) {
      expect(coverageItemWords(code)!.sentence, code).toMatch(/not evaluated|not analysed|not read|UNKNOWN|INCOMPLETE|incomplete|undecided|not an evaluation/);
    }
  });

  it("prints a code outside the list as sent, and does not treat object prototype names as codes", () => {
    expect(coverageItemWords("SOME_FUTURE_CODE")).toBeNull();
    expect(coverageItemText("SOME_FUTURE_CODE")).toBe("SOME_FUTURE_CODE");
    expect(coverageItemText("PAN_INTRAZONE_DEFAULT_ALLOW")).toBe("PAN_INTRAZONE_DEFAULT_ALLOW");
    expect(coverageItemText("constructor")).toBe("constructor");
    expect(coverageItemText("toString")).toBe("toString");
  });
});

describe("Coverage vendor filter helpers (AFD-4)", () => {
  it("lists distinct sorted vendors and Vendor unknown only when a row has no vendor", () => {
    const options = coverageVendorOptions([policy("1", "PAN"), policy("2", "ASA"), policy("3", "PAN")], [notEvaluated("n1", "FGT")]);
    expect(options.map((o) => o.value)).toEqual(["ASA", "FGT", "PAN"]);
    const withUnknown = coverageVendorOptions([policy("1", "ASA"), policy("2", "")]);
    expect(withUnknown.map((o) => o.label)).toEqual(["ASA", "Vendor unknown"]);
    expect(withUnknown[1].value).toBe(UNKNOWN_VENDOR_VALUE);
  });

  it("matches all, one vendor, or no vendor text", () => {
    expect(matchesCoverageVendor({ vendor: "ASA" }, "")).toBe(true);
    expect(matchesCoverageVendor({ vendor: "ASA" }, "ASA")).toBe(true);
    expect(matchesCoverageVendor({ vendor: "ASA" }, "FGT")).toBe(false);
    expect(matchesCoverageVendor({ vendor: "" }, UNKNOWN_VENDOR_VALUE)).toBe(true);
    expect(matchesCoverageVendor({ vendor: "ASA" }, UNKNOWN_VENDOR_VALUE)).toBe(false);
  });
});

describe("Coverage tab vendor filter (AFD-4)", () => {
  const data = () => summary(
    [
      policy("asa", "ASA", { coverage: "INCOMPLETE", coverage_items: ["ASA_ACL_NOT_BOUND", "SOME_FUTURE_CODE"] }),
      policy("fgt", "FGT", { coverage: "INCOMPLETE", coverage_items: ["FGT_NAT_NOT_ANALYSED"] }),
      policy("cp", "CP"),
      policy("none", ""),
    ],
    [notEvaluated("ne-x", "X"), notEvaluated("ne-asa", "ASA")],
  );

  const pick = async (label: string | RegExp) => {
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "Vendor" }));
    fireEvent.click(await screen.findByRole("option", { name: label }));
  };

  it("shows every policy by default with no 'showing' line, and explains each ASA / FortiGate item in words", () => {
    render(<CoverageTab summary={handle(data())} />);
    const table = screen.getByRole("table", { name: "Policy coverage" });
    for (const name of ["POLICY-asa", "POLICY-fgt", "POLICY-cp", "POLICY-none"]) expect(within(table).getByText(name)).toBeInTheDocument();
    expect(screen.queryByTestId("coverage-policies-showing")).toBeNull();
    const items = screen.getAllByTestId("coverage-item").map((li) => li.textContent);
    expect(items).toContain(`${coverageItemWords("ASA_ACL_NOT_BOUND")!.sentence} (ASA_ACL_NOT_BOUND)`);
    expect(items).toContain(`${coverageItemWords("FGT_NAT_NOT_ANALYSED")!.sentence} (FGT_NAT_NOT_ANALYSED)`);
    expect(items).toContain("SOME_FUTURE_CODE");
  });

  it("filters to one vendor, says 'Showing N of M', and leaves the not-evaluated total in its title", async () => {
    render(<CoverageTab summary={handle(data())} />);
    await pick("ASA");
    const table = screen.getByRole("table", { name: "Policy coverage" });
    expect(within(table).getByText("POLICY-asa")).toBeInTheDocument();
    for (const name of ["POLICY-fgt", "POLICY-cp", "POLICY-none"]) expect(within(table).queryByText(name)).toBeNull();
    expect(screen.getByTestId("coverage-policies-showing")).toHaveTextContent("Showing 1 of 4 policies");
    expect(screen.getByTestId("coverage-not-evaluated-showing")).toHaveTextContent("Showing 1 of 2 policies not evaluated");
    expect(screen.getByText("Policies not evaluated (2)")).toBeInTheDocument();
    const notEvalTable = screen.getByRole("table", { name: "Policies not evaluated" });
    expect(within(notEvalTable).getByText(/NOTEVAL-ne-asa/)).toBeInTheDocument();
    expect(within(notEvalTable).queryByText(/NOTEVAL-ne-x/)).toBeNull();
  });

  it("filters Vendor unknown to the rows without vendor text, and back to all", async () => {
    render(<CoverageTab summary={handle(data())} />);
    await pick("Vendor unknown");
    const table = screen.getByRole("table", { name: "Policy coverage" });
    expect(within(table).getByText("POLICY-none")).toBeInTheDocument();
    expect(within(table).queryByText("POLICY-asa")).toBeNull();
    expect(screen.getByTestId("coverage-policies-showing")).toHaveTextContent("Showing 1 of 4 policies");
    await pick("All vendors");
    expect(within(screen.getByRole("table", { name: "Policy coverage" })).getByText("POLICY-asa")).toBeInTheDocument();
    expect(screen.queryByTestId("coverage-policies-showing")).toBeNull();
  });

  it("never changes the headline or the state text: the filter narrows the lists only", async () => {
    const withHeadline = { ...data(), headline: { staleness_headline: { count: 2, exact: true, text: "2 policies are stale" } } } as unknown as ZoneMatrixSummaryResponse;
    render(<CoverageTab summary={handle(withHeadline)} />);
    const before = screen.getByTestId("summary-state-text").textContent;
    const headlineBefore = screen.queryByTestId("staleness-headline")?.textContent ?? null;
    await pick("FGT");
    expect(screen.getByTestId("summary-state-text").textContent).toBe(before);
    expect(screen.queryByTestId("staleness-headline")?.textContent ?? null).toBe(headlineBefore);
  });
});
