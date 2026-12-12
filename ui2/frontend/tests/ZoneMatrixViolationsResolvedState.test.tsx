import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import { resolutionReasonWords, resolvedCountsText } from "../src/product-modules/policy/zonematrix/ViolationsTab";
import type {
  SummaryFinding, SummaryHeadline, SummaryPolicy, SummaryResolvedFindings, SummaryResolvedRow, ZoneMatrixSummaryResponse,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Zone matrix Violations tab, State "Resolved" (contract 7.1, 5.9, ZM-32): findings resolved for any reason inside the
 * operator's resolved window, with the date and the reason. Synthetic values only; the clock is pinned (Date only).
 */
const HASH = "e".repeat(64);
const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const CAN = { view_blocks: false, edit: false, publish: false };
const FIXED_NOW_ISO = "2026-12-12T12:00:00Z";

const activeSummary = {
  version_id: "v-active", number: 4, state: "ACTIVE", revision: 6, content_sha256: HASH,
  created_at: "2026-11-10T08:00:00Z", updated_at: "2026-11-12T08:00:00Z", published_by: "USER-2", published_at: "2026-11-12T08:00:00Z",
};
const activeDetail = { ...activeSummary, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [] };

const run = (runId: string) => ({
  run_id: runId, state: "COMPLETE", failure_reason: null, version_id: "v-active", version_number: 4, content_sha256: HASH,
  started_at: "2026-12-12T07:00:00Z", finished_at: "2026-12-12T07:05:00Z", snapshot_collected_at: "2026-12-12T06:00:00Z",
  coverage: "COMPLETE", counts: null,
});

const policy = (over: Partial<SummaryPolicy> = {}): SummaryPolicy => ({
  policy_id: "pol-1", policy_name: "POLICY-ALFA", vendor: "CP", source_id: "src-1", source_name: "FW-TANGO-04",
  container_id: null, container_name: null, collected_at: "2026-12-12T06:00:00Z", rule_count: 18,
  staleness: { verdict: "CURRENT", reasons: [], snapshot_age_seconds: 5400, snapshot_age_known: true },
  coverage: "COMPLETE", coverage_items: [], collection_failures: 0, has_complete_run: true,
  latest_complete_run: run("run-cp-1"), latest_run: run("run-cp-1"), ...over,
});

const pair = (src = "z1", dst = "z2", srcName = "ZONE-ALFA", dstName = "ZONE-BRAVO") => ({
  source_zone_id: src, destination_zone_id: dst, source_name: srcName, destination_name: dstName,
  statement: "DENY_ALL", severity: "HIGH", not_allowed_services: [],
});

const finding = (over: Partial<SummaryFinding> = {}): SummaryFinding => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: "uid-open", inline_parent_path: [], rule_id: "rule-open", rule_number: 9,
  rule_name: "RULE-OPEN", target_device_ids: ["FW-TANGO-04"], outcome: "VIOLATION", reason: null, highest_severity: "HIGH", flags: [],
  covering_rule_id: null, undecided_parts: [], violated_pairs: [pair()],
  first_observed_at: "2026-12-12T06:00:00Z", first_observed_any_version: "2026-12-01T08:00:00Z", last_observed_at: "2026-12-12T07:05:00Z",
  run_id: "run-cp-1", version_id: "v-active", version_number: 4, content_sha256: HASH, on_active_version: true,
  policy_staleness: "CURRENT", snapshot_age_seconds: 5400, ...over,
});

const resolvedRow = (n: number, over: Partial<SummaryResolvedRow> = {}): SummaryResolvedRow => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: `uid-r${n}`, inline_parent_path: [], rule_id: `rule-r${n}`, rule_number: n,
  rule_name: `RULE-R${n}`, target_device_ids: ["FW-TANGO-04"], outcome: "VIOLATION", reason: null, highest_severity: "HIGH", flags: [],
  covering_rule_id: null, undecided_parts: [], violated_pairs: [pair()],
  first_observed_at: "2026-12-01T06:00:00Z", first_observed_any_version: "2026-12-01T06:00:00Z", last_observed_at: "2026-12-10T07:05:00Z",
  version_id: "v-active", version_number: 3, resolved_at: "2026-12-11T09:00:00Z", resolution_reason: "RULE_CHANGED", ...over,
});

const headline = (): SummaryHeadline => ({
  version_id: "v-active", version_number: 4, distinct_violating_rules: 1, violated_zone_pairs: 1, critical_rules: 0,
  covered_by_earlier_rule: 0, conditional_rules: 0, outside_headline_ordered_layer: 0, not_evaluable_findings: 0, unknown_findings: 0,
  became_undecided_findings: 0, stale_policies: 0, incomplete_policies: 0, older_version_policies: 0, not_evaluated_policies: 0,
  resolved_by_version_change_last_7_days: 0, exact: true, count_text: "1 violating rule", text: "1 rule violates the zone matrix (v4)",
  outside_headline_text: null, staleness_headline: { count: 0, exact: true, text: "All evaluated policies are current" },
});

const block = (rows: readonly SummaryResolvedRow[], over: Partial<SummaryResolvedFindings> = {}): SummaryResolvedFindings => ({
  window_days: 7, evaluated_at: FIXED_NOW_ISO, resolved_total: rows.length, resolved_returned: rows.length, resolved_more: 0,
  resolved_truncated: false, rows, ...over,
});

const summary = (over: Partial<ZoneMatrixSummaryResponse> = {}, windowDays = 7): ZoneMatrixSummaryResponse => ({
  evaluated_at: FIXED_NOW_ISO, state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: true, policy_names_masked: true, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
  active_version: { version_id: "v-active", version_number: 4, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: headline(), headline_absent_reason: null, policies: [policy()], not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 1, total_findings: 1, returned: 1, more: 0, capped: false,
  findings: [finding()],
  resolved_by_version_change: { window_days: windowDays, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
  ...over,
});

interface Served { readonly gets: string[] }
/** `open` answers a read without `state=resolved`; `resolved` answers one with it. */
function serve(open: ZoneMatrixSummaryResponse, resolved: ZoneMatrixSummaryResponse): Served {
  const served: Served = { gets: [] };
  const reply = (status: number, payload: unknown) => new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    served.gets.push(url);
    const path = url.split("?")[0];
    if (path === "/api/v2/zone-matrix/summary") return reply(200, url.includes("state=resolved") ? resolved : open);
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: activeSummary, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...activeDetail, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [activeSummary], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));
  return served;
}

const summaryGets = (s: Served) => s.gets.filter((u) => u.startsWith("/api/v2/zone-matrix/summary"));

const openViolations = async () => {
  render(<ZoneMatrixScreen />);
  fireEvent.click(await screen.findByRole("tab", { name: "Violations" }));
  return screen.findByRole("table", { name: "Violation findings" });
};

const chooseOption = async (comboboxName: string | RegExp, optionName: string | RegExp) => {
  fireEvent.mouseDown(screen.getByRole("combobox", { name: comboboxName }));
  fireEvent.click(await screen.findByRole("option", { name: optionName }));
};

const openResolved = async () => {
  await openViolations();
  await chooseOption("State", /^Resolved \(last/);
  return screen.findByRole("table", { name: "Resolved findings" });
};

beforeEach(() => {
  // Only Date is faked: relative ages are computed from the pinned instant, timers stay real for the async reads.
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(FIXED_NOW_ISO));
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("resolutionReasonWords and resolvedCountsText", () => {
  it("words the three closed reasons and never guesses another token", () => {
    expect(resolutionReasonWords("RULE_CHANGED")).toBe("Rule changed");
    expect(resolutionReasonWords("RULE_REMOVED_OR_DISABLED")).toBe("Rule removed or disabled");
    expect(resolutionReasonWords("MATRIX_VERSION_CHANGED")).toBe("Matrix version changed");
    expect(resolutionReasonWords("SOMETHING_NEW")).toBe("Reason not recorded (SOMETHING_NEW)");
    expect(resolutionReasonWords("UNKNOWN")).toBe("Reason not recorded (UNKNOWN)");
    expect(resolutionReasonWords(null)).toBe("Reason not recorded");
    expect(resolutionReasonWords("")).toBe("Reason not recorded");
  });

  it("says what it counts, singular and plural, and what the cap left out", () => {
    expect(resolvedCountsText(block([resolvedRow(1)]), 1))
      .toBe("1 finding resolved in the last 7 days; this is not a list of rules now compliant.");
    expect(resolvedCountsText(block([resolvedRow(1), resolvedRow(2)], { window_days: 1 }), 2))
      .toBe("2 findings resolved in the last 1 day; this is not a list of rules now compliant.");
    expect(resolvedCountsText(block([resolvedRow(1)], { resolved_total: 501, resolved_more: 500, resolved_truncated: true }), 1))
      .toContain("+500 more not shown (the list is capped at 500)");
    expect(resolvedCountsText(block([resolvedRow(1), resolvedRow(2)]), 1)).toContain("; 1 match the filters on this page");
  });
});

describe("Violations tab: State Resolved", () => {
  it("offers Resolved (last N days) with the live window and reads the server with state=resolved", async () => {
    const served = serve(summary({}, 30), summary({ resolved_findings: block([resolvedRow(1)], { window_days: 30 }) }, 30));
    await openViolations();
    expect(summaryGets(served).length).toBeGreaterThan(0);
    expect(summaryGets(served).every((u) => !u.includes("state="))).toBe(true);
    fireEvent.mouseDown(screen.getByRole("combobox", { name: "State" }));
    expect(await screen.findByRole("option", { name: "Resolved (last 30 days)" })).toBeInTheDocument();
    fireEvent.click(screen.getByRole("option", { name: "Resolved (last 30 days)" }));
    expect(await screen.findByRole("table", { name: "Resolved findings" })).toBeInTheDocument();
    expect(summaryGets(served).at(-1)).toBe("/api/v2/zone-matrix/summary?state=resolved");
  });

  it("lists every reason with the date and the reason in words, and no witness or open-only column", async () => {
    serve(summary(), summary({
      resolved_findings: block([
        resolvedRow(1, { resolution_reason: "RULE_CHANGED", resolved_at: "2026-12-12T11:00:00Z" }),
        resolvedRow(2, { resolution_reason: "RULE_REMOVED_OR_DISABLED", resolved_at: "2026-12-10T09:00:00Z" }),
        resolvedRow(3, { resolution_reason: "MATRIX_VERSION_CHANGED", resolved_at: "2026-12-07T09:00:00Z" }),
        resolvedRow(4, { resolution_reason: "SOMETHING_NEW" }),
        resolvedRow(5, { resolution_reason: null }),
      ]),
    }));
    const table = await openResolved();
    const headers = within(table).getAllByRole("columnheader").map((h) => h.textContent);
    expect(headers).toEqual(expect.arrayContaining(["Resolved on", "Why", "Rule", "Policy", "Devices", "Violated zone pairs", "Found in matrix version"]));
    for (const openOnly of ["Witness", "On active version", "Policy staleness", "HA pair"]) expect(headers).not.toContain(openOnly);
    expect(within(table).getAllByTestId("resolved-why").map((c) => c.textContent)).toEqual([
      "Rule changed", "Rule removed or disabled", "Matrix version changed",
      "Reason not recorded (SOMETHING_NEW)", "Reason not recorded",
    ]);
    expect(within(table).getAllByTestId("resolved-on")).toHaveLength(5);
    expect(screen.queryByRole("button", { name: /Show witness/ })).toBeNull();
    expect(screen.queryByTestId("witness-no-id")).toBeNull();
    // The open table is gone while the resolved state is chosen.
    expect(screen.queryByRole("table", { name: "Violation findings" })).toBeNull();
  });

  it("prints what the list counts and +M more when the server capped it", async () => {
    serve(summary(), summary({
      resolved_findings: block([resolvedRow(1), resolvedRow(2)], { resolved_total: 502, resolved_returned: 2, resolved_more: 500, resolved_truncated: true }),
    }));
    await openResolved();
    const text = screen.getByTestId("resolved-findings-count").textContent ?? "";
    expect(text).toContain("502 findings resolved in the last 7 days; this is not a list of rules now compliant");
    expect(text).toContain("+500 more not shown");
    // The open-list count line is not shown beside it.
    expect(screen.queryByTestId("findings-count")).toBeNull();
  });

  it("applies device, policy source, zone pair and vendor filters to the resolved rows", async () => {
    serve(summary({
      policies: [policy(), policy({ policy_id: "pol-2", policy_name: "POLICY-BRAVO", vendor: "PAN", source_id: "src-2", source_name: "FW-JULIET-06", latest_complete_run: run("run-pan-1"), latest_run: run("run-pan-1") })],
    }), summary({
      policies: [policy(), policy({ policy_id: "pol-2", policy_name: "POLICY-BRAVO", vendor: "PAN", source_id: "src-2", source_name: "FW-JULIET-06", latest_complete_run: run("run-pan-1"), latest_run: run("run-pan-1") })],
      resolved_findings: block([
        resolvedRow(1),
        resolvedRow(2, { target_device_ids: ["FW-BRAVO-02"] }),
        resolvedRow(3, { policy_source_id: "pol-2", policy_name: "POLICY-BRAVO", violated_pairs: [pair("z3", "z4", "ZONE-CHARLIE", "ZONE-DELTA")] }),
      ]),
    }));
    const table = await openResolved();
    const present = (n: number) => within(table).queryByText(new RegExp(`#${n} RULE-R${n}`)) !== null;
    expect([present(1), present(2), present(3)]).toEqual([true, true, true]);

    await chooseOption("Device", "FW-BRAVO-02");
    expect([present(1), present(2), present(3)]).toEqual([false, true, false]);
    await chooseOption("Device", "All devices");

    await chooseOption("Policy source", "FW-JULIET-06");
    expect([present(1), present(2), present(3)]).toEqual([false, false, true]);
    await chooseOption("Policy source", "All policy sources");

    await chooseOption("Source zone", "ZONE-CHARLIE");
    expect([present(1), present(2), present(3)]).toEqual([false, false, true]);
    await chooseOption("Source zone", "All source zones");

    // A resolved row carries no run id: its vendor joins by policy, so PAN is exactly the second policy's row.
    await chooseOption("Vendor", "PAN");
    expect([present(1), present(2), present(3)]).toEqual([false, false, true]);
    expect(screen.getByTestId("resolved-findings-count").textContent).toContain("; 1 match the filters on this page");
  });

  it("hides the staleness filter and the findings-requested size in this state and brings them back with the open state", async () => {
    const served = serve(summary(), summary({ resolved_findings: block([resolvedRow(1)]) }));
    await openViolations();
    expect(screen.getByRole("combobox", { name: "Staleness" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Findings requested" })).toBeInTheDocument();

    await chooseOption("State", /^Resolved \(last/);
    await screen.findByRole("table", { name: "Resolved findings" });
    expect(screen.queryByRole("combobox", { name: "Staleness" })).toBeNull();
    expect(screen.queryByRole("combobox", { name: "Findings requested" })).toBeNull();

    await chooseOption("State", "Open, still decided");
    expect(await screen.findByRole("table", { name: "Violation findings" })).toBeInTheDocument();
    expect(screen.getByRole("combobox", { name: "Staleness" })).toBeInTheDocument();
    expect(summaryGets(served).at(-1)).toBe("/api/v2/zone-matrix/summary");
  });

  it("keeps the policy filter a server parameter beside state=resolved", async () => {
    const served = serve(summary(), summary({ resolved_findings: block([resolvedRow(1)]) }));
    await openResolved();
    await chooseOption("Policy", "POLICY-ALFA");
    await waitFor(() => expect(summaryGets(served).at(-1)).toBe("/api/v2/zone-matrix/summary?policy_id=pol-1&state=resolved"));
  });

  it("an empty window says so without claiming compliance", async () => {
    serve(summary(), summary({ resolved_findings: block([]) }));
    await openResolved();
    expect(screen.getByTestId("resolved-findings-count").textContent)
      .toBe("0 findings resolved in the last 7 days; this is not a list of rules now compliant.");
    expect(screen.getByText(/No finding was resolved in the last 7 days for these filters\. This is not a statement that the policies comply/)).toBeInTheDocument();
  });

  it("a server answer without the resolved list reads UNKNOWN, never an empty list", async () => {
    serve(summary(), summary());
    await openViolations();
    await chooseOption("State", /^Resolved \(last/);
    expect(await screen.findByTestId("resolved-list-unknown")).toBeInTheDocument();
    expect(screen.queryByRole("table", { name: "Resolved findings" })).toBeNull();
  });
});
