import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ZoneDefinitionGaps } from "../src/product-modules/policy/zonematrix/ZoneDefinitionGaps";
import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import type { ZoneSummaryHandle } from "../src/product-modules/policy/zonematrix/zoneMatrixSummaryUi";
import type {
  SummaryFinding, SummaryZoneDefinitionGap, ZoneMatrixSummaryResponse,
} from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Zone matrix Zones tab, contract 3.3 and 7.1: the "Zone definition gaps" section reads the stored summary the screen
 * already holds and shows every state (loading, failed, nothing stored, partial, empty and complete, capped).
 * Synthetic masked fixtures only (FW-TANGO-04 style names, 192.0.2.x and 198.51.100.x).
 */
const HASH = "c".repeat(64);
const CAN = { view_blocks: false, edit: false, publish: false };

const gap = (over: Partial<SummaryZoneDefinitionGap> = {}): SummaryZoneDefinitionGap => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_id: "rule-7", rule_number: 7, rule_name: "RULE-ECHO",
  section_name: "SECTION-DELTA", range_count: 3, unassigned_private_ranges: null, ...over,
});

const base = (over: Partial<ZoneMatrixSummaryResponse> = {}): ZoneMatrixSummaryResponse => ({
  evaluated_at: "2026-11-25T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: "interim" },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: null, headline_absent_reason: "no complete run", policies: [], not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 },
  unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0, capped: false, findings: [],
  resolved_by_version_change: { window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [] },
  ...over,
});

/** What the Java view emits for a list with evidence. */
const withGaps = (rows: readonly SummaryZoneDefinitionGap[], over: Partial<ZoneMatrixSummaryResponse> = {}) => base({
  zone_definition_gaps: rows, zone_definition_gaps_complete: true, zone_definition_gaps_total: rows.length,
  zone_definition_gaps_returned: rows.length, zone_definition_gaps_more: 0, zone_definition_gaps_capped: false,
  zone_definition_gaps_more_text: null, ...over,
});

/** What the Java view emits when it recorded no gap row and cannot say the set is complete. */
const notEvidenced = () => base({
  zone_definition_gaps: null, zone_definition_gaps_complete: false, zone_definition_gaps_total: null,
  zone_definition_gaps_returned: null, zone_definition_gaps_more: null, zone_definition_gaps_capped: null,
  zone_definition_gaps_more_text: null,
});

const handle = (over: Partial<ZoneSummaryHandle> = {}): ZoneSummaryHandle => ({
  data: null, error: null, rawError: null, loading: false, params: {}, setParams: vi.fn(), ensure: vi.fn(), reload: vi.fn(), ...over,
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.history.replaceState(null, "", "/");
});

describe("Zone definition gaps section: states", () => {
  it("(a) lists rows with the count of unassigned private ranges, never addresses, and prints +N more when capped", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps(
      [gap(), gap({ rule_id: "rule-9", rule_number: 9, rule_name: "RULE-FOXTROT", range_count: 1, section_name: "SECTION-GOLF" })],
      { zone_definition_gaps_total: 5, zone_definition_gaps_more: 3, zone_definition_gaps_capped: true, zone_definition_gaps_more_text: "+3 more" },
    ) })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    // The contract's one-sentence meaning and the operator's decision.
    expect(section).toHaveTextContent("no zone holds");
    expect(section).toHaveTextContent("evaluated against UNASSIGNED");
    expect(section).toHaveTextContent("operator's decision");
    const table = within(section).getByRole("table", { name: "Zone definition gap rules" });
    const first = within(table).getByText("RULE-ECHO").closest("tr")!;
    expect(first).toHaveTextContent("7");
    expect(first).toHaveTextContent("SECTION-DELTA");
    expect(first).toHaveTextContent("POLICY-ALFA");
    expect(first).toHaveTextContent("3 unassigned private ranges");
    const second = within(table).getByText("RULE-FOXTROT").closest("tr")!;
    expect(second).toHaveTextContent("1 unassigned private range");
    expect(second).not.toHaveTextContent("1 unassigned private ranges");
    expect(section).toHaveTextContent("addresses are not shown in this list");
    expect(section).toHaveTextContent("5 rules touch an unassigned private range in the latest complete run of each policy.");
    expect(within(section).getByTestId("zone-definition-gaps-more")).toHaveTextContent("+3 more");
    expect(section.textContent ?? "").not.toMatch(/\d+\.\d+\.\d+\.\d+/);
  });

  it("(b) a null list reads as not evidenced (UNKNOWN), never as zero or as none found", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: notEvidenced() })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    expect(within(section).getByTestId("zone-definition-gaps-unknown"))
      .toHaveTextContent("No zone definition gap evidence is stored yet; this is not a result of none found.");
    expect(within(section).getByTestId("zone-definition-gaps-unknown")).toHaveTextContent("UNKNOWN");
    expect(section).not.toHaveTextContent("No rule touches");
    expect(within(section).queryByRole("table")).toBeNull();
    expect(section.textContent ?? "").not.toMatch(/\b0 rules?\b/);
  });

  it("(c) an incomplete list prints the count as a lower bound and says the rows are partial evidence", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([gap(), gap({ rule_id: "rule-8", rule_number: 8, rule_name: "RULE-HOTEL" })], {
      zone_definition_gaps_complete: false,
    }) })} />);
    const total = screen.getByTestId("zone-definition-gaps-total");
    expect(total).toHaveTextContent("At least 2 rules touch an unassigned private range");
    expect(total).toHaveTextContent("The recorded rows are partial evidence");
    expect(total).toHaveTextContent("Partial evidence");
    expect(total).not.toHaveTextContent(/^2 rules/);
  });

  it("(c2) an incomplete list that is also capped keeps the lower bound on the recorded total", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([gap()], {
      zone_definition_gaps_complete: false, zone_definition_gaps_total: 4, zone_definition_gaps_more: 3,
      zone_definition_gaps_capped: true, zone_definition_gaps_more_text: "+3 more",
    }) })} />);
    expect(screen.getByTestId("zone-definition-gaps-total")).toHaveTextContent("At least 4 rules touch");
    expect(screen.getByTestId("zone-definition-gaps-more")).toHaveTextContent("+3 more");
    expect(screen.getByTestId("zone-definition-gaps")).toHaveTextContent("of at least 4 recorded");
  });

  it("(c3) an empty list that is not known to be complete is partial evidence, not none found", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([], { zone_definition_gaps_complete: false, zone_definition_gaps_total: 0 }) })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    expect(section).toHaveTextContent("not known to be complete");
    expect(section).not.toHaveTextContent("No rule touches");
  });

  it("(d) an empty complete list says no rule touches an unassigned private range", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([]) })} />);
    expect(screen.getByTestId("zone-definition-gaps-none"))
      .toHaveTextContent("No rule touches an unassigned private range in the latest complete run of each policy");
  });

  it("(d2) a list narrowed to one policy by the Violations filter says so", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([], { filters: { policy_id: "pol-1", outcome: null, limit: 200 } }) })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    expect(section).toHaveTextContent("narrowed to one policy");
    expect(screen.getByTestId("zone-definition-gaps-none")).toHaveTextContent("the policy selected on the Violations tab");
  });

  it("(f) shows a status line while the summary loads", () => {
    render(<ZoneDefinitionGaps summary={handle({ loading: true })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    expect(section).toHaveTextContent("Reading the stored summary");
    expect(section).not.toHaveTextContent("No rule touches");
    expect(section).not.toHaveTextContent("none found");
  });

  it("(f) shows the failure words with the retry the other tabs use when the summary failed", () => {
    const reload = vi.fn();
    render(<ZoneDefinitionGaps summary={handle({ error: "The server refused the read.", rawError: new Error("boom"), reload })} />);
    const section = screen.getByTestId("zone-definition-gaps");
    expect(section).toHaveTextContent("The stored summary could not be read");
    expect(section).toHaveTextContent("The server refused the read.");
    expect(section).not.toHaveTextContent("No rule touches");
    fireEvent.click(within(section).getByRole("button", { name: "Retry" }));
    expect(reload).toHaveBeenCalledTimes(1);
  });

  it("(f) a failed re-read keeps the older rows and says the read failed", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps([gap()]), error: "Timed out." })} />);
    expect(screen.getByTestId("summary-read-failure")).toHaveTextContent("The latest read of the stored summary failed");
    expect(screen.getByRole("table", { name: "Zone definition gap rules" })).toBeInTheDocument();
  });

  it("(5) renders masked names as the server gave them and withholds the policy viewer link without policy_read", () => {
    render(<ZoneDefinitionGaps summary={handle({ data: withGaps(
      [gap({ policy_name: "POLICY-MASKED", rule_name: "RULE-MASKED", section_name: "SECTION-MASKED" })],
      { policy_names_masked: true },
    ) })} />);
    const row = screen.getByText("RULE-MASKED").closest("tr")!;
    expect(row).toHaveTextContent("POLICY-MASKED");
    expect(row).toHaveTextContent("SECTION-MASKED");
    expect(within(row).queryByRole("link")).toBeNull();
    expect(row).toHaveTextContent("Not available");
  });
});

// ------------------------------------------------------------------ through the screen

const activeSummary = {
  version_id: "v-active", number: 3, state: "ACTIVE" as const, revision: 4, content_sha256: HASH,
  created_at: "2026-11-10T08:00:00Z", updated_at: "2026-11-12T08:00:00Z", published_by: "USER-2", published_at: "2026-11-12T08:00:00Z",
};
const activeDetail = { ...activeSummary, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [] };

const finding = (): SummaryFinding => ({
  policy_source_id: "pol-1", policy_name: "POLICY-ALFA", rule_uid: "uid-7", inline_parent_path: [], rule_id: "rule-7",
  rule_number: 7, rule_name: "RULE-ECHO", target_device_ids: ["FW-TANGO-04"], outcome: "VIOLATION",
  reason: null, highest_severity: "HIGH", flags: [], covering_rule_id: null, undecided_parts: [],
  violated_pairs: [{
    source_zone_id: "z1", destination_zone_id: "z2", source_name: "ZONE-ALFA", destination_name: "ZONE-BRAVO",
    statement: "DENY_ALL", severity: "HIGH", not_allowed_services: [],
  }],
  first_observed_at: "2026-11-20T08:00:00Z", first_observed_any_version: "2026-11-18T08:00:00Z", last_observed_at: "2026-11-25T07:05:00Z",
  run_id: "run-1", version_id: "v-active", version_number: 3, content_sha256: HASH, on_active_version: true,
  policy_staleness: "CURRENT", snapshot_age_seconds: 5400,
});

function serve(body: ZoneMatrixSummaryResponse | { readonly status: number }) {
  const summaryReads: string[] = [];
  const reply = (status: number, payload: unknown) =>
    new Response(JSON.stringify(payload), { status, headers: { "Content-Type": "application/json" } });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const path = url.split("?")[0];
    if (path === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    if (path === "/api/v2/zone-matrix/summary") {
      summaryReads.push(url);
      return "status" in body ? reply(body.status, { error: "SERVER_ERROR", reason: "synthetic failure" }) : reply(200, body);
    }
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: activeSummary, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...activeDetail, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [activeSummary], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));
  return summaryReads;
}

describe("Zone definition gaps section: on the Zones tab", () => {
  it("draws the section under the zones list from the summary the screen already loads, with one summary read", async () => {
    const reads = serve(withGaps([gap()]));
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Zones" }));
    const section = await screen.findByTestId("zone-definition-gaps");
    const table = await within(section).findByRole("table", { name: "Zone definition gap rules" });
    expect(within(table).getByText("RULE-ECHO")).toBeInTheDocument();
    // The section follows the zones table in the document.
    const zones = screen.getByRole("table", { name: "Zones" });
    expect(zones.compareDocumentPosition(section) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(reads).toHaveLength(1);
  });

  it("(e) Open rule goes where the Violations tab row goes", async () => {
    serve(withGaps([gap()], { findings: [finding()], total_findings: 1, returned: 1, unfiltered_findings: 1 }));
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Zones" }));
    const open = await screen.findByRole("link", { name: "Open rule #7 RULE-ECHO in the policy viewer" });
    expect(open).toHaveTextContent("Open rule");
    const gapHref = open.getAttribute("href");
    expect(gapHref).toBe("?screen=policy&policy_id=pol-1&rule=rule-7&standard=1");

    fireEvent.click(screen.getByRole("tab", { name: "Violations" }));
    const table = await screen.findByRole("table", { name: "Violation findings" });
    const violationsLink = within(table).getByRole("link", { name: "Open #7 RULE-ECHO in the policy viewer" });
    expect(violationsLink.getAttribute("href")).toBe(gapHref);
  });

  it("(b) shows the not-evidenced sentence through the screen", async () => {
    serve(notEvidenced());
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Zones" }));
    expect(await screen.findByTestId("zone-definition-gaps-unknown")).toHaveTextContent("this is not a result of none found");
  });

  it("(f) says the summary could not be read when its route fails", async () => {
    serve({ status: 500 });
    render(<ZoneMatrixScreen />);
    fireEvent.click(await screen.findByRole("tab", { name: "Zones" }));
    const section = await screen.findByTestId("zone-definition-gaps");
    await waitFor(() => expect(section).toHaveTextContent("The stored summary could not be read"));
    expect(within(section).getByRole("button", { name: "Retry" })).toBeInTheDocument();
    expect(section).not.toHaveTextContent("No rule touches");
  });
});
