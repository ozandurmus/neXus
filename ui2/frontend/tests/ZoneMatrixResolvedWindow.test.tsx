import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ZoneMatrixScreen } from "../src/product-modules/policy/zonematrix/ZoneMatrixScreen";
import { daysText } from "../src/product-modules/policy/zonematrix/zoneMatrixUi";
import type { SummaryHeadline, SummaryResolvedByVersion, ZoneMatrixSummaryResponse } from "../src/product-modules/policy/zonematrix/zoneMatrixApi";

/**
 * Zone matrix Violations and Versions tabs: the resolved-by-version window is an operator setting (Amendment 2026-12-09; PO
 * rule 2026-12-02). The tabs print the `window_days` the server sent; at the default 7 every text is what it was before the
 * setting existed. Synthetic values only; no test here reads the clock.
 */
const HASH = "a".repeat(64);
const INTERIM = "interim value set by the Product Owner (2026-11-23) until the bank answers; not the bank's value";
const CAN = { view_blocks: false, edit: false, publish: false };
const activeSummary = { version_id: "v-active", number: 3, state: "ACTIVE", revision: 4, content_sha256: HASH,
  created_at: "2026-11-10T08:00:00Z", updated_at: "2026-11-12T08:00:00Z", published_by: "USER-2", published_at: "2026-11-12T08:00:00Z" };
const activeDetail = { ...activeSummary, zones: [], unassigned_addresses: { IPV4: "0", IPV6: "0" }, redundant_blocks: 0, revisions: [] };

const headline = (over: Partial<SummaryHeadline> = {}): SummaryHeadline => ({
  version_id: "v-active", version_number: 3, distinct_violating_rules: 0, violated_zone_pairs: 0, critical_rules: 0,
  covered_by_earlier_rule: 0, conditional_rules: 0, outside_headline_ordered_layer: 0, not_evaluable_findings: 0, unknown_findings: 0,
  became_undecided_findings: 0, stale_policies: 0, incomplete_policies: 0, older_version_policies: 0, not_evaluated_policies: 0,
  resolved_by_version_change_last_7_days: 0, exact: true, count_text: "0", text: "0 rules violate the zone matrix (v3)",
  outside_headline_text: null, staleness_headline: { count: 0, exact: true, text: "All evaluated policies are current" }, ...over,
});

const resolved = (over: Partial<SummaryResolvedByVersion> = {}): SummaryResolvedByVersion => ({
  window_days: 7, total_last_7_days: 0, returned: 0, more: 0, capped: false, last_7_days: [], by_version: [], ...over,
});

const summary = (r: SummaryResolvedByVersion): ZoneMatrixSummaryResponse => ({
  evaluated_at: "2026-11-25T08:00:00Z", state: "READY", state_text: "findings of the latest complete run of each policy",
  masked: false, policy_names_masked: false, witnesses_included: false,
  staleness_threshold: { seconds: 86400, hours: 24, interim: true, source: "PO 2026-11-23", label: INTERIM },
  active_version: { version_id: "v-active", version_number: 3, content_sha256: HASH, published_at: "2026-11-12T08:00:00Z" },
  headline: headline(), headline_absent_reason: null, policies: [], not_evaluated: [],
  filters: { policy_id: null, outcome: null, limit: 200 }, unfiltered_findings: 0, total_findings: 0, returned: 0, more: 0, capped: false,
  findings: [], resolved_by_version_change: r,
} as unknown as ZoneMatrixSummaryResponse);

const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
function serve(body: ZoneMatrixSummaryResponse) {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const path = url.split("?")[0];
    if (url === "/session/status") return reply(200, { csrf_token: "synthetic-token" });
    if (path === "/api/v2/zone-matrix/summary") return reply(200, body);
    if (path === "/api/v2/zone-matrix/draft") return reply(200, { active: activeSummary, draft: null, diff: null, publish_check: null, can: CAN });
    if (path === "/api/v2/zone-matrix/versions/v-active") return reply(200, { ...activeDetail, can: CAN });
    if (path === "/api/v2/zone-matrix/versions") return reply(200, { versions: [activeSummary], can: CAN });
    return reply(404, { error: "NOT_FOUND", reason: "no such route in this test" });
  }));
}
const open = async (name: "Violations" | "Versions") => {
  render(<ZoneMatrixScreen />);
  fireEvent.click(await screen.findByRole("tab", { name }));
};

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); window.history.replaceState(null, "", "/"); });

describe("Zone matrix: the resolved-by-version window the tabs print", () => {
  it("daysText says 7 days at the default and 1 day for a one-day window", () => {
    expect(daysText(7)).toBe("7 days");
    expect(daysText(30)).toBe("30 days");
    expect(daysText(1)).toBe("1 day");
  });

  it("Violations tab, default window: the title and the empty sentence are the shipped 7-day texts", async () => {
    serve(summary(resolved()));
    await open("Violations");
    expect(await screen.findByText("Resolved by a version change in the last 7 days")).toBeInTheDocument();
    expect(screen.getByTestId("resolved-count")).toHaveTextContent("No finding was resolved by a version change in the last 7 days.");
  });

  it("Violations tab, a 30-day window: the title and the empty sentence print 30 days", async () => {
    serve(summary(resolved({ window_days: 30 })));
    await open("Violations");
    expect(await screen.findByText("Resolved by a version change in the last 30 days")).toBeInTheDocument();
    expect(screen.getByTestId("resolved-count")).toHaveTextContent("No finding was resolved by a version change in the last 30 days.");
    expect(screen.queryByText(/last 7 days/)).toBeNull();
  });

  it("Versions tab, default window: the count sentence and the detail-window note are the shipped 7-day texts", async () => {
    serve(summary(resolved({
      window_days: 7, total_last_7_days: 2, returned: 0, more: 2, capped: true,
      by_version: [{ version_id: "v-active", version_number: 3, count: 5 }],
    })));
    await open("Versions");
    expect(await screen.findByTestId("versions-resolved-window-count")).toHaveTextContent(
      "2 findings resolved by a matrix version change in the recent 7-day window (0 returned, +2 more not shown).",
    );
    expect(screen.getByTestId("resolved-version-more-v-active")).toHaveTextContent(
      "+5 more resolved by version 3 (outside the 7-day detail window or server cap; individual rows older than 7 days are not returned by the summary route).",
    );
  });

  it("Versions tab, a 30-day window: the sentences print 30 and never 7", async () => {
    serve(summary(resolved({
      window_days: 30, total_last_7_days: 2, returned: 0, more: 2, capped: true,
      by_version: [{ version_id: "v-active", version_number: 3, count: 5 }],
    })));
    await open("Versions");
    expect(await screen.findByTestId("versions-resolved-window-count")).toHaveTextContent(
      "2 findings resolved by a matrix version change in the recent 30-day window (0 returned, +2 more not shown).",
    );
    const more = screen.getByTestId("resolved-version-more-v-active");
    expect(more).toHaveTextContent("outside the 30-day detail window");
    expect(more).toHaveTextContent("individual rows older than 30 days are not returned");
    expect(more.textContent).not.toMatch(/\b7\b/);
  });

  it("Versions tab, nothing resolved: the empty sentence names the live window", async () => {
    serve(summary(resolved({ window_days: 90 })));
    await open("Versions");
    expect(await screen.findByTestId("versions-resolved-window-count")).toHaveTextContent(
      "0 findings resolved by a matrix version change (all time and in the recent 90-day window).",
    );
  });
});
