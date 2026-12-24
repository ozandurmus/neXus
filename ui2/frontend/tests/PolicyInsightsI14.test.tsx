import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import {
  TYPE_LABEL, belongsToQueue, matchesQueueSubFilter, observedNarrowerCells, observedNarrowerEntries, observedNarrowerSummary,
  offeredOptionsForInsight, queueSubFilters, UNOBSERVED_COMBINATIONS_WARNING, insightSuggestion, mayAllowUnobserved,
} from "../src/product-modules/policy/policyInsightActions";
import type { InsightGrade, InsightType, PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights I14 "Observed narrower" (amendment section 12; design 6.2): the type, its label, the broad-scope queue and its filter,
 * the detail line with the window and the counts, and the "too diverse" state. Fixtures carry the masked state only: pseudonyms and counts.
 */
const SNAPSHOT_AT = "2026-12-07T10:00:00Z";
const CONTRACT = "Not seen in the covered period. This is not proof that the object is unused.";

function insight(id: string, type: InsightType, grade: InsightGrade, ruleId: string, number: number, name: string, over: Partial<PolicyInsight> = {}): PolicyInsight {
  return {
    insightId: id, insightType: type, evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId, number, name, insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence: [], counter: {}, ...over,
  };
}

const cells = (states: [string, number][]) => states.map(([narrowState, n], i) => ({
  dimension: ["source", "destination", "service"][i], narrowState, observedDays: 41, currentEntries: 1, observedEntries: n, narrowToEntries: narrowState === "NARROWABLE" ? n : 0,
  reuseObjects: narrowState === "NARROWABLE" && i === 0 ? 1 : 0,
}));

const narrowable = insight("i14-a", "I14", "SUPPORTED", "r701", 701, "RULE-ALPHA-701", {
  evidence: [CONTRACT, "Observed on 41 days of the last 90.", "narrow the cell to the listed existing objects and the smallest prefixes or port ranges that cover the observed values"],
  counter: { observedDays: 41, windowDays: 90, minValueSetDays: 30, maxReplacementEntries: 10, cells: cells([["NARROWABLE", 2], ["NARROWABLE", 1], ["TOO_DIVERSE", 0]]), narrowTo: {} } as unknown as PolicyInsight["counter"],
});
const rawView = insight("i14-b", "I14", "SUPPORTED", "r702", 702, "RULE-ALPHA-702", {
  evidence: [CONTRACT, "Observed on 35 days of the last 90."],
  counter: { observedDays: 35, windowDays: 90, cells: cells([["NARROWABLE", 1], ["NOT_BROADER", 0], ["NOT_BROADER", 0]]),
    narrowTo: { source: { objectIds: ["obj-1"], entries: ["192.0.2.8/32"] } } } as unknown as PolicyInsight["counter"],
});
const i6 = insight("i6-a", "I6", "PROVEN", "r501", 501, "RULE-ALPHA-501", {
  evidence: ["Any source"], raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" }, counter: { permissivenessLevel: "High", permissivenessScore: 6 },
});

function page(insights: PolicyInsight[]): PolicyInsightsPage {
  const byType: Record<string, number> = {};
  const byGrade: Record<string, number> = { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 };
  for (const row of insights) { byType[row.insightType] = (byType[row.insightType] ?? 0) + 1; byGrade[row.evidenceGrade] += 1; }
  return {
    vendor: "PAN", supported: true, insights,
    counts: { rules: 40, decided: 30, upToWithLogs: 35, logResolvable: 5, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
      hitsCollected: 40, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 },
    total: insights.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: SNAPSHOT_AT, byType, byGrade,
    unionCover: { evaluated: 40, covered: 0, notProven: 0, notEvaluable: [] }, partialShadow: { evaluated: 40, partial: 0, differentAction: 0, notProven: 0, notEvaluable: [] },
    merge: { evaluated: 40, candidates: 0, alreadyShadowed: 0, differsInSeveralCells: 0, differentEffect: 0, differentInstallOn: 0, anchorBlocked: 0, notProven: 0, notEvaluable: [] },
    safeReorder: { evaluated: 0, safe: 0, safeInspectionChanges: 0, unsafeDifferentEffect: 0, anchorBlocked: 0, crossesSection: 0, notProven: 0, notEvaluable: [] },
    notEvaluable: [
      { insightType: "I14", evidenceGrade: "NOT_EVALUABLE", rules: 3, raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" },
        evidence: ["These High-permissiveness rules have fewer than 30 days of observed values in the usage ledger; observed-narrower is not evaluated yet (under observation)."] },
    ],
  };
}

function mount(insights: PolicyInsight[], detail?: object) {
  vi.stubGlobal("fetch", vi.fn(async (rawUrl: string) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth-i14" }), { status: 200 });
    if (u.pathname.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [], proposalsNote: "", may_write: true, may_approve: true }), { status: 200 });
    if (detail && u.searchParams.has("insightId")) return new Response(JSON.stringify(detail), { status: 200 });
    return new Response(JSON.stringify(page(insights)), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}

afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

describe("Policy Insights I14 observed narrower", () => {
  it("knows the type, labels it and puts it in the broad-scope queue with its own filter", () => {
    expect(TYPE_LABEL.I14).toBe("Observed narrower");
    expect(belongsToQueue(narrowable, "broad")).toBe(true);
    expect(belongsToQueue(narrowable, "unused")).toBe(false);
    const filters = queueSubFilters("broad", [i6, narrowable, rawView], null);
    expect(filters.find(f => f.id === "observed_narrower")).toMatchObject({ label: "Observed narrower (I14)", count: 2 });
    expect(matchesQueueSubFilter(narrowable, "broad", "observed_narrower")).toBe(true);
    expect(matchesQueueSubFilter(i6, "broad", "observed_narrower")).toBe(false);
    expect(matchesQueueSubFilter({ ...narrowable, evidenceGrade: "NOT_EVALUABLE" }, "broad", "observed_narrower")).toBe(false);
    expect(offeredOptionsForInsight(narrowable)).toEqual([]);
  });

  it("warns unless the server proved the one rule exact", () => {
    const flagged = (value?: boolean) => ({ ...narrowable, counter: { ...narrowable.counter, ...(value === undefined ? {} : { mayAllowUnobserved: value }) } as PolicyInsight["counter"] });
    for (const row of [flagged(true), flagged()]) {
      expect(mayAllowUnobserved(row)).toBe(true);
      expect(insightSuggestion(row)).toContain(UNOBSERVED_COMBINATIONS_WARNING);
    }
    expect(mayAllowUnobserved(flagged(false))).toBe(false);
    expect(insightSuggestion(flagged(false))).not.toContain(UNOBSERVED_COMBINATIONS_WARNING);
    expect(mayAllowUnobserved(i6)).toBe(false);
  });

  it.each([[true, true], [false, false], [undefined, true]])("shows the detail alert for flag %s: %s", async (flag, shown) => {
    const row = { ...narrowable, counter: { ...narrowable.counter, ...(flag === undefined ? {} : { mayAllowUnobserved: flag }) } as PolicyInsight["counter"] };
    mount([row], { insight: row, rules: [], objects: [] });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    fireEvent.click(document.querySelector<HTMLElement>('tr[data-insight-id="i14-a"]')!);
    const dialog = await screen.findByRole("dialog", { name: "Insight detail" });
    await within(dialog).findByLabelText("Insight evidence");
    const alerts = within(dialog).queryAllByRole("alert").filter(a => a.textContent?.includes(UNOBSERVED_COMBINATIONS_WARNING));
    expect(alerts).toHaveLength(shown ? 1 : 0);
  });

  it("states the window and the counts of each cell, and names a cell that is too diverse", () => {
    expect(observedNarrowerCells(narrowable).map(c => c.narrowState)).toEqual(["NARROWABLE", "NARROWABLE", "TOO_DIVERSE"]);
    const text = observedNarrowerSummary(narrowable);
    expect(text).toContain("Observed on 41 days of the last 90");
    expect(text).toContain("source: narrow to 2 entries (1 existing object)");
    expect(text).toContain("destination: narrow to 1 entry");
    expect(text).toContain("service: too diverse (no proposal)");
    expect(observedNarrowerSummary(insight("x", "I14", "SUPPORTED", "r", 1, "R"))).toBe("Observed days UNKNOWN");
    expect(observedNarrowerEntries(narrowable)).toEqual([]);
    expect(observedNarrowerEntries(rawView)).toEqual([{ dimension: "source", items: ["obj-1", "192.0.2.8/32"] }]);
  });

  it("shows the I14 row in the broad-scope queue, counts it on the card and shows a masked answer as counts only", async () => {
    mount([i6, narrowable]);
    const strip = await screen.findByRole("region", { name: "Action queues" });
    expect(strip.querySelector('[data-queue-card="broad"]')).toHaveTextContent("1 broad (I6) · +0 I13 members · +1 I14 observed narrower");
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="observed_narrower"]')!);
    const row = document.querySelector<HTMLElement>('tr[data-insight-id="i14-a"]')!;
    expect(row).toHaveTextContent("Observed narrower (I14)");
    expect(row).toHaveTextContent("Observed on 41 days of the last 90");
    expect(row).toHaveTextContent("service: too diverse (no proposal)");
    expect(document.querySelector('tr[data-insight-id="i6-a"]')).toBeNull();
    expect(row.querySelector("[data-observed-narrower]")!.textContent).not.toMatch(/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}|tcp\//);
    expect(within(row).queryByRole("button", { name: /Keep|Delete|Disable/ })).toBeNull();
  });

  it("shows the entries to a raw-view role, capped, and never as a command", async () => {
    mount([rawView]);
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const row = document.querySelector<HTMLElement>('tr[data-insight-id="i14-b"]')!;
    expect(row).toHaveTextContent("source: obj-1, 192.0.2.8/32");
    expect(row.textContent).not.toMatch(/mgmt_cli|set access-rule|commit|install-policy/i);
  });

  it("names the rules left out as not evaluable on the broad-scope queue card", async () => {
    mount([i6]);
    const strip = await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    expect(document.body.textContent).toContain("under observation");
  });
});
