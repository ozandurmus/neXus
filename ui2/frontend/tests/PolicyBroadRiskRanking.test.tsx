import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { broadRiskOf, broadRiskZoneWords, sortBroadByRisk } from "../src/product-modules/policy/policyInsightActions";
import type { InsightGrade, InsightType, PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights cleanup step 3 (Flow 9a): the Broad queue lists ranked I6 rules first, shows closed reason badges with points (never a
 * percentage) and the Zone Matrix evidence in words that never read an unassessed rule as compliant. Fixtures carry the masked state only.
 */
const SNAPSHOT_AT = "2026-12-18T10:00:00Z";

function insight(id: string, type: InsightType, grade: InsightGrade, ruleId: string, number: number, name: string, over: Partial<PolicyInsight> = {}): PolicyInsight {
  return {
    insightId: id, insightType: type, evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId, number, name, insightRole: "subject" }], objectIds: [],
    raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence: [], counter: {}, ...over,
  };
}


function risk(rank: number, points: number, reasons: [string, string, number][], over: Record<string, unknown> = {}) {
  return {
    rank, of: 3, points, reasons: reasons.map(([code, word, p]) => ({ code, word, points: p })),
    zoneMatrixState: "CURRENT", zoneMatrixRuleState: "NO_FINDING_STORED", zoneMatrixVersion: 3,
    zoneMatrixRunAt: "2026-12-18T08:00:00Z", zoneMatrixSnapshotAt: SNAPSHOT_AT, serviceState: "READ", ...over,
  };
}
function broad(id: string, ruleId: string, number: number, name: string, broadRisk: unknown): PolicyInsight {
  return insight(id, "I6", "PROVEN", ruleId, number, name, {
    evidence: ["Any destination"], raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" },
    counter: { permissivenessLevel: "High", permissivenessScore: 5, hits: 4, ...(broadRisk === undefined ? {} : { broadRisk }) } as unknown as PolicyInsight["counter"],
  });
}
// Server order is by rule number; the ranking says r803 is the riskiest and r801 the least.
const low = broad("i6-low", "r801", 801, "RULE-ALPHA-801", risk(3, 13, [["ANY_DESTINATION", "Any destination", 12], ["HITS_ACTIVE", "Hits reported", 1]]));
const mid = broad("i6-mid", "r802", 802, "RULE-ALPHA-802", risk(2, 26, [["ANY_DESTINATION", "Any destination", 12], ["ANY_SERVICE", "Any service", 12], ["RISKY_SERVICE", "tcp/23 Telnet", 2]],
  { serviceState: "READ" }));
const top = broad("i6-top", "r803", 803, "RULE-ALPHA-803", risk(1, 224, [["ZM_VIOLATION", "Zone Matrix violation", 200], ["ANY_SOURCE", "Any source", 12], ["ANY_DESTINATION", "Any destination", 12]],
  { zoneMatrixRuleState: "VIOLATION" }));
const unranked = broad("i6-old", "r804", 804, "RULE-ALPHA-804", undefined);
const i13 = insight("i13-a", "I13", "SUPPORTED", "r805", 805, "RULE-ALPHA-805", { counter: { notSeenCoveredDays: 40, coveredDays: 90 } as unknown as PolicyInsight["counter"] });

function page(insights: PolicyInsight[]): PolicyInsightsPage {
  const byType: Record<string, number> = {};
  const byGrade: Record<string, number> = { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 };
  for (const row of insights) { byType[row.insightType] = (byType[row.insightType] ?? 0) + 1; byGrade[row.evidenceGrade] += 1; }
  return {
    vendor: "CP", supported: true, insights,
    counts: { rules: 40, decided: 30, upToWithLogs: 35, logResolvable: 5, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [],
      hitsCollected: 40, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 },
    total: insights.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: SNAPSHOT_AT, byType, byGrade,
    unionCover: { evaluated: 40, covered: 0, notProven: 0, notEvaluable: [] }, partialShadow: { evaluated: 40, partial: 0, differentAction: 0, notProven: 0, notEvaluable: [] },
    merge: { evaluated: 40, candidates: 0, alreadyShadowed: 0, differsInSeveralCells: 0, differentEffect: 0, differentInstallOn: 0, anchorBlocked: 0, notProven: 0, notEvaluable: [] },
    safeReorder: { evaluated: 0, safe: 0, safeInspectionChanges: 0, unsafeDifferentEffect: 0, anchorBlocked: 0, crossesSection: 0, notProven: 0, notEvaluable: [] },
    notEvaluable: [],
  };
}

function mount(insights: PolicyInsight[]) {
  vi.stubGlobal("fetch", vi.fn(async (rawUrl: string) => {
    const u = new URL(String(rawUrl), "http://localhost");
    if (u.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth-risk" }), { status: 200 });
    if (u.pathname.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [], proposalsNote: "", may_write: true, may_approve: true }), { status: 200 });
    return new Response(JSON.stringify(page(insights)), { status: 200 });
  }));
  render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
}

afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });

describe("Policy Insights Broad queue risk ranking (Flow 9a)", () => {
  it("reads a ranking only from a well-formed I6 counter and never guesses one", () => {
    expect(broadRiskOf(top)).toMatchObject({ rank: 1, of: 3, points: 224, zoneMatrixState: "CURRENT", zoneMatrixRuleState: "VIOLATION" });
    expect(broadRiskOf(unranked)).toBeNull();
    expect(broadRiskOf(i13)).toBeNull();
    expect(broadRiskOf(broad("x", "r9", 9, "R", { rank: "1" }))).toBeNull();
    expect(broadRiskOf(broad("x", "r9", 9, "R", { rank: 1, of: 1, points: 0, reasons: [{ code: 1 }, { code: "ANY_SOURCE", word: "Any source", points: 12 }] }))?.reasons).toEqual([{ code: "ANY_SOURCE", word: "Any source", points: 12 }]);
  });

  it("orders ranked rules first by rank and keeps every other row after them in its own order", () => {
    const ordered = sortBroadByRisk([low, i13, mid, unranked, top]).map(i => i.insightId);
    expect(ordered).toEqual(["i6-top", "i6-mid", "i6-low", "i13-a", "i6-old"]);
    expect(sortBroadByRisk([])).toEqual([]);
  });

  it("words the Zone Matrix evidence so that an unassessed rule is never compliant and every age is the run's", () => {
    const base = broadRiskOf(top)!;
    expect(broadRiskZoneWords(base)).toContain("violation");
    expect(broadRiskZoneWords(base)).toContain("matrix version 3");
    expect(broadRiskZoneWords({ ...base, zoneMatrixRuleState: "NO_FINDING_STORED" })).toContain("no finding stored");
    expect(broadRiskZoneWords({ ...base, zoneMatrixState: "STALE_RUN" })).toContain("older collection and is not used");
    expect(broadRiskZoneWords({ ...base, zoneMatrixState: "NO_RUN", zoneMatrixRunAt: null })).toBe("Zone Matrix: no completed run for this package");
    expect(broadRiskZoneWords({ ...base, zoneMatrixState: "UNREADABLE", zoneMatrixRunAt: null })).toBe("Zone Matrix: evidence could not be read");
    for (const state of ["STALE_RUN", "NO_RUN", "UNREADABLE"]) expect(broadRiskZoneWords({ ...base, zoneMatrixState: state })).not.toMatch(/compliant/i);
  });

  it("lists the ranked rules first in the Broad queue with closed reason badges and points, and says what the points are", async () => {
    mount([low, mid, top, unranked]);
    const strip = await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const rows = Array.from(document.querySelectorAll<HTMLElement>("tr[data-insight-id]")).map(r => r.getAttribute("data-insight-id"));
    expect(rows).toEqual(["i6-top", "i6-mid", "i6-low", "i6-old"]);
    const first = document.querySelector<HTMLElement>('tr[data-insight-id="i6-top"]')!;
    expect(first.querySelector("[data-broad-risk-summary]")!.textContent).toContain("Risk rank 1 of 3 broad rules");
    expect(first.querySelector("[data-broad-risk-summary]")!.textContent).toContain("not a percentage");
    expect(Array.from(first.querySelectorAll("[data-broad-risk-reason]")).map(c => c.getAttribute("data-broad-risk-reason"))).toEqual(["ZM_VIOLATION", "ANY_SOURCE", "ANY_DESTINATION"]);
    expect(first.querySelector('[data-broad-risk-reason="ZM_VIOLATION"]')).toHaveTextContent("Zone Matrix violation +200");
    expect(first.querySelector("[data-broad-risk-zone]")).toHaveTextContent("Zone Matrix: violation");
    expect(document.querySelector('tr[data-insight-id="i6-mid"] [data-broad-risk-reason="RISKY_SERVICE"]')).toHaveTextContent("tcp/23 Telnet +2");
    expect(document.querySelector('tr[data-insight-id="i6-old"] [data-broad-risk]')).toBeNull();
    expect(first.textContent).not.toMatch(/[0-9]+ ?%/);
  });

  it("says a service cell could not be read instead of claiming no risky service", async () => {
    const unreadable = broad("i6-unread", "r806", 806, "RULE-ALPHA-806", risk(1, 12, [["ANY_DESTINATION", "Any destination", 12]], { serviceState: "NOT_READABLE" }));
    mount([unreadable]);
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    expect(document.querySelector('tr[data-insight-id="i6-unread"] [data-broad-risk-service]')).toHaveTextContent("could not be read");
  });
});
