import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { SessionContext, type SessionInfo } from "../src/auth/SessionContext";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import { DEFAULT_POLICY_UNUSED_DAYS } from "../src/auth/policyScheduleSettingsApi";
import {
  DEFAULT_UNUSED_DAYS, UNUSED_DAY_PILLS, basketKey, buildBasketItem, disabledObservation,
  loadBasket, loadSavedProposals, queueNotEvaluable, ruleKeyOf, savedProposalsKey, upsertBasketItems,
  defaultOptionForInsight, offeredOptionsForInsight,
} from "../src/product-modules/policy/policyInsightActions";
import type {
  InsightGrade,
  InsightType,
  PolicyInsight,
  PolicyInsightCounts,
  PolicyInsightDetail,
  PolicyInsightsPage,
  PolicyProposalWriteRequest,
  StoredProposalDetail,
} from "../src/auth/adminApi";

/**
 * Policy Insights Part R, Lane R-2 tests (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.2, §2.3, §4.1 row R-2;
 * PO_DECISION_RECORD_2026_12_07_POLICY_INSIGHTS_PART_R.md Q-R1):
 * Six Action Queues, 180-day Unused default with 90/180/365/Custom pills, NOT_EVALUABLE header honesty,
 * cross-page Select-all over full cached report (>200 rows), 3-click Expired & Disabled flows, rule-key de-duplication
 * with replace badge, warn-do-not-refuse badges, "+N more" caps, and aiview read-only projection.
 * Synthetic masked pseudonyms only (FW-TANGO-04, RULE-ALPHA-*, 192.0.2.x).
 */
const COMMAND_TEXT = /mgmt_cli|set access-rule|delete access-rule|add access-rule|clish|install-policy|publish|commit-all|xpath=/i;

const SNAPSHOT_AT = "2026-12-07T10:00:00Z";

const baseCounts: PolicyInsightCounts = {
  rules: 412,
  decided: 310,
  upToWithLogs: 380,
  logResolvable: 70,
  collectionResolvable: 12,
  notResolvable: 20,
  notReadable: 32,
  waiting: 0,
  notDecidable: [{ shadowReason: "user or category constraint", reasonClass: "LOGS", rules: 12 }],
  waitingRules: [],
  hitsCollected: 401,
  hitsMissing: 11,
  disabledRules: 3,
  outsideSecurityRules: 18,
};

function makeInsight(
  id: string,
  type: InsightType,
  grade: InsightGrade,
  ruleId: string,
  ruleNum: number,
  ruleName: string,
  over: Partial<PolicyInsight> = {},
): PolicyInsight {
  return {
    insightId: id,
    insightType: type,
    evidenceGrade: grade,
    insightScope: "package",
    rules: [{ ruleId, number: ruleNum, name: ruleName, insightRole: "subject" }],
    objectIds: [],
    raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" },
    insightCaveats: grade === "PROVEN" ? ["INSTALL_STATE_NOT_VERIFIED"] : [],
    evidence: [],
    counter: {},
    ...over,
  };
}

// Queue 1: Expired (I9) — already expired, expiring <= 14d, schedule unknown
const i9ExpiredA = makeInsight("i9-exp-a", "I9", "PROVEN", "r42", 42, "RULE-ALPHA-042", {
  evidence: ["Stored schedule has expired."],
  counter: { sectionName: "SEC-ALPHA-01", scheduleName: "SCHED-Q3-WINDOW" },
});
const i9ExpiredB = makeInsight("i9-exp-b", "I9", "PROVEN", "r108", 108, "RULE-ALPHA-108", {
  evidence: ["Stored schedule has expired."],
  counter: { sectionName: "SEC-ALPHA-01" },
});
const i9Soon = makeInsight("i9-soon", "I9", "PROVEN", "r120", 120, "RULE-ALPHA-120", {
  evidence: ["Stored schedule expires within 14 days."],
});
const i9Unknown = makeInsight("i9-unk", "I9", "NOT_EVALUABLE", "r130", 130, "RULE-ALPHA-130", {
  evidence: ["Schedule evidence is incomplete."],
  raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NEW_COLLECTION" },
});

// Queue 2: Disabled (I8) — >=90d transition, <30d transition, and first-collection (never invented duration)
// Note: r108 also appears in I8 to test cross-finding ruleKey de-duplication!
const i8Old95d = makeInsight("i8-95d", "I8", "PROVEN", "r108", 108, "RULE-ALPHA-108", {
  evidence: ["Rule is disabled."],
  counter: { disabledSinceState: "OBSERVED", observedDisabledSince: "2026-09-03T10:00:00Z", observedDisabledDays: 95, firstCollectionAt: null, attributionState: "MATCHED", actorName: "USR-ALPHA-01", actorReason: null },
});
const i8Recent10d = makeInsight("i8-10d", "I8", "PROVEN", "r205", 205, "RULE-ALPHA-205", {
  evidence: ["Rule is disabled."],
  counter: { disabledSinceState: "OBSERVED", observedDisabledSince: "2026-11-27T10:00:00Z", observedDisabledDays: null, firstCollectionAt: null, attributionState: "VENDOR_STAMPED", actorName: "USR-BRAVO-02", actorReason: null },
});
const i8FirstCol = makeInsight("i8-first", "I8", "PROVEN", "r210", 210, "RULE-ALPHA-210", {
  evidence: ["Rule is disabled."],
  counter: { disabledSinceState: "FIRST_COLLECTION", observedDisabledSince: null, observedDisabledDays: null, firstCollectionAt: "2026-06-01T00:00:00Z", disabledSinceMarker: "Disabled at first collection 2026-06-01", attributionState: "UNKNOWN", actorName: null, actorReason: "NO_LINK_RECORDED" },
});

// Queue 3: Shadowed (I1, I2, I3, I4) — including >2 peers for "+N more"
const i1Redundant = makeInsight("i1-red", "I1", "PROVEN", "r301", 301, "RULE-ALPHA-301", {
  rules: [
    { ruleId: "r301", number: 301, name: "RULE-ALPHA-301", insightRole: "subject" },
    { ruleId: "r10", number: 10, name: "RULE-ALPHA-010", insightRole: "covering" },
  ],
  evidence: ["Earlier enabled rule fully covers this match with the same action."],
});
const i3ManyCoverings = makeInsight("i3-many", "I3", "PROVEN", "r302", 302, "RULE-ALPHA-302", {
  rules: [
    { ruleId: "r302", number: 302, name: "RULE-ALPHA-302", insightRole: "subject" },
    { ruleId: "r11", number: 11, name: "RULE-ALPHA-011", insightRole: "covering" },
    { ruleId: "r12", number: 12, name: "RULE-ALPHA-012", insightRole: "covering" },
    { ruleId: "r13", number: 13, name: "RULE-ALPHA-013", insightRole: "covering" },
    { ruleId: "r14", number: 14, name: "RULE-ALPHA-014", insightRole: "covering" },
  ],
  evidence: ["Earlier enabled rules together cover this match; each has the same action."],
  counter: { coveringRules: 4, coverAction: "SAME" },
});
const i2Conflict = makeInsight("i2-conf", "I2", "PROVEN", "r303", 303, "RULE-ALPHA-303", {
  rules: [
    { ruleId: "r303", number: 303, name: "RULE-ALPHA-303", insightRole: "subject" },
    { ruleId: "r15", number: 15, name: "RULE-ALPHA-015", insightRole: "covering" },
  ],
  evidence: ["Earlier enabled rule fully covers this match with a different action."],
});
const i4Partial = makeInsight("i4-part", "I4", "PROVEN", "r304", 304, "RULE-ALPHA-304", {
  rules: [
    { ruleId: "r304", number: 304, name: "RULE-ALPHA-304", insightRole: "subject" },
    { ruleId: "r20", number: 20, name: "RULE-ALPHA-020", insightRole: "overlapping" },
    { ruleId: "r21", number: 21, name: "RULE-ALPHA-021", insightRole: "overlapping" },
    { ruleId: "r22", number: 22, name: "RULE-ALPHA-022", insightRole: "overlapping" },
  ],
  evidence: ["Part of this match is proven to overlap earlier enabled rules of the same layer; every overlapping earlier rule has the same action."],
  counter: { overlappingRules: 7, moreOverlapping: 4 },
});

// Queue 4: Unused (I10)
const i10Zero = makeInsight("i10-zero", "I10", "SUPPORTED", "r401", 401, "RULE-ALPHA-401", {
  evidence: ["The manager reports zero hits and no last-hit date."],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" },
  counter: { hits: 0, firstHit: null, lastHit: null, hitSource: "mds", hitsCollectedAt: "2026-12-07T09:00:00Z", level: "zero", thresholdDays: 180 },
});
const i10Old = makeInsight("i10-old", "I10", "SUPPORTED", "r402", 402, "RULE-ALPHA-402", {
  evidence: ["Last hit predates the threshold at counter collection time."],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "NONE" },
  counter: { hits: 19, firstHit: "2026-01-10T00:00:00Z", lastHit: "2026-03-01T00:00:00Z", hitSource: "mds", hitsCollectedAt: "2026-12-07T09:00:00Z", level: "old", thresholdDays: 180 },
});

// Queue 5: Broad scope (I6 + I13)
const i6AnyAny = makeInsight("i6-any", "I6", "PROVEN", "r501", 501, "RULE-ALPHA-501", {
  evidence: ["Any source", "Any destination", "Any service", "Wide port range"],
  raiseTo: { evidenceGrade: "SUPPORTED", insightNeeds: "TRAFFIC_LOGS" },
  counter: { permissivenessLevel: "High", permissivenessScore: 9 },
});
const i13Member = makeInsight("i13-mem", "I13", "SUPPORTED", "r502", 502, "RULE-ALPHA-502", {
  objectIds: ["obj-1"],
  evidence: ["Member not seen in covered log window."],
  counter: { notSeenCoveredDays: 30, coveredDays: 30 },
});

// Queue 6: Reorder & merge (I7 + I5) — i7Safe links to r304 (i4Partial)!
const i7Safe = makeInsight("i7-safe", "I7", "PROVEN", "r304", 304, "RULE-ALPHA-304", {
  rules: [
    { ruleId: "r304", number: 304, name: "RULE-ALPHA-304", insightRole: "subject" },
    { ruleId: "r20", number: 20, name: "RULE-ALPHA-020", insightRole: "promoteAbove" },
    { ruleId: "r25", number: 25, name: "RULE-ALPHA-025", insightRole: "crossed" },
  ],
  evidence: ["Moving this rule above the broad rule it overlaps is proven to change no verdict or log setting."],
  counter: { reorderResult: "SAFE", equivalence: "EQUIVALENT", crossedRules: 1, moreCrossed: 0 },
});
const i7Inspection = makeInsight("i7-insp", "I7", "PROVEN", "r601", 601, "RULE-ALPHA-601", {
  rules: [
    { ruleId: "r601", number: 601, name: "RULE-ALPHA-601", insightRole: "subject" },
    { ruleId: "r20", number: 20, name: "RULE-ALPHA-020", insightRole: "promoteAbove" },
  ],
  evidence: ["Verdict-safe, inspection changes."],
  counter: { reorderResult: "SAFE_INSPECTION_CHANGES", equivalence: "CHANGES", crossedRules: 0, moreCrossed: 0 },
});
const i5Merge = makeInsight("i5-merge", "I5", "PROVEN", "r602", 602, "RULE-ALPHA-602", {
  rules: [
    { ruleId: "r602", number: 602, name: "RULE-ALPHA-602", insightRole: "subject" },
    { ruleId: "r603", number: 603, name: "RULE-ALPHA-603", insightRole: "merged" },
  ],
  evidence: ["Adjacent rules differ only in source."],
  counter: { mergeResult: "MERGE_CANDIDATE", differingCell: "source" },
});

const allFixtureInsights: PolicyInsight[] = [
  i1Redundant, i2Conflict, i3ManyCoverings, i4Partial,
  i5Merge, i6AnyAny, i7Safe, i7Inspection,
  i8Old95d, i8Recent10d, i8FirstCol,
  i9ExpiredA, i9ExpiredB, i9Soon, i9Unknown,
  i10Zero, i10Old, i13Member,
];

function buildPage(insights: PolicyInsight[] = allFixtureInsights, over: Partial<PolicyInsightsPage> = {}): PolicyInsightsPage {
  const byType: Record<string, number> = {};
  const byGrade: Record<string, number> = { PROVEN: 0, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 };
  for (const row of insights) {
    byType[row.insightType] = (byType[row.insightType] ?? 0) + 1;
    byGrade[row.evidenceGrade] = (byGrade[row.evidenceGrade] ?? 0) + 1;
  }
  return {
    vendor: "CP",
    supported: true,
    insights,
    counts: baseCounts,
    total: insights.length,
    page: 0,
    pageSize: 200,
    days: 180,
    complete: true,
    collectedAt: SNAPSHOT_AT,
    byType,
    byGrade,
    unionCover: { evaluated: 400, covered: 1, notProven: 0, notEvaluable: [{ unionReason: "rule not resolved", rules: 2 }] },
    partialShadow: { evaluated: 400, partial: 1, differentAction: 2, notProven: 0, notEvaluable: [] },
    merge: { evaluated: 399, candidates: 1, alreadyShadowed: 1, differsInSeveralCells: 5, differentEffect: 2, differentInstallOn: 0, anchorBlocked: 1, notProven: 0, notEvaluable: [] },
    safeReorder: { evaluated: 4, safe: 1, safeInspectionChanges: 1, unsafeDifferentEffect: 1, anchorBlocked: 1, crossesSection: 0, notProven: 0, notEvaluable: [{ reorderReason: "rule not resolved", rules: 3 }] },
    notEvaluable: [
      { insightType: "I6", evidenceGrade: "NOT_EVALUABLE", evidence: ["Permissiveness cannot be established from resolved selectors."], rules: 4, raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NOT_RESOLVABLE" } },
    ],
    ...over,
  };
}

function mountTab(opts: {
  pageFactory?: (url: URL) => PolicyInsightsPage;
  detail?: PolicyInsightDetail;
  masked?: boolean;
  session?: SessionInfo | null;
} = {}) {
  const headers = opts.masked ? { "X-Nexus-Masked": "true" } : undefined;
  const serverProposals: StoredProposalDetail[] = [];
  /** Lane R-6: every POST /api/v2/reports/runs body the tab sent (the one-click POL-01 report). */
  const reportRequests: Record<string, unknown>[] = [];
  let seq = 0;

  const fetchMock = vi.fn(async (rawUrl: string, init?: RequestInit) => {
    const u = new URL(String(rawUrl), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    if (u.pathname === "/session/status") {
      return new Response(JSON.stringify({ csrf_token: "csrf-synth-r2" }), { status: 200, headers });
    }
    if (u.pathname === "/api/v2/reports/runs" && method === "POST") {
      reportRequests.push(JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>);
      return new Response(JSON.stringify({
        run_id: "11111111-2222-4333-8444-555555555555", template_id: "POL-01", title: "t", state: "SUCCEEDED", projection: "MASKED",
        format: "PDF", parameters: {}, data_as_of: {}, plaintext_bytes: 10, error_code: null, requested_at: SNAPSHOT_AT,
        finished_at: null, expires_at: null, downloadable: true, mine: true,
      }), { status: 202, headers });
    }
    if (u.pathname.endsWith("/proposals") && method === "GET") {
      return new Response(JSON.stringify({
        proposals: serverProposals.map(({ items: _items, events: _events, ...header }) => header),
        proposalsNote: "All stored proposals of this policy.",
        may_write: !opts.masked,
        may_approve: !opts.masked,
      }), { status: 200, headers });
    }
    if (u.pathname.endsWith("/proposals") && method === "POST") {
      const req = JSON.parse(String(init?.body ?? "{}")) as PolicyProposalWriteRequest;
      seq += 1;
      const pid = `00000000-0000-4000-8000-${String(seq).padStart(12, "0")}`;
      const detail: StoredProposalDetail = {
        proposalId: pid,
        correlationId: `11111111-1111-4000-8000-${String(seq).padStart(12, "0")}`,
        productModule: "policy",
        policyId: "pol-1",
        sourceId: "src-1",
        containerId: "dom-1",
        vendor: "CP",
        proposalTitle: req.title,
        changeTicketRef: req.changeTicketRef ?? null,
        summaryNote: req.summaryNote ?? null,
        snapshotCollectedAt: SNAPSHOT_AT,
        snapshotComplete: true,
        snapshotSha256: "a".repeat(64),
        acrossSections: Boolean(req.acrossSections),
        packageEquivalence: req.packageEquivalence ?? "MIXED_NON_EQUIVALENT",
        proposalState: "DRAFT",
        observationState: "NOT_APPLICABLE",
        proposalDigest: "b".repeat(64),
        digestPinned: false,
        itemCount: req.items.length,
        createdBy: "USR-ALPHA-01",
        createdAt: SNAPSHOT_AT,
        submittedBy: null,
        submittedAt: null,
        approvedBy: null,
        approvedAt: null,
        rejectedBy: null,
        rejectedAt: null,
        rejectionReason: null,
        withdrawnBy: null,
        withdrawnAt: null,
        supersedesProposalId: null,
        may_write: !opts.masked,
        may_approve: !opts.masked,
        items: req.items.map((it, idx) => ({
          itemId: `item-${seq}-${idx + 1}`,
          stepOrder: idx + 1,
          ruleKey: `uuid:${it.ruleId}`,
          ruleId: it.ruleId,
          inlineParentPath: "",
          identityFallback: false,
          number: idx + 1,
          ruleName: `RULE-ALPHA-${String(idx + 1).padStart(3, "0")}`,
          sectionId: "sec-1",
          hashVersion: 1,
          ruleHash: "c".repeat(64),
          objectsHash: "d".repeat(64),
          objectsHashUnknown: false,
          findingQueue: it.findingQueue,
          insightType: it.insightType,
          evidenceGrade: it.evidenceGrade,
          evidenceCodes: it.evidenceCodes ?? [],
          optionKind: it.optionKind,
          targetRuleKey: it.targetRuleId ? `uuid:${it.targetRuleId}` : null,
          targetRuleHash: it.targetRuleId ? "e".repeat(64) : null,
          differingCell: it.differingCell ?? null,
          changeEffect: it.changeEffect,
          policyWarnings: it.policyWarnings ?? [],
          decisionReason: it.decisionReason ?? null,
          itemObservation: "PENDING",
          observedAt: null,
        })),
        events: [],
      };
      serverProposals.unshift(detail);
      return new Response(JSON.stringify(detail), { status: 200, headers });
    }
    if (u.pathname.includes("/api/v2/policy/proposals/") && method === "GET") {
      const pid = u.pathname.split("/").pop() ?? "";
      const foundProp = serverProposals.find(p => p.proposalId === pid);
      return new Response(JSON.stringify(foundProp ?? { code: "PROPOSAL_NOT_FOUND" }), { status: foundProp ? 200 : 404, headers });
    }
    if (u.pathname.endsWith("/insight")) {
      const id = u.searchParams.get("insightId");
      const found = allFixtureInsights.find(i => i.insightId === id) ?? i1Redundant;
      const body: PolicyInsightDetail = opts.detail ?? {
        insight: found,
        rules: found.rules.map(r => ({
          id: r.ruleId, uuid: r.ruleId, number: r.number, name: r.name, enabled: found.insightType !== "I8",
          action: "Accept", log: "Log", comment: "Withheld in masked view", extras: { "install-on": ["gw"] },
          source: { refs: ["any"], negated: false }, destination: { refs: ["any"], negated: false },
          service: { refs: ["any"], negated: false }, application: { refs: [], negated: false },
        })) as never,
        objects: [],
        days: Number(u.searchParams.get("days") ?? 180),
        collectedAt: SNAPSHOT_AT,
      };
      return new Response(JSON.stringify(body), { status: 200, headers });
    }
    const body = opts.pageFactory ? opts.pageFactory(u) : buildPage();
    return new Response(JSON.stringify(body), { status: 200, headers });
  });
  vi.stubGlobal("fetch", fetchMock);
  const tree = <ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>;
  render(opts.session ? <SessionContext.Provider value={opts.session}>{tree}</SessionContext.Provider> : tree);
  return { fetchMock, serverProposals, reportRequests };
}

afterEach(() => {
  cleanup();
  resetSharedApiCache();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  window.localStorage.clear();
});

describe("Policy Insights Part R Lane R-2 — Action Queues and Multi-Select Basket", () => {
  it("renders all six Action Queue cards plus All insights and Saved proposals, and filters on click", async () => {
    mountTab();
    const strip = await screen.findByRole("region", { name: "Action queues" });

    expect(strip.querySelector('[data-queue-card="all"]')).toHaveTextContent("All insights");
    expect(strip.querySelector('[data-queue-card="all"]')).toHaveTextContent("18");
    expect(strip.querySelector('[data-queue-card="expired"]')).toHaveTextContent("Expired");
    expect(strip.querySelector('[data-queue-card="expired"]')).toHaveTextContent("2");
    expect(strip.querySelector('[data-queue-card="expired"]')).toHaveTextContent("2 ended · 1 expiring ≤ 14 d · +1 schedule unknown");
    expect(strip.querySelector('[data-queue-card="disabled"]')).toHaveTextContent("Disabled");
    expect(strip.querySelector('[data-queue-card="disabled"]')).toHaveTextContent("3");
    expect(strip.querySelector('[data-queue-card="disabled"]')).toHaveTextContent("1 ≥ 90 d · 2 < 90 d or first-collection");
    expect(strip.querySelector('[data-queue-card="shadowed"]')).toHaveTextContent("Shadowed");
    expect(strip.querySelector('[data-queue-card="shadowed"]')).toHaveTextContent("4");
    expect(strip.querySelector('[data-queue-card="shadowed"]')).toHaveTextContent("2 redundant · 1 conflict · 1 partial");
    expect(strip.querySelector('[data-queue-card="unused"]')).toHaveTextContent("Unused 180 d");
    expect(strip.querySelector('[data-queue-card="unused"]')).toHaveTextContent("2");
    expect(strip.querySelector('[data-queue-card="unused"]')).toHaveTextContent("by the manager's last-hit date · +11 no counter returned");
    expect(strip.querySelector('[data-queue-card="broad"]')).toHaveTextContent("Broad scope");
    expect(strip.querySelector('[data-queue-card="broad"]')).toHaveTextContent("2");
    expect(strip.querySelector('[data-queue-card="broad"]')).toHaveTextContent("1 broad (I6) · +1 I13 members");
    expect(strip.querySelector('[data-queue-card="reorder"]')).toHaveTextContent("Reorder & merge");
    expect(strip.querySelector('[data-queue-card="reorder"]')).toHaveTextContent("3");
    expect(strip.querySelector('[data-queue-card="reorder"]')).toHaveTextContent("2 moves · 1 merge");
    expect(strip.querySelector('[data-queue-card="proposals"]')).toHaveTextContent("Saved proposals");
    expect(strip.querySelector('[data-saved-proposals-count]')).toHaveTextContent("0");
  });

  it("defaults Unused threshold to 180 days with 90 / 180 / 365 / Custom pills (PO Q-R1) and shows UNKNOWN when zero hits collected", async () => {
    expect(DEFAULT_UNUSED_DAYS).toBe(180);
    expect(DEFAULT_UNUSED_DAYS).toBe(DEFAULT_POLICY_UNUSED_DAYS);
    expect(UNUSED_DAY_PILLS).toEqual([90, 180, 365]);

    const { fetchMock } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });
    expect(String(fetchMock.mock.calls[0][0])).toContain("days=180");

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!);
    const pills = screen.getByRole("group", { name: "Unused threshold pills" });
    expect(pills.querySelector('[data-unused-pill="180"]')).toHaveAttribute("aria-pressed", "true");

    fireEvent.click(pills.querySelector<HTMLElement>('[data-unused-pill="90"]')!);
    await waitFor(() => expect(fetchMock.mock.calls.some(c => String(c[0]).includes("days=90"))).toBe(true));
    expect(await screen.findByText("Unused 90 d")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("group", { name: "Unused threshold pills" }).querySelector<HTMLElement>('[data-unused-pill="365"]')!);
    await waitFor(() => expect(fetchMock.mock.calls.some(c => String(c[0]).includes("days=365"))).toBe(true));
    expect(await screen.findByText("Unused 365 d")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("group", { name: "Unused threshold pills" }).querySelector<HTMLElement>('[data-unused-pill="custom"]')!);
    const input = screen.getByLabelText("Unused threshold (days)");
    fireEvent.change(input, { target: { value: "240" } });
    await waitFor(() => expect(fetchMock.mock.calls.some(c => String(c[0]).includes("days=240"))).toBe(true));

    // Fail-closed rule: when zero hit counters were collected (hitsCollected=0, hitsMissing>0), card shows UNKNOWN, never 0.
    cleanup();
    mountTab({
      pageFactory: () => buildPage([], {
        counts: { ...baseCounts, hitsCollected: 0, hitsMissing: 412 },
      }),
    });
    const stripNoHits = await screen.findByRole("region", { name: "Action queues" });
    const unusedCard = stripNoHits.querySelector<HTMLElement>('[data-queue-card="unused"]')!;
    expect(unusedCard).toHaveTextContent("UNKNOWN");
    expect(unusedCard).not.toHaveTextContent(/^Unused 180 d0/);
  });

  it("prints NOT_EVALUABLE count and reason in every queue header and never renders UNKNOWN as OK", async () => {
    mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    const expectedByQueue: readonly [string, RegExp][] = [
      ["expired", /NOT_EVALUABLE: 1 item — Schedule evidence is incomplete\./],
      ["disabled", /NOT_EVALUABLE: 0 items in this queue/],
      ["shadowed", /NOT_EVALUABLE: 34 items — I3 union cover: rule not resolved \(2 rules\) · Undecided rules not readable from policy alone: user or category constraint \(12\)/],
      ["unused", /NOT_EVALUABLE: 11 items — Hit counters were not collected for these enabled security rules\./],
      ["broad", /NOT_EVALUABLE: 4 items — I6: Permissiveness cannot be established from resolved selectors\./],
      ["reorder", /NOT_EVALUABLE: 3 items — I7 reorder: rule not resolved \(3 rules\)/],
    ];

    for (const [slug, pattern] of expectedByQueue) {
      fireEvent.click(document.querySelector<HTMLElement>(`[data-queue-card="${slug}"]`)!);
      const header = screen.getByRole("region", { name: "Active queue summary" });
      const neLine = header.querySelector("[data-queue-not-evaluable]")!;
      expect(neLine).toHaveTextContent(pattern);
      expect(neLine.textContent ?? "").not.toMatch(/\bOK\b/);
    }

    // Whole-package NOT_EVALUABLE reports "whole package", never 0.
    const wholePkgNe = queueNotEvaluable("broad", [], buildPage([], {
      notEvaluable: [{
        insightType: "I6",
        evidenceGrade: "NOT_EVALUABLE",
        evidence: ["Snapshot selectors uncollected."],
        rules: null,
        raiseTo: { evidenceGrade: "PROVEN", insightNeeds: "NEW_COLLECTION" },
      }],
    }));
    expect(wholePkgNe.wholePackage).toBe(true);
    expect(wholePkgNe.count).toBeNull();
    expect(wholePkgNe.text).toContain("NOT_EVALUABLE: whole package — I6: Snapshot selectors uncollected.");
  });

  it("completes the 3-click Expired flow (Expired -> Select all already expired -> Save draft proposal) and excludes expiring-14d by default", async () => {
    const { serverProposals } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    // Click 1: Expired queue card (its default view lists every expired or expiring rule), narrowed to "Already expired": 2 rules, leaving out i9Soon and i9Unknown
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(within(screen.getByRole("table", { name: "Policy insights" })).getAllByRole("row")).toHaveLength(4); // header + 2 ended + 1 expiring
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="expired"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("row")).toHaveLength(3); // header + 2 already-expired rules
    expect(table).toHaveTextContent("#42 RULE-ALPHA-042");
    expect(table).toHaveTextContent("#108 RULE-ALPHA-108");
    expect(table).not.toHaveTextContent("#120 RULE-ALPHA-120");

    // Click 2: Select all 2 already-expired rules in queue
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent(
      "2 rules in basket (2 Disable · 0 Delete · 0 Reorder · 0 Merge · 0 Keep) · 0 PROVEN no-change · 2 Behaviour may change",
    );
    // Lane R-6: the Basket Bar carries the one-click POL-01 report buttons (PDF, CSV, Excel).
    expect(within(bar).getAllByRole("button", { name: /^Report \(/ }).map(b => b.textContent)).toEqual(["Report (PDF)", "Report (CSV)", "Report (Excel)"]);

    // Click 3: Save draft proposal (persisted via R-4 POST /proposals)
    fireEvent.click(bar.querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(screen.queryByRole("region", { name: "Sticky basket bar" })).toBeNull());
    expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1");
    expect(screen.getByText(/Saved draft proposal "Expired · Disable \(2 rules\)"/)).toBeInTheDocument();

    expect(serverProposals).toHaveLength(1);
    expect(serverProposals[0].items.map(i => `${i.ruleId}:${i.optionKind}`)).toEqual(["r42:DISABLE_RULE", "r108:DISABLE_RULE"]);
    expect(JSON.stringify(serverProposals)).not.toMatch(COMMAND_TEXT);
  });

  it("completes the 3-click Disabled flow, respects >=90d sub-filter, and never invents duration for first-collection rules", async () => {
    // Verify pure observation helper uses snapshotCollectedAt, never wall-clock time, and marks first-collection honestly.
    const obs95 = disabledObservation(i8Old95d, SNAPSHOT_AT);
    expect(obs95).toMatchObject({ kind: "TRANSITION", days: 95, attribution: "MATCHED" });
    const obsFirst = disabledObservation(i8FirstCol, SNAPSHOT_AT);
    expect(obsFirst.kind).toBe("FIRST_COLLECTION");
    expect(obsFirst.days).toBeNull();
    expect(obsFirst.label).toContain("Disabled at first collection");

    const { serverProposals } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    // Click 1: Disabled queue card
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="disabled"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("row")).toHaveLength(4); // header + 3 disabled rules
    expect(table).toHaveTextContent("Disabled at first collection");
    expect(table).toHaveTextContent("Observed disabled 95 d (since ");
    expect(table).toHaveTextContent("Observed disabled 10 d (since ");
    expect(table).toHaveTextContent("USR-ALPHA-01 · MATCHED");

    // Sub-filter Observed >= 90 d keeps only r108 (95 d) and excludes 10 d and first-collection!
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="gte_90d"]')!);
    expect(within(screen.getByRole("table", { name: "Policy insights" })).getAllByRole("row")).toHaveLength(2);

    // Switch back to All disabled -> Select all 3 -> Save draft proposal
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="all"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("3 rules in basket (0 Disable · 3 Delete");

    fireEvent.click(bar.querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(serverProposals).toHaveLength(1));
    expect(serverProposals[0].proposalTitle).toBe("Disabled · Delete (3 rules)");
    expect(serverProposals[0].items.every(i => i.optionKind === "DELETE_RULE")).toBe(true);
  });

  it("selects all N matching insights across multiple pages of the cached report, not just the 200 rendered rows", async () => {
    const manyExpired: PolicyInsight[] = Array.from({ length: 245 }, (_, idx) => {
      const num = idx + 1;
      return makeInsight(`i9-bulk-${num}`, "I9", "PROVEN", `r-bulk-${num}`, num, `RULE-ALPHA-${String(num).padStart(3, "0")}`, {
        evidence: ["Stored schedule has expired."],
      });
    });

    const { fetchMock } = mountTab({
      pageFactory: (u) => {
        const p = Number(u.searchParams.get("page") ?? 0);
        const slice = manyExpired.slice(p * 200, (p + 1) * 200);
        return buildPage(slice, {
          total: manyExpired.length,
          page: p,
          pageSize: 200,
          byType: { I9: manyExpired.length },
          byGrade: { PROVEN: manyExpired.length, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
        });
      },
    });

    await screen.findByRole("region", { name: "Action queues" });
    // The fetches being issued is not the end condition: the tab merges page 0 and page 1 into the cached report only
    // after both responses arrive. Open the queue, then wait for the real end condition — the merged 245-row count in
    // the Select-all button and the "Loading remaining report pages…" note gone. The waits stay
    // condition-driven (no fixed sleeps) and use the suite-wide limit of tests/setup.ts.
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="expired"]')!);
    await waitFor(() => {
      expect(document.querySelector("[data-select-all-queue]")).toHaveTextContent("Select all 245 already-expired rules in queue");
      expect(screen.queryByText("Loading remaining report pages…")).not.toBeInTheDocument();
    });
    expect(fetchMock.mock.calls.filter(c => String(c[0]).includes("/insights"))).toHaveLength(2);

    const table = screen.getByRole("table", { name: "Policy insights" });
    // Only 200 data rows (+1 header row = 201) are rendered on page 1
    expect(within(table).getAllByRole("row")).toHaveLength(201);

    const selectAllBtn = document.querySelector<HTMLElement>("[data-select-all-queue]")!;
    fireEvent.click(selectAllBtn);

    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    await waitFor(() => {
      expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("245 rules in basket (245 Disable");
      expect(loadBasket("pol-1", false)).toHaveLength(245);
    });

    // Save all 245 into Saved proposals and verify "+N more" cap on the saved proposal card
    fireEvent.click(bar.querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(document.querySelector("[data-saved-proposals-count]")).toHaveTextContent("1"));
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const proposalsRegion = screen.getByRole("region", { name: "Saved proposals" });
    expect(proposalsRegion.querySelector("[data-proposal-more]")).toHaveTextContent("+235 more");
  });

  it("de-duplicates by ruleKey across queues and displays the explicit replace badge", async () => {
    // Pure model verification first
    const itemFromExpired = buildBasketItem(i9ExpiredB, "DISABLE_RULE", { snapshotAt: SNAPSHOT_AT, queue: "expired" });
    const itemFromDisabled = buildBasketItem(i8Old95d, "DELETE_RULE", { snapshotAt: SNAPSHOT_AT, queue: "disabled" });
    expect(ruleKeyOf(i9ExpiredB)).toBe("r108");
    expect(ruleKeyOf(i8Old95d)).toBe("r108");

    const deduped = upsertBasketItems([itemFromExpired], [itemFromDisabled]);
    expect(deduped).toHaveLength(1);
    expect(deduped[0].optionKind).toBe("DELETE_RULE");
    expect(deduped[0].replaceNotice).toBe("Rule #108 also has expired schedule; replaced Disable with Delete");

    // Full UI verification across Expired -> Disabled queues
    mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(screen.getByRole("button", { name: "Disable #108 RULE-ALPHA-108" }));
    expect(loadBasket("pol-1", false)).toHaveLength(1);

    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="disabled"]')!);
    // r108 checkbox is already checked in Disabled queue because it shares ruleKey "r108"!
    expect(screen.getByRole("checkbox", { name: "Select rule #108 RULE-ALPHA-108" })).toBeChecked();
    fireEvent.click(screen.getByRole("button", { name: "Delete #108 RULE-ALPHA-108" }));

    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("1 rule in basket (0 Disable · 1 Delete");
    expect(bar.querySelector("[data-replace-badge]")).toHaveTextContent(
      "Rule #108 also has expired schedule; replaced Disable with Delete",
    );
  });

  it("warns without refusing policy decisions (PO 2026-11-18), prints +N more on capped cells, and edits Keep reasons", async () => {
    mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    // Shadowed queue: Redundant shows +2 more on 4 covering rules; PROVEN Delete has No behaviour change (neutral, never green)
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="shadowed"]')!);
    const redundantRow = document.querySelector<HTMLElement>('tr[data-insight-id="i3-many"]')!;
    expect(redundantRow.querySelector("[data-more-count]")).toHaveTextContent("+2 more");
    fireEvent.click(within(redundantRow).getByRole("button", { name: "Delete #302 RULE-ALPHA-302" }));
    expect(redundantRow).toHaveTextContent("No behaviour change");
    expect(redundantRow.querySelector("[data-warn-badge]")).toBeNull();

    // Conflict sub-filter: choosing Delete or Reorder on I2 is warned ("Behaviour may change"), NEVER refused!
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="conflict"]')!);
    const conflictRow = document.querySelector<HTMLElement>('tr[data-insight-id="i2-conf"]')!;
    const reorderBtn = within(conflictRow).getByRole("button", { name: "Reorder #303 RULE-ALPHA-303" });
    expect(reorderBtn).toBeEnabled();
    fireEvent.click(reorderBtn);
    expect(conflictRow.querySelector("[data-warn-badge]")).toHaveTextContent("Behaviour may change");

    // Partly shadowed sub-filter: shows +5 more (3 listed - 2 inline cap + 4 moreOverlapping = 5) and linked I7 status!
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="partial"]')!);
    const partialRow = document.querySelector<HTMLElement>('tr[data-insight-id="i4-part"]')!;
    expect(partialRow.querySelector("[data-more-count]")).toHaveTextContent("+5 more");
    expect(partialRow).toHaveTextContent("I7: No behaviour change");

    // Broad scope queue: +2 more on 4 reasons, Keep with retention reason, and warned Delete allowed without refusal
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const broadRow = document.querySelector<HTMLElement>('tr[data-insight-id="i6-any"]')!;
    expect(broadRow.querySelector("[data-more-count]")).toHaveTextContent("+2 more");
    fireEvent.click(within(broadRow).getByRole("button", { name: "Keep #501 RULE-ALPHA-501" }));
    const reasonInput = within(broadRow).getByPlaceholderText("Retention reason");
    fireEvent.change(reasonInput, { target: { value: "Required for legacy partner DMZ cutover" } });
    expect(loadBasket("pol-1", false).find(b => b.ruleKey === "r501")?.decisionReason).toBe("Required for legacy partner DMZ cutover");
  });

  it("renders masked queues read-only with zero write/approve controls when server marks session masked (aiview)", async () => {
    mountTab({ masked: true });
    const strip = await screen.findByRole("region", { name: "Action queues" });
    expect(strip.querySelector('[data-queue-card="expired"]')).toHaveTextContent("Expired");

    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(screen.getByRole("table", { name: "Policy insights" })).toHaveTextContent("#42 RULE-ALPHA-042");
    expect(screen.queryByRole("checkbox")).toBeNull();
    expect(document.querySelector("[data-select-all-queue]")).toBeNull();
    expect(document.querySelector("[data-inline-option]")).toBeNull();
    expect(screen.queryByRole("region", { name: "Sticky basket bar" })).toBeNull();
    expect(window.localStorage.getItem(basketKey("pol-1", false))).toBeNull();
    expect(window.localStorage.getItem(savedProposalsKey("pol-1", false))).toBeNull();
  });

  it("supports Bulk set option in Sticky Basket Bar, Review basket drawer, and InsightDetail basket decision controls", async () => {
    mountTab();
    await screen.findByRole("region", { name: "Action queues" });

    // Select all 2 already-expired rules (default Disable) -> Bulk set option to Delete
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("2 Disable · 0 Delete");

    fireEvent.mouseDown(within(bar).getByLabelText("Bulk set option"));
    fireEvent.click(await screen.findByRole("option", { name: "Set all Delete" }));
    expect(bar.querySelector("[data-basket-summary]")).toHaveTextContent("0 Disable · 2 Delete");

    // Open Review basket drawer and inspect items
    fireEvent.click(within(bar).getByRole("button", { name: "Review basket (2)" }));
    const basketDialog = await screen.findByRole("dialog", { name: "Proposal basket" });
    expect(within(basketDialog).getAllByRole("listitem")).toHaveLength(2);
    fireEvent.click(within(basketDialog).getByRole("button", { name: "Close basket" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());

    // Open InsightDetail drawer on #42 and switch option to Keep with reason
    fireEvent.click(document.querySelector<HTMLElement>('tr[data-insight-id="i9-exp-a"]')!);
    const detailDialog = await screen.findByRole("dialog", { name: "Insight detail" });
    const basketBox = await within(detailDialog).findByLabelText("Proposal basket options");
    fireEvent.click(basketBox.querySelector<HTMLElement>('[data-basket-option="KEEP_WITH_REASON"]')!);
    const reasonField = within(basketBox).getByLabelText("Retention justification");
    fireEvent.change(reasonField, { target: { value: "Annual audit window extension pending" } });
    expect(loadBasket("pol-1", false).find(b => b.ruleKey === "r42")).toMatchObject({
      optionKind: "KEEP_WITH_REASON",
      decisionReason: "Annual audit window extension pending",
      effect: "Retention note",
    });
  });

  it("filters Reorder & merge queue into proven no-change vs inspection-changes and isolates malformed/masked stores", async () => {
    window.localStorage.setItem(basketKey("pol-1", false), "{corrupt-json");
    window.localStorage.setItem(savedProposalsKey("pol-1", false), JSON.stringify([{ bad: 1 }]));
    expect(loadBasket("pol-1", false)).toEqual([]);
    expect(loadSavedProposals("pol-1", false)).toEqual([]);

    mountTab();
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);

    // The default view lists every candidate (the card's count): i7Safe + i5Merge + i7Inspection
    expect(within(screen.getByRole("table", { name: "Policy insights" })).getAllByRole("row")).toHaveLength(4);
    // Proven no-change (SAFE + I5) = i7Safe + i5Merge (2 rows), excluding i7Inspection
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="safe_no_change"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("row")).toHaveLength(3);
    expect(table).toHaveTextContent("#304 RULE-ALPHA-304 → above #20 RULE-ALPHA-020");
    expect(table).toHaveTextContent("#602 RULE-ALPHA-602 ← merge #603 RULE-ALPHA-603");
    expect(table).not.toHaveTextContent("#601 RULE-ALPHA-601");

    // Switch to Verdict-safe, inspection changes sub-filter = i7Inspection (1 row)
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="inspection_changes"]')!);
    const inspTable = screen.getByRole("table", { name: "Policy insights" });
    expect(within(inspTable).getAllByRole("row")).toHaveLength(2);
    expect(inspTable).toHaveTextContent("#601 RULE-ALPHA-601 → above #20 RULE-ALPHA-020");
    expect(inspTable).toHaveTextContent("Verdict-safe, inspection changes");
  });

  it("counts a narrowed pair beside the merges and offers neither a tick nor a merge action for it", async () => {
    const narrowed = makeInsight("i5-narrow", "I5", "PROVEN", "r610", 610, "RULE-ALPHA-610", {
      rules: [
        { ruleId: "r610", number: 610, name: "RULE-ALPHA-610", insightRole: "subject" },
        { ruleId: "r611", number: 611, name: "RULE-ALPHA-611", insightRole: "merged" },
      ],
      counter: { mergeResult: "NARROW_ABOVE_WIDE", differingCell: "source" },
    });
    expect(offeredOptionsForInsight(narrowed)).toEqual(["KEEP_WITH_REASON"]);
    expect(defaultOptionForInsight(narrowed)).toBe("KEEP_WITH_REASON");
    expect(buildBasketItem(narrowed, defaultOptionForInsight(narrowed)).optionKind).toBe("KEEP_WITH_REASON");

    mountTab({ pageFactory: () => buildPage([...allFixtureInsights, narrowed]) });
    const strip = await screen.findByRole("region", { name: "Action queues" });
    expect(strip.querySelector('[data-queue-card="reorder"]')).toHaveTextContent("2 moves · 1 merge · 1 narrowed");
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="reorder"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("row")).toHaveLength(5);
    const row = within(table).getByText("Narrowed, not a merge").closest("tr")!;
    expect(row).toHaveTextContent("#610 RULE-ALPHA-610 inside wider #611 RULE-ALPHA-611");
    expect(within(row).queryByRole("checkbox")).toBeNull();
    expect(document.querySelector("[data-select-all-queue]")).toHaveTextContent("Select all 3 reorder and merge candidates in queue");
  });

  it("Lane R-6: every queue toolbar and the All insights view carry the one-click report buttons for that queue", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const { reportRequests } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });
    expect(document.querySelector("[data-queue-report-toolbar]")).not.toBeNull(); // All insights view
    for (const slug of ["expired", "disabled", "shadowed", "unused", "broad", "reorder"]) {
      fireEvent.click(document.querySelector<HTMLElement>(`[data-queue-card="${slug}"]`)!);
      const toolbar = document.querySelector<HTMLElement>("[data-queue-report-toolbar]")!;
      expect(within(toolbar).getAllByRole("button").map(b => b.textContent)).toEqual(["Report (PDF)", "Report (CSV)", "Report (Excel)"]);
    }
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!);
    fireEvent.click(within(document.querySelector<HTMLElement>("[data-queue-report-toolbar]")!).getByRole("button", { name: "Report (Excel)" }));
    await waitFor(() => expect(reportRequests).toHaveLength(1));
    expect(reportRequests[0]).toEqual({
      template_id: "POL-01", projection: "MASKED", format: "XLSX", policy_id: "pol-1", finding_queue: "unused", unused_days: 180,
    });
    await screen.findByRole("link", { name: /Open in Reports History/ });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(within(document.querySelector<HTMLElement>("[data-queue-report-toolbar]")!).getByRole("button", { name: "Report (CSV)" }));
    await waitFor(() => expect(reportRequests).toHaveLength(2));
    expect(reportRequests[1]).toEqual({ template_id: "POL-01", projection: "MASKED", format: "CSV", policy_id: "pol-1", finding_queue: "expired" });
  });

  it("Lane R-6: the Basket Bar saves the basket as a draft and reports that stored proposal without clearing the basket", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const { serverProposals, reportRequests } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    const bar = screen.getByRole("region", { name: "Sticky basket bar" });
    fireEvent.click(within(bar).getByRole("button", { name: "Report (PDF)" }));
    await waitFor(() => expect(reportRequests).toHaveLength(1));
    expect(serverProposals).toHaveLength(1);
    expect(reportRequests[0]).toEqual({ template_id: "POL-01", projection: "MASKED", format: "PDF", proposal_id: serverProposals[0].proposalId });
    // The operator is still working on the basket: it stays, and the next report updates the same draft instead of making another.
    expect(screen.getByRole("region", { name: "Sticky basket bar" })).toBeInTheDocument();
    const link = await screen.findByRole("link", { name: /Open in Reports History/ });
    expect(link.getAttribute("href")).toContain(`correlation_id=${serverProposals[0].correlationId}`);
  });

  it("Lane R-6: every saved proposal card carries the report buttons for its own proposal", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const { serverProposals, reportRequests } = mountTab();
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    fireEvent.click(document.querySelector<HTMLElement>("[data-select-all-queue]")!);
    fireEvent.click(screen.getByRole("region", { name: "Sticky basket bar" }).querySelector<HTMLElement>("[data-save-draft-proposal]")!);
    await waitFor(() => expect(serverProposals).toHaveLength(1));
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="proposals"]')!);
    const card = await waitFor(() => {
      const found = document.querySelector<HTMLElement>(`[data-saved-proposal="${serverProposals[0].proposalId}"]`);
      expect(found).not.toBeNull();
      return found!;
    });
    const buttons = within(card).getAllByRole("button", { name: /^Report \(/ });
    expect(buttons.map(b => b.textContent)).toEqual(["Report (PDF)", "Report (CSV)", "Report (Excel)"]);
    fireEvent.click(buttons[1]);
    await waitFor(() => expect(reportRequests).toHaveLength(1));
    expect(reportRequests[0]).toEqual({ template_id: "POL-01", projection: "MASKED", format: "CSV", proposal_id: serverProposals[0].proposalId });
  });

  it("Lane R-6: a masked (aiview) session still gets the read-only queue report buttons and no basket", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
    const { reportRequests } = mountTab({ masked: true });
    const strip = await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(screen.queryByRole("region", { name: "Sticky basket bar" })).toBeNull();
    fireEvent.click(within(document.querySelector<HTMLElement>("[data-queue-report-toolbar]")!).getByRole("button", { name: "Report (PDF)" }));
    await waitFor(() => expect(reportRequests).toHaveLength(1));
    expect(reportRequests[0]).toMatchObject({ projection: "MASKED", finding_queue: "expired" });
  });
});

describe("Policy Insights queue columns (Part R section 2.2: hits, install-on, comment preview)", () => {
  const LONG_COMMENT = `${"Temporary access for the vendor migration window, ".repeat(2)}ticket SYN-1234 owner FW-TANGO-04 team`;
  const colHits = makeInsight("i9-col-hits", "I9", "PROVEN", "r701", 701, "RULE-ALPHA-701", {
    evidence: ["Stored schedule has expired."],
    counter: {
      sectionName: "SEC-ALPHA-01", hits: 57, lastHit: "2026-10-01T08:00:00Z", hitSource: "mds", hitsCollectedAt: SNAPSHOT_AT,
      installOn: ["FW-TANGO-01", "FW-TANGO-02", "FW-TANGO-03", "FW-TANGO-04", "FW-TANGO-05"],
    },
  });
  const colNoCounter = makeInsight("i9-col-none", "I9", "PROVEN", "r702", 702, "RULE-ALPHA-702", {
    evidence: ["Stored schedule has expired."],
    counter: { sectionName: "SEC-ALPHA-01", hits: null, lastHit: null, hitSource: null, hitsCollectedAt: null, installOn: ["UNKNOWN"] },
  });
  const colNoDate = makeInsight("i9-col-nodate", "I9", "PROVEN", "r703", 703, "RULE-ALPHA-703", {
    evidence: ["Stored schedule has expired."],
    counter: { sectionName: "SEC-ALPHA-01", hits: 0, lastHit: null, hitSource: "device", hitsCollectedAt: SNAPSHOT_AT, // The server sends an enrolled target as { name, deviceId } (the counter type lists scalars and string lists only).
      installOn: [{ name: "FW-TANGO-02", deviceId: "dev-2" }] as unknown as string[] },
  });
  const broadHits = makeInsight("i6-col-hits", "I6", "PROVEN", "r711", 711, "RULE-ALPHA-711", {
    evidence: ["Any source", "Any destination"],
    counter: { permissivenessLevel: "High", permissivenessScore: 9, hits: 12, lastHit: "2026-11-30T08:00:00Z", hitSource: "device", hitsCollectedAt: SNAPSHOT_AT },
  });
  const broadNone = makeInsight("i6-col-none", "I6", "PROVEN", "r712", 712, "RULE-ALPHA-712", {
    evidence: ["Any source"],
    counter: { permissivenessLevel: "High", permissivenessScore: 8, hits: null, lastHit: null, hitSource: null, hitsCollectedAt: null },
  });
  const disabledLong = makeInsight("i8-col-long", "I8", "PROVEN", "r721", 721, "RULE-ALPHA-721", {
    evidence: ["Rule is disabled."],
    counter: { disabledSinceState: "OBSERVED", observedDisabledSince: "2026-09-03T10:00:00Z", observedDisabledDays: 95, attributionState: "MATCHED", actorName: "USR-ALPHA-01", commentPreview: LONG_COMMENT.slice(0, 120) },
  });
  const disabledNone = makeInsight("i8-col-none", "I8", "PROVEN", "r722", 722, "RULE-ALPHA-722", {
    evidence: ["Rule is disabled."],
    counter: { disabledSinceState: "OBSERVED", observedDisabledSince: "2026-09-03T10:00:00Z", observedDisabledDays: 95, attributionState: "MATCHED", actorName: "USR-ALPHA-01", commentPreview: null },
  });

  it("Expired queue prints hits and last hit as reported, the install-on names (capped), and says plainly when no counter or target is known", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-07T10:00:00Z"));
    try {
      mountTab({ pageFactory: () => buildPage([colHits, colNoCounter, colNoDate]) });
      await screen.findByRole("region", { name: "Action queues" });
      fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
      const table = screen.getByRole("table", { name: "Policy insights" });
      expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(expect.arrayContaining(
        ["Hits & last hit, as the manager reports them", "Install-on"]));
      const rows = Array.from(table.querySelectorAll("tbody tr"));
      const row = (num: string) => rows.find(r => r.textContent?.includes(`#${num} `))!;
      // A rule with a counter: the manager's own number and date, its source and collection time.
      const withCounter = row("701");
      expect(withCounter.querySelector('[data-field="queueHits"]')).toHaveTextContent("Hits: 57 · Last hit:");
      expect(withCounter.querySelector('[data-field="queueHits"]')).toHaveTextContent("Management server counter · collected");
      expect(withCounter.querySelector('[data-field="queueInstallOn"]')).toHaveTextContent("FW-TANGO-01, FW-TANGO-02, FW-TANGO-03");
      expect(withCounter.querySelector('[data-field="queueInstallOn"]')).toHaveTextContent("+2 more");
      expect(withCounter.querySelector('[data-field="queueInstallOn"]')).not.toHaveTextContent("FW-TANGO-04");
      // A rule whose counter was not returned and whose install-on the snapshot does not resolve: words, never blank or zero.
      const none = row("702");
      expect(none.querySelector('[data-field="queueHits"]')).toHaveTextContent("no counter returned");
      expect(none.querySelector('[data-field="queueHits"]')).not.toHaveTextContent("Hits: 0");
      expect(none.querySelector('[data-field="queueInstallOn"]')).toHaveTextContent("UNKNOWN");
      // A returned zero is the manager's zero; the missing date is said plainly.
      const zero = row("703");
      expect(zero.querySelector('[data-field="queueHits"]')).toHaveTextContent("Hits: 0 · Last hit: no last-hit date returned");
      expect(zero.querySelector('[data-field="queueHits"]')).toHaveTextContent("Firewall counters, summed over the targets");
      expect(zero.querySelector('[data-field="queueInstallOn"]')).toHaveTextContent("FW-TANGO-02");
      // Every existing column stays.
      expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(expect.arrayContaining(["Rule", "Layer / section", "Schedule & evidence", "Status"]));
    } finally {
      vi.useRealTimers();
    }
  });

  it("Broad queue prints the hits column, and the no-counter case in words", async () => {
    mountTab({ pageFactory: () => buildPage([broadHits, broadNone, i13Member]) });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(expect.arrayContaining(
      ["Rule", "Breadth / member evidence", "Hits & last hit, as the manager reports them", "Grade & usage"]));
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    const row = (num: string) => rows.find(r => r.textContent?.includes(`#${num} `))!;
    expect(row("711").querySelector('[data-field="queueHits"]')).toHaveTextContent("Hits: 12 · Last hit:");
    expect(row("712").querySelector('[data-field="queueHits"]')).toHaveTextContent("no counter returned");
    // A member-only finding has no counter of its own: neither a hit count nor a zero.
    expect(row("502").querySelector('[data-field="queueHits"]')).not.toHaveTextContent(/Hits:|no counter returned/);
  });

  it("Disabled queue prints the comment shortened with the whole text in the tooltip, and a dash for a rule without one", async () => {
    mountTab({ pageFactory: () => buildPage([disabledLong, disabledNone]) });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="disabled"]')!);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(within(table).getAllByRole("columnheader").map(h => h.textContent)).toEqual(expect.arrayContaining(
      ["Rule", "Layer / section", "Observed disabled since", "Last modifier", "Comment"]));
    const rows = Array.from(table.querySelectorAll("tbody tr"));
    const long = rows.find(r => r.textContent?.includes("#721 "))!.querySelector('[data-field="queueComment"]')!;
    const shown = long.querySelector("p, span")!;
    expect(shown.textContent!.length).toBeLessThanOrEqual(80);
    expect(shown.textContent).toMatch(/…$/);
    expect(shown.getAttribute("title")).toBe(LONG_COMMENT.slice(0, 120).trim());
    const none = rows.find(r => r.textContent?.includes("#722 "))!.querySelector('[data-field="queueComment"]')!;
    expect(none).toHaveTextContent("—");
  });

  it("an AIView-masked Disabled row shows the withheld words, never the comment", async () => {
    const masked = makeInsight("i8-col-masked", "I8", "PROVEN", "r731", 731, "RULE-ALPHA-731", {
      evidence: ["Rule is disabled."],
      counter: { disabledSinceState: "OBSERVED", observedDisabledSince: "2026-09-03T10:00:00Z", observedDisabledDays: 95, attributionState: "MATCHED", actorName: "USR-ALPHA-01", commentPreview: "Withheld in AIView" },
    });
    mountTab({ masked: true, pageFactory: () => buildPage([masked]) });
    await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="disabled"]')!);
    expect(document.querySelector('[data-field="queueComment"]')).toHaveTextContent("Withheld in AIView");
  });

  const I13_COUNTER = {
    dimension: "source", notSeenCoveredDays: 91, coveredDays: 91, rangeStart: "2026-09-01T00:00:00Z", rangeEnd: "2026-11-30T00:00:00Z",
    calendarFacts: { monthEnd: true, quarterEnd: true, yearEnd: false, spanDays: 91 },
    coverageGaps: { PARTIAL_GATEWAYS: 10, RULE_CHANGED: 2, NOT_LOGGED: 3, DEGRADED: 1 },
  } as unknown as PolicyInsight["counter"];

  it("an I13 queue cell says which days it counted, the calendar facts, the no-year-end sentence and the uncounted days (at most three words)", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-07T10:00:00Z"));
    try {
      const withWindow = makeInsight("i13-win", "I13", "SUPPORTED", "r801", 801, "RULE-ALPHA-801", { objectIds: ["obj-1"], evidence: ["Member not seen in covered log window."], counter: I13_COUNTER });
      mountTab({ pageFactory: () => buildPage([withWindow, i13Member]) });
      await screen.findByRole("region", { name: "Action queues" });
      fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="broad"]')!);
      const cell = document.querySelector<HTMLElement>('tr[data-insight-id="i13-win"] [data-unused-member]')!;
      expect(cell).toHaveTextContent("Unused cell member (I13) · not seen 91 of 91 covered log days");
      const lines = Array.from(cell.querySelectorAll("[data-unused-member-line]")).map(n => n.textContent);
      expect(lines).toEqual([
        "Counted window: 2026-09-01 - 2026-11-30, 91 calendar days",
        "Calendar facts: contains a month end, a quarter end; no year end",
        "This window does not contain a year end; a yearly job would not show in it.",
        "10 days not counted: partial gateways; 3 days not counted: rule not logging; 2 days not counted: rule changed +1 more",
      ]);
      // A counter without a window prints today's line only: never "no year end".
      const plain = document.querySelector<HTMLElement>('tr[data-insight-id="i13-mem"] [data-unused-member]')!;
      expect(plain.querySelectorAll("[data-unused-member-line]")).toHaveLength(0);
      expect(plain).not.toHaveTextContent(/year end|calendar/i);
    } finally {
      vi.useRealTimers();
    }
  });
});

it("says in the Unused queue row since when the policy's counters count", async () => {
  mountTab({ pageFactory: () => buildPage([i10Zero, i10Old], { oldestFirstHit: "2026-06-16T08:00:00Z" }) });
  await screen.findByRole("region", { name: "Action queues" });
  fireEvent.click(document.querySelector<HTMLElement>('[data-queue-card="unused"]')!);
  const rows = Array.from(screen.getByRole("table", { name: "Policy insights" }).querySelectorAll("tbody tr"));
  const zero = rows.find(r => r.textContent?.includes("RULE-ALPHA-401"))!, old = rows.find(r => r.textContent?.includes("RULE-ALPHA-402"))!;
  expect(zero).toHaveTextContent("Hits: 0 · Last hit: none since 2026-06-16");
  expect(zero.querySelector('[data-field="zeroHit"]')).toHaveTextContent("The manager reports zero hits and no last-hit date. The oldest hit in this policy's counters is 2026-06-16; use before that date is not visible here.");
  expect(old).toHaveTextContent("Hits: 19 · Last hit:");
  expect(old.querySelector('[data-field="zeroHit"]')).toBeNull();
});
