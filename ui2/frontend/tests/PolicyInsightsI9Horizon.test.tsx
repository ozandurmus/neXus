import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ThemeProvider } from "@mui/material/styles";
import { m3Theme } from "../src/theme/m3Theme";
import { resetSharedApiCache } from "../src/auth/apiClient";
import { PolicyInsightsTab } from "../src/product-modules/policy/PolicyInsightsTab";
import {
  buildBasketItem, i9HorizonDays, i9SubKind, matchesQueueSubFilter, queueCardSummaries, queueSubFilters, policyWarningWords,
} from "../src/product-modules/policy/policyInsightActions";
import type { InsightGrade, InsightType, PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights I9: "expiring" follows the stored expiring horizon (1 to 90 days, default 14). A rule that only ends inside the
 * horizon is never "Already expired"; every word that names the horizon names the row's own number, never a fixed 14.
 * Synthetic masked names only.
 */
const SNAPSHOT_AT = "2026-12-07T10:00:00Z";
const sentence = (days: number) => `Stored schedule expires within ${days} ${days === 1 ? "day" : "days"}.`;

function insight(id: string, type: InsightType, grade: InsightGrade, ruleId: string, number: number, over: Partial<PolicyInsight> = {}): PolicyInsight {
  return {
    insightId: id, insightType: type, evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId, number, name: `RULE-ALPHA-${String(number).padStart(3, "0")}`, insightRole: "subject" }],
    objectIds: [], raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence: [], counter: {}, ...over,
  };
}
/** No explicit sub-kind: the evidence sentence alone (an older service) must classify the row. */
const soon30 = insight("i9-soon-30", "I9", "PROVEN", "r120", 120, { evidence: [sentence(30)] });
/** The current service: sub-kind and horizon on the counter. */
const soon30Counter = insight("i9-soon-30c", "I9", "PROVEN", "r121", 121, { evidence: [sentence(30)], counter: { scheduleSubKind: "EXPIRING_14D", expiringHorizonDays: 30 } });
const ended = insight("i9-ended", "I9", "PROVEN", "r42", 42, { evidence: ["Stored schedule has expired."], counter: { scheduleSubKind: "EXPIRED", expiringHorizonDays: null } });
const endedNoCounter = insight("i9-ended-old", "I9", "PROVEN", "r43", 43, { evidence: ["Stored schedule has expired."] });
const unknown = insight("i9-unk", "I9", "NOT_EVALUABLE", "r130", 130, { evidence: ["Schedule evidence is incomplete."] });

function page(insights: PolicyInsight[], over: Partial<PolicyInsightsPage> = {}): PolicyInsightsPage {
  return {
    vendor: "CP", supported: true, insights, total: insights.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: SNAPSHOT_AT,
    counts: { rules: 100, decided: 0, upToWithLogs: 0, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [], hitsCollected: 100, hitsMissing: 0, disabledRules: 0, outsideSecurityRules: 0 },
    byType: { I9: insights.length }, byGrade: { PROVEN: insights.length, SUPPORTED: 0, INDICATED: 0, NOT_ESTABLISHED: 0, NOT_EVALUABLE: 0 },
    notEvaluable: [], ...over,
  } as PolicyInsightsPage;
}

describe("the I9 sub-kind and the row's horizon", () => {
  it("files a rule that ends inside a non-default horizon as expiring, from the sentence alone", () => {
    expect(i9SubKind(soon30)).toBe("EXPIRING_14D");
    expect(i9HorizonDays(soon30)).toBe(30);
    expect(i9HorizonDays(soon30Counter)).toBe(30);
    expect(i9SubKind(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(1)] }))).toBe("EXPIRING_14D");
    expect(i9SubKind(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(90)] }))).toBe("EXPIRING_14D");
  });
  it("keeps an ended rule expired, with no horizon", () => {
    expect(i9SubKind(ended)).toBe("EXPIRED");
    expect(i9SubKind(endedNoCounter)).toBe("EXPIRED");
    expect(i9SubKind(insight("x", "I9", "PROVEN", "r1", 1, { evidence: ["Stored schedule expires within 91 days."] }))).toBe("EXPIRED");
    expect(i9HorizonDays(ended)).toBeNull();
    expect(i9HorizonDays(unknown)).toBeNull();
    expect(i9SubKind(unknown)).toBe("SCHEDULE_UNKNOWN");
  });
  it("prefers the counter over the sentence and ignores an implausible counter", () => {
    expect(i9HorizonDays(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(30)], counter: { expiringHorizonDays: 7 } }))).toBe(7);
    expect(i9HorizonDays(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(30)], counter: { expiringHorizonDays: 0 } }))).toBe(30);
    expect(i9HorizonDays(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(30)], counter: { expiringHorizonDays: 2.5 } }))).toBe(30);
  });
});

describe("the queue words at a non-default horizon", () => {
  const all = [soon30, soon30Counter, ended, unknown];
  it("names the page's horizon in the sub-filter and puts the row under it, not under Already expired", () => {
    const options = queueSubFilters("expired", all, page(all, { expiringHorizonDays: 30 }));
    expect(options.map(o => o.label)).toEqual(["Already expired", "Expiring ≤ 30 d", "Schedule unknown", "Expired or expiring"]);
    expect(options.map(o => o.count)).toEqual([1, 2, 1, 3]);
    expect(options[1].whatItCounts).toBe("rules expiring within 30 days");
    expect(matchesQueueSubFilter(soon30, "expired", "expired", SNAPSHOT_AT)).toBe(false);
    expect(matchesQueueSubFilter(soon30, "expired", "expiring_14d", SNAPSHOT_AT)).toBe(true);
  });
  it("words the sub-filter from the page when no expiring row is on it", () => {
    const options = queueSubFilters("expired", [ended], page([ended], { expiringHorizonDays: 7 }));
    expect(options[1]).toMatchObject({ id: "expiring_14d", label: "Expiring ≤ 7 d", count: 0, whatItCounts: "rules expiring within 7 days" });
  });
  it("falls back to the rows and then to neutral words, never to a fixed 14", () => {
    expect(queueSubFilters("expired", [soon30], page([soon30]))[1].label).toBe("Expiring ≤ 30 d");
    const neutral = queueSubFilters("expired", [ended], page([ended]))[1];
    expect(neutral.label).toBe("Expiring within the expiring horizon");
    expect(neutral.label).not.toContain("14");
  });
  it("names the horizon on the queue card", () => {
    const card = queueCardSummaries(all, page(all, { expiringHorizonDays: 30 }), 180).find(c => c.slug === "expired")!;
    expect(card.breakdown).toBe("1 ended · 2 expiring ≤ 30 d · +1 schedule unknown");
    expect(card.count).toBe(3);
    expect(card.whatItCounts).toContain("2 expiring ≤ 30 d;");
    expect(card.whatItCounts).not.toContain("14");
  });
  it("keeps today's words at the default horizon", () => {
    const options = queueSubFilters("expired", [ended], page([ended], { expiringHorizonDays: 14 }));
    expect(options[1]).toMatchObject({ label: "Expiring ≤ 14 d", whatItCounts: "rules expiring within 14 days" });
  });
});

describe("the basket words at a non-default horizon", () => {
  it("says 30 in the plan and the warning, and warns instead of offering a removal of an ended schedule", () => {
    for (const row of [soon30, soon30Counter]) {
      const item = buildBasketItem(row, "DISABLE_RULE", { snapshotAt: SNAPSHOT_AT, queue: "expired" });
      expect(item.plan).toContain("stored schedule expires within 30 days");
      expect(item.plan).not.toContain("14");
      expect(item.policyWarnings).toContain("SCHEDULE_NOT_YET_EXPIRED");
      expect(item.warningText).toContain("expires within 30 days");
      expect(item.warningText).not.toContain("14");
    }
    expect(policyWarningWords("SCHEDULE_NOT_YET_EXPIRED", soon30)).toBe("Stored schedule has not ended yet (expires within 30 days).");
    expect(policyWarningWords("SCHEDULE_NOT_YET_EXPIRED")).toBe("Stored schedule has not ended yet (expires within the expiring horizon).");
  });
  it("uses neutral words when the row names no horizon", () => {
    const bare = insight("x", "I9", "PROVEN", "r1", 1, { evidence: ["Stored schedule has expired."], counter: { scheduleSubKind: "EXPIRING_14D" } });
    const item = buildBasketItem(bare, "DISABLE_RULE", { snapshotAt: SNAPSHOT_AT, queue: "expired" });
    expect(item.plan).toContain("within the expiring horizon");
    expect(item.plan).not.toContain("14");
  });
  it("keeps the default horizon's words", () => {
    const item = buildBasketItem(insight("x", "I9", "PROVEN", "r1", 1, { evidence: [sentence(14)] }), "DISABLE_RULE", { snapshotAt: SNAPSHOT_AT, queue: "expired" });
    expect(item.plan).toContain("stored schedule expires within 14 days");
    expect(item.warningText).toContain("expires within 14 days");
  });
});

describe("the Insights tab at horizon 30", () => {
  afterEach(() => { cleanup(); resetSharedApiCache(); vi.unstubAllGlobals(); vi.restoreAllMocks(); window.localStorage.clear(); });
  function mount(body: PolicyInsightsPage) {
    vi.stubGlobal("fetch", vi.fn(async (rawUrl: string) => {
      const u = new URL(String(rawUrl), "http://localhost");
      if (u.pathname === "/session/status") return new Response(JSON.stringify({ csrf_token: "csrf-synth-i9" }), { status: 200 });
      if (u.pathname.endsWith("/proposals")) return new Response(JSON.stringify({ proposals: [], proposalsNote: "", may_write: true, may_approve: true }), { status: 200 });
      return new Response(JSON.stringify(body), { status: 200 });
    }));
    render(<ThemeProvider theme={m3Theme}><PolicyInsightsTab policy="pol-1" policyName="PKG-ALPHA-01" openRule={vi.fn()} /></ThemeProvider>);
  }
  it("shows the expiring row under 'Expiring ≤ 30 d' with a chip that says 30, and the Expired view without it", async () => {
    const rows = [soon30, ended];
    mount(page(rows, { expiringHorizonDays: 30 }));
    const strip = await screen.findByRole("region", { name: "Action queues" });
    expect(strip.querySelector('[data-queue-card="expired"]')).toHaveTextContent("1 expiring ≤ 30 d");
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    // The card opens every row its count counts: the ended rule and the expiring one.
    expect(screen.getByRole("table", { name: "Policy insights" })).toHaveTextContent("#120 RULE-ALPHA-120");
    fireEvent.click(document.querySelector<HTMLElement>('[data-subfilter="expired"]')!);
    const expiredTable = screen.getByRole("table", { name: "Policy insights" });
    expect(expiredTable).toHaveTextContent("#42 RULE-ALPHA-042");
    expect(expiredTable).not.toHaveTextContent("#120 RULE-ALPHA-120");
    const sub = document.querySelector<HTMLElement>('[data-subfilter="expiring_14d"]')!;
    expect(sub).toHaveTextContent("Expiring ≤ 30 d");
    fireEvent.click(sub);
    const table = screen.getByRole("table", { name: "Policy insights" });
    expect(table).toHaveTextContent("#120 RULE-ALPHA-120");
    expect(table).not.toHaveTextContent("#42 RULE-ALPHA-042");
    expect(within(table).getByText("Expiring ≤ 30 d · PROVEN")).toBeInTheDocument();
    expect(table).not.toHaveTextContent("14");
  });
  it("words the sub-filter from the page when zero rows expire", async () => {
    mount(page([ended], { expiringHorizonDays: 7 }));
    const strip = await screen.findByRole("region", { name: "Action queues" });
    fireEvent.click(strip.querySelector<HTMLElement>('[data-queue-card="expired"]')!);
    expect(document.querySelector<HTMLElement>('[data-subfilter="expiring_14d"]')).toHaveTextContent("Expiring ≤ 7 d");
  });
});
