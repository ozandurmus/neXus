import { describe, expect, it } from "vitest";
import {
  ACTION_QUEUE_ORDER, allInsightsTotal, extraCardCounts, isObjectInsight, matchesQueueSubFilter, defaultSubFilter, queueCardSummaries, queueRows, unusedSubKind,
} from "../src/product-modules/policy/policyInsightActions";
import { insightsQueueForFinding } from "../src/product-modules/policy/policyInsightsDeepLink";
import { policyTabFromSlug } from "../src/product-modules/policy/PolicyScreen";
import { rewriteLegacyRoute } from "../src/app-shell/legacyRoutes";
import type { InsightGrade, InsightType, PolicyInsight, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * One screen, one count per finding (PO 2026-12-09, design section 9 items 2 and 3): every card counts the rows its default view lists,
 * the cards and the two extra cards (objects, not evaluated) partition the loaded rows, and All insights is their sum. Synthetic masked names only.
 */
const AT = "2026-12-07T10:00:00Z";
function row(id: string, type: InsightType, grade: InsightGrade, number: number, counter: PolicyInsight["counter"] = {}, evidence: string[] = []): PolicyInsight {
  return { insightId: id, insightType: type, evidenceGrade: grade, insightScope: "package",
    rules: [{ ruleId: `r${number}`, number, name: `RULE-ALPHA-${String(number).padStart(3, "0")}`, insightRole: "subject" }],
    objectIds: [], raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence, counter };
}
const object = (id: string, type: "I11" | "I12", grade: InsightGrade): PolicyInsight => ({ ...row(id, type, grade, 0), rules: [], objectIds: ["u1"] });
const rows: PolicyInsight[] = [
  row("i1", "I1", "PROVEN", 1), row("i2", "I2", "PROVEN", 2), row("i3", "I3", "PROVEN", 3, { coverAction: "SAME" }), row("i4a", "I4", "PROVEN", 4), row("i4b", "I4", "PROVEN", 5), row("i3ne", "I3", "NOT_EVALUABLE", 6),
  row("i5", "I5", "PROVEN", 7, { mergeResult: "MERGE_CANDIDATE" }), row("i7a", "I7", "PROVEN", 8, { reorderResult: "SAFE" }), row("i7b", "I7", "PROVEN", 9, { reorderResult: "SAFE_INSPECTION_CHANGES" }), row("i7ne", "I7", "NOT_EVALUABLE", 10),
  row("i6", "I6", "PROVEN", 11), row("i13", "I13", "SUPPORTED", 12), row("i14", "I14", "SUPPORTED", 13),
  row("i8", "I8", "PROVEN", 14), row("i8ne", "I8", "NOT_EVALUABLE", 15),
  row("i9a", "I9", "PROVEN", 16, { scheduleSubKind: "EXPIRED" }), row("i9b", "I9", "PROVEN", 17, { scheduleSubKind: "EXPIRING_14D", expiringHorizonDays: 14 }), row("i9u", "I9", "NOT_EVALUABLE", 18, { scheduleSubKind: "SCHEDULE_UNKNOWN" }),
  row("i10a", "I10", "SUPPORTED", 19, { hits: 0, lastHit: null, hitSource: "mds" }), row("i10b", "I10", "SUPPORTED", 20, { hits: 7, lastHit: "2026-01-01T00:00:00Z", hitSource: "mds" }),
  object("i11", "I11", "PROVEN"), object("i11ne", "I11", "NOT_EVALUABLE"), object("i12", "I12", "PROVEN"),
];
const page = (insights: PolicyInsight[]): PolicyInsightsPage => ({ vendor: "CP", supported: true, insights, total: insights.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: AT,
  counts: { rules: 100, decided: 0, upToWithLogs: 0, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [], hitsCollected: 90, hitsMissing: 10, disabledRules: 0, outsideSecurityRules: 0 },
  byType: {}, byGrade: {}, notEvaluable: [] });

describe("every card count is the number of rows it opens", () => {
  const cards = queueCardSummaries(rows, page(rows), 180);
  it("counts the default view of each queue, with not-evaluable findings kept out of the count", () => {
    for (const slug of ACTION_QUEUE_ORDER) {
      const card = cards.find(c => c.slug === slug)!;
      const opened = rows.filter(i => matchesQueueSubFilter(i, slug, defaultSubFilter(slug), AT));
      expect(card.rowCount, slug).toBe(opened.length);
      expect(card.count, slug).toBe(opened.length);
      expect(queueRows(slug, rows, AT).map(i => i.insightId), slug).toEqual(opened.map(i => i.insightId));
      expect(opened.every(i => i.evidenceGrade !== "NOT_EVALUABLE"), slug).toBe(true);
    }
    expect(Object.fromEntries(cards.map(c => [c.slug, c.count]))).toEqual({ expired: 2, disabled: 1, shadowed: 5, unused: 2, broad: 3, reorder: 3 });
  });
  it("makes Shadowed the redundant, conflicting and partly shadowed rows together, not a second narrower number", () => {
    const shadowed = cards.find(c => c.slug === "shadowed")!;
    expect(shadowed.breakdown).toContain("2 redundant · 1 conflict · 2 partial");
    expect(shadowed.count).toBe(5);
  });
  it("makes All insights the sum of the cards: six queues, objects and not evaluated are one partition of the rows", () => {
    const extra = extraCardCounts(rows);
    expect(extra).toEqual({ objects: 2, notEvaluable: 5 });
    expect(allInsightsTotal(cards, extra)).toBe(rows.length);
    expect(rows.filter(isObjectInsight)).toHaveLength(3);
  });
});

describe("unused is judged from the manager's own counter", () => {
  it("separates zero hits with no last-hit date from a last hit older than the threshold", () => {
    expect(unusedSubKind(rows.find(i => i.insightId === "i10a")!)).toBe("ZERO_HITS");
    expect(unusedSubKind(rows.find(i => i.insightId === "i10b")!)).toBe("OLD_LAST_HIT");
    // Zero hits with a recorded last hit is judged by that date, not as "zero hits".
    expect(unusedSubKind(row("x", "I10", "SUPPORTED", 21, { hits: 0, lastHit: "2026-01-01T00:00:00Z", level: "zero" }))).toBe("OLD_LAST_HIT");
  });
  it("groups an old last hit by its age at the counter collection; a row without a hit date is in neither group", () => {
    const old = (lastHit: string) => row("x", "I10", "SUPPORTED", 22, { hits: 3, lastHit, hitsCollectedAt: AT });
    const groupsOf = (i: PolicyInsight) => ["no_hit_180d", "no_hit_90d"].filter(sub => matchesQueueSubFilter(i, "unused", sub, AT));
    expect(groupsOf(old("2026-06-10T10:00:00Z"))).toEqual(["no_hit_180d"]);
    expect(groupsOf(old("2026-06-11T10:00:00Z"))).toEqual(["no_hit_90d"]);
    expect(groupsOf(old("2026-11-01T10:00:00Z"))).toEqual([]);
    expect(groupsOf(rows.find(i => i.insightId === "i10a")!)).toEqual([]);
  });
  it("says plainly that no counter was returned and carries no hedge wording on the Unused card", () => {
    const card = queueCardSummaries(rows, page(rows), 180).find(c => c.slug === "unused")!;
    expect(card.breakdown).toBe("by the manager's last-hit date · +10 no counter returned");
    expect(`${card.breakdown} ${card.whatItCounts}`).not.toMatch(/INDICATED|window|not proven|unknown/i);
    expect(card.whatItCounts).toContain("older than 180 d, or no hit recorded");
    const none = { ...page([]), counts: { ...page([]).counts!, hitsCollected: 0, hitsMissing: 412 } };
    const empty = queueCardSummaries([], none, 180).find(c => c.slug === "unused")!;
    expect(empty.count).toBeNull();
    expect(empty.breakdown).toContain("No counter returned by the manager");
  });
});

describe("Hygiene is merged into Insights", () => {
  it("lands the old Hygiene address on Policy Insights, in the slug and in the legacy route", () => {
    expect(policyTabFromSlug("hygiene")).toBe("Policy Insights");
    expect(rewriteLegacyRoute("?screen=policy&tab=hygiene&policy_id=p1")).toBe("screen=policy&tab=insights&policy_id=p1");
  });
  it("opens the queue that holds a finding class of the old vocabulary", () => {
    expect(insightsQueueForFinding("shadowed")).toBe("shadowed");
    expect(insightsQueueForFinding("conflict")).toBe("shadowed");
    expect(insightsQueueForFinding("unused")).toBe("unused");
    expect(insightsQueueForFinding("expired")).toBe("expired");
    expect(insightsQueueForFinding("disabled")).toBe("disabled");
    expect(insightsQueueForFinding("broad")).toBe("broad");
    expect(insightsQueueForFinding("unknown")).toBe("all");
    expect(insightsQueueForFinding("")).toBe("all");
  });
});
