import { describe, expect, it } from "vitest";
import {
  ACTION_QUEUE_ORDER, LEDGER_NOT_SEEN_WORDING, LEDGER_OBJECT_SUGGESTION, TYPE_SUGGESTION, allInsightsTotal, extraCardCounts, insightHeadline, insightSuggestion,
  isObjectInsight, queueCardSummaries, suggestedActions,
} from "../src/product-modules/policy/policyInsightActions";
import type { InsightGrade, PolicyInsight, PolicyInsightDetail, PolicyInsightsPage } from "../src/auth/adminApi";

/**
 * Policy Insights I11 from the usage ledger (amendment section 12): the object is referenced by rules but was not seen in any of them for
 * at least 90 covered days. Its words differ from the unreferenced-object I11 and the PROVEN one. Synthetic masked names only.
 */
const AT = "2026-12-07T10:00:00Z";
const object = { id: "o1", uid: "u1", name: "OBJ-HOST-07", type: "host" };
const i11 = (grade: InsightGrade, counter: PolicyInsight["counter"] = {}, over: Partial<PolicyInsight> = {}): PolicyInsight => ({
  insightId: `i11-${grade}-${JSON.stringify(counter).length}`, insightType: "I11", evidenceGrade: grade, insightScope: grade === "SUPPORTED" ? "package" : "domain", rules: [], objectIds: ["u1"],
  raiseTo: { evidenceGrade: grade, insightNeeds: "NONE" }, insightCaveats: [], evidence: [], counter, ...over });
const ledger = i11("SUPPORTED", { source: "ledger", rules: 2, minNotSeenCoveredDays: 95, rangeStart: "2026-08-01T00:00:00Z", rangeEnd: "2026-11-29T00:00:00Z", usageReasons: [] },
  { evidence: [LEDGER_NOT_SEEN_WORDING] });
const unreferenced = i11("INDICATED", { usageReasons: [], ruleCount: 0, groupCount: 0 });
const proven = i11("PROVEN", { usageReasons: [] });
const detailOf = (insight: PolicyInsight): PolicyInsightDetail =>
  ({ insight, rules: [], objects: [object], ruleObjects: [], days: 90, collectedAt: AT }) as unknown as PolicyInsightDetail;

describe("the words of an I11 the usage ledger raised", () => {
  it("says the object was not seen in the rules that use it, with the counts and the contract wording", () => {
    expect(insightHeadline(ledger, detailOf(ledger))).toBe(
      "Object OBJ-HOST-07 was not seen in any of the 2 rules that use it for at least 95 covered days. Not seen in the covered period. This is not proof that the object is unused.");
    expect(insightHeadline({ ...ledger, counter: { ...ledger.counter, rules: 1 } }, detailOf(ledger))).toContain("was not seen in the 1 rule that uses it for at least 95 covered days.");
    expect(insightHeadline(ledger)).toMatch(/^This object was not seen in any of the 2 rules/);
  });
  it("never invents a count the row does not carry", () => {
    const bare = { ...ledger, counter: { source: "ledger" } };
    expect(insightHeadline(bare, detailOf(bare))).toBe("Object OBJ-HOST-07 was not seen in any rule that uses it. Not seen in the covered period. This is not proof that the object is unused.");
  });
  it("offers one action that says the object is used and was not seen, with the behaviour warning and the contract caveat", () => {
    const [action, ...rest] = suggestedActions(ledger, detailOf(ledger));
    expect(rest).toEqual([]);
    expect(action.kind).toBe("REMOVE_OBJECT");
    expect(action.effect).toBe("Behaviour may change");
    expect(action.plan).toBe("Remove object OBJ-HOST-07: it is used by 2 rules and was not seen in traffic for at least 95 covered days. Remove it from those rules first.");
    expect(action.caveat).toBe(LEDGER_NOT_SEEN_WORDING);
    expect(action.plan).not.toContain("no stored rule or group");
    expect(insightSuggestion(ledger)).toBe(LEDGER_OBJECT_SUGGESTION);
  });
  it("keeps the unreferenced and the PROVEN words unchanged", () => {
    expect(insightHeadline(proven, detailOf(proven))).toBe("Object OBJ-HOST-07 is unused: the management's unused-object report lists it and no stored rule or group refers to it.");
    expect(insightHeadline(unreferenced, detailOf(unreferenced))).toContain("has no stored reference from a rule or group");
    expect(suggestedActions(proven, detailOf(proven))[0].plan).toBe("Remove object OBJ-HOST-07: no stored rule or group refers to it.");
    expect(suggestedActions(unreferenced, detailOf(unreferenced))[0].plan).toBe("Remove object OBJ-HOST-07: no stored rule or group refers to it.");
    expect(insightSuggestion(unreferenced)).toBe(TYPE_SUGGESTION.I11);
    expect(insightSuggestion(proven)).toBe(TYPE_SUGGESTION.I11);
  });
});

describe("the Objects card counts a ledger I11 as one row", () => {
  const rows = [ledger, unreferenced, proven, { ...ledger, insightId: "i11-ne", evidenceGrade: "NOT_EVALUABLE" as const }];
  const page = (insights: PolicyInsight[]): PolicyInsightsPage => ({ vendor: "CP", supported: true, insights, total: insights.length, page: 0, pageSize: 200, days: 180, complete: true, collectedAt: AT,
    counts: { rules: 100, decided: 0, upToWithLogs: 0, logResolvable: 0, collectionResolvable: 0, notResolvable: 0, notReadable: 0, waiting: 0, notDecidable: [], waitingRules: [], hitsCollected: 90, hitsMissing: 10, disabledRules: 0, outsideSecurityRules: 0 },
    byType: {}, byGrade: {}, notEvaluable: [] });
  it("counts the object rows the card opens, and the total stays the sum of the cards", () => {
    expect(rows.filter(isObjectInsight)).toHaveLength(4);
    const extra = extraCardCounts(rows);
    expect(extra).toEqual({ objects: 3, notEvaluable: 1 });
    const cards = queueCardSummaries(rows, page(rows), 180);
    expect(ACTION_QUEUE_ORDER.every(slug => cards.find(c => c.slug === slug)!.rowCount === 0)).toBe(true);
    expect(allInsightsTotal(cards, extra)).toBe(rows.length);
  });
});
