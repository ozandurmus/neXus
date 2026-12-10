import { describe, expect, it } from "vitest";
import type { PolicyDistinctRuleEntry, PolicyDistinctRules } from "../src/modules/policy/api";
import { distinctRuleLines, ruleCountsBrief, ruleCountsOf, ruleCountsText, SHARED_RULES_SENTENCE, sumRuleCounts } from "../src/product-modules/policy/policyRuleCounts";

const policy = (over: Record<string, number | undefined>) => ({ accessRuleCount: 100, inlineLayerRuleCount: 0, natRuleCount: 20, otherRuleCount: 0, inheritedAccessRuleCount: 0, inheritedNatRuleCount: 0, ...over });

describe("rule counts by rulebase (PO 2026-12-09, section 9 item 4)", () => {
  it("counts access and NAT rules apart and never as one total", () => {
    expect(ruleCountsText(sumRuleCounts([policy({}), policy({ accessRuleCount: 50, natRuleCount: 5 })]))).toBe("150 access rules · 25 NAT rules");
    expect(ruleCountsBrief(ruleCountsOf(policy({})))).toBe("100 access · 20 NAT rules");
    expect(ruleCountsText(sumRuleCounts([policy({ accessRuleCount: 1, natRuleCount: 1 })]))).toBe("1 access rule · 1 NAT rule");
  });

  it("names the inline-layer part, the other rulebases and the inherited part when there are any", () => {
    const counts = sumRuleCounts([policy({ accessRuleCount: 59654, inlineLayerRuleCount: 3254, natRuleCount: 5573, otherRuleCount: 7, inheritedAccessRuleCount: 40, inheritedNatRuleCount: 2 })]);
    expect(ruleCountsText(counts)).toBe("59,654 access rules (3,254 in inline layers) · 5,573 NAT rules · 7 default or implicit rules");
    expect(ruleCountsText(counts, { inheritedNote: true })).toContain("40 access and 2 NAT inherited from Shared or a parent device group, counted again in every descendant group");
    expect(ruleCountsBrief(counts)).toBe("59,654 access · 5,573 NAT rules · 7 other");
  });

  it("is UNKNOWN when any policy has no count by rulebase, even when it has the legacy single number", () => {
    const uncounted = { ruleCount: 969 } as never;
    expect(ruleCountsOf(uncounted)).toBeUndefined();
    expect(sumRuleCounts([policy({}), uncounted])).toBeUndefined();
    expect(ruleCountsText(undefined)).toBe("rule counts UNKNOWN");
    expect(ruleCountsBrief(undefined)).toBe("rule counts UNKNOWN");
  });
});

describe("distinct rules per management server (PO 2026-12-09, section 9 item 4, findings section 8)", () => {
  const now = new Date("2026-12-10T12:00:00Z");
  const entry = (over: Partial<PolicyDistinctRuleEntry>): PolicyDistinctRuleEntry => ({ sourceId: "src-1", vendor: "CP", rulebase: "ACCESS", state: "COUNTED", reason: null, distinct: 100, stored: 300, withoutRuleId: 0, ...over });
  const counted = (sources: PolicyDistinctRuleEntry[], over: Partial<PolicyDistinctRules> = {}): PolicyDistinctRules =>
    ({ state: "COUNTED", reason: null, countedAt: "2026-12-10T09:00:00Z", stale: false, lastPassFailed: false, sources, ...over });

  it("says nothing before the catalog carries the key", () => {
    expect(distinctRuleLines(undefined, now)).toEqual([]);
  });

  it("COUNTED: access and NAT stay apart, with the servers and the age of the count; the shared-rules sentence only when fewer than stored", () => {
    const lines = distinctRuleLines(counted([entry({}), entry({ rulebase: "NAT", distinct: 10, stored: 10 })]), now);
    expect(lines).toEqual([{ vendor: "CP", shared: true, text: "Check Point: 100 distinct access rules · 10 distinct NAT rules on 1 management server (counted 3 h ago)" }]);
    expect(SHARED_RULES_SENTENCE).toBe("Rules shared between packages or inherited by device groups are stored once per package, so the stored total is higher than the number of distinct rules.");
    expect(distinctRuleLines(counted([entry({ distinct: 300 }), entry({ rulebase: "NAT", distinct: 10, stored: 10 })]), now)[0].shared).toBe(false);
  });

  it("sums the servers of one vendor group, names the other rulebases and the rules without a stored id, and keeps vendors apart", () => {
    const lines = distinctRuleLines(counted([
      entry({ sourceId: "a", distinct: 50, stored: 80 }), entry({ sourceId: "b", distinct: 70, stored: 75, withoutRuleId: 5 }),
      entry({ sourceId: "b", rulebase: "OTHER", distinct: 1, stored: 1 }),
      entry({ sourceId: "p", vendor: "PAN", distinct: 7, stored: 9 }),
    ]), now);
    expect(lines.map(line => line.text)).toEqual([
      "Check Point: 120 distinct access rules (+5 without a stored rule id, not merged) · 0 distinct NAT rules · 1 distinct default or implicit rule on 2 management servers (counted 3 h ago)",
      "Palo Alto: 7 distinct access rules · 0 distinct NAT rules on 1 management server (counted 3 h ago)",
    ]);
    expect(lines[0].shared).toBe(true);
  });

  it("NOT_COUNTED_YET reads being prepared; UNKNOWN reads the reason in words; neither shows a number", () => {
    expect(distinctRuleLines({ state: "NOT_COUNTED_YET", reason: null, countedAt: null, stale: false, lastPassFailed: false, sources: [] }, now))
      .toEqual([{ vendor: "", shared: false, text: "Distinct rules: distinct count being prepared" }]);
    expect(distinctRuleLines({ state: "UNKNOWN", reason: "COUNT_FAILED", countedAt: null, stale: false, lastPassFailed: true, sources: [] }, now))
      .toEqual([{ vendor: "", shared: false, text: "Distinct rules: distinct count UNKNOWN (the counting pass failed)" }]);
  });

  it("INCONSISTENT: a distinct count above the stored count, or an entry the server marked UNKNOWN, is UNKNOWN, never a fact", () => {
    const above = distinctRuleLines(counted([entry({ distinct: 301, stored: 300 })]), now);
    expect(above).toEqual([{ vendor: "CP", shared: false, text: "Check Point: distinct count UNKNOWN (the distinct count is larger than the stored count)" }]);
    const withoutId = distinctRuleLines(counted([entry({ distinct: 300, stored: 300, withoutRuleId: 1 })]), now);
    expect(withoutId[0].text).toContain("UNKNOWN");
    const marked = distinctRuleLines(counted([entry({ state: "UNKNOWN", reason: "INCONSISTENT", distinct: null, stored: null, withoutRuleId: null })]), now);
    expect(marked[0].text).toBe("Check Point: distinct count UNKNOWN (the distinct count is larger than the stored count)");
  });

  it("says when the count is older than the snapshots or the latest recount failed", () => {
    expect(distinctRuleLines(counted([entry({})], { stale: true }), now)[0].text).toMatch(/\(counted 3 h ago\) · recount pending$/);
    expect(distinctRuleLines(counted([entry({})], { stale: true, lastPassFailed: true }), now)[0].text).toMatch(/\(counted 3 h ago\) · last recount failed$/);
  });
});
