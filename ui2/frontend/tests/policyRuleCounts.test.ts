import { describe, expect, it } from "vitest";
import { ruleCountsBrief, ruleCountsOf, ruleCountsText, sumRuleCounts } from "../src/product-modules/policy/policyRuleCounts";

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
