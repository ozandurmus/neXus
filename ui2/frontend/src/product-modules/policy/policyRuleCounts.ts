import type { PolicyMetadata } from "../../modules/policy/api";

/**
 * Rule counts by rulebase (PO 2026-12-09, amendment section 9 item 4). The stored rules of a policy are not one list: access/security
 * rules (inline layers included) and NAT rules are counted apart wherever a count is shown, and the other rulebases (default,
 * implicit, not evaluated) are named when there are any. A policy the API did not count by rulebase is UNKNOWN, never a mixed total.
 */
export interface RuleCountTotals {
  readonly access: number; readonly inlineLayer: number; readonly nat: number; readonly other: number;
  readonly inheritedAccess: number; readonly inheritedNat: number;
}

type Counted = Pick<PolicyMetadata, "accessRuleCount" | "inlineLayerRuleCount" | "natRuleCount" | "otherRuleCount" | "inheritedAccessRuleCount" | "inheritedNatRuleCount">;

/** The counts of one policy, or undefined when the API did not count it by rulebase. */
export function ruleCountsOf(policy: Counted): RuleCountTotals | undefined {
  if (policy.accessRuleCount === undefined || policy.natRuleCount === undefined) return undefined;
  return { access: policy.accessRuleCount, inlineLayer: policy.inlineLayerRuleCount ?? 0, nat: policy.natRuleCount, other: policy.otherRuleCount ?? 0,
    inheritedAccess: policy.inheritedAccessRuleCount ?? 0, inheritedNat: policy.inheritedNatRuleCount ?? 0 };
}

/** The sum over policies; undefined as soon as one policy has no counts (an unknown part makes the sum unknown). */
export function sumRuleCounts(policies: readonly Counted[]): RuleCountTotals | undefined {
  let total: RuleCountTotals = { access: 0, inlineLayer: 0, nat: 0, other: 0, inheritedAccess: 0, inheritedNat: 0 };
  for (const policy of policies) {
    const one = ruleCountsOf(policy);
    if (!one) return undefined;
    total = { access: total.access + one.access, inlineLayer: total.inlineLayer + one.inlineLayer, nat: total.nat + one.nat, other: total.other + one.other,
      inheritedAccess: total.inheritedAccess + one.inheritedAccess, inheritedNat: total.inheritedNat + one.inheritedNat };
  }
  return total;
}

const n = (value: number) => value.toLocaleString("en-US");

/**
 * "59,654 access rules (3,254 in inline layers) · 5,573 NAT rules", plus "· N default or implicit rules" when there are any.
 * `inheritedNote` adds, for Palo Alto, how many of them a device group carries from Shared or a parent group: such a rule is
 * stored in every descendant group, so a sum over device groups counts it once per group. UNKNOWN when not counted by rulebase.
 */
export function ruleCountsText(counts: RuleCountTotals | undefined, options: { readonly inheritedNote?: boolean } = {}): string {
  if (!counts) return "rule counts UNKNOWN";
  const parts = [`${n(counts.access)} access ${counts.access === 1 ? "rule" : "rules"}${counts.inlineLayer > 0 ? ` (${n(counts.inlineLayer)} in inline layers)` : ""}`,
    `${n(counts.nat)} NAT ${counts.nat === 1 ? "rule" : "rules"}`];
  if (counts.other > 0) parts.push(`${n(counts.other)} default or implicit ${counts.other === 1 ? "rule" : "rules"}`);
  if (options.inheritedNote && (counts.inheritedAccess > 0 || counts.inheritedNat > 0))
    parts.push(`${n(counts.inheritedAccess)} access and ${n(counts.inheritedNat)} NAT inherited from Shared or a parent device group, counted again in every descendant group`);
  return parts.join(" · ");
}

/** The short form for a picker or a tree line: "3,000 access · 200 NAT rules"; UNKNOWN when not counted by rulebase. */
export function ruleCountsBrief(counts: RuleCountTotals | undefined): string {
  if (!counts) return "rule counts UNKNOWN";
  return `${n(counts.access)} access · ${n(counts.nat)} NAT rules${counts.other > 0 ? ` · ${n(counts.other)} other` : ""}`;
}
