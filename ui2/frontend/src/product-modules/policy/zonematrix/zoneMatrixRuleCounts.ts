import { ruleCountsBrief, type RuleCountTotals } from "../policyRuleCounts";

/**
 * The rule counts by rulebase of a Zone matrix policy row (PO 2026-12-09, amendment section 9 item 4: screens count access/security
 * rules and NAT rules apart). The API sends `access_rule_count`, `nat_rule_count` and `other_rule_count`, each a number or null when the
 * policy was not counted by rulebase. Any missing or null part is UNKNOWN for the whole row, never 0 and never the mixed `rule_count`.
 */
export interface ZoneMatrixRuleCountFields {
  readonly access_rule_count?: number | null;
  readonly nat_rule_count?: number | null;
  readonly other_rule_count?: number | null;
}

export function zoneMatrixRuleCounts(row: ZoneMatrixRuleCountFields): RuleCountTotals | undefined {
  const { access_rule_count: access, nat_rule_count: nat, other_rule_count: other } = row;
  if (typeof access !== "number" || typeof nat !== "number" || typeof other !== "number") return undefined;
  return { access, nat, other, inlineLayer: 0, inheritedAccess: 0, inheritedNat: 0 };
}

/** "3,000 access · 200 NAT rules" or "rule counts UNKNOWN". */
export function zoneMatrixRuleCountsText(row: ZoneMatrixRuleCountFields): string {
  return ruleCountsBrief(zoneMatrixRuleCounts(row));
}
