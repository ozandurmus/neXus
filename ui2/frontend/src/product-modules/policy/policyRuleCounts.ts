import type { PolicyDistinctRuleEntry, PolicyDistinctRules, PolicyMetadata } from "../../modules/policy/api";
import { relativeAge } from "../../ui-kit/time";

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

/** Said under a vendor group whose distinct rules are fewer than the stored ones. */
export const SHARED_RULES_SENTENCE = "Rules shared between packages or inherited by device groups are stored once per package, so the stored total is higher than the number of distinct rules.";

const DISTINCT_VENDOR_LABEL: Readonly<Record<string, string>> = { CP: "Check Point", PAN: "Palo Alto" };
const DISTINCT_REASON_WORDS: Readonly<Record<string, string>> = {
  COUNT_FAILED: "the counting pass failed", INCONSISTENT: "the distinct count is larger than the stored count",
};
const reasonWords = (reason: string | null | undefined) => (reason && DISTINCT_REASON_WORDS[reason]) || "no reason given";

export interface DistinctRuleLine {
  /** The vendor group (CP, PAN) or "" for the one line that says nothing is counted. */
  readonly vendor: string;
  readonly text: string;
  /** True when this group's distinct rules (plus those without an id) are fewer than the stored ones: the fixed sentence goes under it. */
  readonly shared: boolean;
}

const sumOf = (entries: readonly PolicyDistinctRuleEntry[], pick: (entry: PolicyDistinctRuleEntry) => number | null) =>
  entries.reduce((total, entry) => total + (pick(entry) ?? 0), 0);

/**
 * The distinct rules per vendor group, from the catalog's `distinctRules`: "<N> distinct access rules · <M> distinct NAT rules on
 * <K> management servers (counted 3 h ago)". Access and NAT stay apart; other rulebases are named, never added. Nothing counted yet
 * reads "being prepared"; a group whose entries are UNKNOWN or disagree (a distinct count above the stored count) reads UNKNOWN with the
 * reason in words, never a number. Rules without a stored rule id are named beside the count, never merged into it.
 */
export function distinctRuleLines(distinct: PolicyDistinctRules | undefined, now: Date): DistinctRuleLine[] {
  if (!distinct) return [];
  if (distinct.state === "NOT_COUNTED_YET") return [{ vendor: "", text: "Distinct rules: distinct count being prepared", shared: false }];
  if (distinct.state !== "COUNTED") return [{ vendor: "", text: `Distinct rules: distinct count UNKNOWN (${reasonWords(distinct.reason)})`, shared: false }];
  const lines: DistinctRuleLine[] = [];
  for (const vendor of [...new Set(distinct.sources.map(entry => entry.vendor))].sort()) {
    const label = DISTINCT_VENDOR_LABEL[vendor] ?? "Management server";
    const entries = distinct.sources.filter(entry => entry.vendor === vendor);
    const bad = entries.find(entry => entry.state !== "COUNTED" || entry.distinct === null || entry.stored === null
      || entry.distinct + (entry.withoutRuleId ?? 0) > entry.stored);
    if (bad) {
      const reason = bad.state !== "COUNTED" ? bad.reason : "INCONSISTENT";
      lines.push({ vendor, text: `${label}: distinct count UNKNOWN (${reasonWords(reason)})`, shared: false });
      continue;
    }
    const servers = new Set(entries.map(entry => entry.sourceId)).size;
    const of = (kind: PolicyDistinctRuleEntry["rulebase"]) => entries.filter(entry => entry.rulebase === kind);
    const part = (kind: PolicyDistinctRuleEntry["rulebase"], noun: string) => {
      const rows = of(kind);
      const count = sumOf(rows, entry => entry.distinct);
      const without = sumOf(rows, entry => entry.withoutRuleId);
      return `${n(count)} distinct ${noun} ${count === 1 ? "rule" : "rules"}${without > 0 ? ` (+${n(without)} without a stored rule id, not merged)` : ""}`;
    };
    const parts = [part("ACCESS", "access"), part("NAT", "NAT")];
    if (of("OTHER").length > 0) parts.push(part("OTHER", "default or implicit"));
    const shared = entries.some(entry => (entry.distinct ?? 0) + (entry.withoutRuleId ?? 0) < (entry.stored ?? 0));
    const state = distinct.lastPassFailed ? " · last recount failed" : distinct.stale ? " · recount pending" : "";
    lines.push({ vendor, shared,
      text: `${label}: ${parts.join(" · ")} on ${servers} management ${servers === 1 ? "server" : "servers"} (counted ${relativeAge(distinct.countedAt, now)})${state}` });
  }
  return lines;
}
