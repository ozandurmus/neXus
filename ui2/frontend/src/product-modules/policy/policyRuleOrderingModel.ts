import type { PolicyRuleOrderingCounts, RuleOrderingBlocked, RuleOrderingRecommendation } from "../../auth/adminApi";

export const RULE_ORDERING_HEADING = "Rule ordering recommendation (Flow 12, read-only)";
export const RULE_ORDERING_INTRO =
  "Read-only ordering suggestions combining collected hit counts, official Check Point and Palo Alto Networks documentation, and I7 crossed-rule equivalence checks. No automatic reorder is performed and no device is changed.";

export const CATEGORY_LABEL: Record<string, string> = {
  UNSHADOW_PARTIAL: "Specific before general (I4)",
  HIGH_HIT_PROMOTE: "High hit count below lower",
  UNKNOWN: "Unknown",
};

export const RESULT_LABEL: Record<string, string> = {
  SAFE: "SAFE (no behaviour change)",
  SAFE_INSPECTION_CHANGES: "SAFE (verdict preserved; inspection changes)",
  UNKNOWN: "UNKNOWN",
};

export const BLOCKER_LABEL: Record<string, string> = {
  UNSAFE_DIFFERENT_EFFECT: "Blocked: conflicts with an earlier rule",
  ANCHOR_BLOCKED: "Blocked: crosses a fixed anchor rule",
  CROSSES_SECTION: "Blocked: crosses a section or layer boundary",
  NOT_PROVEN: "Blocked: analysis budget reached (NOT_PROVEN)",
  UNKNOWN: "Blocked: UNKNOWN",
};

export function resultTone(result: string): "success" | "warning" | "default" {
  if (result === "SAFE") return "success";
  if (result === "SAFE_INSPECTION_CHANGES") return "warning";
  return "default";
}

export function formatHits(hits: number | null): string {
  return hits === null ? "UNKNOWN" : hits.toLocaleString("en-US");
}

export function formatDelta(delta: number | null): string {
  if (delta === null) return "UNKNOWN";
  return delta > 0 ? `+${delta.toLocaleString("en-US")}` : delta.toLocaleString("en-US");
}

export function exclusionSummary(counts: PolicyRuleOrderingCounts): string {
  const parts: string[] = [];
  if (counts.excludedDisabled > 0) parts.push(`${counts.excludedDisabled} disabled`);
  if (counts.excludedScheduled > 0) parts.push(`${counts.excludedScheduled} scheduled`);
  if (counts.excludedNoHits > 0) parts.push(`${counts.excludedNoHits} without hit counters (UNKNOWN)`);
  if (counts.excludedZeroHits > 0) parts.push(`${counts.excludedZeroHits} zero-hit`);
  if (counts.excludedTopOrNoLower > 0) parts.push(`${counts.excludedTopOrNoLower} with no lower-hit rule directly above`);
  if (counts.excludedInherited > 0) parts.push(`${counts.excludedInherited} inherited (not owned by this package)`);
  return parts.length > 0 ? `Rules not moved: ${parts.join(", ")}.` : "No rules excluded.";
}

export function recHeadline(rec: RuleOrderingRecommendation): string {
  return `Move ${rec.ruleLabel} above ${rec.targetRuleLabel}`;
}

export function blockedHeadline(item: RuleOrderingBlocked): string {
  return `${item.ruleLabel} (above ${item.targetRuleLabel})`;
}

export function ruleOrderingFileName(): string {
  return "pol-01-rule-ordering.csv";
}
