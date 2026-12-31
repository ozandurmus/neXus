import type { ConsolidationGroup, ProposalConsolidation } from "../../auth/adminApi";

/** Plain words for the closed vocabularies of the consolidation discovery (cleanup workflows step 4). Anything else reads UNKNOWN. */
export const CONSOLIDATION_CELL_WORDS: Readonly<Record<string, string>> = {
  source: "source", destination: "destination", service: "service", "source-user": "source users and groups",
};
export const CONSOLIDATION_REASON_WORDS: Readonly<Record<string, string>> = {
  CROSSING_NOT_PROVEN: "a rule between the members could change a verdict when the members move up; not proven",
  MEMBER_ALREADY_COVERED: "one member's values are already covered by another member (a shadowing question, not a merge)",
  NARROW_ABOVE_WIDE: "a narrowed rule lies inside a wider member below it; merging would bring the wide permission back",
  "analysis budget": "the analysis ran out of its work budget; whether these rules can merge is UNKNOWN",
};
export const CONSOLIDATION_EXCLUSION_WORDS: Readonly<Record<string, string>> = {
  TIMED_RULE: "rules with a schedule (never merged)",
  TIME_NOT_COLLECTED: "rules whose time column was not collected",
  NEGATED_CELL: "rules with a negated cell",
  NOT_READABLE: "rules the engine cannot read exactly",
  EFFECT_NOT_ESTABLISHED: "rules whose log or profile setting is not collected",
  APPLY_LAYER: "Apply Layer rules",
  STATE_UNKNOWN: "rules whose enabled state is unknown",
};
export const CONSOLIDATION_EMPTY_WORDS: Readonly<Record<string, string>> = {
  "unsupported vendor": "Consolidation groups are not evaluated for this vendor.",
  "incomplete snapshot": "The stored snapshot is incomplete, so no group is evaluated.",
  "no consolidation group": "No group of rules can be merged in this package.",
};

export const consolidationCellWord = (cell: string | null | undefined) => (cell && CONSOLIDATION_CELL_WORDS[cell]) || "UNKNOWN";
export const consolidationReasonWord = (reason: string | null | undefined) => (reason && CONSOLIDATION_REASON_WORDS[reason]) || "UNKNOWN";

/** "4 rules can merge", counted from the member count the server sent; a missing count reads UNKNOWN, never 0. */
export function groupHeadline(group: ConsolidationGroup): string {
  if (typeof group.memberCount !== "number" || !Number.isFinite(group.memberCount)) return "UNKNOWN number of rules";
  const kind = group.identityBased ? "user-based " : "";
  return group.status === "OFFERED"
    ? `${group.memberCount} ${kind}rules can merge by their ${consolidationCellWord(group.differingCell)}`
    : `${group.memberCount} ${kind}rules look alike but are not offered for merge`;
}

/** What the counts count, in one sentence. */
export function consolidationCountsLine(c: ProposalConsolidation): string {
  const n = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? String(v) : "UNKNOWN");
  return `${n(c.offered)} groups offered; ${n(c.notEvaluable)} groups not evaluable; ${n(c.evaluatedRules)} enabled rules read.`;
}

export function exclusionItems(c: ProposalConsolidation): { word: string; text: string; count: number }[] {
  return Object.entries(c.excluded ?? {}).filter(([, v]) => typeof v === "number" && v > 0)
    .map(([word, count]) => ({ word, count, text: CONSOLIDATION_EXCLUSION_WORDS[word] ?? "UNKNOWN" }));
}
