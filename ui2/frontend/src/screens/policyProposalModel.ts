import type { PolicyProposalResponse, ProposalMerge, ProposalRuleRef, ProposalSectionOrder, ProposalSectionRef, ProposalStep } from "../auth/adminApi";
import { DIFFERING_CELL_WORDS, REORDER_RESULT_WORDS, type ChangeEffect, type ChangeItem } from "./policyInsightActions";

/**
 * Policy Insights reorder proposal (design section 8 items 4 and 6, decision record Q2/Q3/Q7/Q9). Words only: the claim
 * a headline makes never exceeds `packageVerdict` + `label`, and nothing here is a device command.
 */
const EVALUATED_TEXT = "The reorder proposal is evaluated for Check Point and Palo Alto packages.";
/** Stored policy vendor codes (PolicyUnionCover.SUPPORTED_VENDORS answers CP and PAN); a code outside this list is never guessed. */
export const VENDOR_CP = "CP";
export const VENDOR_PAN = "PAN";
const NOT_EVALUATED_VENDORS: ReadonlySet<string> = new Set(["ASA", "FGT"]);
/** Why an unsupported package gets no proposal; names Cisco ASA and FortiGate only for those codes, never for a missing or unknown one. */
export function unsupportedText(vendor?: string | null): string {
  return NOT_EVALUATED_VENDORS.has(vendor ?? "")
    ? `${EVALUATED_TEXT} Cisco ASA and FortiGate packages are not evaluated in this phase.`
    : `${EVALUATED_TEXT} This package is not evaluated in this phase.`;
}
export const INCOMPLETE_TEXT = "The stored snapshot is incomplete: this result is not a whole-package statement.";
export const LOAD_FAILED_TEXT = "The reorder proposal could not be loaded.";
export const SHOW_LABEL = "Show reorder proposal";
export const ADD_LABEL = "Add the proposal to the change list";
export const NO_BEHAVIOUR_CHANGE = "No behaviour change";
export const INSPECTION_HEADLINE = "Verdict-safe, inspection changes: review profile and log differences first";
export const NOT_PROVEN_HEADLINE = "Not proven (work budget)";
export const CHANGES_HEADLINE = "Behaviour may change";

export const EMPTY_REASON_WORDS: Readonly<Record<string, string>> = {
  "no offered move": "No reorder is offered for this package: no move was proposed.",
  "snapshot collection incomplete": "No reorder is proposed: the snapshot collection is incomplete.",
  "unsupported rulebase": "No reorder is proposed: this rulebase is not supported.",
};
export const PAN_CAVEAT = "Profile group and log setting are compared; application and targeted rules stay where they are.";
export const SCOPE_CAPTION_CP = "A rule stays inside its layer or section.";
export const SCOPE_CAPTION_PAN = "A rule stays inside its phase and device group.";
/** Caption under every changed-scope heading; Palo Alto words only for PAN, the Check Point words for any other vendor. */
export const scopeCaption = (vendor?: string | null) => vendor === VENDOR_PAN ? SCOPE_CAPTION_PAN : SCOPE_CAPTION_CP;
/** "Changed scope k of N" (1-based position in `resp.order`); never the opaque section reference. */
export const scopeHeading = (index: number, total: number) => `Changed scope ${n(index + 1)} of ${n(total)}`;
export const REFUSAL_WORDS: Readonly<Record<string, string>> = {
  UNSAFE_DIFFERENT_EFFECT: "crosses a rule with another verdict",
  ANCHOR_BLOCKED: "blocked by an anchor (unreadable rule)",
  CROSSES_SECTION: "would leave its section",
  NOT_PROVEN: "not proven (work budget)",
  NO_LONGER_A_CANDIDATE: "no longer a candidate after earlier moves",
};
/** Palo Alto: a rule never moves between pre, local and post or between device groups; application and targeted rules are anchors (design 6.1 item 3, section 7). */
export const PAN_REFUSAL_WORDS: Readonly<Record<string, string>> = {
  ...REFUSAL_WORDS,
  ANCHOR_BLOCKED: "blocked by an anchor (an application rule, a targeted rule or a rule the engine cannot read)",
  CROSSES_SECTION: "would leave its phase (pre, local or post) or its device group",
};
/** Merge refusal words (PolicyMerge javadoc: anchors, placement and effect signature, boxes and union property, budget). */
export const MERGE_REFUSAL_WORDS: Readonly<Record<string, string>> = {
  ALREADY_SHADOWED: "the later rule is already covered by the earlier one with the same action, so it stays a plain removal, not a merge",
  DIFFERS_IN_SEVERAL_CELLS: "the two rules differ in more than one of source, destination, service and application",
  DIFFERENT_EFFECT: "the two rules do not have the same effect, or a part of the effect is UNKNOWN",
  DIFFERENT_INSTALL_ON: "the two rules are installed on different targets",
  ANCHOR_BLOCKED: "one of the two rules cannot be read by the engine and stays fixed",
  NOT_PROVEN: "not proven within the work budget",
  NO_LONGER_A_CANDIDATE: "no longer a candidate after earlier merges",
};
/** Palo Alto merge words: install-on is the targeted-rule difference; every other merge word is unchanged. */
export const PAN_MERGE_REFUSAL_WORDS: Readonly<Record<string, string>> = {
  ...MERGE_REFUSAL_WORDS,
  DIFFERENT_INSTALL_ON: "the two rules are installed on different targets",
};
/**
 * The same words when the proposal was computed with moves across sections allowed (decision record Q9): what stays refused
 * as CROSSES_SECTION then is never a section of one Check Point layer, so the word says so; a Palo Alto phase or device
 * group is not offered even when sections may be crossed.
 */
export const REFUSAL_WORDS_ACROSS: Readonly<Record<string, string>> = {
  ...REFUSAL_WORDS,
  CROSSES_SECTION: "would leave its layer (not offered even when sections may be crossed)",
};
export const PAN_REFUSAL_WORDS_ACROSS: Readonly<Record<string, string>> = {
  ...PAN_REFUSAL_WORDS,
  CROSSES_SECTION: "would leave its phase (pre, local or post) or its device group (not offered even when sections may be crossed)",
};
/** Refusal words for the vendor; any vendor other than Palo Alto gets the Check Point-neutral map. `across`: the mode the answer states. */
export const refusalWords = (vendor?: string | null, across = false): Readonly<Record<string, string>> =>
  vendor === VENDOR_PAN ? (across ? PAN_REFUSAL_WORDS_ACROSS : PAN_REFUSAL_WORDS) : (across ? REFUSAL_WORDS_ACROSS : REFUSAL_WORDS);
export const mergeRefusalWords = (vendor?: string | null): Readonly<Record<string, string>> => vendor === VENDOR_PAN ? PAN_MERGE_REFUSAL_WORDS : MERGE_REFUSAL_WORDS;
/** Why the merge pass produced no row (closed: PolicyPrivacy MERGE_EMPTY_REASONS). */
export const MERGE_EMPTY_REASON_WORDS: Readonly<Record<string, string>> = {
  "no merge candidate": "No adjacent pair of rules is offered as a merge.",
  "snapshot collection incomplete": "No merge is proposed: the snapshot collection is incomplete.",
  "unsupported rulebase": "No merge is proposed: this rulebase is not supported.",
};
export const MERGE_BUDGET_WARNING = "The merge pass stopped at the work budget: pairs after this point were not tried. This is not a statement that no further merge exists.";
export const NO_MERGE_OFFERED = "No adjacent pair of rules is offered as a merge.";
export const EQUIVALENCE_WORDS: Readonly<Record<string, string>> = { EQUIVALENT: "EQUIVALENT", CHANGES: "CHANGES", NOT_PROVEN: "NOT_PROVEN" };
export const equivalenceWord = (value: string | null | undefined) => (value && EQUIVALENCE_WORDS[value]) || "UNKNOWN";
export const resultWord = (value: string | null | undefined, vendor?: string | null, across = false) =>
  (value && (REORDER_RESULT_WORDS[value] ?? refusalWords(vendor, across)[value] ?? undefined)) || "UNKNOWN";

/** The operator's choice to also see the Check Point moves that leave a section (decision record Q9; design section 7). */
export const ACROSS_LABEL = "Allow moves across sections (Check Point only)";
export const ACROSS_NOTE = "Sections often mirror team ownership; a move across one is shown with its section and is your choice.";
/** Shown instead of the checkbox for a package that is not Check Point: why there is no choice to make. */
export const ACROSS_NOT_OFFERED = "Moves across sections are offered for Check Point only: a Palo Alto phase or device group, and a layer, is not offered even when sections may be crossed.";
export const CROSSING_HEADING = "Includes moves across sections";
export const ACROSS_MODE_ON = "Computed with moves across sections allowed; the default proposal keeps every rule in its section.";
/** True when the answer states it was computed with section crossing allowed; a missing field is the default mode. */
export const acrossMode = (resp: { acrossSections?: boolean }) => resp.acrossSections === true;
export const crossesSection = (step: ProposalStep) => step.crossesSection === true;
/** Accepted steps that leave a section: what makes the heading say "includes moves across sections". */
export const crossingStepCount = (resp: PolicyProposalResponse) => (resp.steps ?? []).filter(s => s.accepted && crossesSection(s)).length;
/** A section title as the response gives it (masked for a masked caller); UNKNOWN when it gave none. */
export const sectionTitle = (ref: ProposalSectionRef | null | undefined) => ref?.sectionName || "UNKNOWN";

/** Result cell of a refused merge row: a merge word, never a move word; a word outside the closed list reads UNKNOWN. */
export const mergeResultWord = (value: string | null | undefined, vendor?: string | null) => (value && mergeRefusalWords(vendor)[value]) || "UNKNOWN";

const n = (value: number) => value.toLocaleString("en-US");
const refText = (ref: ProposalRuleRef | null | undefined) => ref ? `rule ${ref.ruleNumber || "?"} ${ref.ruleName || "UNKNOWN"}` : "UNKNOWN";

/** Headline from `packageVerdict` and `label` only; "No behaviour change" only for EQUIVALENT with the no-change label. */
export function proposalHeadline(resp: PolicyProposalResponse): string {
  switch (resp.packageVerdict) {
    case "EQUIVALENT":
      if (resp.label === "no behaviour change") return NO_BEHAVIOUR_CHANGE;
      if (resp.label === "verdict-safe, inspection changes") return INSPECTION_HEADLINE;
      return "UNKNOWN";
    case "NOT_PROVEN": return NOT_PROVEN_HEADLINE;
    case "CHANGES": return CHANGES_HEADLINE;
    case "NO_MOVES": return (resp.emptyReason && EMPTY_REASON_WORDS[resp.emptyReason]) || "No moves proposed: UNKNOWN reason.";
    default: return "UNKNOWN";
  }
}

export const refusedTotal = (refused: Record<string, number> | undefined) => Object.values(refused ?? {}).reduce((sum, v) => sum + (Number.isFinite(v) ? v : 0), 0);

/** "<tried> of <candidatesTotal> candidate rules tried; <accepted> moves accepted; <n> refused" plus the not-tried note when truncated. */
export function proposalCountsLine(resp: PolicyProposalResponse): string {
  const count = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? n(value) : "UNKNOWN";
  const refused = resp.refused ? n(refusedTotal(resp.refused)) : "UNKNOWN";
  const base = `${count(resp.tried)} of ${count(resp.candidatesTotal)} candidate rules tried; ${count(resp.accepted)} moves accepted; ${refused} refused`;
  return resp.truncated ? `${base} · ${resp.notTriedNote || `+${count(resp.notTried)} more not tried`}` : base;
}
/** Refusals by reason word with their counts; a word outside the closed vocabulary reads UNKNOWN. */
export function refusalItems(refused: Record<string, number> | undefined, vendor?: string | null, across = false): { word: string; text: string; count: number }[] {
  return Object.entries(refused ?? {}).filter(([, c]) => c > 0).map(([word, count]) => ({ word, count, text: refusalWords(vendor, across)[word] ?? "UNKNOWN" }));
}

/** Merge refusals by reason word with their counts (zero dropped); a word outside the closed vocabulary reads UNKNOWN. */
export function mergeRefusalItems(mergesRefused: Record<string, number> | undefined, vendor?: string | null): { word: string; text: string; count: number }[] {
  return Object.entries(mergesRefused ?? {}).filter(([, c]) => typeof c === "number" && c > 0).map(([word, count]) => ({ word, count, text: mergeRefusalWords(vendor)[word] ?? "UNKNOWN" }));
}
/** True when the response carries any merge-pass key at all. */
export const hasMergePass = (resp: PolicyProposalResponse) => Object.keys(resp).some(k => k === "merges" || k.startsWith("merges"));

const isCount = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);
/** "N merges accepted; M pairs refused"; a missing or non-numeric count prints UNKNOWN, never 0. */
export function mergeCountsLine(resp: PolicyProposalResponse): string {
  const accepted = isCount(resp.mergesAccepted) ? n(resp.mergesAccepted) : "UNKNOWN";
  const refused = resp.mergesRefused && typeof resp.mergesRefused === "object" && Object.values(resp.mergesRefused).every(isCount) ? n(refusedTotal(resp.mergesRefused)) : "UNKNOWN";
  return `${accepted} merges accepted; ${refused} pairs refused`;
}
/**
 * The one sentence for a merge pass that produced no row. A budget stop is never "nothing found": it returns null (the
 * budget warning carries it). An empty pass is "no pair offered" only when it is proven: reason null, not budget-stopped
 * and zero accepted; anything else reads UNKNOWN.
 */
export function mergeEmptySentence(resp: PolicyProposalResponse): string | null {
  if ((resp.merges ?? []).length > 0 || resp.mergesBudgetStopped === true) return null;
  if (resp.mergesEmptyReason) return MERGE_EMPTY_REASON_WORDS[resp.mergesEmptyReason] ?? "UNKNOWN";
  return resp.mergesBudgetStopped === false && resp.mergesAccepted === 0 ? NO_MERGE_OFFERED : "UNKNOWN";
}

export const crossedRefs = (step: ProposalStep): ProposalRuleRef[] => Array.isArray(step.crossedRules) ? step.crossedRules : [];
export const crossedCount = (step: ProposalStep) => Array.isArray(step.crossedRules) ? step.crossedRules.length : typeof step.crossedRules === "number" ? step.crossedRules : 0;

export function stepSentence(step: ProposalStep): string {
  const base = `Move ${refText(step.subject)} above ${refText(step.above)}`;
  // A step that crosses a section says so in its own words, so a change list built from it keeps the section it leaves.
  return crossesSection(step) ? `${base} (leaves section ${sectionTitle(step.leavesSection)})` : base;
}
export function mergeSentence(merge: ProposalMerge): string {
  const cell = merge.differingCell ? DIFFERING_CELL_WORDS[merge.differingCell] ?? "UNKNOWN" : "UNKNOWN";
  return `Merge ${refText(merge.merged)} into ${refText(merge.surviving)} (differs only in ${cell})`;
}

export interface OrderRow { position: number; ruleId: string; label: string; moved: boolean; struck: boolean; outOfWindow: boolean; enteredWindow: boolean; }
export interface OrderRows { section: string; before: OrderRow[]; after: OrderRow[]; more: string | null }
/**
 * Positions are offset + index + 1. A rule is shown by name only when `nameById` has it (a step names it); otherwise
 * "rule at position N", so a masked name is never reconstructed. A rule is struck (merged away) only when `mergedIds`
 * names it; a rule missing from the "after" window without such a merge was pushed out of the window (outOfWindow), and a
 * rule only in the "after" window came in from outside it (enteredWindow) -- neither is a merge and neither is "moved".
 */
export function orderRows(section: ProposalSectionOrder, nameById: ReadonlyMap<string, string>, mergedIds: ReadonlySet<string> = new Set()): OrderRows {
  const afterPos = new Map(section.after.map((id, i) => [id, section.offset + i + 1] as const));
  const beforePos = new Map(section.before.map((id, i) => [id, section.offset + i + 1] as const));
  const label = (id: string, position: number) => nameById.get(id) ?? `rule at position ${position}`;
  const before = section.before.map((id, i) => {
    const position = section.offset + i + 1, now = afterPos.get(id);
    return { position, ruleId: id, label: label(id, position), struck: now === undefined && mergedIds.has(id), outOfWindow: now === undefined && !mergedIds.has(id), enteredWindow: false,
      moved: now !== undefined && now !== position };
  });
  const after = section.after.map((id, i) => {
    const position = section.offset + i + 1, was = beforePos.get(id);
    return { position, ruleId: id, label: label(id, position), struck: false, outOfWindow: false, enteredWindow: was === undefined, moved: was !== undefined && was !== position };
  });
  return { section: section.sectionId, before, after, more: section.moreRules > 0 ? section.more || `+${n(section.moreRules)} more` : null };
}

/** Rule ids that a step or merge names, with the name the response gave them. */
export function namesById(resp: PolicyProposalResponse): Map<string, string> {
  const out = new Map<string, string>();
  const add = (ref: ProposalRuleRef | null | undefined) => { if (ref?.ruleId) out.set(ref.ruleId, `#${ref.ruleNumber || "?"} ${ref.ruleName || "UNKNOWN"}`); };
  for (const s of resp.steps ?? []) { add(s.subject); add(s.above); if (Array.isArray(s.crossedRules)) s.crossedRules.forEach(add); }
  for (const m of resp.merges ?? []) { add(m.surviving); add(m.merged); }
  return out;
}

const effectOf = (result: string | null | undefined, equivalence: string | null | undefined, inspection: boolean | undefined): ChangeEffect =>
  result === "SAFE_INSPECTION_CHANGES" || inspection ? "Verdict-safe, inspection changes"
    : result === "SAFE" || (result == null && equivalence === "EQUIVALENT") ? "No behaviour change" : "Review only";

/** One change-list item per ACCEPTED move and merge; never "Behaviour may change". Words only, no command text. */
export function proposalChangeItems(resp: PolicyProposalResponse, snapshotAt: string | null | undefined, now: Date = new Date()): ChangeItem[] {
  const base = { evidenceGrade: "PROVEN" as const, warning: "", caveat: resp.caveat ?? "", snapshotAt: snapshotAt ?? null, addedAt: now.toISOString() };
  const moves = (resp.steps ?? []).filter(s => s.accepted && s.subject).map((s): ChangeItem => ({
    ...base, insightId: `proposal:move:${s.subject!.ruleId}:${s.above?.ruleId ?? ""}`, insightType: "I7", kind: "REORDER_RULE",
    label: "Reorder rule", plan: stepSentence(s), effect: effectOf(s.result, s.equivalence, s.inspectionChanges),
  }));
  const merges = (resp.merges ?? []).filter(m => m.accepted && m.surviving && m.merged).map((m): ChangeItem => ({
    ...base, insightId: `proposal:merge:${m.surviving!.ruleId}:${m.merged!.ruleId}`, insightType: "I5", kind: "MERGE_RULES",
    label: "Merge rules", plan: mergeSentence(m), effect: effectOf(m.result, m.equivalence, false),
  }));
  return [...moves, ...merges];
}

/** Ids of rules an ACCEPTED merge folded into a surviving rule: the only rules the order view may show as merged away. */
export const mergedAwayIds = (resp: PolicyProposalResponse): Set<string> =>
  new Set((resp.merges ?? []).filter(m => m.accepted && m.merged?.ruleId).map(m => m.merged!.ruleId));
