import type {
  InsightGrade,
  InsightNeeds,
  InsightOverlapDimensions,
  InsightType,
  PolicyInsight,
  PolicyInsightDetail,
  PolicyInsightsPage,
  PolicyProposalWriteItem,
  PolicyProposalWriteRequest,
  ProposalChangeEffect,
  ProposalDriftedItem,
  ProposalEquivalence,
  ProposalFindingQueue,
  ProposalMergeObservation,
  ProposalState,
  RecertificationRuleBadge,
  StoredProposalDetail,
  StoredProposalHeader,
  StoredProposalItem,
} from "../../auth/adminApi";
import type { StateRole } from "../../theme/tokens";
import { formatCount, formatTimestamp } from "../../ui-kit/format";
import { actorLabel } from "../../ui-kit/presenters";
import { readPreference, writePreference } from "../../ui-kit/preference";
import { toCsv } from "../../ui-kit/csv";
import { actionWord } from "./PolicyRuleViewer";
import { DEFAULT_POLICY_UNUSED_DAYS, horizonDaysWords } from "../../auth/policyScheduleSettingsApi";
import { asOfWord, dateWord } from "./scheduleStateWords";
import { ruleLabel, ruleLabelParts } from "./ruleLabel";
import { i13WindowLines } from "./policyInsightWindow";

/** The finding sentence of a schedule that ends within the expiring horizon names the days it used ("... within 30 days."); "30 days" or null. */
const EXPIRING_EVIDENCE = /^Stored schedule expires within ([0-9]{1,3}) days?\.$/;
export function expiringWithin(evidence: readonly string[]): string | null {
  const days = expiringWithinDays(evidence);
  return days === null ? null : horizonDaysWords(days);
}
/** The same number as {@link expiringWithin}, whole days from 1 to 90, or null when no sentence of the evidence names a horizon. */
export function expiringWithinDays(evidence: readonly string[]): number | null {
  for (const sentence of evidence) {
    const found = EXPIRING_EVIDENCE.exec(sentence);
    if (found && Number(found[1]) >= 1 && Number(found[1]) <= 90) return Number(found[1]);
  }
  return null;
}
const validHorizonDays = (value: unknown): value is number => typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 90;

/**
 * Policy Insights detail panel (PO 2026-11-25): the headline sentence of an insight, the changes it suggests and the
 * per-package change list. Everything here is words about the stored policy. Nothing writes to a device: policy writes
 * are not approved (decision record 2026-11-24, Q7), so a suggested action only ever becomes a line in a list the user
 * exports and applies in their own change window.
 */
export const CHANGE_LIST_NOTICE = "Nothing is sent to the firewall. Apply these in your own change window.";

export const INSTALL_CAVEAT = "Proven for the stored management policy, not for what is installed on a gateway (INSTALL_STATE_NOT_VERIFIED).";

export const TYPE_LABEL: Readonly<Record<InsightType, string>> = {
  I1: "Fully shadowed, same action", I2: "Fully shadowed, different action", I3: "Shadowed by several rules together", I4: "Partly shadowed",
  I5: "Merge candidate (adjacent rules)", I6: "Overly broad", I7: "Promote (proven reorder)",
  I8: "Disabled rule", I9: "Expired or expiring schedule", I10: "No recent hit", I11: "Unused object", I12: "Duplicate objects", I13: "Unused member inside a used rule", I14: "Observed narrower",
};
/** What the user does, one sentence per type; a grade other than PROVEN adds its own limit below the sentence. */
export const TYPE_SUGGESTION: Readonly<Record<InsightType, string>> = {
  I1: "Remove: an earlier rule already decides every packet this rule matches, with the same action.",
  I2: "Decide which rule is right: an earlier rule with a different action decides every packet this rule matches. Never removed automatically.",
  I3: "Remove: earlier rules of this layer together decide every packet this rule matches; the covering set is listed. If one of them has another action, decide which rule is right first.",
  I4: "Review: earlier rules of this layer with the same action already decide part of this rule's match. Nothing here shows what changing the order would do.",
  I5: "Replace these two adjacent rules with one new rule at the position of the first and disable both (never delete); name, comment and description are carried. No command is generated.",
  I6: "Review: this rule allows a very wide range. Narrowing it needs the traffic it really carries; nothing here proves it can be narrowed or removed. No command is generated.",
  I7: "Promote this rule above the broad rule it overlaps. Stage 1 of the reorganisation; no command is generated.",
  I8: "Remove after your team's holding period.",
  I9: "Remove or renew the rule.",
  I10: "Review: the manager reports no hit within the unused threshold. Disable it, delete it, or keep it with a reason.",
  I11: "Remove the object or tighten the group that holds it.",
  I12: "Consolidate: these objects have the same type and the same values.",
  I13: "Review: remove the member from the rule's cell (or from the group, when the group is used only by this rule). Not seen in the covered period; this is not proof that the object is unused.",
  I14: "Review: narrow the cell to the listed existing objects and the smallest prefixes or port ranges the ledger saw. Not seen in the covered period; this is not proof that the object is unused. No command is generated.",
};
/** The server's sentence for an I14 whose one rule is not proven to allow only observed combinations (same words as its evidence). */
export const UNOBSERVED_COMBINATIONS_WARNING = "Warning: this one rule may also allow combinations of source, destination and service that were never seen in the logs. The ledger does not keep which of them were used together.";
/** True for an I14 unless the server proved otherwise: an older answer without the flag warns too. */
export const mayAllowUnobserved = (insight: PolicyInsight): boolean =>
  insight.insightType === "I14" && (insight.counter as Record<string, unknown> | undefined)?.mayAllowUnobserved !== false;
export const I5_NOT_PROVEN_SUGGESTION = "Not proven (work budget): whether these two adjacent rules can be merged is UNKNOWN.";
/** I7 (design 4, decision record Q2): the inspection-change variant of the suggestion, and the one for a move the budget left unproven. */
export const I7_INSPECTION_SUGGESTION = `${TYPE_SUGGESTION.I7} Verdict-safe, inspection changes: review the profile and log differences first.`;
export const I7_NOT_PROVEN_SUGGESTION = "Not proven (work budget): whether this rule can move above the broad rule it overlaps is UNKNOWN.";

/** The contract wording of every finding the usage ledger raises (amendment section 12): a statement about the covered period only. */
export const LEDGER_NOT_SEEN_WORDING = "Not seen in the covered period. This is not proof that the object is unused.";
/** An I11 the usage ledger raised: the object is referenced by rules but was not seen in any of them (not the unreferenced-object I11). */
export const isLedgerObjectInsight = (insight: PolicyInsight): boolean => insight.insightType === "I11" && insight.counter?.source === "ledger";
/** The suggestion of a ledger I11: the object is still referenced, so it leaves the rules that use it before it leaves the management. */
export const LEDGER_OBJECT_SUGGESTION = "Remove the object from the rules that use it, then remove the object.";
/** What a ledger I11 counts: the rules that use the object and the fewest covered days it was not seen in one of them; null when the row does not carry the number. */
export function ledgerObjectCounts(insight: PolicyInsight): { readonly rules: number | null; readonly days: number | null } {
  const rules = insight.counter?.rules, days = insight.counter?.minNotSeenCoveredDays;
  return { rules: typeof rules === "number" && Number.isFinite(rules) && rules >= 0 ? rules : null, days: typeof days === "number" && Number.isFinite(days) && days >= 0 ? days : null };
}

/** PO 2026-12-30: a narrow rule directly above the wide rule that contains it. An I5 finding, never a merge. */
export const isNarrowedInsight = (insight: Pick<PolicyInsight, "insightType" | "counter">): boolean =>
  insight.insightType === "I5" && insight.counter?.mergeResult === "NARROW_ABOVE_WIDE";
export const NARROWED_LABEL = "Narrowed rule (not a merge)";
export const insightTypeLabel = (insight: Pick<PolicyInsight, "insightType" | "counter">): string =>
  isNarrowedInsight(insight) ? NARROWED_LABEL : TYPE_LABEL[insight.insightType] ?? "UNKNOWN";
export const narrowedSuggestion = (narrow: string, wide: string): string =>
  `Narrowed: ${narrow} lies entirely inside the wider rule ${wide} below it. Do not merge them; that would bring the wide permission back. Watch what still hits ${wide}, then disable ${wide}.`;

/** The suggestion sentence of one insight: the type's own, except the narrowed pair, the I5 budget and two I7 variants. */
export function insightSuggestion(insight: PolicyInsight): string {
  if (isLedgerObjectInsight(insight)) return LEDGER_OBJECT_SUGGESTION;
  if (isNarrowedInsight(insight)) {
    const { subject, merged } = insightParties(insight);
    return narrowedSuggestion(position(subject), position(merged));
  }
  if (insight.insightType === "I5" && insight.evidenceGrade === "NOT_EVALUABLE") return I5_NOT_PROVEN_SUGGESTION;
  if (insight.insightType === "I7") {
    if (insight.evidenceGrade === "NOT_EVALUABLE") return I7_NOT_PROVEN_SUGGESTION;
    if (insight.counter?.reorderResult !== "SAFE") return I7_INSPECTION_SUGGESTION;
  }
  if (mayAllowUnobserved(insight)) return `${TYPE_SUGGESTION.I14} ${UNOBSERVED_COMBINATIONS_WARNING}`;
  return TYPE_SUGGESTION[insight.insightType] ?? "UNKNOWN";
}
export const DIFFERING_CELL_WORDS: Readonly<Record<string, string>> = {
  source: "Source", destination: "Destination", service: "Service", application: "Application",
};
/**
 * What the engines compare beyond the verdict, in the words of the package's vendor: Check Point's profile settings are not
 * collected; a Palo Alto package's profile group and log setting are. Any vendor other than PAN keeps the Check Point words.
 */
export const profileNote = (vendor?: string) => vendor === "PAN" ? "the profile group and the log setting are compared" : "profile settings are not collected for Check Point";
export const mergeCaveat = (vendor?: string) => `Proven for the verdict and the log setting of stored management intent (${profileNote(vendor)}). Applying it adds one new rule at the position of the top-most member and disables (never deletes) both members; name, comment and description are carried and shown in the proposal. No command is generated: apply it in your own change window.`;
export const MERGE_CAVEAT = mergeCaveat();
/** I7 results in words: "no behaviour change" only for SAFE; never a bare "safe". */
export const REORDER_RESULT_WORDS: Readonly<Record<string, string>> = {
  SAFE: "No behaviour change", SAFE_INSPECTION_CHANGES: "Verdict-safe, inspection changes",
};
export const CROSSED_REASON_WORDS: Readonly<Record<string, string>> = {
  disjoint: "Disjoint: it matches none of this rule's packets on its install-on",
  "same verdict effect": "Same verdict effect: same action and inline layer",
};
export const REORDER_CAVEAT = "One move against the stored order; moves are not combined. No command is generated: apply it in your own change window.";
export const GRADE_EXPLAIN: Readonly<Record<InsightGrade, string>> = {
  PROVEN: "Follows from the stored policy by set semantics.",
  SUPPORTED: "Proven on the policy side, plus dated runtime evidence with a known window.",
  INDICATED: "Runtime evidence exists but its window or completeness is unknown, or the analysis ignored a constraint.",
  NOT_ESTABLISHED: "The policy shows a candidate but nothing shows it is safe.",
  NOT_EVALUABLE: "The analysis cannot read this; the reason is named.",
};
/** I3: how the covering rules' actions relate to the rule's own (the I1/I2 split, for a set). */
export const COVER_ACTION_WORDS: Readonly<Record<string, string>> = {
  SAME: "Every covering rule has this rule's action.",
  DIFFERENT: "At least one covering rule has another action: which rule is right is a question of intent.",
  INLINE_LAYER: "At least one covering rule is an Apply Layer rule; its inline layer's verdict is not analysed.",
};
/**
 * I4: how each LISTED overlapping earlier rule lies against the rule, per match cell, in closed words only (no address, name
 * or count of values). The words are the column names of the rule table; zones and install-on are not part of this reading.
 */
export const OVERLAP_DIMENSION_WORDS: Readonly<Record<string, string>> = { source: "source", destination: "destination", service: "service", application: "application" };
export const OVERLAP_NOT_COMPUTED = "Overlap region not computed for this package.";
export const OVERLAP_SCOPE_NOTE = "Per overlapping rule, compared cell by cell: source, destination, service and application. Zones and install-on are not part of this reading.";
export function overlapRows(counter: Readonly<Record<string, unknown>> | undefined): InsightOverlapDimensions[] {
  const raw = counter?.overlapDimensions;
  return Array.isArray(raw) ? (raw as unknown[]).filter((r): r is InsightOverlapDimensions => !!r && typeof r === "object" && typeof (r as InsightOverlapDimensions).ruleId === "string") : [];
}
/** "covers all of <dimensions>; part of <dimensions>; not judged in: <dimensions>" for one overlapping rule; an unknown word reads UNKNOWN. */
export function overlapRegionText(row: InsightOverlapDimensions): string {
  const words = (list: unknown) => (Array.isArray(list) ? list : []).map(w => OVERLAP_DIMENSION_WORDS[String(w)] ?? "UNKNOWN").join(", ");
  const whole = words(row.overlapWhole), part = words(row.overlapPart), unknown = words(row.overlapUnknown);
  const out = [whole && `covers all of ${whole}`, part && `part of ${part}`, unknown && `not judged in: ${unknown}`].filter(Boolean);
  return out.length ? out.join("; ") : "not judged in: UNKNOWN";
}
const NEEDS_WORDS: Readonly<Record<InsightNeeds, string>> = {
  NONE: "nothing", TRAFFIC_LOGS: "traffic logs", COUNTER_SAMPLES: "hit-counter samples over time", NEW_COLLECTION: "a new collection",
  VENDOR_REPORT: "the management's unused-object report", NOT_RESOLVABLE: "nothing in this design",
};
/** What would raise a grade: an insight or a not-evaluated row, both carry the grade and its `raiseTo`. */
export const raiseText = (insight: { evidenceGrade: InsightGrade; raiseTo: { evidenceGrade: InsightGrade; insightNeeds: string } }) => {
  const { evidenceGrade: to, insightNeeds } = insight.raiseTo;
  return insightNeeds === "NONE" || to === insight.evidenceGrade ? "Nothing raises this" : `${to} with ${NEEDS_WORDS[insightNeeds as InsightNeeds] ?? "UNKNOWN"}`;
};
export const gradeColor = (grade: InsightGrade): "success" | "info" | "warning" | "default" =>
  grade === "PROVEN" ? "success" : grade === "SUPPORTED" ? "info" : grade === "INDICATED" ? "warning" : "default";
/** The grade chip of one insight: a merge (I5) or reorder (I7) is never shown in a green state, whatever its grade. */
export const insightGradeColor = (type: InsightType, grade: InsightGrade): "success" | "info" | "warning" | "default" =>
  (type === "I5" || type === "I7") && grade === "PROVEN" ? "info" : gradeColor(grade);

interface Party { id: string; number: number; name: string; action?: string }
const position = (p: Party | undefined) => p && p.number > 0 ? `#${p.number}` : "#?";
const named = (p: Party | undefined) => p?.name && p.name !== "UNKNOWN" ? ` (${p.name})` : "";
/** `rule #3 (name)`; a covering rule in an earlier section has no number in the list row, and says so. */
const ruleWords = (p: Party | undefined) => !p ? "a rule" : p.number > 0 ? `rule ${position(p)}${named(p)}` : `an earlier rule${named(p)}`;
const ruleSetWords = (parties: readonly Party[], more = 0) => {
  if (parties.length === 0) return "earlier rules";
  const list = parties.map(p => position(p)).join(", ");
  const suffix = more > 0 ? ` (+${more} more)` : "";
  return parties.length === 1 && more <= 0 ? `rule ${list}` : `rules ${list}${suffix}`;
};
const cap = (text: string) => text.charAt(0).toUpperCase() + text.slice(1);
const withAction = (p: Party | undefined) => p?.action ? ` (${actionWord(p.action)})` : "";

/** The rules of an insight by role. The detail, once loaded, carries the real position and action; the list row is the fallback. */
export function insightParties(insight: PolicyInsight, detail?: PolicyInsightDetail | null): { subject?: Party; covering?: Party; coverings: Party[]; overlapping: Party[];
  above?: Party; crossed: Party[]; merged?: Party } {
  const collect = (role: "subject" | "covering" | "overlapping" | "promoteAbove" | "crossed" | "merged"): Party[] =>
    insight.rules.filter(r => r.insightRole === role).map(ref => {
      const full = detail?.rules.find(r => r.id === ref.ruleId);
      return { id: ref.ruleId, number: full?.number ?? ref.number, name: full?.name ?? ref.name, action: full?.action };
    });
  const coverings = collect("covering");
  return { subject: collect("subject")[0], covering: coverings[0], coverings, overlapping: collect("overlapping"),
    above: collect("promoteAbove")[0], crossed: collect("crossed"), merged: collect("merged")[0] };
}
const objectNames = (insight: PolicyInsight, detail?: PolicyInsightDetail | null) =>
  (detail?.objects ?? []).filter(o => insight.objectIds.includes(o.uid)).map(o => o.name).filter(Boolean);

/** One sentence saying what the insight is, in the words of its type; the engine's own evidence strings decide the I9 and I10 wording. */
export function insightHeadline(insight: PolicyInsight, detail?: PolicyInsightDetail | null, vendor?: string): string {
  const { subject, covering, coverings, overlapping } = insightParties(insight, detail);
  const s = position(subject), c = covering && covering.number > 0 ? position(covering) : "the earlier rule";
  const Subject = cap(ruleWords(subject));
  const names = objectNames(insight, detail);
  switch (insight.insightType) {
    case "I1": return `${Subject} is fully shadowed by ${ruleWords(covering)}: every packet ${s} matches is decided earlier by ${c} with the same action${withAction(subject)}.`;
    case "I2": return `${Subject} is fully shadowed by ${ruleWords(covering)}, which has a different action: every packet ${s} matches is decided earlier by ${c}${withAction(covering)}, so the action of ${s}${withAction(subject)} never applies.`;
    case "I3": {
      if (insight.evidenceGrade === "NOT_EVALUABLE") {
        const reason = String(insight.counter?.unionReason ?? "UNKNOWN");
        return `${Subject} could not be checked for union cover (${reason}): whether earlier rules together cover it is UNKNOWN.`;
      }
      const set = ruleSetWords(coverings);
      const coverAction = String(insight.counter?.coverAction ?? "");
      if (coverAction === "DIFFERENT") {
        return `${Subject} is covered by the union of ${set}, at least one of which has a different action: every packet ${s} matches is decided earlier, so ${s}${withAction(subject)} is never reached.`;
      }
      if (coverAction === "INLINE_LAYER") {
        return `${Subject} is covered by the union of ${set}, including an Apply Layer rule whose inline layer verdict is not analysed.`;
      }
      return `${Subject} is covered by the union of ${set}: every packet ${s} matches is decided earlier by those rules together with the same action${withAction(subject)}.`;
    }
    case "I4": {
      if (insight.evidenceGrade === "NOT_EVALUABLE") {
        const reason = String(insight.counter?.partialReason ?? "UNKNOWN");
        return `${Subject} could not be checked for partial shadowing (${reason}): whether earlier rules overlap part of its match is UNKNOWN.`;
      }
      const more = Number(insight.counter?.moreOverlapping ?? 0);
      const set = ruleSetWords(overlapping, more);
      return `${Subject} is partly shadowed by ${set}: part of what ${s} matches is decided earlier with the same action${withAction(subject)}, which can explain a zero or low hit counter.`;
    }
    case "I5": {
      const { merged } = insightParties(insight, detail);
      if (insight.evidenceGrade === "NOT_EVALUABLE") {
        const reason = String(insight.counter?.mergeReason ?? "UNKNOWN");
        return `Merging ${ruleWords(merged)} into ${ruleWords(subject)} could not be checked (${reason}): whether they can be merged is UNKNOWN.`;
      }
      if (isNarrowedInsight(insight)) {
        return `${Subject} lies entirely inside the wider ${ruleWords(merged)} directly below it: it is a narrowing of that rule, not a merge candidate.`;
      }
      const cellName = (DIFFERING_CELL_WORDS[String(insight.counter?.differingCell ?? "")] ?? "UNKNOWN").toLowerCase();
      return `${Subject} and adjacent ${ruleWords(merged)} match the same packets in every cell except ${cellName} and can be merged into ${s} with no verdict or log setting change (${profileNote(vendor)}).`;
    }
    case "I7": {
      const { above } = insightParties(insight, detail);
      if (insight.evidenceGrade === "NOT_EVALUABLE") {
        const reason = String(insight.counter?.reorderReason ?? "UNKNOWN");
        return `Moving ${ruleWords(subject)} above ${ruleWords(above)} could not be checked (${reason}): whether it changes a verdict is UNKNOWN.`;
      }
      const crossedCount = Number(insight.counter?.crossedRules ?? 0);
      const across = crossedCount > 0 ? `, across ${crossedCount} ${crossedCount === 1 ? "rule" : "rules"} in between,` : "";
      return insight.counter?.reorderResult === "SAFE"
        ? `${Subject} can move above ${ruleWords(above)}${across} with no verdict or log setting change for any packet (${profileNote(vendor)}).`
        : `${Subject} can move above ${ruleWords(above)}${across} without changing a verdict. Verdict-safe, inspection changes: a crossed rule that overlaps its match has another profile or log setting, or that setting was not collected.`;
    }
    case "I6": return `${Subject} is overly broad: its stored permissiveness level is High. This is proven for the stored management policy; whether it can be narrowed is not established.`;
    case "I8": return `${Subject} is disabled: it decides no packet while it stays disabled.`;
    case "I9":
      if (insight.evidenceGrade === "NOT_EVALUABLE") return `${Subject} has a time restriction the stored policy does not fully describe: whether its schedule has ended is UNKNOWN.`;
      const endsWithin = expiringWithin(insight.evidence);
      return endsWithin
        ? `${Subject} is limited to a schedule that ends within ${endsWithin}.`
        : `${Subject} is limited to a schedule that has already ended.`;
    case "I10": {
      // The manager's counter as returned: its hit count, its last-hit date, and the time it was collected. Nothing is inferred about a window.
      const counter = insight.counter ?? {};
      const hits = typeof counter.hits === "number" ? counter.hits : null, last = typeof counter.lastHit === "string" ? counter.lastHit : null;
      const collected = typeof counter.hitsCollectedAt === "string" ? ` (collected ${formatTimestamp(counter.hitsCollectedAt)})` : "";
      if (last) return `${Subject} has had no hit within the unused window: the management server's last hit is ${formatTimestamp(last)}${collected}.`;
      return `${Subject}: no hit is recorded by the management server, which reports ${hits === null ? "no hit count" : `${formatCount(hits)} ${hits === 1 ? "hit" : "hits"}`} and no last-hit date${collected}.`;
    }
    case "I11": {
      const object = names.length === 1 ? `Object ${names[0]}` : "This object";
      if (isLedgerObjectInsight(insight)) {
        const { rules, days } = ledgerObjectCounts(insight);
        return `${object} was not seen in ${rules === null ? "any rule that uses it" : `${rules === 1 ? "the 1 rule that uses it" : `any of the ${formatCount(rules)} rules that use it`}`}${days === null ? "" : ` for at least ${formatCount(days)} covered days`}. ${LEDGER_NOT_SEEN_WORDING}`;
      }
      return insight.evidenceGrade === "PROVEN"
        ? `${object} is unused: the management's unused-object report lists it and no stored rule or group refers to it.`
        : `${object} has no stored reference from a rule or group. Without the management's unused-object report this is a lower bound, not proof that it is unused.`;
    }
    case "I12": return `${insight.objectIds.length} objects have the same type and the same values${names.length ? `: ${names.join(", ")}` : ""}. They can be merged into one.`;
    case "I13": {
      const seen = insight.counter?.notSeenCoveredDays, covered = insight.counter?.coveredDays;
      const counted = typeof seen === "number" && typeof covered === "number" ? ` for ${seen} of ${covered} covered days of the rule` : "";
      const window = i13WindowLines(insight.counter).map(line => (/[.!?]$/.test(line) ? line : `${line}.`)).join(" ");
      return `${names.length === 1 ? `Member ${names[0]}` : "This member"} was not seen${counted}. Not seen in the covered period. This is not proof that the object is unused.${window ? ` ${window}` : ""}`;
    }
    case "I14": return `${observedNarrowerSummary(insight)}. Not seen in the covered period. This is not proof that the object is unused.`;
    default: return "UNKNOWN insight type.";
  }
}

/** One cell of an I14 finding: a closed state and counts only (the service removes every observed value for a masked role). */
export interface ObservedNarrowerCell {
  readonly dimension: string; readonly narrowState: string; readonly observedDays: number;
  readonly currentEntries: number; readonly observedEntries: number; readonly narrowToEntries: number; readonly reuseObjects: number;
}
const NARROW_STATE_WORDS: Readonly<Record<string, string>> = {
  TOO_DIVERSE: "too diverse (no proposal)", TOO_DIVERSE_TO_REPLACE: "too diverse to replace", UNDER_OBSERVATION: "under observation",
  CELL_NOT_RESOLVED: "cell not resolved", NOT_BROADER: "already as narrow as observed",
};
const asCount = (value: unknown): number => typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : 0;
export function observedNarrowerCells(insight: PolicyInsight): ObservedNarrowerCell[] {
  const cells = insight.counter?.cells;
  if (!Array.isArray(cells)) return [];
  return cells.flatMap((raw): ObservedNarrowerCell[] => {
    if (typeof raw !== "object" || raw === null) return [];
    const c = raw as Record<string, unknown>;
    return [{ dimension: String(c.dimension ?? "UNKNOWN"), narrowState: String(c.narrowState ?? "UNKNOWN"), observedDays: asCount(c.observedDays),
      currentEntries: asCount(c.currentEntries), observedEntries: asCount(c.observedEntries), narrowToEntries: asCount(c.narrowToEntries), reuseObjects: asCount(c.reuseObjects) }];
  });
}
/** The window sentence of an I14 finding and what each cell would narrow to, in counts: "Observed on 40 days of the last 90 · source: narrow to 1 entry · ...". */
export function observedNarrowerSummary(insight: PolicyInsight): string {
  const days = asCount(insight.counter?.observedDays), window = asCount(insight.counter?.windowDays);
  const head = days > 0 && window > 0 ? `Observed on ${days} ${days === 1 ? "day" : "days"} of the last ${window}` : "Observed days UNKNOWN";
  const cells = observedNarrowerCells(insight).map(c => c.narrowState === "NARROWABLE"
    ? `${c.dimension}: narrow to ${c.narrowToEntries} ${c.narrowToEntries === 1 ? "entry" : "entries"}${c.reuseObjects > 0 ? ` (${c.reuseObjects} existing ${c.reuseObjects === 1 ? "object" : "objects"})` : ""}`
    : `${c.dimension}: ${NARROW_STATE_WORDS[c.narrowState] ?? "UNKNOWN"}`);
  return [head, ...cells].join(" · ");
}
/** What a raw-view role is told to narrow to (reused object ids, prefixes, port ranges); empty for a masked role, which receives counts only. */
export function observedNarrowerEntries(insight: PolicyInsight): { dimension: string; items: string[] }[] {
  const narrowTo = insight.counter?.narrowTo;
  if (typeof narrowTo !== "object" || narrowTo === null || Array.isArray(narrowTo)) return [];
  return Object.entries(narrowTo as Record<string, unknown>).flatMap(([dimension, raw]) => {
    if (typeof raw !== "object" || raw === null) return [];
    const p = raw as Record<string, unknown>;
    const items = [...(Array.isArray(p.objectIds) ? p.objectIds : []), ...(Array.isArray(p.entries) ? p.entries : [])].filter((x): x is string => typeof x === "string");
    return items.length > 0 ? [{ dimension, items }] : [];
  });
}

/** Why the engine's verdict holds, cell by cell (I1, I2, I3, I4). */
export function coverReasons(insight: PolicyInsight, detail?: PolicyInsightDetail | null, vendor?: string): string[] {
  const { subject, covering, coverings, overlapping } = insightParties(insight, detail);
  const s = position(subject);
  if (insight.insightType === "I1" || insight.insightType === "I2") {
    const c = covering && covering.number > 0 ? position(covering) : "The earlier rule";
    return [
      `${c} is evaluated before ${s}.`,
      `Source, destination and service / application of ${c} each contain those of ${s}.`,
      "Both rules have the same install-on placement.",
      insight.insightType === "I1"
        ? `Both rules have the same action${withAction(subject)}, so ${s} changes no verdict.`
        : `The actions differ: ${c} decides${withAction(covering)}, so the action of ${s}${withAction(subject)} never applies.`,
    ];
  }
  if (insight.insightType === "I3" && insight.evidenceGrade !== "NOT_EVALUABLE" && coverings.length > 0) {
    const set = ruleSetWords(coverings);
    const coverAction = String(insight.counter?.coverAction ?? "");
    return [
      `${cap(set)} are all evaluated before ${s} in the same layer.`,
      `Together, their matches cover every packet ${s} matches across source, destination and service / application.`,
      "Every covering rule has a compatible install-on placement.",
      COVER_ACTION_WORDS[coverAction] ?? "Action relation UNKNOWN.",
    ];
  }
  if (insight.insightType === "I4" && insight.evidenceGrade !== "NOT_EVALUABLE" && overlapping.length > 0) {
    const more = Number(insight.counter?.moreOverlapping ?? 0);
    const set = ruleSetWords(overlapping, more);
    return [
      `${cap(set)} ${overlapping.length === 1 && more <= 0 ? "is" : "are"} evaluated before ${s} in the same layer.`,
      `Their matches overlap part of ${s} across source, destination and service / application, while leaving a non-empty remainder.`,
      `Every overlapping earlier rule has the same action${withAction(subject)} and a compatible install-on placement.`,
      `Nothing here checks the rules between ${s} and ${set} for reordering.`,
    ];
  }
  if (insight.insightType === "I5" && insight.evidenceGrade !== "NOT_EVALUABLE") {
    const { merged } = insightParties(insight, detail);
    const m = position(merged);
    const cellLabel = DIFFERING_CELL_WORDS[String(insight.counter?.differingCell ?? "")] ?? "UNKNOWN";
    if (isNarrowedInsight(insight)) {
      return [
        `${s} and ${m} are adjacent enabled rules in the same layer and section; ${s} is directly above ${m}.`,
        `Both rules have the same install-on placement, action${withAction(subject)} and log setting (${profileNote(vendor)}).`,
        `Differing cell: ${cellLabel}. Every value of ${s} there is also matched by ${m}; every other cell matches the same values, so ${s} and ${m} together match what ${m} alone matches.`,
      ];
    }
    return [
      `${s} and ${m} are adjacent enabled rules in the same layer and section; ${s} is the top-most member, so the new rule goes at its position.`,
      `Both rules have the same install-on placement, action${withAction(subject)} and log setting (${profileNote(vendor)}).`,
      `Differing cell: ${cellLabel}. Every other cell matches the same values, so replacing ${s} and ${m} by their union in ${cellLabel.toLowerCase()} matches the union of the two rules.`,
    ];
  }
  if (insight.insightType === "I7" && insight.evidenceGrade !== "NOT_EVALUABLE") {
    const { above, crossed } = insightParties(insight, detail);
    const b = above && above.number > 0 ? position(above) : "the broad rule";
    const crossedCount = Number(insight.counter?.crossedRules ?? crossed.length);
    return [
      `${b} is the first earlier rule of the same layer and section that overlaps ${s}; both have the same action, inline layer and install-on.`,
      crossedCount === 0 ? `No enabled rule lies between ${b} and ${s}.`
        : `Each of the ${crossedCount} enabled ${crossedCount === 1 ? "rule" : "rules"} between them is disjoint from ${s} or has its verdict effect; none is an anchor (user, application or time constraint, unresolved object, Apply Layer).`,
      insight.counter?.equivalence === "EQUIVALENT"
        ? "Symbolic check: every packet whose deciding rule changes keeps its action, profile and log setting."
        : `Symbolic check: every packet whose deciding rule changes keeps its action; ${String(insight.counter?.changedRules ?? "?")} of the rules deciding it today differ in profile or log setting (${String(insight.counter?.changedBoxes ?? "?")} regions, not listed).`,
    ];
  }
  return [];
}

export type ChangeKind =
  | "REMOVE_RULE"
  | "DISABLE_RULE"
  | "REVIEW_INTENT"
  | "MOVE_ABOVE_COVERING"
  | "NARROW_RULE"
  | "MERGE_RULES"
  | "REORDER_RULE"
  | "EXTEND_SCHEDULE"
  | "DISABLE_ONE_WINDOW"
  | "REMOVE_OBJECT"
  | "MERGE_OBJECTS";
/**
 * Design section 4: only a PROVEN I1, a PROVEN same-action I3 or a PROVEN SAFE I7 enters a proposal as "no behaviour change";
 * an I7 whose verdicts hold but whose profile or log setting changes is "verdict-safe, inspection changes" (Q2); a review
 * changes nothing by itself.
 */
export type ChangeEffect = "No behaviour change" | "Verdict-safe, inspection changes" | "Behaviour may change" | "Review only";
export interface SuggestedAction {
  kind: ChangeKind; label: string;
  /** The action the insight speaks for: the main button when the grade is PROVEN, shown with a warning otherwise. */
  strong: boolean;
  /** The planned change in plain words, as it goes into the change list. */
  plan: string;
  effect: ChangeEffect;
  /** What the grade does not establish; empty for PROVEN. */
  warning: string;
  /** A limit of this action itself, whatever the grade (a move that changes verdicts, a holding period); empty when none. */
  caveat: string;
}

const GRADE_WARNING: Readonly<Record<InsightGrade, string>> = {
  PROVEN: "",
  SUPPORTED: "SUPPORTED, not proven: this rests on dated runtime evidence. Confirm before you apply it.",
  INDICATED: "INDICATED only: the evidence window or its completeness is unknown. Confirm before you apply it.",
  NOT_ESTABLISHED: "NOT_ESTABLISHED: nothing shows this change is safe. Confirm before you apply it.",
  NOT_EVALUABLE: "NOT_EVALUABLE: the analysis could not read this. Check it by hand before you apply it.",
};
export const gradeWarning = (grade: InsightGrade) => GRADE_WARNING[grade] ?? GRADE_WARNING.NOT_EVALUABLE;
const HOLDING = "Remove it after your team's holding period.";

/**
 * The actions an insight offers, by type; the grade decides the warning, never which actions exist. I2 and different-action
 * I3 have no remove (conflict is a question of intent, design section 6.3). I4 has narrow or reorder, never a one-click remove.
 */
export function suggestedActions(insight: PolicyInsight, detail?: PolicyInsightDetail | null, vendor?: string): SuggestedAction[] {
  const { subject, covering, coverings, overlapping } = insightParties(insight, detail);
  const rule = ruleWords(subject), over = ruleWords(covering);
  const s = position(subject), c = covering && covering.number > 0 ? position(covering) : "the earlier rule";
  const proven = insight.evidenceGrade === "PROVEN", warning = gradeWarning(insight.evidenceGrade);
  const names = objectNames(insight, detail);
  const action = (kind: ChangeKind, label: string, strong: boolean, plan: string, effect: ChangeEffect, caveat = ""): SuggestedAction =>
    ({ kind, label, strong, plan, effect, warning, caveat });
  switch (insight.insightType) {
    case "I1": {
      const effect: ChangeEffect = proven ? "No behaviour change" : "Behaviour may change";
      return [
        action("REMOVE_RULE", "Remove shadowed rule", true, `Remove ${rule}: ${over} already decides every packet it matches, with the same action.`, effect),
        action("DISABLE_RULE", "Disable instead", false, `Disable ${rule} instead of removing it: ${over} already decides every packet it matches, with the same action.`, effect, HOLDING),
      ];
    }
    case "I2": return [
      action("REVIEW_INTENT", "Review intent", true,
        `Review which rule is right: ${rule}${withAction(subject)} is never reached because ${over}${withAction(covering)} decides first with a different action.`, "Review only",
        "No one-click remove: which of the two actions is intended is a human decision."),
      action("MOVE_ABOVE_COVERING", "Move above covering rule", false, `Move ${rule} above ${over}.`, "Behaviour may change",
        `Not verdict-safe: packets that ${c} decides today${withAction(covering)} and that ${s} also matches would get the action of ${s}${withAction(subject)} instead. The rules between the two positions are not checked here.`),
    ];
    case "I3": {
      const set = ruleSetWords(coverings);
      const coverAction = String(insight.counter?.coverAction ?? "");
      if (coverAction === "DIFFERENT" || coverAction === "INLINE_LAYER") {
        return [
          action("REVIEW_INTENT", "Review intent", true,
            `Review which rule is right: ${rule}${withAction(subject)} is covered by the union of ${set}, and not every covering rule has the same action.`, "Review only",
            COVER_ACTION_WORDS[coverAction]),
          action("DISABLE_RULE", "Disable instead", false,
            `Disable ${rule} instead of removing it after confirming the covering set (${set}).`, "Behaviour may change", HOLDING),
        ];
      }
      const effect: ChangeEffect = proven ? "No behaviour change" : "Behaviour may change";
      return [
        action("REMOVE_RULE", "Remove shadowed rule", true,
          `Remove ${rule}: ${set} together already decide every packet it matches, with the same action.`, effect),
        action("DISABLE_RULE", "Disable instead", false,
          `Disable ${rule} instead of removing it: ${set} together already decide every packet it matches, with the same action.`, effect, HOLDING),
      ];
    }
    case "I4": {
      const more = Number(insight.counter?.moreOverlapping ?? 0);
      const set = ruleSetWords(overlapping, more);
      return [
        action("NARROW_RULE", "Narrow rule", false,
          `Narrow ${rule} to exclude the overlap already decided by ${set}, or review whether ${rule} still carries traffic of its own.`, "Behaviour may change",
          `No one-click remove: ${s} still has a non-empty remainder not covered by earlier rules.`),
        action("REORDER_RULE", "Reorder above overlapping rules", false,
          `Move ${rule} above ${set} so ${s} collects its own hits directly.`, "Behaviour may change",
          `Not yet verified by safe-reorder (I7): rules between ${s} and ${set}, as well as logging and inspection profiles, are not checked here.`),
      ];
    }
    case "I5": {
      if (isNarrowedInsight(insight)) return [];
      const { merged } = insightParties(insight, detail);
      const target = merged && merged.number > 0 ? `rule ${position(merged)}${named(merged)}` : `a rule${named(merged)}`;
      const effect: ChangeEffect = proven && insight.counter?.mergeResult === "MERGE_CANDIDATE" ? "No behaviour change" : "Behaviour may change";
      return [action("MERGE_RULES", "Merge adjacent rules", true, `Add one new rule for ${rule} and ${target}, then disable both.`, effect, mergeCaveat(vendor))];
    }
    case "I7": {
      const { above } = insightParties(insight, detail);
      const effect: ChangeEffect = !proven ? "Behaviour may change" : insight.counter?.reorderResult === "SAFE" ? "No behaviour change" : "Verdict-safe, inspection changes";
      return [action("REORDER_RULE", "Promote above broad rule", true, `Move ${rule} above ${ruleWords(above)}.`, effect,
        effect === "Verdict-safe, inspection changes" ? `Review the profile and log differences first. ${REORDER_CAVEAT}` : REORDER_CAVEAT)];
    }
    case "I8": return [action("REMOVE_RULE", "Remove disabled rule", true, `Remove disabled ${rule}.`, "Behaviour may change", "Keep it for your team's holding period first.")];
    case "I9": {
      const ending = expiringWithin(insight.evidence) !== null;
      return [
        action("REMOVE_RULE", "Remove rule", true, ending ? `Remove ${rule} once its schedule has ended.` : `Remove ${rule}: its schedule has ended.`, "Behaviour may change"),
        action("EXTEND_SCHEDULE", "Extend schedule", false, `Extend the schedule of ${rule} if the rule is still needed.`, "Behaviour may change"),
      ];
    }
    case "I10": return [action("DISABLE_ONE_WINDOW", "Disable for one window with logging on", true,
      `Disable ${rule} for one observation window with logging on, and remove it only after that window shows no need for it.`, "Behaviour may change",
      "The stored counters do not prove the rule is unused.")];
    case "I11": {
      const objectWords = names.length === 1 ? `object ${names[0]}` : "the object";
      if (isLedgerObjectInsight(insight)) {
        const { rules, days } = ledgerObjectCounts(insight);
        const used = rules === null ? "it is used by rules" : `it is used by ${formatCount(rules)} ${rules === 1 ? "rule" : "rules"}`;
        return [action("REMOVE_OBJECT", "Remove object", true,
          `Remove ${objectWords}: ${used} and was not seen in traffic${days === null ? "" : ` for at least ${formatCount(days)} covered days`}. Remove it from those rules first.`,
          "Behaviour may change", LEDGER_NOT_SEEN_WORDING)];
      }
      return [action("REMOVE_OBJECT", "Remove object", true,
        `Remove ${objectWords}: no stored rule or group refers to it.`, "Behaviour may change")];
    }
    case "I12": return [action("MERGE_OBJECTS", "Merge duplicate objects", true,
      `Merge ${insight.objectIds.length} objects with the same type and values into one, point their references to it and remove the others${names.length ? `: ${names.join(", ")}` : ""}.`, "Behaviour may change")];
    default: return [];
  }
}

/** One planned change. An insight has at most one: choosing another action for the same insight replaces the earlier choice. */
export interface ChangeItem {
  insightId: string; insightType: InsightType; evidenceGrade: InsightGrade; kind: ChangeKind;
  label: string; plan: string; effect: ChangeEffect; warning: string; caveat: string;
  /** The snapshot the rule positions were read from; a later collection can renumber rules. */
  snapshotAt: string | null; addedAt: string;
}
export const changeItem = (insight: PolicyInsight, action: SuggestedAction, snapshotAt: string | null | undefined, now: Date = new Date()): ChangeItem => ({
  insightId: insight.insightId, insightType: insight.insightType, evidenceGrade: insight.evidenceGrade, kind: action.kind,
  label: action.label, plan: action.plan, effect: action.effect, warning: action.warning, caveat: action.caveat,
  snapshotAt: snapshotAt ?? null, addedAt: now.toISOString(),
});
export const withChange = (items: readonly ChangeItem[], item: ChangeItem): ChangeItem[] => [...items.filter(i => i.insightId !== item.insightId), item];
export const withoutChange = (items: readonly ChangeItem[], insightId: string): ChangeItem[] => items.filter(i => i.insightId !== insightId);

const MAX_ITEMS = 500;
/**
 * Per package and per view: a list written from a masked (aiview) session and one written from an unmasked session are
 * kept apart, so names stored by one never appear in the other in the same browser.
 */
export const changeListKey = (policy: string, masked: boolean) => `nx.policyInsights.changeList.v1:${masked ? "masked" : "plain"}:${policy}`;
const isItem = (value: unknown): value is ChangeItem => {
  const v = value as Record<string, unknown> | null;
  return !!v && typeof v === "object" && ["insightId", "insightType", "evidenceGrade", "kind", "label", "plan", "effect", "warning", "caveat", "addedAt"].every(k => typeof v[k] === "string")
    && (v.snapshotAt === null || typeof v.snapshotAt === "string");
};
/** The stored list; a missing, blocked or malformed store is an empty list, never an error. */
export function loadChangeList(policy: string, masked: boolean): ChangeItem[] {
  try {
    const parsed: unknown = JSON.parse(readPreference(changeListKey(policy, masked)) ?? "[]");
    return Array.isArray(parsed) ? parsed.filter(isItem).slice(0, MAX_ITEMS) : [];
  } catch { return []; }
}
export function saveChangeList(policy: string, masked: boolean, items: readonly ChangeItem[]): void {
  writePreference(changeListKey(policy, masked), JSON.stringify(items.slice(0, MAX_ITEMS)));
}

export interface ChangeListExport { packageName?: string; masked: boolean; exportedAt: Date }
/** The list as a text file a person reads top to bottom in a change window. */
export function changeListText(items: readonly ChangeItem[], meta: ChangeListExport): string {
  const lines = [
    `Policy change list${meta.packageName ? ` · ${meta.packageName}` : ""}`,
    `Exported ${meta.exportedAt.toISOString()} · ${items.length} planned ${items.length === 1 ? "change" : "changes"}`,
    `Names: ${meta.masked ? "masked (aiview pseudonyms)" : "as recorded"}`,
    CHANGE_LIST_NOTICE,
    "Rule numbers are positions in the stored snapshot named on each change; check them against the current policy.",
    "",
  ];
  items.forEach((item, index) => {
    lines.push(`${index + 1}. ${item.label} [${item.insightType} · ${item.evidenceGrade} · ${item.effect}]`, `   ${item.plan}`);
    if (item.caveat) lines.push(`   Note: ${item.caveat}`);
    if (item.warning) lines.push(`   Warning: ${item.warning}`);
    lines.push(`   Snapshot collected: ${item.snapshotAt ?? "UNKNOWN"} · added ${item.addedAt}`, "");
  });
  return lines.join("\n");
}
export const CHANGE_LIST_CSV_HEADER = ["#", "Change", "Plan", "Insight", "Grade", "Effect", "Note", "Warning", "Snapshot collected", "Added"] as const;
export function changeListCsv(items: readonly ChangeItem[]): string {
  return toCsv([CHANGE_LIST_CSV_HEADER, ...items.map((item, index) =>
    [index + 1, item.label, item.plan, item.insightType, item.evidenceGrade, item.effect, item.caveat, item.warning, item.snapshotAt ?? "UNKNOWN", item.addedAt])]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Part R (Lane R-2): Six Action Queues, rule-key de-duplicated multi-select basket, warn-do-not-refuse options,
// and upgraded client proposal store (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.2–§2.3, PO Q-R1).
// Zero device contact and zero CLI/XML commands.
// ---------------------------------------------------------------------------------------------------------------------

/**
 * The fallback when the installation unused-days setting cannot be read (the one literal lives in `policyScheduleSettingsApi`).
 * PO D3 (2026-12-09): the setting is the starting number of the Unused queue; PO Q-R1 (2026-12-07) keeps the one-click pills 90 / 180 / 365 / Custom.
 */
export const DEFAULT_UNUSED_DAYS = DEFAULT_POLICY_UNUSED_DAYS;
export const UNUSED_DAY_PILLS = [90, 180, 365] as const;
/**
 * PO 2026-12-16 (D2, with the D1 interim state): the two Check Point unused-rule sentences, word for word from
 * PO_DECISION_RECORD_2026_12_16_S7_HITCOUNT_AND_ACCOUNTS.md section 1.2; the server carries the same text (PolicyCpUnusedCaveat).
 * Management retention is not collected, so "not known" is the only retention sentence. Check Point only, no new read.
 */
export const CP_UNUSED_CAVEAT_SENTENCES: readonly string[] = [
  "Check Point hit counts total only supported gateways with Hit Count enabled; a zero means no match on those gateways, and gateways with Hit Count disabled, unsupported gateways, or documented vendor hit-count defects also report zero.",
  "Management hit-count retention is not known (Check Point default is 3 months); hits older than the management retention period are not reported by the manager.",
];

export type ActionQueueSlug = "expired" | "disabled" | "shadowed" | "unused" | "broad" | "reorder";
/** "risky" is the risky-rules view and "proposals" the stored proposals: neither is a queue of findings. */
export type InsightsViewSlug = "all" | ActionQueueSlug | "proposals" | "risky";
/** The findings queue a view shows, or null when the view is not a queue: no request, report target or CSV names such a view. */
export const queueOfView = (view: InsightsViewSlug): ActionQueueSlug | null =>
  view === "all" || view === "proposals" || view === "risky" ? null : view;

export const ACTION_QUEUE_ORDER: readonly ActionQueueSlug[] = ["expired", "disabled", "shadowed", "unused", "broad", "reorder"];

export type OptionKind = "DELETE_RULE" | "DISABLE_RULE" | "REORDER_RULE" | "MERGE_RULES" | "KEEP_WITH_REASON";

export const OPTION_SHORT_LABEL: Readonly<Record<OptionKind, string>> = {
  DELETE_RULE: "Delete",
  DISABLE_RULE: "Disable",
  REORDER_RULE: "Reorder",
  MERGE_RULES: "Merge",
  KEEP_WITH_REASON: "Keep",
};

export type BasketEffect = "No behaviour change" | "Verdict-safe, inspection changes" | "Behaviour may change" | "Retention note";

export type PolicyWarningCode =
  | "GRADE_NOT_PROVEN"
  | "CONFLICT_ACTION_DIFFERS"
  | "PARTIAL_SHADOW_REMAINDER"
  | "REORDER_NOT_VERDICT_SAFE"
  | "INSPECTION_PROFILE_OR_LOG_CHANGES"
  | "SCHEDULE_NOT_YET_EXPIRED"
  | "EXPIRED_SCHEDULE_RENEWAL_CHECK"
  | "HOLDING_PERIOD_CHECK"
  | "BROAD_RULE_TRAFFIC_UNKNOWN"
  | "MAY_ALLOW_UNOBSERVED_COMBINATIONS";

export const POLICY_WARNING_WORDS: Readonly<Record<PolicyWarningCode, string>> = {
  GRADE_NOT_PROVEN: "Evidence grade is below PROVEN; confirm before applying.",
  CONFLICT_ACTION_DIFFERS: "Covering rule has a different action — verdict may change.",
  PARTIAL_SHADOW_REMAINDER: "Rule still matches packets outside the earlier overlap — behaviour may change.",
  REORDER_NOT_VERDICT_SAFE: "Not verdict-safe — behaviour may change.",
  INSPECTION_PROFILE_OR_LOG_CHANGES: "Verdict-safe, inspection changes: review profile and log differences.",
  SCHEDULE_NOT_YET_EXPIRED: "Stored schedule has not ended yet (expires within the expiring horizon).",
  EXPIRED_SCHEDULE_RENEWAL_CHECK: "Stored schedule ended; confirm no recurring window renewal is planned.",
  HOLDING_PERIOD_CHECK: "Confirm your team's disabled-rule holding period before deletion.",
  BROAD_RULE_TRAFFIC_UNKNOWN: "Residual live traffic is unknown from stored policy alone.",
  MAY_ALLOW_UNOBSERVED_COMBINATIONS: UNOBSERVED_COMBINATIONS_WARNING,
};

/** The words of one warning; the not-yet-expired warning names the days of the row's own horizon when it is known. */
export function policyWarningWords(code: PolicyWarningCode, insight?: PolicyInsight | null): string {
  if (code === "SCHEDULE_NOT_YET_EXPIRED" && insight) {
    const days = i9HorizonDays(insight);
    if (days !== null) return `Stored schedule has not ended yet (expires within ${horizonDaysWords(days)}).`;
  }
  return POLICY_WARNING_WORDS[code];
}

/** Short human noun for cross-finding replace notices ("Rule #108 also has expired schedule; replaced Disable with Delete"). */
export const FINDING_SHORT_NOUN: Readonly<Record<InsightType, string>> = {
  I1: "redundant shadow",
  I2: "conflicting shadow",
  I3: "multi-rule union cover",
  I4: "partial shadow",
  I5: "adjacent merge candidate",
  I6: "broad scope",
  I7: "proven reorder",
  I8: "disabled state",
  I9: "expired schedule",
  I10: "no recent hit",
  I11: "unused object",
  I12: "duplicate objects",
  I13: "unused cell member",
  I14: "observed narrower",
};

/** `BOUNDED` and `OPEN_ENDED_RECURRING` are the read-only timed-rule inventory (cleanup design 9.1): never findings, never counted in the I9 totals. */
export type I9SubKind = "EXPIRED" | "EXPIRING_14D" | "SCHEDULE_UNKNOWN" | "BOUNDED" | "OPEN_ENDED_RECURRING";
export function i9SubKind(insight: PolicyInsight): I9SubKind {
  const explicit = insight.counter?.scheduleSubKind;
  if (explicit === "EXPIRED" || explicit === "EXPIRING_14D" || explicit === "SCHEDULE_UNKNOWN" || explicit === "BOUNDED" || explicit === "OPEN_ENDED_RECURRING") return explicit;
  if (insight.evidenceGrade === "NOT_EVALUABLE") return "SCHEDULE_UNKNOWN";
  if (expiringWithinDays(insight.evidence) !== null) return "EXPIRING_14D";
  return "EXPIRED";
}
/**
 * The expiring horizon (whole days) of an I9 row filed `EXPIRING_14D` (the wire name stays; it means "ends within the configured
 * horizon"): the row's `counter.expiringHorizonDays`, else the number its finding sentence names, else null (print the neutral
 * words "within the expiring horizon", never a guessed number). Null for any other sub-kind.
 */
export function i9HorizonDays(insight: PolicyInsight): number | null {
  if (insight.insightType !== "I9" || i9SubKind(insight) !== "EXPIRING_14D") return null;
  const counted = insight.counter?.expiringHorizonDays;
  return validHorizonDays(counted) ? counted : expiringWithinDays(insight.evidence);
}
export const I9_ENDED_WORD = "Ended", I9_EXPIRING_WORD = "Expiring", I9_UNKNOWN_WORD = "UNKNOWN: not collected or end not provable";
export const I9_NOT_RECORDED_WORD = "evaluation time not recorded";
export const I9_BOUNDED_WORD = "Bounded (ends later)", I9_OPEN_ENDED_WORD = "Open-ended recurring (no end date)";
/** The closing bound of a timed rule's schedule in words (design 9.2): one-time window, bounded daily or repeating hours, no end date. */
export const SCHEDULE_BOUND_WORDS: Record<string, string> = {
  BOUNDED_ONE_TIME: "Bounded · one-time window",
  BOUNDED_RECURRING_HOURS: "Bounded · daily or repeating hours",
  OPEN_ENDED: "Open-ended · no end date",
  UNKNOWN: "UNKNOWN: closing bound not provable",
};
export const scheduleBoundWord = (insight: PolicyInsight): string | null => {
  const b = insight.counter?.scheduleBound;
  return insightTypeIsI9(insight) && typeof b === "string" ? (SCHEDULE_BOUND_WORDS[b] ?? SCHEDULE_BOUND_WORDS.UNKNOWN) : null;
};
const insightTypeIsI9 = (insight: PolicyInsight): boolean => insight.insightType === "I9";
/** "Used by K rules in this package": what the number counts is said in the words; null when the service did not count it. */
export function scheduleUsedByWords(insight: PolicyInsight): string | null {
  const k = insight.counter?.usedByRules;
  if (!insightTypeIsI9(insight) || typeof k !== "number" || !Number.isFinite(k) || k < 1) return null;
  return `Schedule used by ${k} ${k === 1 ? "rule" : "rules"} in this package`;
}
/** Q26: the plain notice shown when an operator asks to extend a timed rule's schedule. No extension is created. */
export const SCHEDULE_EXTENSION_NOTICE =
  "Extending a timed rule's schedule is not available yet. Timed rules are still written in the change tool of record; the schedule-update infrastructure will be added in a future release. No request was created.";
/** Q20: a shadowed rule whose counter still shows hits; null when no counter was returned (UNKNOWN is never "no hit"). */
export const shadowedButHit = (insight: PolicyInsight): boolean | null =>
  (insight.insightType === "I1" || insight.insightType === "I2") && typeof insight.counter?.shadowedButHit === "boolean" ? insight.counter.shadowedButHit : null;
/**
 * Why Unused rules are offered or held, in short sentences from the page's own numbers, or null when the page carries none. Every
 * number says what it counts; an unprovable package age reads UNKNOWN, never zero. The management server's own dates decide first
 * (PO 2026-12-23); Overwatch's watch days matter only for a rule with no hit recorded and no vendor date.
 */
export function unusedObservationSentence(page: PolicyInsightsPage | null): string | null {
  const o = page?.unusedObservation;
  if (!o) return null;
  const days = o.requiredDays;
  const rules = (n: number) => `${n} ${n === 1 ? "rule" : "rules"}`;
  const offered = `${rules(o.offered)} offered for cleanup: ${o.offeredByLastHit ?? "UNKNOWN"} because the last hit on the management server is older than ${days} days, `
    + `${o.offeredByVendorDate ?? "UNKNOWN"} with no hit recorded because a management server date shows the rule is older than ${days} days, `
    + `${o.offeredByObservation ?? "UNKNOWN"} with no hit recorded and no such date because Overwatch has watched them for ${days} days.`;
  const held = o.underObservation + o.unproven;
  const age = typeof o.packageObservedDays === "number" ? `${o.packageObservedDays} days` : "UNKNOWN days";
  const holding = held === 0 ? "No rule is held."
    : `${rules(held)} held: no hit is recorded and no management server date shows the age. ${o.underObservation} watched for fewer than ${days} days, `
      + `${o.unproven} whose watched days cannot be read (package watched ${age} at the snapshot).`;
  const unreadable = o.readable === false ? " The stored watch history could not be read." : "";
  return `Unused window: ${days} days. ${offered} ${holding}${unreadable}`;
}
/** The fixed sentences an Unused row adds to its counter: why it is offered and, with no hit, what that does not prove. */
export const unusedRowSentences = (insight: PolicyInsight): string[] =>
  insight.evidence.filter(e => e.startsWith("Offered:") || e.startsWith("No hit recorded by the management server.")
    || e.startsWith("Not a removal candidate yet:") || e.startsWith("Creation date:"));
const RECENT_MARK_WORDS: Record<string, string> = {
  ADDED_30: "Added in the last 30 days", ADDED_90: "Added in the last 90 days",
  CHANGED_30: "Changed in the last 30 days", CHANGED_90: "Changed in the last 90 days",
};
/** The mark of a young Unused row ("Added in the last 30 days"), counted back from the counter collection; null when it has none. */
export const recentMarkWord = (counter: Record<string, unknown> | undefined): string | null =>
  typeof counter?.recentMark === "string" ? RECENT_MARK_WORDS[counter.recentMark] ?? null : null;
export interface I9ScheduleStateWords { state: string; end: string | null; zone: string | null; evaluated: string }
/**
 * What an I9 insight says about its schedule, in words and never as its wire name: the state (Ended / Expiring within N days /
 * UNKNOWN), the end date, the zone caveat (the stored `expiryMarginHours`, never a constant) and the day the schedules were
 * evaluated (`evaluatedAt` from the response; without one "evaluation time not recorded", never the browser clock). Null for
 * any other insight type.
 */
export function i9ScheduleStateWords(insight: PolicyInsight, evaluatedAt: string | null | undefined): I9ScheduleStateWords | null {
  if (insight.insightType !== "I9") return null;
  const kind = i9SubKind(insight);
  const days = i9HorizonDays(insight);
  const state = kind === "BOUNDED" ? I9_BOUNDED_WORD : kind === "OPEN_ENDED_RECURRING" ? I9_OPEN_ENDED_WORD : kind === "EXPIRED" ? I9_ENDED_WORD : kind === "EXPIRING_14D" ? (days === null ? I9_EXPIRING_WORD : `${I9_EXPIRING_WORD} within ${horizonDaysWords(days)}`) : I9_UNKNOWN_WORD;
  const rawEnd = insight.counter?.scheduleEnd;
  const end = kind !== "SCHEDULE_UNKNOWN" && typeof rawEnd === "string" ? dateWord(rawEnd) : null;
  const margin = insight.counter?.expiryMarginHours;
  const zone = end && insight.counter?.timezoneKnown === false
    ? (typeof margin === "number" && margin > 0 ? `time zone unknown, ended only once ${margin} h have passed` : "time zone unknown") : null;
  const evaluated = evaluatedAt && !Number.isNaN(Date.parse(evaluatedAt)) ? `Schedules evaluated ${asOfWord(evaluatedAt)}` : `Schedules: ${I9_NOT_RECORDED_WORD}`;
  return { state, end, zone, evaluated };
}
export interface ExpiredQueueScheduleText { text: string; zone: string | null; evaluated: string }
/**
 * What an Expired-queue row says about its schedule, built on `i9ScheduleStateWords`: `<schedule name> · <state word>[ · ends <date>] · <finding>`.
 * An ended schedule reads "Ended <date>", an expiring one "Expiring within N days · ends <date>" (never "Ended"), an unknown one the UNKNOWN word
 * without an end date. `zone` is the caveat line (only when the stored fact says the device zone is unknown, any vendor); `evaluated` is
 * the "Schedules evaluated <as of>" sentence from the answer's own evaluation time, never the browser clock. Null for any non-I9 insight.
 */
export function expiredQueueScheduleText(insight: PolicyInsight, evaluatedAt: string | null | undefined): ExpiredQueueScheduleText | null {
  const words = i9ScheduleStateWords(insight, evaluatedAt);
  if (!words) return null;
  const name = typeof insight.counter?.scheduleName === "string" && insight.counter.scheduleName ? insight.counter.scheduleName : null;
  const state = words.end && i9SubKind(insight) === "EXPIRED" ? `${words.state} ${words.end}` : words.state;
  const parts = [name, state, words.end && (i9SubKind(insight) === "EXPIRING_14D" || i9SubKind(insight) === "BOUNDED") ? `ends ${words.end}` : null, insight.evidence.join(" ") || "Schedule finding"];
  return { text: parts.filter((p): p is string => p !== null).join(" · "), zone: words.zone, evaluated: words.evaluated };
}
/** The words after "within" for a horizon that may be unknown. */
export const horizonWordsOrNeutral = (days: number | null): string => days === null ? "the expiring horizon" : horizonDaysWords(days);
/** The short sub-filter and chip form, "≤ 30 d" (the file's existing style), or neutral words when the horizon is unknown. */
export const horizonShort = (days: number | null): string => days === null ? "within the expiring horizon" : `≤ ${days} d`;
/** The chip of an expiring I9 row: "Expiring ≤ 30 d · PROVEN"; without a known horizon just "Expiring · PROVEN". */
export const expiringChipLabel = (days: number | null): string => days === null ? "Expiring · PROVEN" : `Expiring ≤ ${days} d · PROVEN`;
/**
 * The horizon a page of insights was analysed with: the page's own `expiringHorizonDays`, else the first expiring row's, else null.
 * Never 14 by default: an answer that names no horizon is worded neutrally.
 */
export function pageHorizonDays(allInsights: readonly PolicyInsight[], pageData: PolicyInsightsPage | null): number | null {
  const page = pageData?.expiringHorizonDays;
  if (validHorizonDays(page)) return page;
  for (const i of allInsights) { const d = i9HorizonDays(i); if (d !== null) return d; }
  return null;
}

export interface DisabledObservation {
  readonly kind: "TRANSITION" | "FIRST_COLLECTION" | "UNKNOWN";
  readonly since: string | null;
  /** Observed disabled days at `snapshotCollectedAt` (never wall-clock click time); null unless `kind === "TRANSITION"` with valid timestamps. */
  readonly days: number | null;
  /** The closed attribution word of the last modifier: VENDOR_STAMPED, MATCHED, AMBIGUOUS or UNKNOWN. */
  readonly attribution: string;
  /** The last modifier's name as the server sends it (a pseudonym for AIView), only for a VENDOR_STAMPED or MATCHED attribution; else null. */
  readonly actorName: string | null;
  readonly label: string;
}

/** The attribution words of the last modifier of a disabled rule (closed: anything else reads UNKNOWN). */
export const DISABLED_ATTRIBUTION_WORDS: readonly string[] = ["VENDOR_STAMPED", "MATCHED", "AMBIGUOUS", "UNKNOWN"];

/**
 * Observed disabled-since metadata for an I8 insight (§2.2 row 2), read from the keys the server writes into the I8
 * counter: `disabledSinceState` (OBSERVED / FIRST_COLLECTION / UNKNOWN), `observedDisabledSince`, `observedDisabledDays`,
 * `firstCollectionAt`, `attributionState`, `actorName`. Rules already disabled at the oldest stored snapshot report
 * `Disabled at first collection <date>`, never an invented duration. When the server sends no day count for an OBSERVED
 * rule the age is computed strictly against `snapshotCollectedAt` (age of the stored evidence).
 */
export function disabledObservation(insight: PolicyInsight, snapshotCollectedAt?: string | null): DisabledObservation {
  const c = insight.counter ?? {};
  const rawAttr = typeof c.attributionState === "string" ? c.attributionState : "UNKNOWN";
  const attribution = DISABLED_ATTRIBUTION_WORDS.includes(rawAttr) ? rawAttr : "UNKNOWN";
  const actorName = (attribution === "VENDOR_STAMPED" || attribution === "MATCHED") && typeof c.actorName === "string" && c.actorName ? c.actorName : null;
  const state = typeof c.disabledSinceState === "string" ? c.disabledSinceState : "UNKNOWN";
  if (state === "FIRST_COLLECTION") {
    const firstAt = typeof c.firstCollectionAt === "string" && c.firstCollectionAt ? c.firstCollectionAt : null;
    return {
      kind: "FIRST_COLLECTION",
      since: firstAt,
      days: null,
      attribution,
      actorName,
      label: firstAt ? `Disabled at first collection ${formatTimestamp(firstAt)}` : "Disabled at first collection (timestamp UNKNOWN)",
    };
  }
  const since = state === "OBSERVED" && typeof c.observedDisabledSince === "string" && c.observedDisabledSince ? c.observedDisabledSince : null;
  if (since) {
    let days: number | null = typeof c.observedDisabledDays === "number" && Number.isFinite(c.observedDisabledDays) && c.observedDisabledDays >= 0
      ? Math.floor(c.observedDisabledDays) : null;
    if (days === null && snapshotCollectedAt) {
      const endMs = Date.parse(snapshotCollectedAt), startMs = Date.parse(since);
      if (Number.isFinite(endMs) && Number.isFinite(startMs) && endMs >= startMs) {
        days = Math.floor((endMs - startMs) / 86_400_000);
      }
    }
    return {
      kind: "TRANSITION",
      since,
      days,
      attribution,
      actorName,
      label: days !== null ? `Observed disabled ${formatCount(days)} d (since ${formatTimestamp(since)})` : `Observed disabled since ${formatTimestamp(since)}`,
    };
  }
  return { kind: "UNKNOWN", since: null, days: null, attribution, actorName, label: "Observed disabled since: UNKNOWN" };
}

export type ShadowSubKind = "REDUNDANT" | "CONFLICT" | "PARTIAL" | "NOT_EVALUABLE";
export function shadowSubKind(insight: PolicyInsight): ShadowSubKind {
  if (insight.evidenceGrade === "NOT_EVALUABLE") return "NOT_EVALUABLE";
  if (insight.insightType === "I1") return "REDUNDANT";
  if (insight.insightType === "I2") return "CONFLICT";
  if (insight.insightType === "I3") {
    const ca = String(insight.counter?.coverAction ?? "");
    return ca === "DIFFERENT" || ca === "INLINE_LAYER" ? "CONFLICT" : "REDUNDANT";
  }
  return "PARTIAL";
}

export type UnusedSubKind = "OLD_LAST_HIT" | "ZERO_HITS" | "NOT_EVALUABLE";
export function unusedSubKind(insight: PolicyInsight): UnusedSubKind {
  if (insight.evidenceGrade === "NOT_EVALUABLE") return "NOT_EVALUABLE";
  // The manager's own counter: zero hits and no last-hit date is "zero hits"; any rule with a last-hit date is judged by that date.
  if (!insight.counter?.lastHit && (insight.counter?.hits === 0 || insight.counter?.level === "zero")) return "ZERO_HITS";
  return "OLD_LAST_HIT";
}

/**
 * PO 2026-12-25: the group of an unused row by the age of its last hit when the counter was collected: 180 days and more, 90 to
 * 180 days, or null (no hit recorded, not evaluable, or a date that cannot be read). "No hit recorded" is the never-hit group.
 */
export function unusedAgeGroup(insight: PolicyInsight, snapshotCollectedAt?: string | null): "DAYS_180" | "DAYS_90" | null {
  if (unusedSubKind(insight) !== "OLD_LAST_HIT") return null;
  const last = insight.counter?.lastHit, at = insight.counter?.hitsCollectedAt ?? snapshotCollectedAt;
  if (typeof last !== "string" || typeof at !== "string") return null;
  const days = (Date.parse(at) - Date.parse(last)) / 86_400_000;
  return days >= 180 ? "DAYS_180" : days >= 90 ? "DAYS_90" : null;
}

export function isAnyAnyBroad(insight: PolicyInsight): boolean {
  if (insight.insightType !== "I6" || insight.evidenceGrade === "NOT_EVALUABLE") return false;
  if (insight.counter?.anyAny === true) return true;
  return insight.evidence.includes("Any source") && insight.evidence.includes("Any destination");
}

/** One closed reason of a broad rule's risk ranking (Flow 9a): code, the table's fixed word and its points. */
export interface BroadRiskReason { readonly code: string; readonly word: string; readonly points: number }
/** The risk ranking of one I6 rule as the server sends it in `counter.broadRisk` (closed words, ranks and points; never a percentage). */
export interface BroadRisk {
  readonly rank: number;
  readonly of: number;
  readonly points: number;
  readonly reasons: readonly BroadRiskReason[];
  readonly zoneMatrixState: string;
  readonly zoneMatrixRuleState: string;
  readonly zoneMatrixVersion: number | null;
  readonly zoneMatrixRunAt: string | null;
  readonly zoneMatrixSnapshotAt: string | null;
  readonly serviceState: string;
}

/** The ranking of an I6 insight, or null when the row has none (another type, an older server, a malformed value: never a guessed rank). */
export function broadRiskOf(insight: PolicyInsight): BroadRisk | null {
  if (insight.insightType !== "I6") return null;
  const raw = (insight.counter as Record<string, unknown> | undefined)?.broadRisk;
  if (typeof raw !== "object" || raw === null) return null;
  const r = raw as Record<string, unknown>;
  if (typeof r.rank !== "number" || typeof r.of !== "number" || typeof r.points !== "number" || !Array.isArray(r.reasons)) return null;
  const reasons: BroadRiskReason[] = [];
  for (const entry of r.reasons) {
    const e = entry as Record<string, unknown> | null;
    if (e && typeof e.code === "string" && typeof e.word === "string" && typeof e.points === "number") reasons.push({ code: e.code, word: e.word, points: e.points });
  }
  const text = (v: unknown): string | null => (typeof v === "string" && v !== "" ? v : null);
  return {
    rank: r.rank, of: r.of, points: r.points, reasons,
    zoneMatrixState: text(r.zoneMatrixState) ?? "UNREADABLE",
    zoneMatrixRuleState: text(r.zoneMatrixRuleState) ?? "NOT_ASSESSED",
    zoneMatrixVersion: typeof r.zoneMatrixVersion === "number" ? r.zoneMatrixVersion : null,
    zoneMatrixRunAt: text(r.zoneMatrixRunAt),
    zoneMatrixSnapshotAt: text(r.zoneMatrixSnapshotAt),
    serviceState: text(r.serviceState) ?? "NOT_READABLE",
  };
}

/** The Broad queue's order (Flow 9a): ranked I6 rules first by rank, every other row after them in its own order. Stable; returns a new list. */
export function sortBroadByRisk<T extends PolicyInsight>(rows: readonly T[]): T[] {
  const ranked: { row: T; rank: number }[] = [];
  const rest: T[] = [];
  for (const row of rows) {
    const risk = broadRiskOf(row);
    if (risk) ranked.push({ row, rank: risk.rank }); else rest.push(row);
  }
  ranked.sort((a, b) => a.rank - b.rank);
  return [...ranked.map(x => x.row), ...rest];
}

/** What the Zone Matrix evidence behind a ranking says, in words that never read an unassessed rule as compliant. */
export function broadRiskZoneWords(risk: BroadRisk): string {
  const age = risk.zoneMatrixRunAt ? ` (run ${formatTimestamp(risk.zoneMatrixRunAt)}${risk.zoneMatrixVersion !== null ? `, matrix version ${formatCount(risk.zoneMatrixVersion)}` : ""})` : "";
  switch (risk.zoneMatrixState) {
    case "CURRENT":
      if (risk.zoneMatrixRuleState === "VIOLATION") return `Zone Matrix: violation${age}`;
      if (risk.zoneMatrixRuleState === "NOT_EVALUABLE") return `Zone Matrix: not evaluable${age}`;
      if (risk.zoneMatrixRuleState === "UNKNOWN") return `Zone Matrix: unknown${age}`;
      return `Zone Matrix: no finding stored for this rule${age}`;
    case "STALE_RUN": return `Zone Matrix: the newest run is of an older collection and is not used${age}`;
    case "NO_RUN": return "Zone Matrix: no completed run for this package";
    default: return "Zone Matrix: evidence could not be read";
  }
}

export function belongsToQueue(insight: PolicyInsight, queue: ActionQueueSlug): boolean {
  switch (queue) {
    case "expired": return insight.insightType === "I9";
    case "disabled": return insight.insightType === "I8";
    case "shadowed": return insight.insightType === "I1" || insight.insightType === "I2" || insight.insightType === "I3" || insight.insightType === "I4";
    case "unused": return insight.insightType === "I10";
    case "broad": return insight.insightType === "I6" || insight.insightType === "I13" || insight.insightType === "I14";
    case "reorder": return insight.insightType === "I7" || insight.insightType === "I5";
  }
}

export interface QueueSubFilterOption {
  readonly id: string;
  readonly label: string;
  readonly count: number | null;
  readonly whatItCounts: string;
  /** What the select-all box counts, when it is not every row of the sub-filter. */
  readonly selectWords?: string;
}

export function defaultSubFilter(queue: ActionQueueSlug): string {
  switch (queue) {
    // The default view of every queue is its whole actionable set: the card count is the number of rows this view lists.
    case "expired": return "all";
    case "disabled": return "all";
    case "shadowed": return "all";
    case "unused": return "all_unused";
    case "broad": return "all_broad";
    case "reorder": return "all_candidates";
  }
}

export function matchesQueueSubFilter(insight: PolicyInsight, queue: ActionQueueSlug, subFilter: string, snapshotCollectedAt?: string | null): boolean {
  if (!belongsToQueue(insight, queue)) return false;
  switch (queue) {
    case "expired": {
      const sk = i9SubKind(insight);
      if (subFilter === "expired") return sk === "EXPIRED";
      if (subFilter === "expiring_14d") return sk === "EXPIRING_14D";
      if (subFilter === "schedule_unknown") return sk === "SCHEDULE_UNKNOWN";
      if (subFilter === "bounded") return sk === "BOUNDED";
      if (subFilter === "open_ended") return sk === "OPEN_ENDED_RECURRING";
      return sk === "EXPIRED" || sk === "EXPIRING_14D";
    }
    case "disabled": {
      if (subFilter === "all") return insight.evidenceGrade !== "NOT_EVALUABLE";
      if (subFilter === "not_evaluable") return insight.evidenceGrade === "NOT_EVALUABLE";
      const obs = disabledObservation(insight, snapshotCollectedAt);
      if (obs.kind !== "TRANSITION" || obs.days === null) return false;
      if (subFilter === "gte_30d") return obs.days >= 30;
      if (subFilter === "gte_90d") return obs.days >= 90;
      if (subFilter === "gte_180d") return obs.days >= 180;
      return true;
    }
    case "shadowed": {
      const sk = shadowSubKind(insight);
      if (subFilter === "redundant") return sk === "REDUNDANT";
      if (subFilter === "conflict") return sk === "CONFLICT";
      if (subFilter === "partial") return sk === "PARTIAL";
      if (subFilter === "not_evaluable") return sk === "NOT_EVALUABLE";
      return sk !== "NOT_EVALUABLE";
    }
    case "unused": {
      const sk = unusedSubKind(insight);
      if (subFilter === "all_unused") return sk !== "NOT_EVALUABLE";
      if (subFilter === "old_last_hit") return sk === "OLD_LAST_HIT";
      if (subFilter === "no_hit_180d") return unusedAgeGroup(insight, snapshotCollectedAt) === "DAYS_180";
      if (subFilter === "no_hit_90d") return unusedAgeGroup(insight, snapshotCollectedAt) === "DAYS_90";
      if (subFilter === "zero_hits") return sk === "ZERO_HITS";
      if (subFilter === "hits_missing") return sk === "NOT_EVALUABLE";
      return true;
    }
    case "broad": {
      if (subFilter === "all_broad") return insight.evidenceGrade !== "NOT_EVALUABLE";
      if (subFilter === "any_any") return isAnyAnyBroad(insight);
      if (subFilter === "high_permissiveness") return insight.insightType === "I6" && insight.evidenceGrade !== "NOT_EVALUABLE";
      if (subFilter === "unused_members") return insight.insightType === "I13" && insight.evidenceGrade !== "NOT_EVALUABLE";
      if (subFilter === "observed_narrower") return insight.insightType === "I14" && insight.evidenceGrade !== "NOT_EVALUABLE";
      if (subFilter === "not_evaluable") return insight.evidenceGrade === "NOT_EVALUABLE";
      return true;
    }
    case "reorder": {
      if (subFilter === "safe_no_change") {
        return insight.evidenceGrade === "PROVEN"
          && ((insight.insightType === "I7" && insight.counter?.reorderResult === "SAFE")
            || (insight.insightType === "I5" && insight.counter?.mergeResult === "MERGE_CANDIDATE"));
      }
      if (subFilter === "inspection_changes") {
        return insight.insightType === "I7" && insight.evidenceGrade === "PROVEN" && insight.counter?.reorderResult === "SAFE_INSPECTION_CHANGES";
      }
      if (subFilter === "not_evaluable") return insight.evidenceGrade === "NOT_EVALUABLE";
      return insight.evidenceGrade !== "NOT_EVALUABLE";
    }
  }
}

export function queueSubFilters(queue: ActionQueueSlug, allInsights: readonly PolicyInsight[], pageData: PolicyInsightsPage | null): QueueSubFilterOption[] {
  const at = pageData?.collectedAt ?? null;
  const countFor = (sub: string) => allInsights.filter(i => matchesQueueSubFilter(i, queue, sub, at)).length;
  const inventoryCount = (kind: I9SubKind): number => (pageData?.timedInventory ?? []).filter(i => i9SubKind(i) === kind).length;
  switch (queue) {
    case "expired":
      return [
        { id: "expired", label: "Already expired", count: countFor("expired"), whatItCounts: "already-expired rules" },
        { id: "expiring_14d", label: `Expiring ${horizonShort(pageHorizonDays(allInsights, pageData))}`, count: countFor("expiring_14d"), whatItCounts: `rules expiring within ${horizonWordsOrNeutral(pageHorizonDays(allInsights, pageData))}` },
        { id: "schedule_unknown", label: "Schedule unknown", count: countFor("schedule_unknown"), whatItCounts: "rules with incomplete schedule evidence" },
        { id: "all", label: "Expired or expiring", count: countFor("all"), whatItCounts: "rules whose stored schedule has ended or ends within the expiring horizon" },
        // The read-only inventory sub-filters exist only when the service sent an inventory (an older service sends none).
        ...(pageData?.timedInventory === undefined ? [] : [
        { id: "bounded", label: "Bounded (ends later)", count: inventoryCount("BOUNDED"), whatItCounts: "enabled timed rules whose every schedule has an end date later than the expiring horizon (read-only inventory, not findings)" },
        { id: "open_ended", label: "Open-ended recurring", count: inventoryCount("OPEN_ENDED_RECURRING"), whatItCounts: "enabled timed rules with a schedule that has no end date (read-only inventory, not findings)" },
        ]),
      ];
    case "disabled":
      return [
        { id: "all", label: "All disabled", count: countFor("all"), whatItCounts: "disabled rules" },
        { id: "gte_30d", label: "Observed ≥ 30 d", count: countFor("gte_30d"), whatItCounts: "rules observed disabled ≥ 30 days" },
        { id: "gte_90d", label: "Observed ≥ 90 d", count: countFor("gte_90d"), whatItCounts: "rules observed disabled ≥ 90 days" },
        { id: "gte_180d", label: "Observed ≥ 180 d", count: countFor("gte_180d"), whatItCounts: "rules observed disabled ≥ 180 days" },
        { id: "not_evaluable", label: "Not evaluable", count: countFor("not_evaluable"), whatItCounts: "disabled-rule findings with incomplete evidence" },
      ];
    case "shadowed":
      return [
        { id: "all", label: "All shadowed", count: countFor("all"), whatItCounts: "shadowed, conflicting and partly shadowed rules" },
        { id: "redundant", label: "Redundant (same action)", count: countFor("redundant"), whatItCounts: "redundant shadowed rules (same action)" },
        { id: "conflict", label: "Conflict (different action / inline)", count: countFor("conflict"), whatItCounts: "conflicting shadowed rules" },
        { id: "partial", label: "Partly shadowed", count: countFor("partial"), whatItCounts: "partly shadowed rules" },
        { id: "not_evaluable", label: "Not evaluable", count: countFor("not_evaluable"), whatItCounts: "shadow findings with incomplete proof" },
      ];
    case "unused": {
      const hitsMissing = Math.max(
        pageData?.counts?.hitsMissing ?? 0,
        (pageData?.notEvaluable ?? []).filter(r => r.insightType === "I10").reduce((s, r) => s + (r.rules ?? 0), 0),
        countFor("hits_missing"),
      );
      const noHitsAtAll = (pageData?.counts?.hitsCollected ?? 0) === 0 && hitsMissing > 0;
      return [
        { id: "all_unused", label: "All unused", count: noHitsAtAll ? null : countFor("all_unused"), whatItCounts: "rules offered as unused: an old last hit, or no hit recorded" },
        { id: "old_last_hit", label: "Last hit older than the threshold", count: noHitsAtAll ? null : countFor("old_last_hit"), whatItCounts: "rules whose last-hit date, as the manager reports it, is older than the threshold" },
        { id: "no_hit_180d", label: "Last hit 180 d and more", count: noHitsAtAll ? null : countFor("no_hit_180d"), whatItCounts: "offered rules whose last hit was 180 days or more before the counter was collected" },
        { id: "no_hit_90d", label: "Last hit 90 to 180 d", count: noHitsAtAll ? null : countFor("no_hit_90d"), whatItCounts: "offered rules whose last hit was 90 days or more, and less than 180, before the counter was collected" },
        { id: "zero_hits", label: "No hit recorded", count: noHitsAtAll ? null : countFor("zero_hits"), whatItCounts: "rules with zero hits and no last-hit date on the management server, a separate list that is never pre-selected" },
        { id: "hits_missing", label: "No counter returned", count: hitsMissing, whatItCounts: "rules for which the manager returned no counter" },
      ];
    }
    case "broad":
      return [
        { id: "all_broad", label: "All broad scope", count: countFor("all_broad"), whatItCounts: "broad-scope and unused-member findings" },
        { id: "any_any", label: "Any-any accept rules", count: countFor("any_any"), whatItCounts: "any-source / any-destination broad rules" },
        { id: "high_permissiveness", label: "High permissiveness (I6)", count: countFor("high_permissiveness"), whatItCounts: "high-permissiveness rules" },
        { id: "unused_members", label: "Unused cell members (I13)", count: countFor("unused_members"), whatItCounts: "unused cell-member findings" },
        { id: "observed_narrower", label: "Observed narrower (I14)", count: countFor("observed_narrower"), whatItCounts: "observed-narrower findings (a narrowing proposal from the ledger's observed values)" },
        ...(countFor("not_evaluable") === 0 ? [] : [{ id: "not_evaluable", label: "Not evaluable", count: countFor("not_evaluable"), whatItCounts: "broad-scope findings with incomplete evidence" }]),
      ];
    case "reorder":
      return [
        { id: "all_candidates", label: "All candidates", count: countFor("all_candidates"),
          ...(allInsights.some(isNarrowedInsight)
            ? { whatItCounts: "reorder and merge candidates and narrowed pairs", selectWords: "reorder and merge candidates" }
            : { whatItCounts: "reorder and merge candidates" }) },
        { id: "safe_no_change", label: "Proven no-change (SAFE + I5)", count: countFor("safe_no_change"), whatItCounts: "proven no-behaviour-change moves and merges" },
        { id: "inspection_changes", label: "Verdict-safe, inspection changes", count: countFor("inspection_changes"), whatItCounts: "verdict-safe moves with profile or log differences" },
        { id: "not_evaluable", label: "Not evaluable", count: countFor("not_evaluable"), whatItCounts: "reorder and merge findings with incomplete proof" },
      ];
  }
}

export interface QueueNotEvaluableSummary {
  readonly wholePackage: boolean;
  readonly count: number | null;
  readonly reasons: string[];
  readonly text: string;
}

export interface QueueCardSummary {
  readonly slug: ActionQueueSlug;
  readonly title: string;
  /** Primary actionable count; null when the whole queue is unevaluable (rendered as UNKNOWN, never 0). */
  readonly count: number | null;
  /** The rows the card opens, always a number: the partition the All insights total sums (`count` is null when the whole queue is unevaluable). */
  readonly rowCount: number;
  readonly countBadge?: string;
  readonly breakdown: string;
  readonly whatItCounts: string;
  readonly notEvaluable: QueueNotEvaluableSummary;
}

function addReason(target: string[], reason: string | undefined | null) {
  const clean = (reason ?? "").trim();
  if (clean && !target.includes(clean)) target.push(clean);
}

/**
 * Computes the NOT_EVALUABLE count and reason for a queue (§2.1 & prompt: "UNKNOWN or unreadable is never shown as OK;
 * every queue header prints its NOT_EVALUABLE count and reason").
 */
export function queueNotEvaluable(queue: ActionQueueSlug | "all", allInsights: readonly PolicyInsight[], pageData: PolicyInsightsPage | null): QueueNotEvaluableSummary {
  const pkgNe = pageData?.notEvaluable ?? [];
  const counts = pageData?.counts;
  const reasons: string[] = [];
  let total = 0;
  let wholePackage = false;

  const collectPkgNe = (types: readonly InsightType[]) => {
    for (const row of pkgNe) {
      if (!types.includes(row.insightType)) continue;
      for (const e of row.evidence) addReason(reasons, e);
      if (row.rules === null && row.objects == null) {
        wholePackage = true;
      } else {
        total += row.rules ?? row.objects ?? 0;
      }
    }
  };

  if (queue === "expired") {
    const i9Unknown = allInsights.filter(i => i.insightType === "I9" && i9SubKind(i) === "SCHEDULE_UNKNOWN");
    total += i9Unknown.length;
    for (const i of i9Unknown) for (const e of i.evidence) addReason(reasons, e);
    if (i9Unknown.length > 0 && reasons.length === 0) addReason(reasons, "Schedule evidence is incomplete.");
    collectPkgNe(["I9"]);
  } else if (queue === "disabled") {
    const i8Ne = allInsights.filter(i => i.insightType === "I8" && i.evidenceGrade === "NOT_EVALUABLE");
    total += i8Ne.length;
    for (const i of i8Ne) for (const e of i.evidence) addReason(reasons, e);
    collectPkgNe(["I8"]);
  } else if (queue === "shadowed") {
    const shadowNe = allInsights.filter(i => belongsToQueue(i, "shadowed") && i.evidenceGrade === "NOT_EVALUABLE");
    total += shadowNe.length;
    for (const i of shadowNe) {
      if (typeof i.counter?.unionReason === "string") addReason(reasons, `I3 union cover: ${i.counter.unionReason}`);
      else if (typeof i.counter?.partialReason === "string") addReason(reasons, `I4 partial shadow: ${i.counter.partialReason}`);
      else for (const e of i.evidence) addReason(reasons, e);
    }
    for (const u of pageData?.unionCover?.notEvaluable ?? []) {
      total += u.rules;
      addReason(reasons, `I3 union cover: ${u.unionReason} (${formatCount(u.rules)} ${u.rules === 1 ? "rule" : "rules"})`);
    }
    for (const p of pageData?.partialShadow?.notEvaluable ?? []) {
      total += p.rules;
      addReason(reasons, `I4 partial shadow: ${p.partialReason} (${formatCount(p.rules)} ${p.rules === 1 ? "rule" : "rules"})`);
    }
    const notReadable = counts?.notReadable ?? (counts?.notDecidable ?? []).reduce((s, b) => s + b.rules, 0);
    if (notReadable > 0) {
      total += notReadable;
      const topReasons = (counts?.notDecidable ?? []).slice(0, 2).map(b => `${b.shadowReason} (${formatCount(b.rules)})`).join(", ");
      addReason(reasons, topReasons ? `Undecided rules not readable from policy alone: ${topReasons}` : `${formatCount(notReadable)} rules not readable from policy alone`);
    }
    collectPkgNe(["I1", "I2", "I3", "I4"]);
  } else if (queue === "unused") {
    const i10NeRows = allInsights.filter(i => i.insightType === "I10" && i.evidenceGrade === "NOT_EVALUABLE");
    const pkgI10 = pkgNe.filter(r => r.insightType === "I10");
    const pkgCount = pkgI10.reduce((s, r) => s + (r.rules ?? 0), 0);
    const hitsMissing = counts?.hitsMissing ?? 0;
    total = Math.max(hitsMissing, pkgCount, i10NeRows.length);
    for (const r of pkgI10) {
      if (r.rules === null && r.objects == null) wholePackage = true;
      for (const e of r.evidence) addReason(reasons, e);
    }
    for (const i of i10NeRows) for (const e of i.evidence) addReason(reasons, e);
    if (total > 0 && reasons.length === 0) addReason(reasons, "Hit counters were not collected for these enabled security rules.");
    if ((counts?.hitsCollected ?? 0) === 0 && total > 0) wholePackage = true;
  } else if (queue === "broad") {
    const broadNe = allInsights.filter(i => belongsToQueue(i, "broad") && i.evidenceGrade === "NOT_EVALUABLE");
    total += broadNe.length;
    for (const i of broadNe) for (const e of i.evidence) addReason(reasons, e);
    const i6Whole = pkgNe.some(r => r.insightType === "I6" && r.rules === null);
    for (const row of pkgNe) {
      if (row.insightType !== "I6" && row.insightType !== "I13" && row.insightType !== "I14") continue;
      for (const e of row.evidence) addReason(reasons, `${row.insightType}: ${e}`);
      if (row.rules !== null || row.objects != null) total += row.rules ?? row.objects ?? 0;
    }
    if (i6Whole) wholePackage = true;
  } else if (queue === "reorder") {
    const reorderNe = allInsights.filter(i => belongsToQueue(i, "reorder") && i.evidenceGrade === "NOT_EVALUABLE");
    total += reorderNe.length;
    for (const i of reorderNe) {
      if (typeof i.counter?.reorderReason === "string") addReason(reasons, `I7 reorder: ${i.counter.reorderReason}`);
      else if (typeof i.counter?.mergeReason === "string") addReason(reasons, `I5 merge: ${i.counter.mergeReason}`);
      else for (const e of i.evidence) addReason(reasons, e);
    }
    for (const r of pageData?.safeReorder?.notEvaluable ?? []) {
      total += r.rules;
      addReason(reasons, `I7 reorder: ${r.reorderReason} (${formatCount(r.rules)} ${r.rules === 1 ? "rule" : "rules"})`);
    }
    for (const m of pageData?.merge?.notEvaluable ?? []) {
      total += m.rules;
      addReason(reasons, `I5 merge: ${m.mergeReason} (${formatCount(m.rules)} ${m.rules === 1 ? "rule" : "rules"})`);
    }
    collectPkgNe(["I5", "I7"]);
  } else {
    const gradeNe = pageData?.byGrade?.NOT_EVALUABLE ?? allInsights.filter(i => i.evidenceGrade === "NOT_EVALUABLE").length;
    total += gradeNe;
    collectPkgNe( ["I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13", "I14"]);
    if (gradeNe > 0 && reasons.length === 0) addReason(reasons, "Insights marked NOT_EVALUABLE due to incomplete evidence or analysis work budget.");
  }

  if (pageData?.complete === false) {
    addReason(reasons, "Snapshot collection is incomplete; rules depending on uncollected parts cannot be proven.");
  }

  if (wholePackage && total === 0) {
    const reasonStr = reasons.join(" · ") || "Required evidence was not collected for this package.";
    return { wholePackage: true, count: null, reasons, text: `NOT_EVALUABLE: whole package — ${reasonStr}` };
  }
  if (total > 0) {
    const reasonStr = reasons.join(" · ") || "Evidence incomplete or work budget reached.";
    return { wholePackage, count: total, reasons, text: `NOT_EVALUABLE: ${formatCount(total)} ${total === 1 ? "item" : "items"} — ${reasonStr}` };
  }
  const suffix = reasons.length > 0 ? ` (${reasons.join(" · ")})` : " (all evaluated items in this queue had readable stored evidence)";
  return { wholePackage: false, count: 0, reasons, text: `NOT_EVALUABLE: 0 items in this queue${suffix}` };
}

/** The rows a queue's card counts: the rows its default view lists (one definition, so a card count is the number of rows it opens). */
export const queueRows = (queue: ActionQueueSlug, allInsights: readonly PolicyInsight[], at: string | null): PolicyInsight[] =>
  allInsights.filter(i => matchesQueueSubFilter(i, queue, defaultSubFilter(queue), at));

export function queueCardSummaries(allInsights: readonly PolicyInsight[], pageData: PolicyInsightsPage | null, days: number): QueueCardSummary[] {
  const rulesTotal = pageData?.counts?.rules;
  const denom = typeof rulesTotal === "number" ? `of ${formatCount(rulesTotal)} enabled security rules` : "in stored snapshot";
  const at = pageData?.collectedAt ?? null;
  const rows = (queue: ActionQueueSlug) => queueRows(queue, allInsights, at);

  // 1. Expired or expiring: schedules that ended or end within the horizon (schedule evidence that is incomplete is not evaluated, counted apart).
  const expiredRows = rows("expired");
  const expiredCount = expiredRows.filter(i => i9SubKind(i) === "EXPIRED").length;
  const expiring14Count = expiredRows.length - expiredCount;
  const schedUnknownCount = allInsights.filter(i => i.insightType === "I9" && i9SubKind(i) === "SCHEDULE_UNKNOWN").length;
  const expiringShort = `expiring ${horizonShort(pageHorizonDays(allInsights, pageData))}`;
  const expiredNe = queueNotEvaluable("expired", allInsights, pageData);

  // 2. Disabled
  const i8All = rows("disabled");
  const disabled90 = i8All.filter(i => { const o = disabledObservation(i, at); return o.kind === "TRANSITION" && o.days !== null && o.days >= 90; }).length;
  const disabledRest = i8All.length - disabled90;
  const disabledNe = queueNotEvaluable("disabled", allInsights, pageData);

  // 3. Shadowed: redundant + conflict + partly shadowed, one definition for the card, its rows and the sub-filter counts
  const shadowAll = rows("shadowed");
  const redundantCount = shadowAll.filter(i => shadowSubKind(i) === "REDUNDANT").length;
  const conflictCount = shadowAll.filter(i => shadowSubKind(i) === "CONFLICT").length;
  const partialCount = shadowAll.filter(i => shadowSubKind(i) === "PARTIAL").length;
  const shadowActionable = shadowAll.length;
  const shadowNe = queueNotEvaluable("shadowed", allInsights, pageData);

  // 4. Unused N days: the manager's own counter, no window guessed
  const i10Actionable = rows("unused");
  const unusedNe = queueNotEvaluable("unused", allInsights, pageData);
  const noHitsCollected = (pageData?.counts?.hitsCollected ?? 0) === 0 && (pageData?.counts?.hitsMissing ?? 0) > 0;

  // 5. Broad scope
  const broadRows = rows("broad");
  const i6Actionable = broadRows.filter(i => i.insightType === "I6");
  const i13Actionable = broadRows.filter(i => i.insightType === "I13");
  const i14Actionable = broadRows.filter(i => i.insightType === "I14");
  const broadNe = queueNotEvaluable("broad", allInsights, pageData);

  // 6. Reorder & merge
  const reorderRows = rows("reorder");
  const i7Proven = reorderRows.filter(i => i.insightType === "I7");
  const i5Proven = reorderRows.filter(i => i.insightType === "I5" && !isNarrowedInsight(i));
  const narrowedCount = reorderRows.filter(isNarrowedInsight).length;
  const reorderNe = queueNotEvaluable("reorder", allInsights, pageData);

  return [
    {
      slug: "expired",
      title: "Expired or expiring",
      count: expiredNe.wholePackage ? null : expiredRows.length, rowCount: expiredRows.length,
      breakdown: `${formatCount(expiredCount)} ended · ${formatCount(expiring14Count)} ${expiringShort}${schedUnknownCount > 0 ? ` · +${formatCount(schedUnknownCount)} schedule unknown` : ""}`,
      whatItCounts: `${formatCount(expiredRows.length)} ${expiredRows.length === 1 ? "rule" : "rules"} whose stored schedule has ended or ends within the expiring horizon (${denom}: ${formatCount(expiredCount)} ended, ${formatCount(expiring14Count)} ${expiringShort}; +${formatCount(schedUnknownCount)} schedule evidence incomplete, not counted)`,
      notEvaluable: expiredNe,
    },
    {
      slug: "disabled",
      title: "Disabled",
      count: disabledNe.wholePackage ? null : i8All.length, rowCount: i8All.length,
      breakdown: `${formatCount(disabled90)} ≥ 90 d · ${formatCount(disabledRest)} < 90 d or first-collection`,
      whatItCounts: `${formatCount(i8All.length)} disabled ${i8All.length === 1 ? "rule" : "rules"} (${formatCount(disabled90)} observed ≥ 90 d; ${formatCount(disabledRest)} < 90 d or without transition timestamp)`,
      notEvaluable: disabledNe,
    },
    {
      slug: "shadowed",
      title: "Shadowed",
      count: shadowNe.wholePackage ? null : shadowActionable, rowCount: shadowActionable,
      breakdown: `${formatCount(redundantCount)} redundant · ${formatCount(conflictCount)} conflict · ${formatCount(partialCount)} partial${(shadowNe.count ?? 0) > 0 ? ` · +${formatCount(shadowNe.count)} not evaluable` : ""}`,
      whatItCounts: `${formatCount(shadowActionable)} shadowed or conflicting ${shadowActionable === 1 ? "finding" : "findings"} (${denom}: ${formatCount(redundantCount)} redundant, ${formatCount(conflictCount)} conflict, ${formatCount(partialCount)} partly shadowed)`,
      notEvaluable: shadowNe,
    },
    {
      slug: "unused",
      title: `Unused ${days} d`,
      count: noHitsCollected ? null : i10Actionable.length, rowCount: i10Actionable.length,
      breakdown: noHitsCollected
        ? `No counter returned by the manager (${formatCount(unusedNe.count ?? 0)} ${(unusedNe.count ?? 0) === 1 ? "rule" : "rules"})`
        : `by the manager's last-hit date · +${formatCount(unusedNe.count ?? 0)} no counter returned`,
      whatItCounts: noHitsCollected
        ? `The manager returned no counter for ${formatCount(unusedNe.count ?? 0)} enabled security rules, so no rule is judged unused`
        : `${formatCount(i10Actionable.length)} ${i10Actionable.length === 1 ? "rule" : "rules"} offered as unused: a last hit on the management server older than ${days} d, or no hit recorded (of ${formatCount(pageData?.counts?.hitsCollected ?? 0)} rules with a counter from the manager; +${formatCount(unusedNe.count ?? 0)} no counter returned)`,
      notEvaluable: unusedNe,
    },
    {
      slug: "broad",
      title: "Broad scope",
      count: broadNe.wholePackage && broadRows.length === 0 ? null : broadRows.length, rowCount: broadRows.length,
      breakdown: `${formatCount(i6Actionable.length)} broad (I6) · +${formatCount(i13Actionable.length)} I13 members${i14Actionable.length > 0 ? ` · +${formatCount(i14Actionable.length)} I14 observed narrower` : ""}${(broadNe.count ?? 0) > 0 ? ` · +${formatCount(broadNe.count)} not evaluable` : ""}`,
      whatItCounts: `${formatCount(i6Actionable.length)} high-permissiveness ${i6Actionable.length === 1 ? "rule" : "rules"} (${denom}) and ${formatCount(i13Actionable.length)} unused cell-member ${i13Actionable.length === 1 ? "finding" : "findings"}${i14Actionable.length > 0 ? ` and ${formatCount(i14Actionable.length)} observed-narrower ${i14Actionable.length === 1 ? "finding" : "findings"}` : ""}`,
      notEvaluable: broadNe,
    },
    {
      slug: "reorder",
      title: "Reorder & merge",
      count: reorderNe.wholePackage ? null : reorderRows.length, rowCount: reorderRows.length,
      breakdown: `${formatCount(i7Proven.length)} ${i7Proven.length === 1 ? "move" : "moves"} · ${formatCount(i5Proven.length)} ${i5Proven.length === 1 ? "merge" : "merges"}${narrowedCount > 0 ? ` · ${formatCount(narrowedCount)} narrowed` : ""}${(reorderNe.count ?? 0) > 0 ? ` · +${formatCount(reorderNe.count)} not evaluable` : ""}`,
      whatItCounts: `${formatCount(i7Proven.length)} proven promote ${i7Proven.length === 1 ? "move" : "moves"} and ${formatCount(i5Proven.length)} adjacent ${i5Proven.length === 1 ? "merge" : "merges"} (${denom})${narrowedCount > 0 ? `; ${formatCount(narrowedCount)} narrowed ${narrowedCount === 1 ? "rule" : "rules"} above a wider rule, not merged` : ""}`,
      notEvaluable: reorderNe,
    },
  ];
}

/**
 * The two rows of the Insights screen that no queue owns, counted from the same loaded rows: the object findings (I11 unused objects, I12
 * duplicate objects) and the findings that could not be evaluated (any type, grade NOT_EVALUABLE). The six queue cards, these two cards and the
 * All insights total are one partition of the loaded rows, so the total is the sum of the cards (PO 2026-12-09, design section 9 item 3).
 */
export interface ExtraCardCounts { readonly objects: number; readonly notEvaluable: number }
export const isObjectInsight = (insight: PolicyInsight): boolean => insight.insightType === "I11" || insight.insightType === "I12";
export function extraCardCounts(allInsights: readonly PolicyInsight[]): ExtraCardCounts {
  return {
    objects: allInsights.filter(i => isObjectInsight(i) && i.evidenceGrade !== "NOT_EVALUABLE").length,
    notEvaluable: allInsights.filter(i => i.evidenceGrade === "NOT_EVALUABLE").length,
  };
}
/** The All insights total: the sum of the queue cards' counts (the rows each card opens) and the two extra cards. */
export const allInsightsTotal = (cards: readonly QueueCardSummary[], extra: ExtraCardCounts): number =>
  cards.reduce((sum, card) => sum + card.rowCount, 0) + extra.objects + extra.notEvaluable;

/** Capped list formatter (UI Design Language v2 §6.3): prints the first `cap` items and `+N more` when truncated. */
export function formatCappedItems<T>(items: readonly T[], cap: number, extraUnlisted = 0): { readonly shown: T[]; readonly hiddenCount: number; readonly moreLabel: string | null } {
  const safeCap = Math.max(1, cap);
  const shown = items.slice(0, safeCap);
  const hiddenCount = Math.max(0, items.length - shown.length) + Math.max(0, extraUnlisted);
  return {
    shown,
    hiddenCount,
    moreLabel: hiddenCount > 0 ? `+${formatCount(hiddenCount)} more` : null,
  };
}

/** Primary opaque rule key for basket de-duplication (§2.3 item 1 & §2.4.2). Never normalizes case or casts to int. */
export function ruleKeyOf(insight: PolicyInsight): string {
  if (typeof insight.counter?.ruleKey === "string" && insight.counter.ruleKey.trim() !== "") {
    return insight.counter.ruleKey.trim();
  }
  const subject = insight.rules.find(r => r.insightRole === "subject") ?? insight.rules[0];
  if (subject?.ruleId) return subject.ruleId;
  return `object:${insight.insightType}:${insight.objectIds.join(",") || insight.insightId}`;
}

export function primaryRuleRef(insight: PolicyInsight): { ruleId: string; number: number; name: string } | null {
  const subject = insight.rules.find(r => r.insightRole === "subject") ?? insight.rules[0];
  if (!subject) return null;
  return { ruleId: subject.ruleId, number: subject.number, name: subject.name };
}

/** Offered inline basket options for a rule insight (§2.2). Object-only insights (I11/I12) return `[]`. */
export function offeredOptionsForInsight(insight: PolicyInsight): OptionKind[] {
  if (insight.rules.length === 0) return [];
  switch (insight.insightType) {
    case "I9": return ["DISABLE_RULE", "DELETE_RULE", "KEEP_WITH_REASON"];
    case "I8": return ["DELETE_RULE", "KEEP_WITH_REASON"];
    case "I1":
    case "I2":
    case "I3":
    case "I4": return ["DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "KEEP_WITH_REASON"];
    case "I10": return ["DISABLE_RULE", "DELETE_RULE", "KEEP_WITH_REASON"];
    case "I6":
    case "I13": return ["KEEP_WITH_REASON", "DISABLE_RULE", "DELETE_RULE"];
    case "I7": return ["REORDER_RULE", "KEEP_WITH_REASON"];
    case "I5": return isNarrowedInsight(insight) ? ["KEEP_WITH_REASON"] : ["MERGE_RULES", "KEEP_WITH_REASON"];
    default: return [];
  }
}

/** Recommended default option when ticking a row checkbox or "Select all N matching in queue" (§2.2). */
export function defaultOptionForInsight(insight: PolicyInsight, linkedI7?: PolicyInsight | null): OptionKind {
  switch (insight.insightType) {
    case "I9": return i9SubKind(insight) === "SCHEDULE_UNKNOWN" ? "KEEP_WITH_REASON" : "DISABLE_RULE";
    case "I8": return "DELETE_RULE";
    case "I1": return "DELETE_RULE";
    case "I3": {
      const ca = String(insight.counter?.coverAction ?? "");
      return ca === "DIFFERENT" || ca === "INLINE_LAYER" ? "DISABLE_RULE" : "DELETE_RULE";
    }
    case "I2": return "DISABLE_RULE";
    case "I4": return linkedI7 && linkedI7.evidenceGrade === "PROVEN" ? "REORDER_RULE" : "DISABLE_RULE";
    case "I10": return "DISABLE_RULE";
    case "I6":
    case "I13": return "KEEP_WITH_REASON";
    case "I7": return "REORDER_RULE";
    case "I5": return isNarrowedInsight(insight) ? "KEEP_WITH_REASON" : "MERGE_RULES";
    default: return "KEEP_WITH_REASON";
  }
}

export interface BasketItem {
  readonly ruleKey: string;
  readonly ruleId: string;
  readonly ruleNumber: number;
  readonly ruleName: string;
  readonly sectionName: string | null;
  readonly insightId: string;
  readonly insightType: InsightType;
  readonly findingQueue: ActionQueueSlug | "all";
  readonly evidenceGrade: InsightGrade;
  readonly optionKind: OptionKind;
  readonly targetRuleKey: string | null;
  readonly targetRuleLabel: string | null;
  readonly differingCell: string | null;
  readonly effect: BasketEffect;
  readonly policyWarnings: PolicyWarningCode[];
  readonly warningText: string;
  readonly caveat: string;
  readonly decisionReason: string;
  readonly plan: string;
  readonly snapshotAt: string | null;
  readonly addedAt: string;
  readonly alsoInsightIds: string[];
  readonly alsoInsightTypes: InsightType[];
  readonly replaceNotice: string | null;
  readonly expectedRuleHash?: string | null;
  readonly expectedObjectsHash?: string | null;
}

export interface BuildBasketItemOptions {
  readonly snapshotAt?: string | null;
  readonly vendor?: string;
  readonly linkedI7?: PolicyInsight | null;
  readonly decisionReason?: string;
  readonly queue?: ActionQueueSlug | "all";
  readonly now?: Date;
}

/**
 * Builds one `BasketItem` for any `(insight, optionKind)` combination. Follows PO 2026-11-18 "warn, do not refuse":
 * every option produces a valid item carrying structured `policyWarnings[]` and honest `effect` (`No behaviour change`
 * only where proven by set semantics). Generates zero CLI or XML command fragments.
 */
export function buildBasketItem(insight: PolicyInsight, optionKind: OptionKind, opts: BuildBasketItemOptions = {}): BasketItem {
  const { subject, covering, coverings, overlapping, above, merged } = insightParties(insight);
  const key = ruleKeyOf(insight);
  const ruleNum = subject?.number ?? 0;
  const ruleName = subject?.name ?? "";
  const ruleLabel = ruleWords(subject);
  const sectionName = typeof insight.counter?.sectionName === "string" ? insight.counter.sectionName
    : typeof insight.counter?.layerName === "string" ? insight.counter.layerName : null;
  const proven = insight.evidenceGrade === "PROVEN";
  const warnings: PolicyWarningCode[] = [];
  const addWarn = (code: PolicyWarningCode) => { if (!warnings.includes(code)) warnings.push(code); };
  if (!proven && optionKind !== "KEEP_WITH_REASON") addWarn("GRADE_NOT_PROVEN");

  let effect: BasketEffect = "Behaviour may change";
  let caveat = "";
  let plan = "";
  let targetRuleKey: string | null = null;
  let targetRuleLabel: string | null = null;
  let differingCell: string | null = null;

  if (optionKind === "KEEP_WITH_REASON") {
    effect = "Retention note";
    plan = `Keep ${ruleLabel} in place with recorded justification.`;
  } else if (optionKind === "DELETE_RULE" || optionKind === "DISABLE_RULE") {
    const verb = optionKind === "DELETE_RULE" ? "Delete" : "Disable";
    if (insight.insightType === "I1") {
      effect = proven ? "No behaviour change" : "Behaviour may change";
      plan = `${verb} ${ruleLabel}: ${ruleWords(covering)} already decides every packet it matches with the same action.`;
      if (optionKind === "DISABLE_RULE") caveat = HOLDING;
    } else if (insight.insightType === "I3") {
      const ca = String(insight.counter?.coverAction ?? "");
      const set = ruleSetWords(coverings);
      if (ca === "DIFFERENT" || ca === "INLINE_LAYER") {
        effect = "Behaviour may change";
        addWarn("CONFLICT_ACTION_DIFFERS");
        plan = `${verb} ${ruleLabel} after confirming intent across ${set}.`;
        caveat = COVER_ACTION_WORDS[ca] ?? "";
      } else {
        effect = proven ? "No behaviour change" : "Behaviour may change";
        plan = `${verb} ${ruleLabel}: ${set} together already decide every packet it matches with the same action.`;
        if (optionKind === "DISABLE_RULE") caveat = HOLDING;
      }
    } else if (insight.insightType === "I2") {
      effect = "Behaviour may change";
      addWarn("CONFLICT_ACTION_DIFFERS");
      plan = `${verb} ${ruleLabel} (covered earlier by ${ruleWords(covering)} with a different action).`;
      caveat = "Covering rule has a different action; confirm which rule expresses intended policy.";
    } else if (insight.insightType === "I4") {
      effect = "Behaviour may change";
      addWarn("PARTIAL_SHADOW_REMAINDER");
      const more = Number(insight.counter?.moreOverlapping ?? 0);
      plan = `${verb} ${ruleLabel} (partly overlapped by ${ruleSetWords(overlapping, more)}).`;
      caveat = "Rule still has a non-empty match remainder outside earlier overlapping rules.";
    } else if (insight.insightType === "I8") {
      effect = "Behaviour may change";
      addWarn("HOLDING_PERIOD_CHECK");
      plan = `${verb} disabled ${ruleLabel}.`;
      caveat = HOLDING;
    } else if (insight.insightType === "I9") {
      effect = "Behaviour may change";
      const sk = i9SubKind(insight);
      if (sk === "EXPIRING_14D") {
        addWarn("SCHEDULE_NOT_YET_EXPIRED");
        plan = `${verb} ${ruleLabel} (stored schedule expires within ${horizonWordsOrNeutral(i9HorizonDays(insight))}).`;
      } else if (sk === "SCHEDULE_UNKNOWN") {
        addWarn("GRADE_NOT_PROVEN");
        plan = `${verb} ${ruleLabel} (stored schedule evidence is incomplete).`;
      } else {
        addWarn("EXPIRED_SCHEDULE_RENEWAL_CHECK");
        plan = `${verb} ${ruleLabel}: stored schedule has ended.`;
      }
      // The 26 h margin follows the stored time-zone fact, never the vendor (PO 2026-12-01): no fact, no note.
      const zoneWords = i9ScheduleStateWords(insight, null)?.zone;
      if (zoneWords) caveat = `Schedule expiry: ${zoneWords}.`;
    } else if (insight.insightType === "I10") {
      effect = "Behaviour may change";
      plan = optionKind === "DISABLE_RULE"
        ? `Disable ${ruleLabel} for one observation window with logging on.`
        : `Delete ${ruleLabel}: the manager reports no hit within the unused threshold.`;
    } else if (insight.insightType === "I6" || insight.insightType === "I13") {
      effect = "Behaviour may change";
      addWarn("BROAD_RULE_TRAFFIC_UNKNOWN");
      plan = `${verb} broad-scope ${ruleLabel}.`;
      caveat = "Residual traffic matched by this rule is not established without traffic logs.";
    } else {
      effect = "Behaviour may change";
      plan = `${verb} ${ruleLabel}.`;
    }
  } else if (optionKind === "REORDER_RULE") {
    const i7 = insight.insightType === "I7" ? insight : opts.linkedI7 ?? null;
    const i7Above = i7 ? insightParties(i7).above : undefined;
    const target = i7Above ?? above ?? covering ?? coverings[0] ?? overlapping[0];
    targetRuleKey = target?.id ?? null;
    targetRuleLabel = target ? (target.number > 0 ? `#${target.number} ${target.name}` : target.name) : null;
    if (i7 && i7.evidenceGrade === "PROVEN") {
      if (i7.counter?.reorderResult === "SAFE") {
        effect = "No behaviour change";
      } else {
        effect = "Verdict-safe, inspection changes";
        addWarn("INSPECTION_PROFILE_OR_LOG_CHANGES");
      }
      plan = `Promote ${ruleLabel} above ${ruleWords(target)}.`;
      caveat = REORDER_CAVEAT;
    } else {
      effect = "Behaviour may change";
      addWarn("REORDER_NOT_VERDICT_SAFE");
      if (insight.insightType === "I2" || (insight.insightType === "I3" && String(insight.counter?.coverAction ?? "") !== "SAME")) {
        addWarn("CONFLICT_ACTION_DIFFERS");
      }
      plan = `Move ${ruleLabel} above ${ruleWords(target)}.`;
      caveat = "Not verdict-safe — behaviour may change; crossed rules and inspection profiles are not proven equivalent.";
    }
  } else if (optionKind === "MERGE_RULES") {
    targetRuleKey = merged?.id ?? null;
    targetRuleLabel = merged ? (merged.number > 0 ? `#${merged.number} ${merged.name}` : merged.name) : null;
    differingCell = typeof insight.counter?.differingCell === "string" ? insight.counter.differingCell : null;
    if (insight.insightType === "I5" && proven && insight.counter?.mergeResult === "MERGE_CANDIDATE") {
      effect = "No behaviour change";
    } else {
      effect = "Behaviour may change";
      addWarn("GRADE_NOT_PROVEN");
    }
    plan = `Add one new rule for ${ruleLabel} and ${ruleWords(merged)}, then disable both.`;
    caveat = mergeCaveat(opts.vendor);
  }

  const warningParts = warnings.map(code => code === "GRADE_NOT_PROVEN" && !proven ? gradeWarning(insight.evidenceGrade) : policyWarningWords(code, insight));
  const warningText = warningParts.join(" ");
  const inferredQueue: ActionQueueSlug | "all" = opts.queue ?? (
    insight.insightType === "I9" ? "expired"
      : insight.insightType === "I8" ? "disabled"
        : (insight.insightType === "I1" || insight.insightType === "I2" || insight.insightType === "I3" || insight.insightType === "I4") ? "shadowed"
          : insight.insightType === "I10" ? "unused"
            : (insight.insightType === "I6" || insight.insightType === "I13" || insight.insightType === "I14") ? "broad"
              : (insight.insightType === "I5" || insight.insightType === "I7") ? "reorder" : "all");

  const rawRuleHash = typeof insight.counter?.ruleHash === "string" && /^[0-9a-f]{64}$/.test(insight.counter.ruleHash)
    ? insight.counter.ruleHash : null;
  const rawObjectsHash = typeof insight.counter?.objectsHash === "string" && /^[0-9a-f]{64}$/.test(insight.counter.objectsHash)
    ? insight.counter.objectsHash : null;

  return {
    ruleKey: key,
    ruleId: subject?.id ?? key,
    ruleNumber: ruleNum,
    ruleName,
    sectionName,
    insightId: insight.insightId,
    insightType: insight.insightType,
    findingQueue: inferredQueue,
    evidenceGrade: insight.evidenceGrade,
    optionKind,
    targetRuleKey,
    targetRuleLabel,
    differingCell,
    effect,
    policyWarnings: warnings,
    warningText,
    caveat,
    decisionReason: opts.decisionReason ?? "",
    plan,
    snapshotAt: opts.snapshotAt ?? null,
    addedAt: (opts.now ?? new Date()).toISOString(),
    alsoInsightIds: [],
    alsoInsightTypes: [],
    replaceNotice: null,
    expectedRuleHash: rawRuleHash,
    expectedObjectsHash: rawObjectsHash,
  };
}

function formatRuleBadgeRef(ruleNumber: number, ruleName: string): string {
  return ruleNumber > 0 ? `#${ruleNumber}` : (ruleName && ruleName !== "UNKNOWN" ? ruleName : "#?");
}

/**
 * Upserts one or more `BasketItem`s into the basket, de-duplicating strictly by `ruleKey` (§2.3 item 1).
 * When a rule already in the basket is updated from another finding (or has cross-finding history and changes option),
 * attaches an explicit replace badge: e.g. `"Rule #108 also has expired schedule; replaced Disable with Delete"`.
 */
export function upsertBasketItems(current: readonly BasketItem[], incoming: readonly BasketItem[]): BasketItem[] {
  const order: string[] = [];
  const byKey = new Map<string, BasketItem>();
  for (const item of current) {
    if (!byKey.has(item.ruleKey)) order.push(item.ruleKey);
    byKey.set(item.ruleKey, item);
  }
  for (const next of incoming) {
    const prev = byKey.get(next.ruleKey);
    if (!prev) {
      order.push(next.ruleKey);
      byKey.set(next.ruleKey, next);
      continue;
    }
    const crossFinding = prev.insightId !== next.insightId;
    const alsoIds = [...prev.alsoInsightIds];
    const alsoTypes = [...prev.alsoInsightTypes];
    if (crossFinding) {
      if (!alsoIds.includes(prev.insightId)) alsoIds.push(prev.insightId);
      if (!alsoTypes.includes(prev.insightType)) alsoTypes.push(prev.insightType);
    }
    const filteredIds = alsoIds.filter(id => id !== next.insightId);
    const filteredTypes = alsoTypes.filter(t => t !== next.insightType || crossFinding);
    const ruleRef = formatRuleBadgeRef(next.ruleNumber || prev.ruleNumber, next.ruleName || prev.ruleName);
    let replaceNotice = prev.replaceNotice;
    if (crossFinding) {
      const noun = FINDING_SHORT_NOUN[prev.insightType] ?? prev.insightType;
      const prevOpt = OPTION_SHORT_LABEL[prev.optionKind];
      const nextOpt = OPTION_SHORT_LABEL[next.optionKind];
      replaceNotice = prev.optionKind !== next.optionKind
        ? `Rule ${ruleRef} also has ${noun}; replaced ${prevOpt} with ${nextOpt}`
        : `Rule ${ruleRef} also has ${noun}; de-duplicated under ${nextOpt}`;
    } else if (prev.optionKind !== next.optionKind && filteredTypes.length > 0) {
      const noun = FINDING_SHORT_NOUN[filteredTypes[0]] ?? filteredTypes[0];
      replaceNotice = `Rule ${ruleRef} also has ${noun}; replaced ${OPTION_SHORT_LABEL[prev.optionKind]} with ${OPTION_SHORT_LABEL[next.optionKind]}`;
    }
    byKey.set(next.ruleKey, {
      ...next,
      decisionReason: next.decisionReason || prev.decisionReason,
      alsoInsightIds: filteredIds,
      alsoInsightTypes: filteredTypes,
      replaceNotice,
    });
  }
  return order.map(k => byKey.get(k)!).slice(0, MAX_ITEMS);
}

export function removeBasketByRuleKeys(current: readonly BasketItem[], ruleKeys: ReadonlySet<string>): BasketItem[] {
  return current.filter(item => !ruleKeys.has(item.ruleKey));
}

export function updateBasketItemReason(current: readonly BasketItem[], ruleKey: string, decisionReason: string): BasketItem[] {
  return current.map(item => item.ruleKey === ruleKey ? { ...item, decisionReason } : item);
}

/**
 * Bulk-updates all items in `current` (or the subset matching `onlyRuleKeys`) to `optionKind` when supported,
 * recomputing warnings and behavioural effect from `insightsById` (warn, do not refuse).
 */
export function bulkSetBasketOption(
  current: readonly BasketItem[],
  optionKind: OptionKind,
  insightsById: ReadonlyMap<string, PolicyInsight>,
  linkedI7ByRuleId: ReadonlyMap<string, PolicyInsight>,
  opts: { snapshotAt?: string | null; vendor?: string; onlyRuleKeys?: ReadonlySet<string>; now?: Date } = {},
): BasketItem[] {
  return current.map(item => {
    if (opts.onlyRuleKeys && !opts.onlyRuleKeys.has(item.ruleKey)) return item;
    const insight = insightsById.get(item.insightId);
    if (!insight) return item;
    const rebuilt = buildBasketItem(insight, optionKind, {
      snapshotAt: opts.snapshotAt ?? item.snapshotAt,
      vendor: opts.vendor,
      linkedI7: linkedI7ByRuleId.get(item.ruleId) ?? null,
      decisionReason: item.decisionReason,
      queue: item.findingQueue,
      now: opts.now,
    });
    const hasCross = item.alsoInsightTypes.length > 0;
    const ruleRef = formatRuleBadgeRef(item.ruleNumber, item.ruleName);
    const replaceNotice = hasCross && item.optionKind !== optionKind
      ? `Rule ${ruleRef} also has ${FINDING_SHORT_NOUN[item.alsoInsightTypes[0]] ?? item.alsoInsightTypes[0]}; replaced ${OPTION_SHORT_LABEL[item.optionKind]} with ${OPTION_SHORT_LABEL[optionKind]}`
      : item.replaceNotice;
    return {
      ...rebuilt,
      alsoInsightIds: item.alsoInsightIds,
      alsoInsightTypes: item.alsoInsightTypes,
      replaceNotice,
    };
  });
}

export interface BasketSummaryCounts {
  readonly total: number;
  readonly byOption: Record<OptionKind, number>;
  readonly provenNoChange: number;
  readonly verdictSafeInspection: number;
  readonly behaviourMayChange: number;
  readonly retentionNote: number;
  readonly replacedCount: number;
}

export function summarizeBasket(items: readonly BasketItem[]): BasketSummaryCounts {
  const byOption: Record<OptionKind, number> = {
    DISABLE_RULE: 0, DELETE_RULE: 0, REORDER_RULE: 0, MERGE_RULES: 0, KEEP_WITH_REASON: 0,
  };
  let provenNoChange = 0, verdictSafeInspection = 0, behaviourMayChange = 0, retentionNote = 0, replacedCount = 0;
  for (const item of items) {
    byOption[item.optionKind] = (byOption[item.optionKind] ?? 0) + 1;
    if (item.effect === "No behaviour change") provenNoChange++;
    else if (item.effect === "Verdict-safe, inspection changes") verdictSafeInspection++;
    else if (item.effect === "Retention note") retentionNote++;
    else behaviourMayChange++;
    if (item.replaceNotice) replacedCount++;
  }
  return { total: items.length, byOption, provenNoChange, verdictSafeInspection, behaviourMayChange, retentionNote, replacedCount };
}

export const basketKey = (policy: string, masked: boolean) => `nx.policyInsights.basket.v2:${masked ? "masked" : "plain"}:${policy}`;
export const savedProposalsKey = (policy: string, masked: boolean) => `nx.policyInsights.proposals.v1:${masked ? "masked" : "plain"}:${policy}`;

const VALID_OPTION_KINDS: ReadonlySet<string> = new Set(["DELETE_RULE", "DISABLE_RULE", "REORDER_RULE", "MERGE_RULES", "KEEP_WITH_REASON"]);

function isBasketItem(value: unknown): value is BasketItem {
  const v = value as Record<string, unknown> | null;
  return !!v && typeof v === "object"
    && typeof v.ruleKey === "string" && v.ruleKey !== ""
    && typeof v.ruleId === "string"
    && typeof v.ruleNumber === "number"
    && typeof v.ruleName === "string"
    && typeof v.insightId === "string"
    && typeof v.insightType === "string"
    && typeof v.evidenceGrade === "string"
    && typeof v.optionKind === "string" && VALID_OPTION_KINDS.has(v.optionKind)
    && typeof v.effect === "string"
    && typeof v.plan === "string"
    && typeof v.addedAt === "string"
    && Array.isArray(v.policyWarnings);
}

export function loadBasket(policy: string, masked: boolean): BasketItem[] {
  try {
    const parsed: unknown = JSON.parse(readPreference(basketKey(policy, masked)) ?? "[]");
    if (!Array.isArray(parsed)) return [];
    return upsertBasketItems([], parsed.filter(isBasketItem).slice(0, MAX_ITEMS));
  } catch { return []; }
}

export function saveBasket(policy: string, masked: boolean, items: readonly BasketItem[]): void {
  writePreference(basketKey(policy, masked), JSON.stringify(items.slice(0, MAX_ITEMS)));
}

export interface ClientSavedProposal {
  readonly proposalId: string;
  readonly policyId: string;
  readonly title: string;
  readonly state: "DRAFT";
  readonly findingQueue: ActionQueueSlug | "all";
  readonly snapshotAt: string | null;
  readonly snapshotComplete: boolean | null;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly items: BasketItem[];
}

const MAX_SAVED_PROPOSALS = 50;

function isSavedProposal(value: unknown): value is ClientSavedProposal {
  const v = value as Record<string, unknown> | null;
  return !!v && typeof v === "object"
    && typeof v.proposalId === "string"
    && typeof v.policyId === "string"
    && typeof v.title === "string"
    && v.state === "DRAFT"
    && typeof v.createdAt === "string"
    && Array.isArray(v.items)
    && v.items.every(isBasketItem);
}

export function loadSavedProposals(policy: string, masked: boolean): ClientSavedProposal[] {
  try {
    const parsed: unknown = JSON.parse(readPreference(savedProposalsKey(policy, masked)) ?? "[]");
    return Array.isArray(parsed) ? parsed.filter(isSavedProposal).slice(0, MAX_SAVED_PROPOSALS) : [];
  } catch { return []; }
}

export function saveSavedProposals(policy: string, masked: boolean, proposals: readonly ClientSavedProposal[]): void {
  writePreference(savedProposalsKey(policy, masked), JSON.stringify(proposals.slice(0, MAX_SAVED_PROPOSALS)));
}

export function createClientDraftProposal(
  policy: string,
  items: readonly BasketItem[],
  opts: { title?: string; queue?: ActionQueueSlug | "all"; snapshotAt?: string | null; snapshotComplete?: boolean | null; now?: Date; seq?: number } = {},
): ClientSavedProposal {
  const at = opts.now ?? new Date();
  const summary = summarizeBasket(items);
  const dominant = (Object.entries(summary.byOption) as [OptionKind, number][]).sort((a, b) => b[1] - a[1])[0];
  const queueWord = opts.queue && opts.queue !== "all" ? opts.queue.charAt(0).toUpperCase() + opts.queue.slice(1) : "Policy Insights";
  const defaultTitle = `${queueWord} · ${dominant && dominant[1] > 0 ? OPTION_SHORT_LABEL[dominant[0]] : "Draft"} (${items.length} ${items.length === 1 ? "rule" : "rules"})`;
  const title = (opts.title ?? "").trim().slice(0, 120) || defaultTitle;
  return {
    proposalId: `draft-${at.getTime()}-${opts.seq ?? items.length}`,
    policyId: policy,
    title,
    state: "DRAFT",
    findingQueue: opts.queue ?? "all",
    snapshotAt: opts.snapshotAt ?? items[0]?.snapshotAt ?? null,
    snapshotComplete: opts.snapshotComplete ?? null,
    createdAt: at.toISOString(),
    updatedAt: at.toISOString(),
    items: [...items],
  };
}

export const BASKET_CSV_HEADER = ["#", "Rule #", "Rule name", "Rule key", "Queue", "Insight", "Grade", "Option", "Effect", "Warnings", "Reason", "Plan", "Replaced", "Snapshot collected"] as const;

export function basketCsv(items: readonly BasketItem[], masked: boolean): string {
  return toCsv([
    BASKET_CSV_HEADER,
    ...items.map((item, idx) => [
      idx + 1,
      item.ruleNumber > 0 ? item.ruleNumber : "UNKNOWN",
      item.ruleName,
      item.ruleKey,
      item.findingQueue,
      item.insightType,
      item.evidenceGrade,
      item.optionKind,
      item.effect,
      item.policyWarnings.join("; "),
      masked ? (item.decisionReason.trim() ? "reason present" : "absent") : item.decisionReason,
      item.plan,
      item.replaceNotice ?? "",
      item.snapshotAt ?? "UNKNOWN",
    ]),
  ]);
}

// ---------------------------------------------------------------------------------------------------------------------
// Part R (Lane R-5): Server-ledgered proposal serialization, Kept-with-reason filter derivation,
// 409 drift refresh presentation, masked free-text formatting, and one-time legacy localStorage import & clear.
// ---------------------------------------------------------------------------------------------------------------------

export type InsightsReviewFilter = "unreviewed" | "kept" | "all";

const CLOSED_TOKEN_RE = /^[A-Za-z0-9_:.-]{1,64}$/;
const IPV4_LIKE_RE = /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/;
const TICKET_REF_RE = /^[A-Za-z0-9._:/#-]{1,64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const VALID_CELLS: ReadonlySet<string> = new Set(["source", "destination", "service", "application"]);

export function queueForInsightType(insightType: InsightType): ProposalFindingQueue {
  switch (insightType) {
    case "I9": return "expired";
    case "I8": return "disabled";
    case "I1":
    case "I2":
    case "I3":
    case "I4": return "shadowed";
    case "I10": return "unused";
    case "I6":
    case "I13": return "broad";
    case "I5":
    case "I7": return "reorder";
    default: return "broad";
  }
}

export function basketEffectToServer(effect: BasketEffect): ProposalChangeEffect {
  switch (effect) {
    case "No behaviour change": return "NO_BEHAVIOUR_CHANGE";
    case "Verdict-safe, inspection changes": return "VERDICT_SAFE_INSPECTION_CHANGES";
    case "Retention note": return "RETENTION_NOTE";
    default: return "BEHAVIOUR_MAY_CHANGE";
  }
}

export function serverEffectToBasket(effect: string | null | undefined): BasketEffect {
  switch (effect) {
    case "NO_BEHAVIOUR_CHANGE": return "No behaviour change";
    case "VERDICT_SAFE_INSPECTION_CHANGES": return "Verdict-safe, inspection changes";
    case "RETENTION_NOTE": return "Retention note";
    default: return "Behaviour may change";
  }
}

export function computePackageEquivalence(
  items: readonly BasketItem[],
  preferredVerdict?: string | null,
): ProposalEquivalence {
  if (preferredVerdict === "EQUIVALENT" || preferredVerdict === "CHANGES" || preferredVerdict === "NOT_PROVEN" || preferredVerdict === "MIXED_NON_EQUIVALENT") {
    return preferredVerdict;
  }
  if (items.length === 0 || items.every(i => i.evidenceGrade === "NOT_EVALUABLE")) return "NOT_PROVEN";
  if (items.every(i => i.effect === "No behaviour change")) return "EQUIVALENT";
  if (items.every(i => i.effect === "No behaviour change" || i.effect === "Verdict-safe, inspection changes")) return "CHANGES";
  return "MIXED_NON_EQUIVALENT";
}

function stripControls(text: string, allowNewline = false): string {
  let out = "";
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    const isCtrl = (code >= 0 && code < 32) || code === 127;
    if (!isCtrl || (allowNewline && (code === 10 || code === 13 || code === 9))) out += text[i];
  }
  return out;
}

export function defaultProposalTitle(
  items: readonly BasketItem[],
  opts: { title?: string; queue?: ActionQueueSlug | "all" } = {},
): string {
  const custom = stripControls(opts.title ?? "", false).trim().slice(0, 120);
  if (custom) return custom;
  const summary = summarizeBasket(items);
  const dominant = (Object.entries(summary.byOption) as [OptionKind, number][]).sort((a, b) => b[1] - a[1])[0];
  const queueWord = opts.queue && opts.queue !== "all"
    ? opts.queue.charAt(0).toUpperCase() + opts.queue.slice(1)
    : "Policy Insights";
  return `${queueWord} · ${dominant && dominant[1] > 0 ? OPTION_SHORT_LABEL[dominant[0]] : "Draft"} (${items.length} ${items.length === 1 ? "rule" : "rules"})`.slice(0, 120);
}

function safeClosedTokens(values: readonly string[]): string[] {
  return values.filter(v => CLOSED_TOKEN_RE.test(v) && !IPV4_LIKE_RE.test(v)).slice(0, 20);
}

export interface BuildProposalRequestOptions {
  readonly title?: string;
  readonly changeTicketRef?: string | null;
  readonly summaryNote?: string | null;
  readonly acrossSections?: boolean;
  readonly queue?: ActionQueueSlug | "all";
  readonly preferredVerdict?: string | null;
}

/**
 * Validates syntax bounds and builds a `PolicyProposalWriteRequest` for the R-4 server endpoints.
 * Never refuses operator policy choices (PO 2026-11-18); checks only server-enforced schema invariants
 * (1..1000 rule items, 10..2000-char reason for KEEP_WITH_REASON, valid ticket token, targetRuleId on moves/merges).
 */
export function buildProposalWriteRequest(
  items: readonly BasketItem[],
  opts: BuildProposalRequestOptions = {},
): { readonly request?: PolicyProposalWriteRequest; readonly validationError?: string } {
  const ruleItems = items.filter(i => i.insightType !== "I11" && i.insightType !== "I12");
  if (ruleItems.length === 0) {
    return { validationError: "Select at least one security rule finding to create a proposal." };
  }
  if (ruleItems.length > 1000) {
    return { validationError: "A proposal holds at most 1,000 rules." };
  }
  const ticketClean = (opts.changeTicketRef ?? "").trim();
  if (ticketClean && !TICKET_REF_RE.test(ticketClean)) {
    return { validationError: "Change ticket reference must be 1 to 64 letters, digits, or . _ : / # -." };
  }
  const noteClean = stripControls(opts.summaryNote ?? "", true).trim();
  if (noteClean.length > 2000) {
    return { validationError: "Summary note must be at most 2,000 characters." };
  }

  const writeItems: PolicyProposalWriteItem[] = [];
  for (const item of ruleItems) {
    const ruleRef = ruleLabel(item.ruleNumber, item.ruleName, null, { hash: true });
    const reasonClean = stripControls(item.decisionReason ?? "", true).trim();
    if (item.optionKind === "KEEP_WITH_REASON") {
      if (reasonClean.length < 10) {
        return { validationError: `${ruleRef}: keeping a rule needs a retention reason of at least 10 characters.` };
      }
      if (reasonClean.length > 2000) {
        return { validationError: `${ruleRef}: retention reason must be at most 2,000 characters.` };
      }
    } else if (reasonClean.length > 2000) {
      return { validationError: `${ruleRef}: decision reason must be at most 2,000 characters.` };
    }

    const needsTarget = item.optionKind === "REORDER_RULE" || item.optionKind === "MERGE_RULES";
    const targetRuleId = needsTarget ? (item.targetRuleKey ?? "").trim() : "";
    if (needsTarget && (!targetRuleId || targetRuleId === item.ruleId)) {
      return { validationError: `${ruleRef}: ${OPTION_SHORT_LABEL[item.optionKind]} requires a distinct target rule in the snapshot.` };
    }

    const findingQueue: ProposalFindingQueue = item.findingQueue !== "all"
      ? item.findingQueue
      : queueForInsightType(item.insightType);
    const cell = item.optionKind === "MERGE_RULES" && item.differingCell && VALID_CELLS.has(item.differingCell)
      ? (item.differingCell as "source" | "destination" | "service" | "application")
      : undefined;

    writeItems.push({
      ruleId: item.ruleId,
      findingQueue,
      insightType: item.insightType as Exclude<InsightType, "I11" | "I12">,
      evidenceGrade: item.evidenceGrade,
      evidenceCodes: safeClosedTokens([item.insightType, item.evidenceGrade]),
      optionKind: item.optionKind,
      ...(needsTarget ? { targetRuleId } : {}),
      ...(cell ? { differingCell: cell } : {}),
      changeEffect: basketEffectToServer(item.effect),
      policyWarnings: safeClosedTokens(item.policyWarnings),
      ...(reasonClean ? { decisionReason: reasonClean } : {}),
      ...(item.expectedRuleHash && HEX64_RE.test(item.expectedRuleHash) ? { expectedRuleHash: item.expectedRuleHash } : {}),
      ...(item.expectedObjectsHash && HEX64_RE.test(item.expectedObjectsHash) ? { expectedObjectsHash: item.expectedObjectsHash } : {}),
    });
  }

  return {
    request: {
      title: defaultProposalTitle(ruleItems, { title: opts.title, queue: opts.queue }),
      ...(ticketClean ? { changeTicketRef: ticketClean } : {}),
      ...(noteClean ? { summaryNote: noteClean } : {}),
      acrossSections: Boolean(opts.acrossSections),
      packageEquivalence: computePackageEquivalence(ruleItems, opts.preferredVerdict),
      items: writeItems,
    },
  };
}

function resolveSnapshotRuleIdFromKey(
  ruleKey: string | null | undefined,
  allInsights: readonly PolicyInsight[],
): { ruleId: string; label: string } | null {
  if (!ruleKey) return null;
  for (const i of allInsights) {
    if (ruleKeyOf(i) === ruleKey) {
      const sub = primaryRuleRef(i);
      if (sub) return { ruleId: sub.ruleId, label: sub.number > 0 ? `#${sub.number} ${sub.name}` : sub.name };
    }
    for (const ref of i.rules) {
      if (ref.ruleId === ruleKey || `uuid:${ref.ruleId}` === ruleKey) {
        return { ruleId: ref.ruleId, label: ref.number > 0 ? `#${ref.number} ${ref.name}` : ref.name };
      }
    }
  }
  return null;
}

/** Converts a server `StoredProposalDetail` back into `BasketItem[]` so an author or approver can edit a `DRAFT` in the basket. */
export function storedProposalToBasketItems(
  detail: StoredProposalDetail,
  allInsights: readonly PolicyInsight[],
  vendor?: string,
): BasketItem[] {
  const out: BasketItem[] = [];
  for (const item of detail.items ?? []) {
    const validType = (["I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I13"] as readonly string[]).includes(item.insightType)
      ? (item.insightType as InsightType) : "I8";
    const validGrade = (["PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE"] as readonly string[]).includes(item.evidenceGrade)
      ? (item.evidenceGrade as InsightGrade) : "NOT_EVALUABLE";
    const validOption = VALID_OPTION_KINDS.has(item.optionKind) ? (item.optionKind as OptionKind) : "KEEP_WITH_REASON";
    const validQueue: ActionQueueSlug = (ACTION_QUEUE_ORDER as readonly string[]).includes(item.findingQueue)
      ? (item.findingQueue as ActionQueueSlug)
      : queueForInsightType(validType);

    const matchingInsight = allInsights.find(i => i.insightType === validType && primaryRuleRef(i)?.ruleId === item.ruleId)
      ?? allInsights.find(i => primaryRuleRef(i)?.ruleId === item.ruleId);

    const needsTarget = validOption === "REORDER_RULE" || validOption === "MERGE_RULES";
    let targetRuleId: string | null = null;
    let targetRuleLabel: string | null = null;
    if (needsTarget) {
      const resolved = resolveSnapshotRuleIdFromKey(item.targetRuleKey, allInsights);
      if (resolved) {
        targetRuleId = resolved.ruleId;
        targetRuleLabel = resolved.label;
      } else if (matchingInsight) {
        const built = buildBasketItem(matchingInsight, validOption, { vendor: vendor ?? detail.vendor });
        targetRuleId = built.targetRuleKey;
        targetRuleLabel = built.targetRuleLabel;
      } else {
        targetRuleId = item.targetRuleKey;
        targetRuleLabel = item.targetRuleKey;
      }
    }

    const warnings = (item.policyWarnings ?? []).filter((w): w is PolicyWarningCode => w in POLICY_WARNING_WORDS);
    const effect = serverEffectToBasket(item.changeEffect);
    const ruleLabel = item.number > 0 ? `rule #${item.number} (${item.ruleName})` : item.ruleName;
    const plan = matchingInsight
      ? buildBasketItem(matchingInsight, validOption, { snapshotAt: detail.snapshotCollectedAt, vendor: vendor ?? detail.vendor }).plan
      : `${OPTION_SHORT_LABEL[validOption]} ${ruleLabel}.`;

    out.push({
      ruleKey: matchingInsight ? ruleKeyOf(matchingInsight) : (item.ruleId || item.ruleKey),
      ruleId: item.ruleId,
      ruleNumber: item.number,
      ruleName: item.ruleName,
      sectionName: item.sectionId || null,
      insightId: matchingInsight?.insightId ?? `stored:${detail.proposalId}:${item.itemId}`,
      insightType: validType,
      findingQueue: validQueue,
      evidenceGrade: validGrade,
      optionKind: validOption,
      targetRuleKey: targetRuleId,
      targetRuleLabel,
      differingCell: item.differingCell,
      effect,
      policyWarnings: warnings,
      warningText: warnings.map(w => policyWarningWords(w, matchingInsight)).join(" "),
      caveat: "",
      decisionReason: item.decisionReason === "reason present" ? "" : (item.decisionReason ?? ""),
      plan,
      snapshotAt: detail.snapshotCollectedAt,
      addedAt: detail.createdAt ?? new Date().toISOString(),
      alsoInsightIds: [],
      alsoInsightTypes: [],
      replaceNotice: null,
      expectedRuleHash: HEX64_RE.test(item.ruleHash ?? "") ? item.ruleHash : null,
      expectedObjectsHash: !item.objectsHashUnknown && item.objectsHash && HEX64_RE.test(item.objectsHash) ? item.objectsHash : null,
    });
  }
  return upsertBasketItems([], out);
}

export interface KeptRuleRecord {
  readonly proposalId: string;
  readonly proposalTitle: string;
  readonly proposalState: ProposalState;
  readonly ruleId: string;
  readonly ruleKey: string;
  readonly decisionReason: string | null;
  readonly itemObservation: string;
  readonly recordedAt: string | null;
}

export interface KeptRulesIndex {
  readonly byRuleId: ReadonlyMap<string, KeptRuleRecord>;
  readonly byRuleKey: ReadonlyMap<string, KeptRuleRecord>;
}

const ACTIVE_KEPT_PROPOSAL_STATES: ReadonlySet<string> = new Set(["APPROVED", "SUBMITTED", "DRAFT"]);

/**
 * Derives the active `KEEP_WITH_REASON` rule index from the package's stored proposals (newest first).
 * Rules whose newest active (`APPROVED`, `SUBMITTED`, or `DRAFT`) decision is `KEEP_WITH_REASON` and not
 * `KEPT_INVALIDATED` / `DRIFTED` leave the default `Unreviewed` filter and remain accessible under `Kept with reason (M)`.
 * Rejected or withdrawn proposals never mute a rule.
 */
export function deriveKeptRules(
  proposals: readonly StoredProposalHeader[],
  detailsById: ReadonlyMap<string, StoredProposalDetail>,
): KeptRulesIndex {
  const byRuleId = new Map<string, KeptRuleRecord>();
  const byRuleKey = new Map<string, KeptRuleRecord>();
  const decidedRuleIds = new Set<string>();
  const decidedRuleKeys = new Set<string>();

  for (const header of proposals) {
    if (!ACTIVE_KEPT_PROPOSAL_STATES.has(header.proposalState)) continue;
    const detail = detailsById.get(header.proposalId);
    if (!detail || !Array.isArray(detail.items)) continue;
    for (const item of detail.items) {
      const alreadyDecided = (item.ruleId && decidedRuleIds.has(item.ruleId))
        || (item.ruleKey && decidedRuleKeys.has(item.ruleKey));
      if (alreadyDecided) continue;
      if (item.ruleId) decidedRuleIds.add(item.ruleId);
      if (item.ruleKey) decidedRuleKeys.add(item.ruleKey);

      if (
        item.optionKind === "KEEP_WITH_REASON"
        && item.itemObservation !== "KEPT_INVALIDATED"
        && item.itemObservation !== "DRIFTED"
      ) {
        const rec: KeptRuleRecord = {
          proposalId: header.proposalId,
          proposalTitle: header.proposalTitle,
          proposalState: header.proposalState,
          ruleId: item.ruleId,
          ruleKey: item.ruleKey,
          decisionReason: item.decisionReason,
          itemObservation: item.itemObservation,
          recordedAt: header.approvedAt ?? header.submittedAt ?? header.createdAt,
        };
        if (item.ruleId) byRuleId.set(item.ruleId, rec);
        if (item.ruleKey) byRuleKey.set(item.ruleKey, rec);
      }
    }
  }
  return { byRuleId, byRuleKey };
}

export function keptRecordForInsight(insight: PolicyInsight, kept: KeptRulesIndex): KeptRuleRecord | null {
  const sub = primaryRuleRef(insight);
  if (sub?.ruleId) {
    const byId = kept.byRuleId.get(sub.ruleId);
    if (byId) return byId;
  }
  const key = ruleKeyOf(insight);
  return kept.byRuleKey.get(key) ?? null;
}

export function matchesReviewFilter(
  insight: PolicyInsight,
  reviewFilter: InsightsReviewFilter,
  kept: KeptRulesIndex,
): boolean {
  if (reviewFilter === "all") return true;
  const isKept = keptRecordForInsight(insight, kept) !== null;
  return reviewFilter === "kept" ? isKept : !isKept;
}

/**
 * Derives rules whose newest active (`APPROVED`, `SUBMITTED`, or `DRAFT`) proposal decision was `KEEP_WITH_REASON`
 * and flipped to `KEPT_INVALIDATED` after a rule or reachable-object hash change in a completed collection (lane R-7).
 * Those rules are already excluded from `deriveKeptRules` so they resurface in `Unreviewed`; this index surfaces the
 * `Kept (invalidated)` badge explaining why the rule reappeared.
 */
export function deriveInvalidatedKeptRules(
  proposals: readonly StoredProposalHeader[],
  detailsById: ReadonlyMap<string, StoredProposalDetail>,
): KeptRulesIndex {
  const byRuleId = new Map<string, KeptRuleRecord>();
  const byRuleKey = new Map<string, KeptRuleRecord>();
  const decidedRuleIds = new Set<string>();
  const decidedRuleKeys = new Set<string>();

  for (const header of proposals) {
    if (!ACTIVE_KEPT_PROPOSAL_STATES.has(header.proposalState)) continue;
    const detail = detailsById.get(header.proposalId);
    if (!detail || !Array.isArray(detail.items)) continue;
    for (const item of detail.items) {
      const alreadyDecided = (item.ruleId && decidedRuleIds.has(item.ruleId))
        || (item.ruleKey && decidedRuleKeys.has(item.ruleKey));
      if (alreadyDecided) continue;
      if (item.ruleId) decidedRuleIds.add(item.ruleId);
      if (item.ruleKey) decidedRuleKeys.add(item.ruleKey);

      if (item.optionKind === "KEEP_WITH_REASON" && item.itemObservation === "KEPT_INVALIDATED") {
        const rec: KeptRuleRecord = {
          proposalId: header.proposalId,
          proposalTitle: header.proposalTitle,
          proposalState: header.proposalState,
          ruleId: item.ruleId,
          ruleKey: item.ruleKey,
          decisionReason: item.decisionReason,
          itemObservation: item.itemObservation,
          recordedAt: item.observedAt ?? header.approvedAt ?? header.submittedAt ?? header.createdAt,
        };
        if (item.ruleId) byRuleId.set(item.ruleId, rec);
        if (item.ruleKey) byRuleKey.set(item.ruleKey, rec);
      }
    }
  }
  return { byRuleId, byRuleKey };
}

export function invalidatedKeptRecordForInsight(insight: PolicyInsight, invalidated: KeptRulesIndex): KeptRuleRecord | null {
  return keptRecordForInsight(insight, invalidated);
}

/** Header passive observation pill metadata (UI Design Language v2: green means healthy only; completed/valid are neutral). */
export function proposalObservationMeta(state: string | null | undefined): { readonly word: string; readonly tone: StateRole } | null {
  if (!state || state === "NOT_APPLICABLE") return null;
  switch (state) {
    case "WAITING_COLLECTION": return { word: "Waiting for collection", tone: "neutral" };
    case "OBSERVED_PARTIAL": return { word: "Observed partial", tone: "warn" };
    case "OBSERVED_COMPLETE": return { word: "Observed complete", tone: "neutral" };
    case "STALE_SNAPSHOT": return { word: "Stale snapshot", tone: "warn" };
    default: return { word: "UNKNOWN", tone: "unknown" };
  }
}

/** Per-item passive observation pill metadata (lane R-7; `DELETE_RULE` with `DISABLE_OBSERVED` keeps deletion pending per Q10). */
export function itemObservationMeta(
  obs: string | null | undefined,
  optionKind?: string | null,
): { readonly word: string; readonly tone: StateRole } {
  if (!obs) return { word: "UNKNOWN", tone: "unknown" };
  switch (obs) {
    case "PENDING": return { word: "Pending collection", tone: "neutral" };
    case "DISABLE_OBSERVED":
      if (optionKind === "DELETE_RULE") return { word: "Disable observed (deletion pending)", tone: "warn" };
      if (optionKind === "MERGE_RULES") return { word: "Disable observed (new rule pending)", tone: "warn" };
      return { word: "Disable observed", tone: "neutral" };
    case "REMOVAL_OBSERVED": return { word: "Removal observed", tone: "neutral" };
    case "REORDER_OBSERVED": return { word: "Reorder observed", tone: "neutral" };
    case "MERGE_OBSERVED": return { word: "Merge observed", tone: "neutral" };
    case "CREATED_OBSERVED": return { word: "Created observed", tone: "neutral" };
    case "NOT_OBSERVED_YET": return { word: "Not observed yet", tone: "neutral" };
    case "AMBIGUOUS": return { word: "Ambiguous (held)", tone: "warn" };
    case "DRIFTED": return { word: "Drifted", tone: "warn" };
    case "KEPT_VALID": return { word: "Kept (valid)", tone: "neutral" };
    case "KEPT_INVALIDATED": return { word: "Kept (invalidated)", tone: "warn" };
    default: return { word: "UNKNOWN", tone: "unknown" };
  }
}

export const MERGE_DRIFT_SHORT_WORDS: Readonly<Record<string, string>> = {
  POSITION_DIFFERS: "position differs",
  CELL_DIFFERS: "cell differs",
  SETTING_DIFFERS: "setting differs",
};

export interface MergeObservationPill {
  readonly key: string;
  readonly kind: "new-rule" | "member";
  readonly code: string;
  readonly word: string;
  readonly tone: StateRole;
}

/** Builds S12 passive observation pills (`CREATED_OBSERVED` + `DISABLE_OBSERVED` / `REMOVAL_OBSERVED`, or fail-closed `AMBIGUOUS` / `DRIFTED`). */
export function mergeObservationPills(
  mergeObs: ProposalMergeObservation | null | undefined,
): readonly MergeObservationPill[] {
  if (!mergeObs) return [];
  const pills: MergeObservationPill[] = [];
  const newCode = mergeObs.newRuleObservation || "UNKNOWN";
  let newMeta = itemObservationMeta(newCode, "MERGE_RULES");
  if (newCode === "CREATED_OBSERVED" && typeof mergeObs.createdRuleNumber === "number" && mergeObs.createdRuleNumber > 0) {
    newMeta = { word: `Created observed (#${mergeObs.createdRuleNumber})`, tone: "neutral" };
  } else if (newCode === "DRIFTED" && mergeObs.driftReason) {
    const shortReason = MERGE_DRIFT_SHORT_WORDS[mergeObs.driftReason] ?? "UNKNOWN";
    newMeta = { word: `Drifted (${shortReason})`, tone: "warn" };
  }
  pills.push({
    key: `new:${newCode}`,
    kind: "new-rule",
    code: newCode,
    word: newMeta.word,
    tone: newMeta.tone,
  });

  const members = Array.isArray(mergeObs.memberObservations) ? mergeObs.memberObservations : [];
  if (members.length > 0) {
    const firstCode = members[0].memberObservation || "UNKNOWN";
    const allSame = members.every(m => (m.memberObservation || "UNKNOWN") === firstCode);
    if (allSame) {
      const mMeta = itemObservationMeta(firstCode, "DISABLE_RULE");
      pills.push({
        key: `members:${firstCode}`,
        kind: "member",
        code: firstCode,
        word: mMeta.word,
        tone: mMeta.tone,
      });
    } else {
      members.forEach((m, idx) => {
        const code = m.memberObservation || "UNKNOWN";
        const mMeta = itemObservationMeta(code, "DISABLE_RULE");
        const numPrefix = m.number > 0 ? `#${m.number} ` : "";
        pills.push({
          key: `member:${idx}:${m.ruleKey}:${code}`,
          kind: "member",
          code,
          word: `${numPrefix}${mMeta.word}`,
          tone: mMeta.tone,
        });
      });
    }
  }
  return pills;
}

/**
 * Rule Recertification badge metadata (`RULE_RECERTIFICATION_CONTRACT.md` §7 & `POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` §2.6.3).
 * Never uses green (`ok`): `CERTIFIED` and `NEVER_REVIEWED` are `neutral`, due/requested/invalidated are `warn`, overdue is `bad`,
 * and `UNKNOWN` uses the hatched `unknown` role.
 */
export function recertificationBadgeMeta(state: string | null | undefined): { readonly word: string; readonly tone: StateRole } {
  switch (state) {
    case "CERTIFIED": return { word: "Certified", tone: "neutral" };
    case "DUE": return { word: "Due", tone: "warn" };
    case "OVERDUE": return { word: "Overdue", tone: "bad" };
    case "INVALIDATED": return { word: "Invalidated", tone: "warn" };
    case "REMOVAL_REQUESTED": return { word: "Removal requested", tone: "warn" };
    case "MODIFICATION_REQUESTED": return { word: "Modification requested", tone: "warn" };
    case "CHANGED_REVIEW_PENDING": return { word: "Changed (review pending)", tone: "warn" };
    case "CHANGE_OVERDUE": return { word: "Change overdue", tone: "bad" };
    case "NEVER_REVIEWED": return { word: "Never reviewed", tone: "neutral" };
    default: return { word: "UNKNOWN", tone: "unknown" };
  }
}

/** Non-authoritative V208 manager-change hint ("last changed on manager by <actor>"); never presented as an assigned owner. */
export function recertificationOwnerHintLabel(badge: RecertificationRuleBadge | null | undefined): string | null {
  if (!badge) return null;
  if ((badge.attributionState === "VENDOR_STAMPED" || badge.attributionState === "MATCHED") && badge.actorName) {
    return `Last changed on manager by ${actorLabel(badge.actorName).label}`;
  }
  if (badge.attributionState === "AMBIGUOUS") {
    return "Last manager change: AMBIGUOUS";
  }
  return null;
}

/** Opaque deep link to a rule's Recertification history (`POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md` §2.6.3). */
export function buildRecertificationHistoryHref(policyId: string, ruleId: string): string {
  return `/m/policy/recertification?from=policy&view=history&policy=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`;
}

/** Opaque deep link to enrol an undecided finding into a Recertification `CLEANUP` campaign. */
export function buildRecertificationCleanupCampaignHref(policyId: string, ruleId: string, queue?: string | null): string {
  const base = `/m/policy/recertification?from=policy&campaignType=CLEANUP&policy=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(ruleId)}`;
  return queue ? `${base}&queue=${encodeURIComponent(queue)}` : base;
}

/**
 * Formats free-text proposal fields according to UI Design Language v2 §14.2:
 * fields redacted by `PolicyPrivacy` in `aiview` (`"reason present"` / `"reference present"`) render as
 * `"Withheld in masked view"` — never raw token text, never `—`, and never `UNKNOWN`.
 */
export function formatProposalFreeText(
  value: string | null | undefined,
  masked: boolean,
  emptyFallback = "—",
): string {
  if (value === null || value === undefined || value.trim() === "") return emptyFallback;
  if (masked || value === "reason present" || value === "reference present") {
    return "Withheld in masked view";
  }
  return value;
}

export function formatProposalTitle(
  proposal: Pick<StoredProposalHeader, "proposalTitle" | "proposalId" | "itemCount">,
  masked: boolean,
): string {
  const raw = (proposal.proposalTitle ?? "").trim();
  if (masked || raw === "reason present" || raw === "") {
    const shortId = (proposal.proposalId ?? "").slice(0, 8);
    return shortId ? `Proposal ${shortId} · Withheld in masked view` : "Proposal · Withheld in masked view";
  }
  return raw;
}

export const DRIFT_REASON_WORDS: Readonly<Record<string, string>> = {
  RULE_CHANGED: "Rule definition changed in a later snapshot",
  OBJECTS_CHANGED: "Referenced object definitions changed in a later snapshot",
  OBJECTS_HASH_UNKNOWN: "Referenced object hash could not be established",
  RULE_NOT_FOUND: "Rule is no longer present in the latest snapshot",
  RULE_AMBIGUOUS: "Rule identity is ambiguous in the latest snapshot",
  TARGET_RULE_CHANGED: "Target rule changed in a later snapshot",
  TARGET_RULE_NOT_FOUND: "Target rule is no longer present in the latest snapshot",
  TARGET_RULE_AMBIGUOUS: "Target rule identity is ambiguous in the latest snapshot",
  SNAPSHOT_IDENTITY_CHANGED: "Package container or vendor identity changed",
  POSITION_DIFFERS: "New merged rule position differs from directly above the top-most member",
  CELL_DIFFERS: "New merged rule cells differ from the planned union references",
  SETTING_DIFFERS: "New merged rule action or settings differ from the planned members",
};

export function driftReasonLabel(code: string | null | undefined): string {
  if (!code) return "UNKNOWN";
  return DRIFT_REASON_WORDS[code] ?? "UNKNOWN";
}

export interface ParsedProposalDriftError {
  readonly code: string;
  readonly message: string;
  readonly driftedItems: ProposalDriftedItem[];
}

const DRIFT_CODES: ReadonlySet<string> = new Set([
  "RULE_CHANGED_WHILE_REVIEWING",
  "PROPOSAL_CHANGED_DURING_APPROVAL",
  "RULE_NOT_IN_SNAPSHOT",
]);

export function parseProposalDriftError(failure: unknown): ParsedProposalDriftError | null {
  const err = failure as { status?: unknown; body?: Record<string, unknown> } | null;
  if (!err || err.status !== 409 || !err.body || typeof err.body !== "object") return null;
  const code = typeof err.body.code === "string" ? err.body.code
    : typeof err.body.error === "string" ? err.body.error : "";
  if (!DRIFT_CODES.has(code)) return null;
  const message = typeof err.body.message === "string" && err.body.message.trim()
    ? err.body.message
    : "Underlying policy rules changed while reviewing; refresh against the latest snapshot.";
  const rawItems = Array.isArray(err.body.driftedItems) ? err.body.driftedItems : [];
  const driftedItems: ProposalDriftedItem[] = rawItems
    .filter((d): d is Record<string, unknown> => !!d && typeof d === "object" && typeof (d as Record<string, unknown>).stepOrder === "number")
    .map(d => ({
      stepOrder: Number(d.stepOrder),
      ...(typeof d.itemId === "string" ? { itemId: d.itemId } : {}),
      driftReason: typeof d.driftReason === "string" ? d.driftReason : "UNKNOWN",
    }));
  return { code, message, driftedItems };
}

export const legacyMigratedKey = (policy: string, masked: boolean) =>
  `nx.policyInsights.legacyMigrated.v1:${masked ? "masked" : "plain"}:${policy}`;

export function isLegacyChangeListMigrated(policy: string, masked: boolean): boolean {
  return readPreference(legacyMigratedKey(policy, masked)) === "1";
}

/** Clears the legacy browser-only change list and R-2 local draft store for `(policy, masked)` and marks the one-time clear done. */
export function clearLegacyLocalProposals(policy: string, masked: boolean): void {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.removeItem(changeListKey(policy, masked));
      window.localStorage.removeItem(savedProposalsKey(policy, masked));
    } else {
      saveChangeList(policy, masked, []);
      saveSavedProposals(policy, masked, []);
    }
  } catch {
    saveChangeList(policy, masked, []);
    saveSavedProposals(policy, masked, []);
  }
  writePreference(legacyMigratedKey(policy, masked), "1");
}

function legacyKindToOption(kind: ChangeKind): OptionKind | null {
  switch (kind) {
    case "REMOVE_RULE": return "DELETE_RULE";
    case "DISABLE_RULE":
    case "DISABLE_ONE_WINDOW": return "DISABLE_RULE";
    case "MOVE_ABOVE_COVERING":
    case "REORDER_RULE": return "REORDER_RULE";
    case "MERGE_RULES": return "MERGE_RULES";
    case "REVIEW_INTENT":
    case "NARROW_RULE":
    case "EXTEND_SCHEDULE": return "KEEP_WITH_REASON";
    case "REMOVE_OBJECT":
    case "MERGE_OBJECTS": return null;
  }
}

/**
 * Converts legacy browser `ChangeItem[]` (and any R-2 local `ClientSavedProposal[]` items) into de-duplicated `BasketItem[]`
 * ready for one-time server `DRAFT` import. Object-only findings (`I11`/`I12`) or rules no longer present in the loaded
 * snapshot insights are counted in `skippedCount` rather than failing the import.
 */
export function convertLegacyLocalToBasketItems(
  changeItems: readonly ChangeItem[],
  clientDrafts: readonly ClientSavedProposal[],
  allInsights: readonly PolicyInsight[],
  opts: { snapshotAt?: string | null; vendor?: string } = {},
): { readonly items: BasketItem[]; readonly skippedCount: number } {
  const byInsightId = new Map<string, PolicyInsight>();
  const i7ByRuleId = new Map<string, PolicyInsight>();
  const i5ByRuleId = new Map<string, PolicyInsight>();
  for (const i of allInsights) {
    byInsightId.set(i.insightId, i);
    const sub = primaryRuleRef(i);
    if (sub?.ruleId) {
      if (i.insightType === "I7") i7ByRuleId.set(sub.ruleId, i);
      if (i.insightType === "I5" && !isNarrowedInsight(i)) i5ByRuleId.set(sub.ruleId, i);
    }
  }

  const collected: BasketItem[] = [];
  let skippedCount = 0;

  for (const draft of clientDrafts) {
    for (const b of draft.items) {
      if (b.insightType === "I11" || b.insightType === "I12") {
        skippedCount++;
        continue;
      }
      const needsReason = b.optionKind === "KEEP_WITH_REASON" && b.decisionReason.trim().length < 10;
      collected.push(needsReason
        ? { ...b, decisionReason: `Imported from browser draft: ${b.plan}`.slice(0, 200) }
        : b);
    }
  }

  for (const change of changeItems) {
    const opt = legacyKindToOption(change.kind);
    if (!opt) {
      skippedCount++;
      continue;
    }

    // Handle synthetic reorder/merge change items created by PolicyProposalPanel ("proposal:move:<subId>:<aboveId>" / "proposal:merge:<survId>:<mrgId>")
    if (change.insightId.startsWith("proposal:move:")) {
      const parts = change.insightId.split(":");
      const subId = parts[2] ?? "";
      const aboveId = parts[3] ?? "";
      const insight = i7ByRuleId.get(subId) ?? allInsights.find(i => primaryRuleRef(i)?.ruleId === subId);
      if (!insight || !aboveId) {
        skippedCount++;
        continue;
      }
      const base = buildBasketItem(insight, "REORDER_RULE", {
        snapshotAt: opts.snapshotAt ?? change.snapshotAt,
        vendor: opts.vendor,
        linkedI7: i7ByRuleId.get(subId) ?? null,
        queue: "reorder",
      });
      collected.push({ ...base, targetRuleKey: aboveId });
      continue;
    }

    if (change.insightId.startsWith("proposal:merge:")) {
      const parts = change.insightId.split(":");
      const survId = parts[2] ?? "";
      const mrgId = parts[3] ?? "";
      const insight = i5ByRuleId.get(survId);
      if (!insight || !mrgId) {
        skippedCount++;
        continue;
      }
      const base = buildBasketItem(insight, "MERGE_RULES", {
        snapshotAt: opts.snapshotAt ?? change.snapshotAt,
        vendor: opts.vendor,
        queue: "reorder",
      });
      collected.push({ ...base, targetRuleKey: mrgId });
      continue;
    }

    const insight = byInsightId.get(change.insightId);
    if (!insight || insight.rules.length === 0) {
      skippedCount++;
      continue;
    }
    const sub = primaryRuleRef(insight);
    const defaultReason = opt === "KEEP_WITH_REASON"
      ? `Imported from browser change list: ${change.label}`.slice(0, 200)
      : "";
    const built = buildBasketItem(insight, opt, {
      snapshotAt: opts.snapshotAt ?? change.snapshotAt,
      vendor: opts.vendor,
      linkedI7: sub ? i7ByRuleId.get(sub.ruleId) ?? null : null,
      decisionReason: defaultReason,
    });
    if ((opt === "REORDER_RULE" || opt === "MERGE_RULES") && !built.targetRuleKey) {
      skippedCount++;
      continue;
    }
    collected.push(built);
  }

  return {
    items: upsertBasketItems([], collected),
    skippedCount,
  };
}
