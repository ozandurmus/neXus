import type { PolicyWhatIfRequest, PolicyWhatIfResult, WhatIfPlacement, WhatIfRuleRow } from "../../auth/adminApi";

/**
 * Pre-change what-if check of a planned rule (Policy Insights cleanup workflows step 5, Flow 10): words and request building only.
 * Every sentence says what it counts or what it rests on; an unknown or unreadable answer is worded as not evaluated, never as fine.
 */
export const MAX_CELL_ENTRIES = 50;
export const WHAT_IF_HEADING = "Planned rule what-if check";
export const WHAT_IF_INTRO = "Describe a rule you are about to ask for. Overwatch places it in memory at the position you choose in the stored policy and checks it "
  + "against the published zone matrix, the rules before it, the rules next to it and the rules behind it. Nothing is written to the policy or to any device.";
export const WHAT_IF_ENTRY_HELP = "One entry per line or separated by commas: a stored object name or id, an address (192.0.2.0/24, 192.0.2.5, 192.0.2.1-192.0.2.9), "
  + "a service such as tcp/443 or udp/53-60, or any. An empty cell reads as any.";
export const WHAT_IF_LIMIT_PREFIX = "What this check does not tell you";

export const PLACEMENT_LABEL: Record<WhatIfPlacement, string> = {
  TOP: "Top of the rulebase", BOTTOM: "Bottom of the rulebase", ABOVE: "Above a rule", BELOW: "Below a rule",
};

export const HEADLINE_WORDS: Record<string, string> = {
  SEGMENTATION_VIOLATION: "This rule would violate the published zone matrix.",
  ALREADY_COVERED: "Rules before this position already cover it; a new rule is not needed.",
  CONFLICTS_WITH_EARLIER_RULE: "An earlier rule decides the same traffic the other way.",
  MERGE_ALTERNATIVE_AVAILABLE: "A neighbouring rule differs from it in one cell: widening that rule is an alternative.",
  SHADOWS_LATER_RULES: "It would newly shadow rules behind it.",
  NOT_EVALUABLE: "No finding in the checks that could be evaluated; at least one check could not be evaluated (listed below).",
  NO_FINDING: "No finding in any of the four checks.",
};

export const NOTE_WORDS: Record<string, string> = {
  ANY_SOURCE: "The source is any.",
  ANY_DESTINATION: "The destination is any.",
  ANY_SERVICE: "The service is any.",
  ANY_ANY_ANY_ACCEPT: "An accept rule with any source, any destination and any service was assessed as entered; the check only warns.",
  EMPTY_CELL_READ_AS_ANY: "At least one empty cell was read as any.",
  LITERAL_NOT_UNDERSTOOD: "An address or service entry could not be read; it is an unresolved object, so the checks that depend on it are not evaluated.",
  OBJECT_NOT_FOUND: "An entry named no stored object and is not an address or service; it is an unresolved object.",
  NAME_AMBIGUOUS: "An entry matches more than one stored object name; it is an unresolved object (use the object id).",
  INSTALL_ON_FROM_NEIGHBOUR: "Install-on and layer were taken from the neighbouring rule.",
  SETTINGS_FROM_NEIGHBOUR: "Logging and profile settings were taken from the neighbouring rule.",
  SNAPSHOT_INCOMPLETE: "The stored snapshot was collected incompletely; a rule missing from it is not known to be absent from the policy.",
  APPLICATION_ENTRY_IGNORED_ON_THIS_VENDOR: "The application entry is not used on this vendor.",
  ZONES_IGNORED_ON_THIS_VENDOR: "Zones are not used on this vendor.",
};

const STATE_TONE: Record<string, "success" | "error" | "warning" | "default" | "info"> = {
  COMPLIANT: "success", VIOLATION: "error", NOT_EVALUABLE: "warning", UNKNOWN: "warning", NO_PUBLISHED_VERSION: "warning", NOT_APPLICABLE: "default",
  COVERED_SAME_ACTION: "info", COVERED_BY_SEVERAL_RULES: "info", CONFLICT: "error", PARTIAL_OVERLAP: "info", NOT_COVERED: "default",
  AVAILABLE: "info", NONE: "default", EVALUATED: "default", PARTLY_EVALUATED: "warning",
};
export const stateTone = (state: string | undefined) => STATE_TONE[state ?? ""] ?? "warning";

const STATE_LABEL: Record<string, string> = {
  COMPLIANT: "No violation found", VIOLATION: "Violation", NOT_EVALUABLE: "Not evaluated", UNKNOWN: "Not evaluated (UNKNOWN)",
  NO_PUBLISHED_VERSION: "Not evaluated: no published matrix", NOT_APPLICABLE: "Not checked (deny rule)",
  COVERED_SAME_ACTION: "Already covered", COVERED_BY_SEVERAL_RULES: "Already covered by several rules", CONFLICT: "Conflict",
  PARTIAL_OVERLAP: "Partly overlapped", NOT_COVERED: "Not covered by earlier rules", AVAILABLE: "Alternative available", NONE: "No alternative found",
  EVALUATED: "Evaluated", PARTLY_EVALUATED: "Partly evaluated",
};
export const stateLabel = (state: string | undefined) => (state && STATE_LABEL[state]) || "Not evaluated";

const REASON_WORDS: Record<string, string> = {
  NO_PUBLISHED_VERSION: "No zone matrix version is published.", ZONE_MATRIX_UNAVAILABLE: "The zone matrix could not be read.",
  DENY_RULE_NOT_CHECKED: "The matrix judges allow rules; a deny rule is not checked against it.",
  NOT_LISTED_BY_EVALUATION: "The matrix evaluation did not list the rule.", EVALUATION_FAILED: "The matrix evaluation failed.",
  COVERED_BY_INLINE_LAYER: "An inline layer decides this traffic; the check does not follow it.", UNKNOWN: "The engine gave no usable reason.",
};
export function reasonWord(reason: string | undefined): string {
  if (!reason) return "";
  return REASON_WORDS[reason] ?? `Reason: ${reason.toLowerCase().replace(/_/g, " ")}.`;
}

/** Entries of one cell: lines or commas, trimmed, empty and repeated entries dropped, at most {@link MAX_CELL_ENTRIES}. */
export function splitCell(text: string): string[] {
  const seen = new Set<string>();
  for (const part of text.split(/[\n,]/)) {
    const entry = part.trim();
    if (entry) seen.add(entry);
  }
  return [...seen].slice(0, MAX_CELL_ENTRIES);
}

/** How many distinct entries the text holds (the request carries at most {@link MAX_CELL_ENTRIES}). */
export const entryCount = (text: string): number => new Set(text.split(/[\n,]/).map(part => part.trim()).filter(Boolean)).size;

export interface WhatIfForm {
  action: "accept" | "drop"; placement: WhatIfPlacement; anchor: string;
  source: string; destination: string; service: string; application: string; fromZones: string; toZones: string;
}
export const EMPTY_FORM: WhatIfForm = { action: "accept", placement: "TOP", anchor: "", source: "", destination: "", service: "", application: "", fromZones: "", toZones: "" };

export function buildWhatIfRequest(form: WhatIfForm): PolicyWhatIfRequest {
  const body: PolicyWhatIfRequest = { action: form.action, placement: form.placement };
  if ((form.placement === "ABOVE" || form.placement === "BELOW") && form.anchor.trim()) body.anchorRule = form.anchor.trim();
  for (const key of ["source", "destination", "service", "application", "fromZones", "toZones"] as const) {
    const entries = splitCell(form[key]);
    if (entries.length) body[key] = entries;
  }
  return body;
}

/** The form can be run: ABOVE and BELOW name the rule they are relative to. */
export const formReady = (form: WhatIfForm) => form.placement === "TOP" || form.placement === "BOTTOM" || form.anchor.trim().length > 0;

export function ruleLabel(row: WhatIfRuleRow): string {
  return row.number == null ? row.name : `#${row.number} ${row.name}`;
}

/** At most `limit` labels, then "+N more" for the rest and for the engine's own cap. */
export function cappedRules(rows: WhatIfRuleRow[], more: number, limit = 10): { labels: string[]; more: number } {
  const shown = rows.slice(0, limit);
  return { labels: shown.map(ruleLabel), more: more + Math.max(0, rows.length - shown.length) };
}

export function downstreamSentence(result: PolicyWhatIfResult): string {
  const d = result.checks?.downstream;
  if (!d) return "Not evaluated.";
  if (d.state === "NOT_EVALUABLE") return `Not evaluated: the engines could not decide ${d.notEvaluable} later-rule finding(s).`;
  const base = d.newlyAffected === 0
    ? `Of the ${d.evaluatedRules} enabled rules evaluated, none would be newly shadowed or newly overlapped by this rule.`
    : `${d.newlyAffected} later rule(s) of the ${d.evaluatedRules} enabled rules evaluated would newly be shadowed or overlapped by this rule.`;
  return d.notEvaluable > 0 ? `${base} ${d.notEvaluable} later-rule finding(s) could not be decided.` : base;
}

export function reachabilitySentence(result: PolicyWhatIfResult): string {
  const r = result.checks?.reachability;
  if (!r) return "Not evaluated.";
  switch (r.state) {
    case "COVERED_SAME_ACTION": return "A rule before this position already matches all of this traffic with the same action.";
    case "COVERED_BY_SEVERAL_RULES": return "Rules before this position together match all of this traffic with the same action.";
    case "CONFLICT": return "Rules before this position match all of this traffic with the other action.";
    case "PARTIAL_OVERLAP": return "Part of this traffic is already matched by earlier rules with the same action.";
    case "NOT_COVERED": return "No earlier rule of the stored policy matches all or part of this traffic with the same action.";
    default: return `Not evaluated. ${reasonWord(r.reason)}`.trim();
  }
}

export function mergeSentence(result: PolicyWhatIfResult): string {
  const m = result.checks?.mergeAlternative;
  if (!m) return "Not evaluated.";
  if (m.state === "AVAILABLE") return `The adjacent rule differs from this one in the ${m.differingCell ?? "one"} cell only: widening it would give the same effect without a new rule.`;
  if (m.state === "NONE") return "No adjacent rule differs from this one in exactly one cell. Only the rules next to the position are searched.";
  return "Not evaluated.";
}

export function zoneSentence(result: PolicyWhatIfResult): string {
  const z = result.checks?.zoneMatrix;
  if (!z) return "Not evaluated.";
  switch (z.state) {
    case "COMPLIANT": return `No violation of published matrix version ${z.versionNumber ?? "UNKNOWN"} was found for this rule.`;
    case "VIOLATION": return `This rule allows traffic the published matrix version ${z.versionNumber ?? "UNKNOWN"} does not allow between ${z.pairs?.length ?? 0}${z.morePairs ? ` (+${z.morePairs} more)` : ""} zone pair(s).`;
    case "NOT_APPLICABLE": return reasonWord(z.reason);
    default: return `Not evaluated. ${reasonWord(z.reason)}`.trim();
  }
}

export function breadthSentence(result: PolicyWhatIfResult): string {
  const b = result.checks?.breadth;
  if (!b) return "Not evaluated.";
  const level = b.permissiveness ? `Permissiveness ${b.permissiveness.level} (score ${b.permissiveness.score}).` : "Permissiveness not evaluated.";
  const risky = b.highRiskServices.length
    ? ` It allows ${b.highRiskServices.map(s => `${s.service} ${s.label}`).join(", ")} (the closed high-risk table: tcp/21, 23, 80, 8080, 389).`
    : " None of the five high-risk services (tcp/21, 23, 80, 8080, 389) is allowed by the entries that could be read.";
  const unreadable = b.unreadableServiceEntries > 0 ? ` ${b.unreadableServiceEntries} service entr${b.unreadableServiceEntries === 1 ? "y" : "ies"} could not be read for that table.` : "";
  return `${level}${b.anyService ? " The service is any (a breadth reason of its own)." : ""}${risky}${unreadable}`;
}

export function proofFileName(): string { return "pol-01-what-if.csv"; }
