import type { InvestigationCell, InvestigationCellValue, InvestigationDefinition, InvestigationObjectCoverage, InvestigationRef, InvestigationRow, PolicyInvestigationRequest, PolicyMetadata, PolicyTarget } from "../../auth/adminApi";
import type { DiffLine } from "../../ui-kit/ruleDiffModel";

/**
 * The model and the words of the Policy Change Investigation view (contract POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16,
 * FROZEN). Pure functions only: nothing here reads the clock or the browser except `browserZone`, and no word here turns an
 * UNKNOWN, UNAVAILABLE or NOT_EVALUATED into an OK.
 */

// ------------------------------------------------------------------ zone, range and the DST words (section 3, 3.1)

const REGION = /^(?:UTC|[A-Za-z]+(?:\/[A-Za-z0-9_+-]+)+)$/;
/** An IANA region id the server accepts (`UTC` or `Area/Location`); fixed offsets and abbreviations are refused there too. */
export const isZoneShaped = (zone: string): boolean => REGION.test(zone);

/** The browser's IANA zone name, or `UTC` when it has none the server would accept. */
export function browserZone(): string {
  try {
    const zone = new Intl.DateTimeFormat().resolvedOptions().timeZone;
    return zone && isZoneShaped(zone) ? zone : "UTC";
  } catch { return "UTC"; }
}

const partsOf = (instantMs: number, zone: string): number[] | null => {
  try {
    const parts = new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" })
      .formatToParts(new Date(instantMs));
    const get = (type: string) => Number(parts.find(part => part.type === type)?.value);
    return [get("year"), get("month"), get("day"), get("hour"), get("minute"), get("second")];
  } catch { return null; }
};
/** The zone's offset from UTC at an instant, in minutes; null when the zone is not known to this browser. */
function offsetMinutesAt(instantMs: number, zone: string): number | null {
  const p = partsOf(instantMs, zone);
  if (!p || p.some(Number.isNaN)) return null;
  const asUtc = Date.UTC(p[0], p[1] - 1, p[2], p[3], p[4], p[5]);
  return Math.round((asUtc - Math.floor(instantMs / 1000) * 1000) / 60_000);
}
const LOCAL_TEXT = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/;
export const offsetText = (minutes: number): string => `${minutes < 0 ? "-" : "+"}${String(Math.floor(Math.abs(minutes) / 60)).padStart(2, "0")}:${String(Math.abs(minutes) % 60).padStart(2, "0")}`;

/**
 * The offsets at which a local date-time (`YYYY-MM-DDTHH:MM`) exists in `zone`: none in a DST gap, two in a DST overlap, one
 * otherwise. Empty when the text or the zone cannot be read here (the server then decides). Used only to offer the two offsets of an
 * ambiguous time; the server remains the one that accepts or refuses.
 */
export function validOffsets(local: string, zone: string): string[] {
  const m = LOCAL_TEXT.exec(local);
  if (!m) return [];
  const asUtc = Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]), Number(m[4]), Number(m[5]));
  const found = new Set<number>();
  for (const probe of [asUtc - 24 * 3_600_000, asUtc + 24 * 3_600_000]) {
    const candidate = offsetMinutesAt(probe, zone);
    if (candidate === null) return [];
    if (offsetMinutesAt(asUtc - candidate * 60_000, zone) === candidate) found.add(candidate);
  }
  return [...found].sort((a, b) => b - a).map(offsetText);
}

/** The local wall-clock text (`YYYY-MM-DDTHH:MM`) of an instant in `zone`. */
export function localTextOf(instantMs: number, zone: string): string | null {
  const p = partsOf(instantMs, zone);
  if (!p || p.some(Number.isNaN)) return null;
  const two = (n: number) => String(n).padStart(2, "0");
  return `${String(p[0]).padStart(4, "0")}-${two(p[1])}-${two(p[2])}T${two(p[3])}:${two(p[4])}`;
}

/** The default range: the last 7 days up to the minute `now` falls in, as wall-clock text in `zone`. The clock is a parameter, never read here. */
export function defaultRange(now: Date, zone: string): { start: string; end: string } {
  const end = localTextOf(now.getTime(), zone) ?? localTextOf(now.getTime(), "UTC") ?? "";
  const m = LOCAL_TEXT.exec(end);
  if (!m) return { start: "", end: "" };
  const back = new Date(Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]) - 7, Number(m[4]), Number(m[5])));
  const two = (n: number) => String(n).padStart(2, "0");
  return { start: `${String(back.getUTCFullYear()).padStart(4, "0")}-${two(back.getUTCMonth() + 1)}-${two(back.getUTCDate())}T${two(back.getUTCHours())}:${two(back.getUTCMinutes())}`, end };
}

/** A bound as sent: the local text, with the explicit offset the operator picked for an ambiguous time. */
export const boundText = (local: string, offset: string): string => (offset ? `${local}${offset}` : local);

export interface InvestigationDraft {
  start: string; end: string; startOffset: string; endOffset: string; zone: string; policies: readonly string[]; actors: readonly string[];
  vendor: string; changeType: string; grade: string; field: string; timeStatus: string; includeInitial: boolean;
}
export function requestOf(draft: InvestigationDraft): PolicyInvestigationRequest {
  return {
    start: boundText(draft.start, draft.startOffset), end: boundText(draft.end, draft.endOffset), zone: draft.zone.trim(), policies: draft.policies, actors: draft.actors,
    vendor: draft.vendor, changeType: draft.changeType, grade: draft.grade, field: draft.field, timeStatus: draft.timeStatus, includeInitial: draft.includeInitial,
  };
}

/** The closed filter words of contract section 3 (the server refuses any other value as INVALID_INVESTIGATION_FILTERS). */
export const FILTER_CHOICES = {
  vendor: ["check_point", "palo_alto"],
  changeType: ["added", "modified", "removed"],
  grade: ["AUDIT_MATCHED", "AUDIT_SUBMITTED_PENDING", "AUDIT_AMBIGUOUS", "LAST_MODIFIER_ONLY", "LAST_MODIFIER_BEFORE_REMOVAL", "NOT_ATTRIBUTABLE", "UNKNOWN"],
  field: ["name", "number", "enabled", "source", "destination", "service", "application", "action", "log", "comment", "extras", "container", "section", "parentRuleId"],
  timeStatus: ["OK", "TIME_UNCERTAIN", "TIME_INCONSISTENT", "STALE_VENDOR_STAMP", "VENDOR_DATE_ONLY"],
} as const;

// ------------------------------------------------------------------ refusals in plain words (section 3.1, 17 item 9)

export interface InvestigationFailureWords { kind: "restricted" | "words"; code: string; text: string }
const REFUSALS: Readonly<Record<string, string>> = {
  LOCAL_TIME_NOT_IN_ZONE: "That local time does not exist in this zone (the clocks skip it at the daylight-saving change). Nothing was shifted: pick a time that exists.",
  LOCAL_TIME_AMBIGUOUS: "That local time happens twice in this zone (the clocks go back). Choose which of the two it means; nothing was guessed.",
  RANGE_EXCEEDS_BUDGET: "The range is longer than 31 days. Shorten it to 31 days or less.",
  POLICY_SCOPE_EXCEEDS_BUDGET: "More than 20 policies were chosen. Choose at most 20 policies for one run.",
  INVALID_INVESTIGATION_FILTERS: "The request was not accepted: check that the start is before the end, that the zone is an IANA region (for example Europe/Berlin) or UTC, and that every filter is one of its listed values.",
  ACCESS_AUDIT_UNAVAILABLE: "Nothing was served: the access record of this investigation could not be written, so the run was refused. Try again later.",
  WITHHELD_IN_AIVIEW: "Withheld in AIView: this is not available to the masked view.",
};
export function investigationFailure(failure: unknown): InvestigationFailureWords {
  const f = failure as { status?: number; name?: string; body?: { error?: string; code?: string; message?: string } } | null;
  const code = f?.body?.error ?? f?.body?.code ?? "";
  if (f?.status === 403 && code !== "WITHHELD_IN_AIVIEW") return { kind: "restricted", code: code || "FORBIDDEN", text: "This account cannot read the policy change investigation." };
  if (REFUSALS[code]) return { kind: "words", code, text: REFUSALS[code] };
  if (f?.status === 0 || f?.name === "AbortError" || code === "TIMEOUT") return { kind: "words", code: "TIMEOUT", text: "The investigation timed out after 20 s. Narrow the range or the policies and run it again." };
  if (f?.status === 503) return { kind: "words", code: code || "UNAVAILABLE", text: "The investigation is unavailable right now, and nothing was served." };
  const reason = f?.body?.message ?? code;
  return { kind: "words", code: code || "FAILED", text: typeof reason === "string" && reason.trim() ? `The investigation could not be read: ${reason.trim()}` : "The investigation could not be read." };
}

// ------------------------------------------------------------------ grades, time, status words (sections 5, 6, 7)

export const GRADE_WORDS: Readonly<Record<string, { label: string; sentence: string }>> = {
  AUDIT_MATCHED: { label: "Audit matched", sentence: "Matched rule-entry config-log record(s) in the commit window; field-subpath and object edits are not linked." },
  AUDIT_SUBMITTED_PENDING: { label: "Submitted, outcome pending", sentence: "Submitted; commit outcome not yet seen." },
  AUDIT_AMBIGUOUS: { label: "Ambiguous", sentence: "Several administrators before the commit; the names are not listed here." },
  LAST_MODIFIER_ONLY: { label: "Last modifier only", sentence: "Last modifier at collection, not proof of authorship." },
  LAST_MODIFIER_BEFORE_REMOVAL: { label: "Last modifier before removal", sentence: "Names who last touched the rule before it disappeared, not who removed it." },
  NOT_ATTRIBUTABLE: { label: "Not attributable", sentence: "A modifier value may exist but it does not describe this change, or the remover is not recorded." },
  UNKNOWN: { label: "Unknown", sentence: "No attribution is evidenced." },
};
export const gradeWord = (grade: string | null | undefined) => GRADE_WORDS[grade ?? "UNKNOWN"] ?? { label: grade ?? "Unknown", sentence: "Not a grade this view knows; treated as not attributed." };

export const TIME_STATUS_WORDS: Readonly<Record<string, string>> = {
  OK: "Vendor change time",
  TIME_UNCERTAIN: "Time not proven: the change lies in the observed window",
  TIME_INCONSISTENT: "Vendor time is later than the collection; the observed window is used",
  STALE_VENDOR_STAMP: "The vendor stamp does not describe this change; the observed window is used",
  VENDOR_DATE_ONLY: "The vendor gave a date without a time; the observed window is used",
};
export const timeStatusWord = (status: string | null | undefined) => (status && TIME_STATUS_WORDS[status]) || (status ? `Time status ${status}` : "Time status UNKNOWN");

export const CONTEXT_WORDS: Readonly<Record<string, string>> = {
  REPLAYED: "Unchanged cells replayed from the stored history; forward and backward agree.",
  FROM_BASELINE: "Unchanged cells read backward from the baseline; the rule predates the history.",
  INCONSISTENT: "Forward and backward replay disagree; both are shown.",
  UNAVAILABLE: "Unchanged cells are UNAVAILABLE: the history chain is broken.",
  NOT_EVALUATED_BUDGET: "Unchanged cells NOT EVALUATED: the replay budget of this run was used up.",
  RECORDED: "Layer, section and container were recorded when the change was captured.",
};
export const contextWord = (status: string | null | undefined) => (status ? CONTEXT_WORDS[status] ?? `Context ${status}` : "Unchanged cells: UNKNOWN");

export const CHANGE_FIELD_LABELS: Readonly<Record<string, string>> = {
  source: "Source", destination: "Destination", service: "Service", application: "Application", fromZones: "From zones", toZones: "To zones",
  action: "Action", enabled: "Enabled", installOn: "Install on", targetSelectors: "Target selectors", time: "Time", schedule: "Schedule",
};
export const cellLabel = (cell: string) => CHANGE_FIELD_LABELS[cell] ?? (cell.startsWith("translated") ? `Translated ${cell.slice(10).toLowerCase() || "value"}` : cell);

export const MOVED_WORDS: Readonly<Record<string, string>> = {
  SECTION_CHANGED: "Moved to another section or container", ORDER_CHANGED: "Order changed", NONE: "", UNKNOWN: "Move UNKNOWN",
};
export const BOUND_WORDS: Readonly<Record<string, string>> = {
  LOWER_BOUND_CONSERVATIVE: "The window starts at the previous history batch; the true start can only be later.",
  LOWER_BOUND_EXACT: "The window starts at the exact previous baseline.",
};

/** Installation and enforcement are never evaluated by this view: the word is the status, never an OK. */
export const evaluationWord = (status: string | null | undefined): string =>
  status === "NOT_EVALUATED" ? "Not evaluated" : status === "UNKNOWN" || !status ? "Unknown" : status.replace(/_/g, " ").toLowerCase().replace(/^./, c => c.toUpperCase());

// ------------------------------------------------------------------ time display (every age is the evidence age)

const OFFSET_TEXT = /^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2}(?::\d{2})?)(?:\.\d+)?(Z|[+-]\d{2}:\d{2})$/;
/** `2026-10-09T15:00+03:00` as `2026-10-09 15:00 +03:00` (the zone's own offset, as the server printed it); absent is UNKNOWN. */
export function zonedStamp(text: string | null | undefined): string {
  if (!text) return "UNKNOWN";
  const m = OFFSET_TEXT.exec(text);
  return m ? `${m[1]} ${m[2]} ${m[3] === "Z" ? "+00:00" : m[3]}` : text;
}

// ------------------------------------------------------------------ cells

const isRefsValue = (value: unknown): value is { negated?: boolean; refs: InvestigationRef[] } =>
  typeof value === "object" && value !== null && !Array.isArray(value) && Array.isArray((value as { refs?: unknown }).refs);

/** One cell value as words: reference names (with the recorded resolution), a list, a scalar; absent is UNKNOWN, never blank. */
export function cellText(value: InvestigationCellValue | undefined, cap = 6): string {
  if (value === undefined || value === null) return "UNKNOWN";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (isRefsValue(value)) {
    const names = value.refs.map(ref => `${ref.name ?? ref.id ?? "UNKNOWN"}${ref.resolution === "UNRESOLVED_AT_CAPTURE" ? " (unresolved at capture)" : ""}`);
    const head = names.slice(0, cap).join(", ");
    const more = names.length > cap ? ` +${names.length - cap} more` : "";
    return `${value.negated ? "NOT " : ""}${names.length === 0 ? "none" : head}${more}`;
  }
  if (Array.isArray(value)) {
    const items = value.map(item => (typeof item === "object" && item !== null ? cellText(item as InvestigationCellValue, cap) : String(item)));
    return items.length === 0 ? "none" : `${items.slice(0, cap).join(", ")}${items.length > cap ? ` +${items.length - cap} more` : ""}`;
  }
  return String(value);
}

/** The definition keys of a reference are shown beside the diff (`definitionLinesOfCells`), never inside its JSON. */
const withoutDefinitions = (key: string, value: unknown) => (key === "definition" || key === "definitionStatus" ? undefined : value);

/** The changed cells of a row as the diff lines `RuleDiff` reads (`- field: <JSON>` / `+ field: <JSON>`); a side that is absent has no line. */
export function diffLinesOfCells(cells: readonly InvestigationCell[] | undefined): DiffLine[] {
  const lines: DiffLine[] = [];
  for (const cell of cells ?? []) {
    if (cell.fieldStatus !== "CHANGED") continue;
    if (cell.before !== null && cell.before !== undefined) lines.push({ op: "-", text: `${cell.cell}: ${JSON.stringify(cell.before, withoutDefinitions)}` });
    if (cell.after !== null && cell.after !== undefined) lines.push({ op: "+", text: `${cell.cell}: ${JSON.stringify(cell.after, withoutDefinitions)}` });
  }
  return lines;
}

// ------------------------------------------------------------------ object definitions at change (section 10.3)

const REF_LIST_LIMIT = 8;
const listWords = (items: readonly string[], limit = REF_LIST_LIMIT) =>
  `${items.slice(0, limit).join(", ")}${items.length > limit ? ` +${items.length - limit} more` : ""}`;

/** A stored definition as words: type, protocol and ports, values, and the member count; a withheld definition is printed as it came. */
export function definitionText(definition: InvestigationDefinition | string | null | undefined): string {
  if (definition === null || definition === undefined) return "UNKNOWN";
  if (typeof definition === "string") return definition;
  const parts: string[] = [];
  if (definition.type) parts.push(`type ${definition.type}`);
  if (definition.protocol?.length) parts.push(`protocol ${listWords(definition.protocol)}`);
  if (definition.ports?.length) parts.push(`ports ${listWords(definition.ports)}`);
  if (definition.values?.length) parts.push(`values ${listWords(definition.values)}`);
  if (definition.members?.length) parts.push(`${definition.members.length} ${definition.members.length === 1 ? "member" : "members"}: ${listWords(definition.members)}`);
  if (definition.negated) parts.push("negated");
  return parts.length === 0 ? "no values recorded" : parts.join(" · ");
}

export interface RefDefinitionLine { cell: string; side: "before" | "after"; name: string; status: string; text: string }

/**
 * What each reference of a changed cell says about its definition at the change, in words, never blank and never OK: the stored definition
 * (`DEFINITION_AT_CHANGE`), "not available" (the snapshot did not carry it) or "not stored" (the per-change object cap was reached). A
 * reference of a revision without object rows has no line at all (its slice 1 wording stands).
 */
export function definitionLinesOfCells(cells: readonly InvestigationCell[] | undefined): RefDefinitionLine[] {
  const lines: RefDefinitionLine[] = [];
  for (const cell of cells ?? []) {
    if (cell.fieldStatus !== "CHANGED") continue;
    for (const side of ["before", "after"] as const) {
      const value = cell[side];
      const refs = isRefsValue(value) ? value.refs : Array.isArray(value) ? value.filter((item): item is InvestigationRef => typeof item === "object" && item !== null) : [];
      for (const ref of refs) {
        if (!ref.definitionStatus) continue;
        const name = ref.name ?? ref.id ?? "UNKNOWN";
        const text = ref.definitionStatus === "RECORDED" && ref.resolution === "DEFINITION_AT_CHANGE" ? `definition at change: ${definitionText(ref.definition)}`
          : ref.definitionStatus === "CAP_REACHED" ? "definition at change: not stored (the object cap of this change was reached)"
          : "definition at change: not available (the stored snapshot did not carry it)";
        lines.push({ cell: cell.cell, side, name, status: ref.definitionStatus, text });
      }
    }
  }
  return lines;
}

/** The row's object coverage as one sentence; absent for a revision captured before object rows were stored. */
export function objectCoverageText(coverage: InvestigationObjectCoverage | null | undefined): string | null {
  if (!coverage) return null;
  const stored = coverage.objectsStored ?? 0;
  if (coverage.status === "INCOMPLETE") {
    const left = coverage.objectsNotStored ?? 0;
    return `Object definitions are incomplete: ${stored} stored, ${left} ${left === 1 ? "object" : "objects"} not stored because the per-change object cap was reached.`;
  }
  return coverage.status === "RECORDED" ? `Object definitions stored for the referenced objects: ${stored}.` : `Object definitions: ${coverage.status}.`;
}
export const unchangedCells = (row: InvestigationRow) => (row.cells ?? []).filter(cell => cell.fieldStatus !== "CHANGED");

// ------------------------------------------------------------------ the coverage words (section 11)

export function statementWords(statement: string | null | undefined, completeness: string | null | undefined): string {
  const tail = `completeness ${completeness ?? "UNKNOWN"}`;
  if (statement === "NO_RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN") return `No recorded changes; ${tail}`;
  if (statement === "RECORDED_CHANGES_COMPLETENESS_NOT_PROVEN") return `Recorded changes are listed; ${tail}`;
  // A statement this view does not know is printed as the server gave it, with the completeness beside it.
  return statement ? `${statement.replace(/_/g, " ")}; ${tail}` : `Completeness ${completeness ?? "UNKNOWN"}`;
}
export const VENDOR_LIMIT_WORDS: Readonly<Record<string, string>> = {
  CP_NAT_NO_TIME_OR_ACTOR: "Check Point NAT rules carry no change time and no modifier: their time is an observed window and their actor is UNKNOWN.",
  CP_LAST_MODIFIER_NOT_AUTHORSHIP: "A Check Point last modifier is the last modifier at collection, not proof of authorship.",
  OBJECT_CONTENT_CHANGES_NOT_DETECTED: "Changes inside an object (its addresses, ports or members) are not detected; only changes of the rule's references are.",
  PAN_ACTOR_UNKNOWN_UNTIL_CONFIG_LOG_FIX: "Palo Alto actors are UNKNOWN until the config-log attribution fix is validated.",
};
export const COUNT_WORDS: Readonly<Record<string, string>> = {
  initialCapturesHidden: "initial-capture rows hidden (a policy's first collection is not a change)",
  candidatesNotRead: "candidate rows not read (the run's read cap was reached)",
  nameFallbackRows: "rows whose rule is identified by name only",
  indirectDiffs: "indirect diffs (only object display names changed)",
  budgetLimitedRows: "rows whose unchanged context was NOT EVALUATED (replay budget)",
  sharedRuleDuplicates: "shared-rule duplicates (the same rule changed in several policies of one batch)",
  objectCapReachedRows: "rows whose object definitions are incomplete (the per-change object cap was reached)",
  objectsNotStored: "objects whose definition at the change was not stored (the per-change object cap was reached)",
};
export const countWord = (key: string) => COUNT_WORDS[key] ?? key;

export const COLLECTION_WORDS: Readonly<Record<string, string>> = {
  COLLECTION_INCOMPLETE: "The container had incomplete collection runs in the range.",
  NO_INCOMPLETE_RUN_RECORDED: "No incomplete run is recorded for the container (this does not prove the collection was complete).",
};

// ------------------------------------------------------------------ hypotheses (section 12)

export const HYPOTHESIS_KIND_WORDS: Readonly<Record<string, string>> = { SPLIT: "Possible split", MERGE: "Possible merge", NOT_EVALUABLE: "Not evaluable" };
export const HYPOTHESIS_CELL_WORDS: Readonly<Record<string, string>> = {
  EXACT: "EXACT: the same objects on both sides",
  REFS_RETAINED: "REFS_RETAINED: references kept",
  REFS_DROPPED: "REFS_DROPPED: some references are not carried over",
  REFS_INTRODUCED: "REFS_INTRODUCED: references appear that the other side did not have",
};
export const HYPOTHESIS_REASON_WORDS: Readonly<Record<string, string>> = {
  ANY_CELL: "a compared cell is “any”",
  NEGATED_CELL: "a compared cell is negated",
  NAME_FALLBACK_RULE: "a rule is identified by its name only",
  SYNTHESIZED_LITERAL: "a reference is an address literal synthesized from a deleted object",
  CONTEXT_UNAVAILABLE: "the unchanged context could not be read",
};

// ------------------------------------------------------------------ scope picker (section 3.2)

export interface ScopeFilter { sourceId: string; containerId: string; deviceId: string; query: string }
export const NO_SCOPE_FILTER: ScopeFilter = { sourceId: "", containerId: "", deviceId: "", query: "" };
export interface Labelled { id: string; label: string }

/** Distinct options by opaque id; two options with the same label stay two options, told apart by a counter. */
function options(pairs: readonly (readonly [string, string])[]): Labelled[] {
  const seen = new Map<string, string>(); const counts = new Map<string, number>();
  for (const [id, label] of pairs) if (!seen.has(id)) { seen.set(id, label); counts.set(label, (counts.get(label) ?? 0) + 1); }
  const used = new Map<string, number>();
  return [...seen].map(([id, label]) => {
    if ((counts.get(label) ?? 0) < 2) return { id, label };
    const n = (used.get(label) ?? 0) + 1; used.set(label, n);
    return { id, label: `${label} (#${n})` };
  });
}
export const sourceOptions = (policies: readonly PolicyMetadata[]) => options(policies.map(p => [p.sourceId, p.sourceName || "UNKNOWN source"] as const));
export const containerOptions = (policies: readonly PolicyMetadata[], sourceId: string) =>
  options(policies.filter(p => !sourceId || p.sourceId === sourceId).map(p => [p.containerId, p.containerName || "UNKNOWN container"] as const));
export interface DeviceOption extends Labelled { enrolled: boolean | null }
/** The targets any policy lists; enrolled when the catalog's device list has the id, "not enrolled" when that list is read and lacks it, unknown when that list is empty. */
export function deviceOptions(policies: readonly PolicyMetadata[], enrolledDevices: readonly PolicyTarget[]): DeviceOption[] {
  const known = new Set(enrolledDevices.map(d => d.deviceId));
  const labelled = options(policies.flatMap(p => (p.targets ?? []).map(t => [t.deviceId, t.name || t.deviceId] as const)));
  return labelled.map(option => ({ ...option, enrolled: enrolledDevices.length === 0 ? null : known.has(option.id) }));
}
/** The policies matching every set filter; the text narrows by label only, and policies are never merged by label. */
export function filterCandidates(policies: readonly PolicyMetadata[], filter: ScopeFilter): PolicyMetadata[] {
  const query = filter.query.trim().toLowerCase();
  return policies.filter(p => (!filter.sourceId || p.sourceId === filter.sourceId) && (!filter.containerId || p.containerId === filter.containerId)
    && (!filter.deviceId || (p.targets ?? []).some(t => t.deviceId === filter.deviceId))
    && (!query || p.name.toLowerCase().includes(query)));
}
/** How many candidates one list prints before "+N more". */
export const CANDIDATE_CAP = 50;
/** The most policies one run accepts (PCI-Q6); more is warned about here and refused by the server. */
export const POLICY_BUDGET = 20;
