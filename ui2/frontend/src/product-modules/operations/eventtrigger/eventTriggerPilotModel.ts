import type {
  EventTriggerLimitKey,
  EventTriggerLimits,
  EventTriggerPilotDay,
  EventTriggerPilotMeasurement,
  EventTriggerStatusScope,
} from "../../../modules/platform-shared/api";
import { isRecord } from "../../../ui-kit/malformedResponse";
import type { Tone } from "../../../ui-kit/tone";

/**
 * Words and validators of the Event trigger pilot table, the per-source stored events and debounce scope, and the receiver rate caps
 * (design `POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md` section 7 and section 8 step 2; PO record 2026-12-02 section 2.1).
 * Everything here is pure: a fact the server did not report is "not reported", never zero, healthy or OK.
 */

export const PILOT_DAYS_MIN = 1;
export const PILOT_DAYS_MAX = 14;
export const PILOT_DAYS_DEFAULT = 14;

export const NOT_REPORTED = "not reported";
export const NOT_REPORTED_BY_SERVER = "Not reported by this server.";
export const PILOT_COUNTERS_UNREADABLE = "The stored counters cannot be read now: unknown, not empty.";
export const PILOT_NOT_RECORDED = "not recorded - unknown, not zero";
export const LIMITS_NOT_REPORTED = "The receiver rate caps are not reported by this server.";

const TIME_BASIS_WORDS: Readonly<Record<string, string>> = {
  UTC_DAY_OF_THE_HOUR_THE_COUNTS_WERE_STORED: "UTC day of the hour the counts were stored",
};

/** The time basis in words; an unknown word is printed as the server sent it. */
export function describeTimeBasis(basis: string): string {
  return TIME_BASIS_WORDS[basis] ?? basis;
}

export function isCountValue(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isCountRecord(value: unknown): value is Record<string, number> | null {
  return value === null || (isRecord(value) && Object.values(value).every(isCountValue));
}

const DAY_STATES = new Set(["COMPLETE", "INCOMPLETE", "NOT_RECORDED"]);
const DATE_TEXT = /^\d{4}-\d{2}-\d{2}$/;

function isPilotDay(value: unknown): value is EventTriggerPilotDay {
  if (!isRecord(value)) return false;
  return typeof value.date === "string" && DATE_TEXT.test(value.date)
    && typeof value.partial === "boolean"
    && isCountValue(value.hours_recorded) && isCountValue(value.hours_expected) && isCountValue(value.hours_missing)
    && typeof value.state === "string" && DAY_STATES.has(value.state)
    && (value.frames_by_outcome === null || isCountRecord(value.frames_by_outcome))
    && value.frames_by_outcome !== undefined
    && (value.source_frames_by_outcome == null
      || (Array.isArray(value.source_frames_by_outcome) && value.source_frames_by_outcome.every((row) =>
        isRecord(row) && typeof row.source_ref === "string" && isCountRecord(row.frames_by_outcome ?? null))))
    && (value.unenrolled_frames_by_outcome == null || isCountRecord(value.unenrolled_frames_by_outcome));
}

/**
 * The pilot answer. The server may send the body flat or wrapped as `{ masked, body }`; both read the same. `null` when the shape
 * is not the one this screen can show (the caller prints "not reported", never an empty table).
 */
export function readPilotMeasurement(raw: unknown): EventTriggerPilotMeasurement | null {
  const v = isRecord(raw) && isRecord(raw.body) && !Array.isArray(raw.days) ? raw.body : raw;
  if (!isRecord(v) || !Array.isArray(v.days) || !v.days.every(isPilotDay)) return null;
  if (typeof v.generated_at !== "string" || typeof v.window_days !== "number" || typeof v.time_basis !== "string"
    || typeof v.frames_by_outcome_note !== "string" || !isCountValue(v.retention_days)) return null;
  return v as unknown as EventTriggerPilotMeasurement;
}

/** The closed outcome words in display order: ACCEPTED first, then the rest alphabetically. */
export function orderedOutcomes(frames: Readonly<Record<string, number>> | null | undefined): ReadonlyArray<readonly [string, number]> | null {
  if (frames == null) return null;
  return Object.entries(frames).sort(([a], [b]) => (a === "ACCEPTED" ? -1 : b === "ACCEPTED" ? 1 : a.localeCompare(b)));
}

export interface PilotDayMeta {
  readonly stateWord: string;
  /** Plain operator label for the day state pill (`Complete`, `Incomplete`, `Not recorded`). */
  readonly label: string;
  readonly tone: Tone;
  /** The sentence under the state word; `null` for a complete day. */
  readonly detail: string | null;
  /** Today's row: counts are still accumulating. */
  readonly soFar: boolean;
  readonly recorded: boolean;
  /** `null` when the server gave no share; the page never computes one. */
  readonly share: string | null;
  /** `null` when the day is not recorded: the counts are unknown. */
  readonly outcomes: ReadonlyArray<readonly [string, number]> | null;
}

/** Rewrites internal tokens (such as `FLUSH_TICK`) from the server's pilot note into plain operator wording. */
export function formatPilotNote(note: string): string {
  return note
    .replace(/\s*\(FLUSH_TICK\)/g, "")
    .replace(/\bFLUSH_TICK\b/g, "heartbeat")
    .replace(/has null counts,\s*which is unknown,\s*never zero/g, "is unknown, never zero")
    .replace(/\bnull counts\b/g, "unknown counts");
}

export type PilotTableEntry =
  | { readonly kind: "day"; readonly day: EventTriggerPilotDay }
  | {
      readonly kind: "not_recorded_run";
      readonly days: readonly EventTriggerPilotDay[];
      readonly firstDate: string;
      readonly lastDate: string;
      readonly includesPartial: boolean;
    };

/**
 * Collapses consecutive runs of 2 or more NOT_RECORDED days into one summary row
 * (`Not recorded: <first> → <last>, unknown, not zero`). Single isolated days stay individual rows.
 */
export function groupPilotDays(days: readonly EventTriggerPilotDay[]): readonly PilotTableEntry[] {
  const out: PilotTableEntry[] = [];
  let run: EventTriggerPilotDay[] = [];
  const flush = () => {
    if (run.length === 0) return;
    if (run.length === 1) {
      out.push({ kind: "day", day: run[0] });
    } else {
      out.push({
        kind: "not_recorded_run",
        days: run,
        firstDate: run[0].date,
        lastDate: run[run.length - 1].date,
        includesPartial: run.some((d) => d.partial),
      });
    }
    run = [];
  };
  for (const day of days) {
    if (day.state === "NOT_RECORDED") {
      run.push(day);
    } else {
      flush();
      out.push({ kind: "day", day });
    }
  }
  flush();
  return out;
}

export function describePilotDay(day: EventTriggerPilotDay): PilotDayMeta {
  const soFar = day.partial === true;
  const share = typeof day.accepted_share_percent === "number" ? `${day.accepted_share_percent}%` : null;
  if (day.state === "NOT_RECORDED") {
    return { stateWord: "NOT_RECORDED", label: "Not recorded", tone: "unknown", detail: PILOT_NOT_RECORDED, soFar, recorded: false, share: null, outcomes: null };
  }
  const outcomes = orderedOutcomes(day.frames_by_outcome);
  if (day.state === "INCOMPLETE") {
    return {
      stateWord: "INCOMPLETE", label: "Incomplete", tone: "warn", soFar, recorded: true, share, outcomes,
      detail: `${day.hours_recorded} of ${day.hours_expected} hours recorded; counts are a lower bound`,
    };
  }
  return {
    stateWord: "COMPLETE", label: "Complete", tone: "ok", soFar, recorded: true, share, outcomes,
    detail: soFar ? `${day.hours_recorded} of ${day.hours_expected} hours so far recorded` : null,
  };
}

/** `+N more` for the sources the server left out of one day. */
export function pilotSourcesMore(day: EventTriggerPilotDay): string | null {
  const omitted = day.sources_omitted;
  return isCountValue(omitted) && omitted > 0 ? `+${omitted} more sources not shown` : null;
}

interface ApiErrorLike {
  readonly status?: number;
  readonly body?: { readonly code?: unknown; readonly message?: unknown };
}

/** The sentence for a failed pilot read: a 404 is "not reported", a 503 counter failure is "unknown, not empty". */
export function describePilotError(err: unknown): string {
  const e = (isRecord(err) ? err : null) as ApiErrorLike | null;
  if (e?.status === 404) return NOT_REPORTED_BY_SERVER;
  if (e?.status === 503 && (e.body?.code === "COUNTERS_UNREADABLE" || e.body?.code === undefined)) return PILOT_COUNTERS_UNREADABLE;
  if (typeof e?.body?.message === "string" && e.body.message) return e.body.message;
  return "The pilot measurement could not be read.";
}

// ---------------------------------------------------------------------------------------------------------------
// Stored events and debounce scope per source row.
// ---------------------------------------------------------------------------------------------------------------

/** The stored event count of the last 24 hours, or `null` for "not reported" (absent, null or malformed). */
export function describeEventsStored(value: unknown): string | null {
  return isCountValue(value) ? value.toLocaleString("en-US") : null;
}

export interface ScopeMeta {
  readonly word: string;
  readonly tone: Tone;
  readonly triggerDueAt: string | null;
  readonly maxDueAt: string | null;
  /** The server note: it always says that this build starts no collection. */
  readonly note: string | null;
  readonly reason: string | null;
}

/** `null` when the server reported no scope for the source ("not reported"). */
export function describeScope(scope: EventTriggerStatusScope | null | undefined): ScopeMeta | null {
  if (!isRecord(scope)) return null;
  const note = typeof scope.note === "string" && scope.note ? scope.note : null;
  const due = (v: unknown) => (typeof v === "string" && v ? v : null);
  // Why the store could not be read (UNKNOWN), else why the last change started no read.
  const reason = typeof scope.reason === "string" && scope.reason ? scope.reason : null;
  if (scope.state === "IDLE") return { word: "IDLE", tone: "neutral", triggerDueAt: null, maxDueAt: null, note, reason };
  if (scope.state === "DEBOUNCING") {
    return { word: "DEBOUNCING", tone: "brand", triggerDueAt: due(scope.triggerDueAt), maxDueAt: due(scope.maxDueAt), note, reason };
  }
  return { word: "UNKNOWN", tone: "unknown", triggerDueAt: null, maxDueAt: null, note, reason };
}

// ---------------------------------------------------------------------------------------------------------------
// Receiver rate caps.
// ---------------------------------------------------------------------------------------------------------------

export const LIMIT_KEYS: readonly EventTriggerLimitKey[] = ["per_source_rate_per_sec", "per_source_burst", "global_rate_per_sec", "global_burst"];

export const LIMIT_LABELS: Readonly<Record<EventTriggerLimitKey, string>> = {
  per_source_rate_per_sec: "Per-source rate (frames per second)",
  per_source_burst: "Per-source burst (frames)",
  global_rate_per_sec: "Global rate (frames per second)",
  global_burst: "Global burst (frames)",
};

export const LIMITS_DEFAULT_SENTENCE = "Nothing is stored: the receiver ships with these values.";
export const LIMITS_CEILING_SENTENCE = "A cap can only be lowered: the ceiling is the value the receiver ships with, and loosening needs a Product Owner decision.";

function isLimitValue(value: unknown): value is number | null {
  return value === null || value === undefined || (typeof value === "number" && Number.isInteger(value) && value >= 0);
}

/** The limits answer (`{ limits }`); `null` when the shape cannot be shown, which reads "not reported". */
export function readLimits(raw: unknown): EventTriggerLimits | null {
  const limits = isRecord(raw) ? raw.limits : null;
  if (!isRecord(limits) || typeof limits.may_write !== "boolean" || !isRecord(limits.ceilings)) return null;
  if (limits.source !== "STORED" && limits.source !== "DEFAULT" && limits.source !== "UNKNOWN") return null;
  for (const key of LIMIT_KEYS) {
    if (!isLimitValue(limits[key]) || !isLimitValue(limits[`effective_${key}`])) return null;
    if (!isCountValue(limits.ceilings[key]) || limits.ceilings[key] < 1) return null;
  }
  return limits as unknown as EventTriggerLimits;
}

/** A cap value as words; `null` or absent is "not reported", never zero. */
export function limitWord(value: number | null | undefined): string {
  return isCountValue(value) ? value.toLocaleString("en-US") : NOT_REPORTED;
}

/** The value a key starts from in the editor: the stored value, else the one in effect, else the ceiling. */
export function limitStart(limits: EventTriggerLimits, key: EventTriggerLimitKey): number {
  return limits[key] ?? limits[`effective_${key}` as const] ?? limits.ceilings[key];
}

/** `null` when the text is a whole number from 1 to the key's ceiling; otherwise the one reason it cannot be sent. */
export function limitProblem(text: string, key: EventTriggerLimitKey, ceiling: number): string | null {
  const trimmed = text.trim();
  if (!/^\d{1,9}$/.test(trimmed) || Number(trimmed) < 1) return `${LIMIT_LABELS[key]}: enter a whole number from 1 to ${ceiling}.`;
  if (Number(trimmed) > ceiling) return `${LIMIT_LABELS[key]}: at most ${ceiling}, the value the receiver ships with.`;
  return null;
}

/** The keys whose draft differs from the value the editor started from; only these go to the server. */
export function changedLimits(limits: EventTriggerLimits, drafts: Readonly<Record<EventTriggerLimitKey, string>>): Partial<Record<EventTriggerLimitKey, number>> {
  const out: Partial<Record<EventTriggerLimitKey, number>> = {};
  for (const key of LIMIT_KEYS) {
    const value = Number(drafts[key].trim());
    if (drafts[key].trim() !== "" && value !== limitStart(limits, key)) out[key] = value;
  }
  return out;
}

/** The first problem of the draft set, or `null` when every key is valid and at least one changed. */
export function limitsFieldsProblem(limits: EventTriggerLimits, drafts: Readonly<Record<EventTriggerLimitKey, string>>): string | null {
  for (const key of LIMIT_KEYS) {
    const problem = limitProblem(drafts[key], key, limits.ceilings[key]);
    if (problem) return problem;
  }
  return Object.keys(changedLimits(limits, drafts)).length === 0 ? "Change at least one value." : null;
}

/** The sentence for a failed limits read: a 404 is "not reported", anything else is the server's own message. */
export function describeLimitsReadError(err: unknown): string {
  const e = (isRecord(err) ? err : null) as ApiErrorLike | null;
  if (e?.status === 404) return LIMITS_NOT_REPORTED;
  if (typeof e?.body?.message === "string" && e.body.message) return e.body.message;
  return "The receiver rate caps could not be read.";
}
