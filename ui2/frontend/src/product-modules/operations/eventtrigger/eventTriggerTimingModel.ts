import type { EventTriggerTiming, EventTriggerTimingKey, EventTriggerTimingSetting } from "../../../modules/platform-shared/api";
import { isRecord } from "../../../ui-kit/malformedResponse";

/**
 * Words and validators of the event trigger Timing card (PO rule 2026-12-02 01:00; design `POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md`
 * sections 6.3 and 6.4). Pure: a value the server did not report is "not reported", never the shipped value, zero or OK. Minutes of
 * the blackout and the guard are local times in Europe/Istanbul.
 */

export const TIMING_KEYS: readonly EventTriggerTimingKey[] = [
  "blackout_start_minute", "blackout_end_minute", "guard_start_minute", "quiet_debounce_seconds",
  "max_debounce_wait_seconds", "unit_cooldown_seconds", "unit_hourly_cap", "fleet_hourly_cap",
];

export const TIMING_NOT_REPORTED = "The event trigger timing is not reported by this server.";
export const TIMING_UNKNOWN_SENTENCE = "The stored timing could not be read: nothing is claimed about it.";
export const TIMING_DEFAULT_SENTENCE = "Nothing is stored: the event trigger ships with these values.";
export const TIMING_STRICTER_SENTENCE =
  "A value can only be made stricter: the shipped value is the loosest allowed, and loosening needs a Product Owner decision. A stricter value only delays or skips event-triggered collections; the scheduled runs are not affected.";
export const TIMING_READ_ONLY_SENTENCE = "Only a security administrator changes the timing.";

export const TIMING_LABELS: Readonly<Record<EventTriggerTimingKey, string>> = {
  blackout_start_minute: "Backup blackout starts",
  blackout_end_minute: "Backup blackout ends",
  guard_start_minute: "Pre-window guard from minute",
  quiet_debounce_seconds: "Quiet time before a collection",
  max_debounce_wait_seconds: "Longest wait for a burst of events",
  unit_cooldown_seconds: "Cooldown per collection unit",
  unit_hourly_cap: "Collections per unit per hour",
  fleet_hourly_cap: "Collections fleet-wide per hour",
};

/** What each value changes, in words (the unit and the bounds are added by {@link timingHelp}). */
export const TIMING_CAPTIONS: Readonly<Record<EventTriggerTimingKey, string>> = {
  blackout_start_minute: "No event-triggered collection starts between the blackout start and end (local time, Europe/Istanbul). Earlier widens the blackout.",
  blackout_end_minute: "No event-triggered collection starts between the blackout start and end (local time, Europe/Istanbul). Later widens the blackout.",
  guard_start_minute: "Before each scheduled run at 00:00, 06:00, 12:00 and 18:00, event-triggered collections are held from this minute of the hour before. Earlier holds them longer.",
  quiet_debounce_seconds: "Events for one source wait this long after the last event before one collection starts. Longer groups more events into one collection.",
  max_debounce_wait_seconds: "Even if events keep coming, the collection starts at the latest this long after the first event of the burst.",
  unit_cooldown_seconds: "Least time between two event-triggered collections of the same unit.",
  unit_hourly_cap: "Most event-triggered collections of one unit in one hour (UTC hour).",
  fleet_hourly_cap: "Most event-triggered collections across the whole fleet in one hour (UTC hour); never below the per-unit cap.",
};

const BLACKOUT_KEYS: readonly EventTriggerTimingKey[] = ["blackout_start_minute", "blackout_end_minute"];

/** `1:45` style minutes after midnight as `HH:MM`. */
export function minutesAsClock(minutes: number): string {
  return `${String(Math.floor(minutes / 60)).padStart(2, "0")}:${String(minutes % 60).padStart(2, "0")}`;
}

/** `HH:MM` (or `H:MM`) as minutes after midnight; `null` when the text is not a time of day. */
export function clockAsMinutes(text: string): number | null {
  const match = /^(\d{1,2}):(\d{2})$/.exec(text.trim());
  if (!match) return null;
  const hours = Number(match[1]);
  const minutes = Number(match[2]);
  return hours <= 23 && minutes <= 59 ? hours * 60 + minutes : null;
}

export function isClockKey(key: EventTriggerTimingKey): boolean {
  return BLACKOUT_KEYS.includes(key);
}

/** A seconds value in words: `90 s (1 min 30 s)`, `600 s (10 min)`. */
export function secondsWord(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  if (seconds < 60) return `${seconds} s`;
  const spoken = rest === 0 ? `${minutes} min` : `${minutes} min ${rest} s`;
  return `${seconds} s (${spoken})`;
}

/** One value as the screen shows it: a local time, seconds with minutes, a minute of the hour or a count. */
export function timingWord(key: EventTriggerTimingKey, value: number | null | undefined): string {
  if (typeof value !== "number" || !Number.isInteger(value) || value < 0) return "not reported";
  if (isClockKey(key)) return minutesAsClock(value);
  if (key === "guard_start_minute") return `minute ${value}`;
  if (key.endsWith("_seconds")) return secondsWord(value);
  return String(value);
}

/** The bound of one key as words, from the stricter end to the shipped (loosest) end. */
export function boundWord(key: EventTriggerTimingKey, setting: EventTriggerTimingSetting): string {
  const strict = setting.stricter === "LOWER" ? setting.min : setting.max;
  return `${timingWord(key, strict)} (strictest) to ${timingWord(key, setting.shipped)} (shipped)`;
}

/** The helper text under a field: what it changes, the unit and the bound. */
export function timingHelp(key: EventTriggerTimingKey, setting: EventTriggerTimingSetting): string {
  const unit = isClockKey(key) ? "local time HH:MM, Europe/Istanbul" : setting.unit;
  return `${TIMING_CAPTIONS[key]} Unit: ${unit}. Allowed: ${boundWord(key, setting)}.`;
}

function isSetting(value: unknown): value is EventTriggerTimingSetting {
  if (!isRecord(value)) return false;
  const whole = (v: unknown) => typeof v === "number" && Number.isInteger(v);
  return (value.value === null || whole(value.value)) && whole(value.shipped) && whole(value.min) && whole(value.max)
    && typeof value.unit === "string" && (value.stricter === "LOWER" || value.stricter === "HIGHER")
    && (value.source === "DEFAULT" || value.source === "SETTING" || value.source === "UNKNOWN");
}

/** The timing answer (`{ timing }`); `null` when the shape cannot be shown, which reads "not reported". */
export function readTiming(raw: unknown): EventTriggerTiming | null {
  const timing = isRecord(raw) ? raw.timing : null;
  if (!isRecord(timing) || typeof timing.may_write !== "boolean" || !isRecord(timing.settings)) return null;
  if (timing.source !== "SETTING" && timing.source !== "DEFAULT" && timing.source !== "UNKNOWN") return null;
  for (const key of TIMING_KEYS) {
    if (!isSetting(timing.settings[key])) return null;
  }
  return timing as unknown as EventTriggerTiming;
}

/** The value a key starts from in the editor: the value in force, else the shipped value. */
export function timingStart(timing: EventTriggerTiming, key: EventTriggerTimingKey): number {
  return timing.settings[key].value ?? timing.settings[key].shipped;
}

/** The draft as text for its field: `HH:MM` for a blackout key, the number otherwise. */
export function timingDraftText(key: EventTriggerTimingKey, value: number): string {
  return isClockKey(key) ? minutesAsClock(value) : String(value);
}

/** The draft's value, or `null` when the text is not a time (blackout keys) or a whole number. */
export function timingDraftValue(key: EventTriggerTimingKey, text: string): number | null {
  const trimmed = text.trim();
  if (isClockKey(key)) return clockAsMinutes(trimmed);
  return /^\d{1,9}$/.test(trimmed) ? Number(trimmed) : null;
}

/** `null` when the text is inside the key's bounds; otherwise the one reason it cannot be sent. */
export function timingProblem(key: EventTriggerTimingKey, text: string, setting: EventTriggerTimingSetting): string | null {
  const value = timingDraftValue(key, text);
  const label = TIMING_LABELS[key];
  if (value === null) return isClockKey(key) ? `${label}: enter a time as HH:MM.` : `${label}: enter a whole number.`;
  const looser = setting.stricter === "LOWER" ? value > setting.shipped : value < setting.shipped;
  if (looser) return `${label}: not looser than ${timingWord(key, setting.shipped)}, the shipped value (loosening needs a Product Owner decision).`;
  if (value < setting.min || value > setting.max) return `${label}: allowed ${boundWord(key, setting)}.`;
  return null;
}

/** The keys whose draft differs from the value the editor started from; only these go to the server. */
export function changedTiming(timing: EventTriggerTiming, drafts: Readonly<Record<EventTriggerTimingKey, string>>): Partial<Record<EventTriggerTimingKey, number>> {
  const out: Partial<Record<EventTriggerTimingKey, number>> = {};
  for (const key of TIMING_KEYS) {
    const value = timingDraftValue(key, drafts[key]);
    if (value !== null && value !== timingStart(timing, key)) out[key] = value;
  }
  return out;
}

/** The first problem of the draft set, or `null` when every key is valid and at least one changed. */
export function timingFieldsProblem(timing: EventTriggerTiming, drafts: Readonly<Record<EventTriggerTimingKey, string>>): string | null {
  for (const key of TIMING_KEYS) {
    const problem = timingProblem(key, drafts[key], timing.settings[key]);
    if (problem) return problem;
  }
  const unit = timingDraftValue("unit_hourly_cap", drafts.unit_hourly_cap);
  const fleet = timingDraftValue("fleet_hourly_cap", drafts.fleet_hourly_cap);
  if (unit !== null && fleet !== null && fleet < unit) {
    return `${TIMING_LABELS.fleet_hourly_cap}: not below the per-unit cap.`;
  }
  return Object.keys(changedTiming(timing, drafts)).length === 0 ? "Change at least one value." : null;
}

/** Whether any key is not at its shipped value (so "Use the shipped values" has something to do). */
export function hasNonShippedValue(timing: EventTriggerTiming): boolean {
  return TIMING_KEYS.some((key) => {
    const setting = timing.settings[key];
    return setting.value !== null && setting.value !== setting.shipped;
  });
}

interface ApiErrorLike {
  readonly status?: number;
  readonly body?: { readonly message?: unknown };
}

/** The sentence for a failed timing read: a 404 is "not reported", anything else is the server's own message. */
export function describeTimingReadError(err: unknown): string {
  const e = (isRecord(err) ? err : null) as ApiErrorLike | null;
  if (e?.status === 404) return TIMING_NOT_REPORTED;
  if (typeof e?.body?.message === "string" && e.body.message) return e.body.message;
  return "The event trigger timing could not be read.";
}
