import type { PolicySchedule, PolicyScheduleState } from "../../auth/adminApi";
import { plural } from "../../ui-kit/plural";
import { DEFAULT_EXPIRING_HORIZON_DAYS, expiringHorizonDays, horizonDaysWords } from "../../auth/policyScheduleSettingsApi";

/**
 * Pure words for the evaluated state of a stored schedule object (the container object list and the cross-container
 * search). The server evaluates the schedule at one instant (`asOf`); nothing here re-evaluates it. Unknown is never shown
 * like active or expired. A schedule whose time zone is unknown is "expired" only 26 h after its end, and "active" or "not yet
 * active" only when every possible device zone agrees; otherwise it reads "Unknown (time zone unknown)" (PolicySchedule).
 */
export type ScheduleStateTone = "good" | "warn" | "bad" | "neutral";
export interface ScheduleStateWords { label: string; tone: ScheduleStateTone; tooltip: string; zoneNote: string | null; asOf: string }

export const ZONE_UNKNOWN_SENTENCE = "time zone unknown: expiry is shown only 26 h after the end";
/** Why "active now" and "not yet active" are not claimed for a schedule written in wall-clock time with no stored device time zone. */
export const ZONE_UNKNOWN_STATUS_SENTENCE = "The device's time zone is not stored, so whether this schedule is active now depends on the zone. The schedule itself was read.";
export const ZONE_UNKNOWN_STATUS_LABEL = "Unknown (time zone unknown)";
/** The filter menu; "expiring" names the horizon the server answered with (14 days until a page says otherwise). */
export const scheduleStateFilters = (horizonDays: number = DEFAULT_EXPIRING_HORIZON_DAYS): Record<string, string> => ({
  "": "All", active: "Active now", upcoming: "Not yet active", expired: "Expired", expiring: `Expiring within ${horizonDaysWords(horizonDays)}`, unknown: "Unknown", recurring: "Recurring",
});
export const SCHEDULE_STATE_FILTERS: Record<string, string> = scheduleStateFilters();
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "2026-12-01T10:00…" -> "1 Dec 2026"; text that is not an ISO date stays out of the sentence. */
export function dateWord(value: string | null | undefined): string | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(value ?? "");
  return m && Number(m[2]) >= 1 && Number(m[2]) <= 12 ? `${Number(m[3])} ${MONTHS[Number(m[2]) - 1]} ${m[1]}` : null;
}
/** The instant the screen was evaluated, in UTC so the words do not depend on the browser's zone. */
export function asOfWord(asOf: string): string {
  const time = Date.parse(asOf);
  if (Number.isNaN(time)) return "as of an unreadable time";
  const d = new Date(time), two = (n: number) => String(n).padStart(2, "0");
  return `as of ${d.getUTCDate()} ${MONTHS[d.getUTCMonth()]} ${d.getUTCFullYear()} ${two(d.getUTCHours())}:${two(d.getUTCMinutes())} UTC`;
}
/** The earliest stored start after `asOf` (date and hour only; the schedule's own zone is not applied), or null. */
function nextStart(schedule: PolicySchedule, asOf: string): string | null {
  if (schedule.kind !== "one-time") return null;
  const starts = (schedule.windows.length ? schedule.windows.map(w => w.start) : [schedule.start]).filter((s): s is string => !!s);
  const now = asOf.slice(0, 16);
  return starts.filter(s => s.slice(0, 16) > now).sort()[0] ?? null;
}
function expiresWord(days: number | null | undefined, horizonDays: number): string {
  return days == null ? `Expires within ${horizonDaysWords(horizonDays)}` : days <= 0 ? "Expires today" : `Expires in ${plural(days, "day")}`;
}
export function scheduleStateWords(state: PolicyScheduleState, schedule: PolicySchedule | null | undefined): ScheduleStateWords {
  const words = statusWords(state, schedule);
  // Only a proven recurring schedule says so; null (unreadable kind) and an older server's missing key add nothing.
  return state.recurring === true ? { ...words, label: `${words.label} · recurring` } : words;
}
function statusWords(state: PolicyScheduleState, schedule: PolicySchedule | null | undefined): ScheduleStateWords {
  const end = dateWord(schedule?.end);
  const hasEnd = !!schedule && schedule.kind !== "unknown" && !!schedule.end;
  const zoneNote = hasEnd && !(schedule?.timezoneKnown ?? state.timezoneKnown) ? ZONE_UNKNOWN_SENTENCE : null;
  const asOf = asOfWord(state.asOf);
  const horizon = expiringHorizonDays(state);
  switch (state.status) {
    case "active": return { label: state.expiring ? `Active now · ${expiresWord(state.daysLeft, horizon)}` : "Active now",
      tone: state.expiring ? "warn" : "good", tooltip: "The stored schedule contains the evaluation time.", zoneNote, asOf };
    case "upcoming": {
      const start = schedule ? dateWord(nextStart(schedule, state.asOf)) : null;
      return { label: `${start ? `Not yet active (starts ${start})` : "Not active now (outside its window)"}${state.expiring ? ` · ${expiresWord(state.daysLeft, horizon)}` : ""}`,
        tone: state.expiring ? "warn" : "neutral", tooltip: "The stored schedule has not started, or the evaluation time is outside its recurring window.", zoneNote, asOf };
    }
    case "expired": return { label: end ? `Expired ${end}` : "Expired", tone: "bad", tooltip: "The stored end of the schedule is past.", zoneNote, asOf };
    case "always": return { label: "Always", tone: "neutral", tooltip: "The stored schedule has no start and no end: it never limits the rule.", zoneNote, asOf };
    default:
      // "unknown" only because of the zone: the schedule read, the status depends on a zone the device did not give (statusBasis from the server).
      if (state.status === "unknown" && state.statusBasis === "ZONE_UNKNOWN")
        return { label: ZONE_UNKNOWN_STATUS_LABEL, tone: "neutral", tooltip: ZONE_UNKNOWN_STATUS_SENTENCE, zoneNote, asOf };
      return { label: "Unknown schedule", tone: "neutral",
      tooltip: zoneNote ? `${zoneNote}. Until then the schedule is not shown as expired.` : "The stored schedule could not be read or is contradictory; it is not shown as active or expired.", zoneNote, asOf };
  }
}
/** What a filtered count counts, e.g. "3 expired time objects in this container". */
export function scheduleStateCountSentence(filter: string, total: number, horizonDays: number = DEFAULT_EXPIRING_HORIZON_DAYS): string | null {
  const within = `within ${horizonDaysWords(horizonDays)}`;
  const noun: Record<string, [string, string]> = {
    active: ["active time object", "active time objects"], upcoming: ["not yet active time object", "not yet active time objects"],
    expired: ["expired time object", "expired time objects"], expiring: [`time object expiring ${within}`, `time objects expiring ${within}`],
    unknown: ["time object with an unknown schedule state", "time objects with an unknown schedule state"],
    recurring: ["recurring time object", "recurring time objects"],
  };
  return noun[filter] ? `${plural(total, ...noun[filter])} in this container` : null;
}
