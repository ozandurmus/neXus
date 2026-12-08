import type { PolicyRule, PolicySchedule } from "../../modules/policy/api";
import { asOfWord } from "./scheduleStateWords";

/**
 * Words of the rules table's Time column. Pure: the server evaluated the rule's time restriction (`timeStatus`, `expiring`,
 * `schedules`) and nothing here re-evaluates it. The end line is shown only when the server's own sort key would exist:
 * the status is active, upcoming or ended and every schedule alternative has a finite, readable end. UNKNOWN is never worded
 * as "No time limit"; that sentence belongs to the server's `always` alone.
 */
export type RuleTimeTone = "warn" | "bad" | "neutral";
export interface RuleTimeWords { state: "active" | "upcoming" | "expired" | "always" | "unknown"; label: string; endLine: string | null; tone: RuleTimeTone; title: string }

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
/** "2026-12-01T10:00…" -> "1 Dec 2026 10:00": the date as the schedule label prints it, in the schedule's own zone. */
export function scheduleDate(value: string): string {
  return value.replace(/^(\d{4})-(\d{2})-(\d{2})T(\d{2}:\d{2}).*$/, (_, year, month, day, hour) => `${Number(day)} ${MONTHS[Number(month) - 1]} ${year} ${hour}`);
}
/** Ordering key of a stored end among one rule's alternatives (text without an offset is read as UTC); NaN when it does not read. */
function endMillis(end: string | null): number {
  if (!end) return NaN;
  const iso = end.replace(/([+-]\d{2})(\d{2})$/, "$1:$2");
  return Date.parse(/(Z|[+-]\d{2}:\d{2})$/.test(iso) ? iso : `${iso}Z`);
}
/** The alternative whose end closes the rule last, or null when any alternative has no readable end (no provable end). */
function closingSchedule(schedules: PolicySchedule[]): PolicySchedule | null {
  let latest: PolicySchedule | null = null, latestMillis = NaN;
  for (const schedule of schedules) {
    const millis = endMillis(schedule.end);
    if (Number.isNaN(millis)) return null;
    if (latest === null || millis > latestMillis) { latest = schedule; latestMillis = millis; }
  }
  return latest;
}

export function ruleTimeWords(rule: Pick<PolicyRule, "timeStatus" | "expiring" | "schedules">, now?: Date): RuleTimeWords {
  const status = rule.timeStatus === "active" || rule.timeStatus === "upcoming" || rule.timeStatus === "expired" || rule.timeStatus === "always" ? rule.timeStatus : "unknown";
  const stamp = now && !Number.isNaN(now.getTime()) ? asOfWord(now.toISOString()).replace(/^as of /, "") : null;
  const readFrom = `Read from the stored schedule as of this page load${stamp ? ` (${stamp})` : ""}.`;
  const schedules = rule.schedules ?? [];
  let endLine: string | null = null;
  if (status === "active" || status === "upcoming" || status === "expired") {
    const closing = closingSchedule(schedules);
    if (closing?.end) endLine = `${status === "expired" ? "ended" : "ends"} ${scheduleDate(closing.end)} · ${closing.timezone}${closing.timezoneKnown ? "" : " · time zone unknown"}`;
  } else if (status === "always") endLine = "No time limit";
  switch (status) {
    case "active": return { state: status, label: "Active now", endLine, tone: rule.expiring ? "warn" : "neutral", title: `The stored schedule contains the evaluation time. ${readFrom}` };
    case "upcoming": return { state: status, label: "Not yet active", endLine, tone: rule.expiring ? "warn" : "neutral", title: `The stored schedule has not started, or the evaluation time is outside its recurring window. ${readFrom}` };
    case "expired": return { state: status, label: "Ended", endLine, tone: "bad", title: `The stored end of the schedule is past. ${readFrom}` };
    case "always": return { state: status, label: "Always", endLine, tone: "neutral", title: `The stored schedule has no start and no end: it never limits the rule. ${readFrom}` };
    default: return { state: "unknown", label: "UNKNOWN", endLine: null, tone: "neutral", title: `The schedule is not collected, could not be read, or its end is not provable; it is not shown as active, ended or unlimited. ${readFrom}` };
  }
}
