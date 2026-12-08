import type { PolicyRule, PolicySchedule } from "../../modules/policy/api";
import { asOfWord, ZONE_UNKNOWN_SENTENCE } from "./scheduleStateWords";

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

/** The label of an active or upcoming rule whose schedule ends within the expiring horizon; its state (`data-time-state`) stays active or upcoming. */
export const ENDS_SOON = "Ends soon";

export function ruleTimeWords(rule: Pick<PolicyRule, "timeStatus" | "expiring" | "schedules">, now?: Date): RuleTimeWords {
  const status = rule.timeStatus === "active" || rule.timeStatus === "upcoming" || rule.timeStatus === "expired" || rule.timeStatus === "always" ? rule.timeStatus : "unknown";
  const stamp = now && !Number.isNaN(now.getTime()) ? asOfWord(now.toISOString()).replace(/^as of /, "") : null;
  const readFrom = `Read from the stored schedule as of this page load${stamp ? ` (${stamp})` : ""}.`;
  const schedules = rule.schedules ?? [];
  let endLine: string | null = null;
  if (status === "active" || status === "upcoming" || status === "expired") {
    const closing = closingSchedule(schedules);
    if (closing?.end) endLine = `${status === "expired" ? "ended" : "ends"} ${scheduleDate(closing.end)} · ${closing.timezoneKnown ? closing.timezone : "time zone unknown"}`;
  } else if (status === "always") endLine = "No time limit";
  switch (status) {
    case "active": return { state: status, label: rule.expiring ? ENDS_SOON : "Active now", endLine, tone: rule.expiring ? "warn" : "neutral", title: `The stored schedule contains the evaluation time. ${readFrom}` };
    case "upcoming": return { state: status, label: rule.expiring ? ENDS_SOON : "Not yet active", endLine, tone: rule.expiring ? "warn" : "neutral", title: `The stored schedule has not started, or the evaluation time is outside its recurring window. ${readFrom}` };
    case "expired": return { state: status, label: "Ended", endLine, tone: "bad", title: `The stored end of the schedule is past. ${readFrom}` };
    case "always": return { state: status, label: "Always", endLine, tone: "neutral", title: `The stored schedule has no start and no end: it never limits the rule. ${readFrom}` };
    default: return { state: "unknown", label: "UNKNOWN", endLine: null, tone: "neutral", title: `The schedule is not collected, could not be read, or its end is not provable; it is not shown as active, ended or unlimited. ${readFrom}` };
  }
}

/**
 * The one line a lookup prints under a rule it names (the deciding rule or an undecidable one): the words of {@link ruleTimeWords},
 * its end and, for an unknown with a schedule whose device time zone is not stored, the 26 h sentence; then "as of" the instant the lookup
 * judged schedules at. Nothing (null) when the server sent no time state: the server omits it for a rule with no time limit, and
 * sends "unknown" itself for a state it could not read, so an unreadable state is never turned into silence here.
 */
export function lookupRuleTimeLine(rule: Pick<PolicyRule, "timeStatus" | "expiring" | "schedules" | "timeStatusReason">, asOfText: string | null): string | null {
  if (rule.timeStatus === undefined || rule.timeStatus === "always") return null;
  const words = ruleTimeWords(rule);
  const parts = [words.label];
  if (words.endLine) parts.push(words.endLine);
  if (words.state === "unknown" && (rule.timeStatusReason === "TIMEZONE_UNKNOWN" || (rule.schedules ?? []).some(schedule => !schedule.timezoneKnown))) parts.push(ZONE_UNKNOWN_SENTENCE);
  if (asOfText) parts.push(`as of ${asOfText}`);
  return parts.join(" · ");
}
