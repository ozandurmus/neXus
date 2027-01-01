/** The periods of "Rule cleanup". Calendar days are days of the display zone (GMT+3, fixed). */
import type { CleanupWindow } from "../../../modules/reporting/ruleCleanupApi";

export const PERIODS = [
  { id: "1d", label: "Last 1 day" },
  { id: "7d", label: "Last 7 days" },
  { id: "1m", label: "Last 1 month" },
  { id: "day", label: "One day" },
  { id: "range", label: "From and to" },
] as const;
export type PeriodId = (typeof PERIODS)[number]["id"];

export interface PeriodChoice {
  readonly period: PeriodId;
  readonly day: string;
  readonly dateFrom: string;
  readonly dateTo: string;
}

const DAY_MS = 86_400_000;
const OFFSET_MS = 3 * 3_600_000;
const LONGEST_DAYS = 366;

/** The first instant of a `YYYY-MM-DD` day in GMT+3; null when it is not a date. */
function dayStart(day: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(day)) return null;
  const at = Date.parse(`${day}T00:00:00+03:00`);
  return Number.isNaN(at) || new Date(at + OFFSET_MS).toISOString().slice(0, 10) !== day ? null : at;
}

/** The same day and time of the month before, in GMT+3; the last day of that month when it is shorter. */
function monthBefore(now: number): number {
  const local = new Date(now + OFFSET_MS);
  const target = new Date(local);
  target.setUTCDate(1);
  target.setUTCMonth(target.getUTCMonth() - 1);
  const last = new Date(Date.UTC(target.getUTCFullYear(), target.getUTCMonth() + 1, 0)).getUTCDate();
  target.setUTCDate(Math.min(local.getUTCDate(), last));
  return target.getTime() - OFFSET_MS;
}

/** The window of a choice, or the words why there is none. */
export function windowOf(choice: PeriodChoice, now: number): CleanupWindow | string {
  const window = (from: number, to: number) => ({ from: new Date(from).toISOString(), to: new Date(to).toISOString() });
  switch (choice.period) {
    case "1d": return window(now - DAY_MS, now);
    case "7d": return window(now - 7 * DAY_MS, now);
    case "1m": return window(monthBefore(now), now);
    case "day": {
      const from = dayStart(choice.day);
      return from === null ? "Choose a day." : window(from, from + DAY_MS);
    }
    default: {
      const from = dayStart(choice.dateFrom), to = dayStart(choice.dateTo);
      if (from === null || to === null) return "Choose both dates.";
      if (to < from) return "The second date is before the first.";
      if ((to - from) / DAY_MS + 1 > LONGEST_DAYS) return `Choose at most ${LONGEST_DAYS} days.`;
      return window(from, to + DAY_MS);
    }
  }
}
