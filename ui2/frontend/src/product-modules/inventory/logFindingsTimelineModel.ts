import type { LogCoverageAnswer, LogFinding, LogFindingSeverity, LogScenarioCard } from "../../auth/adminApi";
import type { Tone } from "../../ui-kit/tone";
import { coverageEvaluated, coverageWord, notAnalysedSourceKeys, severityTone, windowReason } from "./logFindingsModel";

/**
 * The device timeline of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9 "Device detail", 7.4,
 * amendment 2026-12-23): one line per device-local day, a 24-hour track with the findings as bars and the stored reboot
 * times as markers, over a background that says where logs were read. Pure functions over the two answers the panel
 * already holds; no fetch.
 *
 * The background is read only where the evidence says so: the stored line-time spans (`window_start`..`window_end`, never
 * the time a job ran) of evaluated windows. A window that is not evaluated is drawn as "not read" at its span, and a window
 * without a span marks the day as partly read without being placed on the axis. A day without a coverage row is "no
 * record", never a healthy day. Sources the product does not analyse at all are left out here: the panel names them once.
 */

export const TIMELINE_DAYS = 7;
const DAY_SECONDS = 86400;
/** A bar is never narrower than this (percent of the 24-hour axis), so a one-second window stays visible. */
const MIN_BAR_PCT = 0.8;

export interface LocalTime {
  readonly day: string;
  readonly seconds: number;
}

/** "2026-11-24T04:54[:30]" (device-local, no zone) to its day and seconds of day; null when it is not that shape. */
export function parseLocal(value: string): LocalTime | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?$/.exec(value);
  if (!m) return null;
  const [month, dayOfMonth, hour, minute, second] = [Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]), Number(m[6] ?? "0")];
  if (month < 1 || month > 12 || dayOfMonth < 1 || dayOfMonth > 31 || hour > 23 || minute > 59 || second > 59) return null;
  return { day: `${m[1]}-${m[2]}-${m[3]}`, seconds: hour * 3600 + minute * 60 + second };
}

function epochDay(day: string): number {
  const [y, mo, d] = day.split("-").map(Number);
  return Math.round(Date.UTC(y, mo - 1, d) / 86_400_000);
}

export function addDays(day: string, n: number): string {
  return new Date((epochDay(day) + n) * 86_400_000).toISOString().slice(0, 10);
}

function absoluteSeconds(t: LocalTime): number {
  return epochDay(t.day) * DAY_SECONDS + t.seconds;
}

/** The day the server counts "today" in (it reads the clock in Europe/Istanbul); yyyy-MM-dd. */
export function serverToday(now: Date = new Date()): string {
  return new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Istanbul", year: "numeric", month: "2-digit", day: "2-digit" }).format(now);
}

/** "HH:MM" of a seconds-of-day value. */
export function clock(seconds: number): string {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}`;
}

export interface TimelineBar {
  readonly key: string;
  readonly findingId: string;
  readonly startPct: number;
  readonly widthPct: number;
  /** Stacking row inside the lane (bars that overlap in time sit on different rows). */
  readonly row: number;
  /** The finding's title, with the severity and the time span, for hover, focus and the accessible name. */
  readonly title: string;
  readonly severity: LogFinding["severity"];
  readonly tone: Tone;
  readonly continuesBefore: boolean;
  readonly continuesAfter: boolean;
}

export interface TimelineBoot {
  readonly key: string;
  readonly pct: number;
  /** "reboot HH:MM" */
  readonly label: string;
}

/** A stretch of one day's background: logs read there, or not read there (with the reason in `title`). */
export interface TimelineSegment {
  readonly key: string;
  readonly startPct: number;
  readonly widthPct: number;
  readonly title: string;
}

/** READ: every recorded window of the day was read. NO_RECORD: no coverage row at all. Only READ is a full day. */
export type DayStatus = "READ" | "PARTLY_READ" | "NOT_READ" | "NO_RECORD";

export const DAY_STATUS_WORDS: Readonly<Record<DayStatus, string>> = {
  READ: "read", PARTLY_READ: "partly read", NOT_READ: "not read", NO_RECORD: "no record",
};

export interface TimelineLane {
  readonly day: string;
  readonly status: DayStatus;
  /** Where logs were read; everything else on the track is hatched. */
  readonly read: readonly TimelineSegment[];
  /** Spans that are known not to have been read. */
  readonly unread: readonly TimelineSegment[];
  /** What was not read at unknown hours of this day; null when there is nothing of that kind. */
  readonly unplacedUnread: string | null;
  readonly bars: readonly TimelineBar[];
  readonly rows: number;
  readonly boots: readonly TimelineBoot[];
  /** The counts at the right of the line: findings by severity, reboots, and the day's read state when it is not "read". */
  readonly counts: string;
  /** The day in one paragraph (read state, time spans, reasons), for hover and focus on the track. */
  readonly note: string;
}

/** A RAISED scenario card as the timeline reads it. */
export interface TimelineCardRef {
  readonly cardId: string;
  readonly name: string;
  /** The card's severity; UNKNOWN when the card carries none (never read as INFO or health). */
  readonly severity: LogFindingSeverity;
  readonly reviewState: string;
}

/** What the timeline reads of the scenario cards of the answer it already holds (design section 9; no extra fetch). */
export interface TimelineCardNames {
  /** Per finding id, the RAISED cards whose `finding_ids` contain it. A NOT_EVALUATED card names nothing. */
  readonly byFinding: ReadonlyMap<string, readonly TimelineCardRef[]>;
  /** True when the answer carried `cards` and said its findings read reached its limit: a card may be missing. */
  readonly incomplete: boolean;
}

export const CARDS_INCOMPLETE_NOTE =
  "The findings read reached its limit: a card may be missing, so a bar without a card name is not proof that no card was built.";

/**
 * The RAISED scenario cards by the finding ids they are made of. `cards` undefined (a server that predates the cards) gives
 * an empty result that names nothing and claims nothing; `complete === false` with cards present marks the read incomplete.
 */
export function cardNamesByFinding(cards: readonly LogScenarioCard[] | undefined, complete: boolean | undefined): TimelineCardNames {
  const byFinding = new Map<string, TimelineCardRef[]>();
  for (const card of cards ?? []) {
    if (card.state !== "RAISED") continue;
    const ref: TimelineCardRef = { cardId: card.card_id, name: card.name, severity: card.severity ?? "UNKNOWN", reviewState: card.review_state };
    for (const id of card.finding_ids) {
      const list = byFinding.get(id) ?? [];
      if (!list.some((r) => r.cardId === ref.cardId)) list.push(ref);
      byFinding.set(id, list);
    }
  }
  return { byFinding, incomplete: cards !== undefined && complete === false };
}

export interface Timeline {
  readonly lanes: readonly TimelineLane[];
  /** Findings, boot anchors or windows whose time could not be read (not drawn). */
  readonly unplaced: number;
  /** Findings, boot anchors and windows that lie outside the drawn days (not drawn). */
  readonly outside: number;
  /** True when some drawn day is not fully read: a quiet day proves nothing there. */
  readonly someUnknown: boolean;
  /** False when the server did not report boot anchors at all. */
  readonly bootsReported: boolean;
  readonly bootsTruncated: boolean;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Lays the bars of one lane out on rows so two never overlap in time on the same row. */
function stack<T extends { readonly key: string; readonly startPct: number; readonly widthPct: number }>(
  bars: readonly T[],
): { readonly bars: readonly (T & { readonly row: number })[]; readonly rows: number } {
  const ends: number[] = [];
  const out: (T & { readonly row: number })[] = [];
  for (const bar of [...bars].sort((a, b) => a.startPct - b.startPct || a.key.localeCompare(b.key))) {
    let row = ends.findIndex((end) => end <= bar.startPct);
    if (row < 0) {
      row = ends.length;
      ends.push(0);
    }
    ends[row] = bar.startPct + bar.widthPct;
    out.push({ ...bar, row });
  }
  return { bars: out, rows: Math.max(1, ends.length) };
}

interface WindowSpanAbs {
  readonly start: LocalTime;
  readonly end: LocalTime;
  readonly startAbs: number;
  readonly endAbs: number;
}

/**
 * The stored line-time span of a coverage window, or null when it is not known: either time missing, not the local
 * date-time shape, or the end before the start. A null span is never replaced by another time (no processing time here).
 */
export function windowSpan(w: { readonly window_start?: string | null; readonly window_end?: string | null }): WindowSpanAbs | null {
  if (typeof w.window_start !== "string" || typeof w.window_end !== "string") return null;
  const start = parseLocal(w.window_start);
  const end = parseLocal(w.window_end);
  if (!start || !end) return null;
  const startAbs = absoluteSeconds(start);
  const endAbs = absoluteSeconds(end);
  return endAbs < startAbs ? null : { start, end, startAbs, endAbs };
}

/** The part of [startAbs, endAbs] that lies on the day starting at `laneStart`, in seconds of that day; null when none. */
function clip(startAbs: number, endAbs: number, laneStart: number): { readonly from: number; readonly to: number } | null {
  const laneEnd = laneStart + DAY_SECONDS;
  const overlaps = startAbs === endAbs ? startAbs >= laneStart && startAbs < laneEnd : startAbs < laneEnd && endAbs > laneStart;
  return overlaps ? { from: Math.max(startAbs, laneStart) - laneStart, to: Math.min(endAbs, laneEnd) - laneStart } : null;
}

function placed(from: number, to: number): { readonly startPct: number; readonly widthPct: number } {
  const startPct = (from / DAY_SECONDS) * 100;
  return { startPct, widthPct: Math.min(Math.max(((to - from) / DAY_SECONDS) * 100, MIN_BAR_PCT), 100 - startPct) };
}

const endClock = (seconds: number) => (seconds >= DAY_SECONDS ? "24:00" : clock(seconds));

interface Stretch {
  readonly from: number;
  readonly to: number;
  readonly reasons: readonly string[];
}

/** Overlapping or touching stretches as one, with their distinct reasons; no tolerance is added between them. */
function merge(stretches: readonly Stretch[]): readonly Stretch[] {
  const out: Stretch[] = [];
  for (const s of [...stretches].sort((a, b) => a.from - b.from || a.to - b.to)) {
    const last = out[out.length - 1];
    if (last && s.from <= last.to) {
      out[out.length - 1] = { from: last.from, to: Math.max(last.to, s.to), reasons: [...new Set([...last.reasons, ...s.reasons])] };
    } else {
      out.push(s);
    }
  }
  return out;
}

/** Severity words in the order the counts print them. */
const SEVERITY_ORDER: readonly string[] = ["CRITICAL", "ATTENTION", "INFO", "UNKNOWN"];

function countsText(severities: readonly string[], boots: number, status: DayStatus): string {
  const parts: string[] = [];
  const words = [...SEVERITY_ORDER, ...new Set(severities.filter((s) => !SEVERITY_ORDER.includes(s)))];
  for (const word of words) {
    const n = severities.filter((s) => s === word).length;
    if (n > 0) parts.push(`${n} ${word}`);
  }
  if (boots > 0) parts.push(plural(boots, "reboot"));
  const nothing = parts.length === 0;
  if (status !== "READ") parts.unshift(DAY_STATUS_WORDS[status]);
  if (nothing && (status === "READ" || status === "PARTLY_READ")) parts.push("nothing found");
  return parts.join(" · ");
}

/**
 * The lines of the last {@link TIMELINE_DAYS} device-local days ending on `today`, newest first.
 * `findingTitleOf` is the card's title (kept as an argument so this model does not own the wording).
 * `cardNames` (optional) names the RAISED scenario cards in the bar titles of the findings that raised them.
 */
export function buildTimeline(
  findings: readonly LogFinding[],
  coverage: LogCoverageAnswer,
  findingTitleOf: (f: LogFinding) => string,
  today: string,
  cardNames?: TimelineCardNames,
  sourceNameOf: (key: string) => string = (key) => key,
): Timeline {
  const days = Array.from({ length: TIMELINE_DAYS }, (_, i) => addDays(today, -i));
  const dayStarts = new Map(days.map((d) => [d, epochDay(d) * DAY_SECONDS]));
  let unplaced = 0;
  let outside = 0;

  const barsByDay = new Map<string, Omit<TimelineBar, "row">[]>(days.map((d) => [d, []]));
  for (const f of findings) {
    const start = parseLocal(f.window_start);
    const end = parseLocal(f.window_end);
    if (!start || !end) {
      unplaced += 1;
      continue;
    }
    const startAbs = absoluteSeconds(start);
    const endAbs = Math.max(absoluteSeconds(end), startAbs);
    const title = findingTitleOf(f);
    const fed = cardNames?.byFinding.get(f.finding_id);
    const names = fed && fed.length > 0 ? fed.map((c) => `${c.name}${c.reviewState === "SUPPRESSED" ? " (suppressed)" : ""}`).join(" + ") : undefined;
    let drawn = false;
    for (const day of days) {
      const laneStart = dayStarts.get(day) as number;
      const part = clip(startAbs, endAbs, laneStart);
      if (!part) continue;
      barsByDay.get(day)?.push({
        key: `${f.finding_id}-${day}`,
        findingId: f.finding_id,
        ...placed(part.from, part.to),
        title: `${f.severity} ${title}, ${clock(part.from)} to ${endClock(part.to)}${names ? ` - feeds card ${names}` : ""}`,
        severity: f.severity,
        tone: severityTone(f.severity),
        continuesBefore: startAbs < laneStart,
        continuesAfter: endAbs > laneStart + DAY_SECONDS,
      });
      drawn = true;
    }
    if (!drawn) outside += 1;
  }

  const bootsByDay = new Map<string, TimelineBoot[]>(days.map((d) => [d, []]));
  for (const anchor of coverage.boot_anchors ?? []) {
    const t = parseLocal(anchor.at);
    if (!t) {
      unplaced += 1;
      continue;
    }
    const lane = bootsByDay.get(t.day);
    if (!lane) {
      outside += 1;
      continue;
    }
    lane.push({ key: `${anchor.at}`, pct: Math.min((t.seconds / DAY_SECONDS) * 100, 100), label: `reboot ${clock(t.seconds)}` });
  }

  const notAnalysed = notAnalysedSourceKeys(coverage);
  const analysed = coverage.windows.filter((w) => !notAnalysed.has(w.source_key));
  const whyNot = (w: LogCoverageAnswer["windows"][number]) => `${sourceNameOf(w.source_key)}: ${windowReason(w) ?? coverageWord(w.state)}`;
  for (const w of analysed) {
    const span = windowSpan(w);
    if (!dayStarts.has(w.window_day) && !(span && days.some((d) => clip(span.startAbs, span.endAbs, dayStarts.get(d) as number)))) outside += 1;
  }

  const lanes = days.map((day): TimelineLane => {
    const laneStart = dayStarts.get(day) as number;
    const own = analysed.filter((w) => w.window_day === day);
    const readStretches: Stretch[] = [];
    const unreadStretches: Stretch[] = [];
    const nowhere: string[] = [];
    for (const w of analysed) {
      const span = windowSpan(w);
      const part = span ? clip(span.startAbs, span.endAbs, laneStart) : null;
      const read = coverageEvaluated(w.state);
      if (part) (read ? readStretches : unreadStretches).push({ ...part, reasons: read ? [] : [whyNot(w)] });
      else if (!read && w.window_day === day) nowhere.push(whyNot(w));
    }
    const readOwn = own.filter((w) => coverageEvaluated(w.state));
    const anyRead = readOwn.length > 0 || readStretches.length > 0;
    const anyUnread = own.length > readOwn.length || unreadStretches.length > 0;
    const anyRow = coverage.windows.some((w) => w.window_day === day);
    const status: DayStatus = own.length === 0 && readStretches.length === 0 && unreadStretches.length === 0
      ? (anyRow ? "NOT_READ" : "NO_RECORD")
      : !anyRead ? "NOT_READ" : anyUnread || own.length === 0 ? "PARTLY_READ" : "READ";

    // Read days whose windows carry no line time at all: the day was read, at hours that are not known.
    const hoursUnknown = readStretches.length === 0 && readOwn.length > 0;
    const read = hoursUnknown
      ? [{ from: 0, to: DAY_SECONDS, reasons: [] }]
      : merge(readStretches);
    const unread = merge(unreadStretches);
    const spanText = (s: Stretch) => `${clock(s.from)} to ${endClock(s.to)}`;
    const unplacedUnread = nowhere.length > 0 ? `Not read, hours not known: ${[...new Set(nowhere)].join("; ")}` : null;

    const stacked = stack(barsByDay.get(day) ?? []);
    const boots = (bootsByDay.get(day) ?? []).sort((a, b) => a.pct - b.pct);
    const note: string[] = [`${day}: ${DAY_STATUS_WORDS[status]}.`];
    if (status === "NO_RECORD") note.push("No collection record for this day, so nothing is known about it.");
    else if (status === "NOT_READ" && own.length === 0 && unread.length === 0) note.push("No log that is analysed was read on this day.");
    if (read.length > 0) note.push(hoursUnknown ? "Logs read; the hours they cover are not known." : `Logs read ${read.map(spanText).join(", ")}; other hours have no log line read.`);
    for (const s of unread) note.push(`Not read ${spanText(s)}: ${s.reasons.join("; ")}.`);
    if (unplacedUnread) note.push(`${unplacedUnread}.`);

    return {
      day,
      status,
      read: read.map((s) => ({ key: `read-${s.from}`, ...placed(s.from, s.to), title: `Logs read ${spanText(s)}` })),
      unread: unread.map((s) => ({ key: `unread-${s.from}`, ...placed(s.from, s.to), title: `Not read ${spanText(s)}: ${s.reasons.join("; ")}` })),
      unplacedUnread,
      bars: stacked.bars,
      rows: stacked.rows,
      boots,
      counts: countsText(stacked.bars.map((b) => b.severity), boots.length, status),
      note: note.join(" "),
    };
  });

  return {
    lanes,
    unplaced,
    outside,
    someUnknown: lanes.some((l) => l.status !== "READ"),
    bootsReported: coverage.boot_anchors !== undefined,
    bootsTruncated: coverage.boot_anchors_truncated === true,
  };
}
