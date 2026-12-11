import type { LogCoverageAnswer, LogFinding } from "../../auth/adminApi";
import type { Tone } from "../../ui-kit/tone";
import { coverageEvaluated, coverageWord, layerBKinds, severityTone } from "./logFindingsModel";

/**
 * The device timeline of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9 "Device detail", 7.4,
 * 3.4 rule 1): one lane per device-local day, with the findings as bars, the stored `kern.boot` anchors as markers and the
 * coverage windows of that day as cells. Pure functions over the two answers the panel already holds; no fetch.
 *
 * What it does not do: a coverage window carries no clock position in the answer, so a window is a cell of its day,
 * never a stretch of the axis; and a day without a coverage row is UNKNOWN, never an empty healthy lane.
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
  /** The short text on the bar; the card's full title is `title`. */
  readonly label: string;
  /** The card's title, with the severity and the window, for hover and the accessible name. */
  readonly title: string;
  readonly severity: LogFinding["severity"];
  readonly tone: Tone;
  readonly continuesBefore: boolean;
  readonly continuesAfter: boolean;
}

export interface TimelineBoot {
  readonly key: string;
  readonly pct: number;
  /** "boot HH:MM" */
  readonly label: string;
}

export interface TimelineCell {
  readonly key: string;
  readonly state: string;
  readonly evaluated: boolean;
  /** The state, then whether the window counts as evaluated; UNKNOWN is a word, not only a colour. */
  readonly text: string;
  readonly title: string;
}

export interface TimelineSource {
  readonly sourceKey: string;
  readonly cells: readonly TimelineCell[];
}

export interface TimelineLane {
  readonly day: string;
  readonly hasCoverage: boolean;
  readonly windowsTotal: number;
  readonly windowsEvaluated: number;
  readonly bars: readonly TimelineBar[];
  readonly rows: number;
  readonly boots: readonly TimelineBoot[];
  readonly sources: readonly TimelineSource[];
  /** Sources with at least one window that is not UNSUPPORTED that day (rendered directly). */
  readonly analysedSources: readonly TimelineSource[];
  /** Sources whose every window that day is UNSUPPORTED (rendered as one compact, expandable, hatched summary). */
  readonly unsupportedSources: readonly TimelineSource[];
  /** Counts only; never a word of health. */
  readonly summary: string;
}

export interface Timeline {
  readonly lanes: readonly TimelineLane[];
  /** Findings, boot anchors or windows whose time could not be read (not drawn). */
  readonly unplaced: number;
  /** Findings, boot anchors and windows that lie outside the drawn days (not drawn). */
  readonly outside: number;
  /** True when some coverage window of the last days is not evaluated, or none is recorded: a quiet lane proves nothing. */
  readonly someUnknown: boolean;
  /** False when the server did not report boot anchors at all. */
  readonly bootsReported: boolean;
  readonly bootsCounts: string;
  readonly bootsTruncated: boolean;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function barLabel(f: LogFinding): string {
  return f.layer === "B" || f.layer_b ? `B: ${layerBKinds(f).join(" · ")}` : f.marker_id;
}

function barTitle(f: LogFinding, startText: string, endText: string, title: string): string {
  return `${f.severity} ${title}, ${startText} to ${endText}`;
}

/** Lays the bars of one lane out on rows so two bars never overlap in time on the same row. */
function stack(bars: readonly Omit<TimelineBar, "row">[]): { readonly bars: readonly TimelineBar[]; readonly rows: number } {
  const ends: number[] = [];
  const out: TimelineBar[] = [];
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

/**
 * The lanes of the last {@link TIMELINE_DAYS} device-local days ending on `today`, newest first.
 * `findingTitleOf` is the card's title (kept as an argument so this model does not own the wording).
 */
export function buildTimeline(
  findings: readonly LogFinding[],
  coverage: LogCoverageAnswer,
  findingTitleOf: (f: LogFinding) => string,
  today: string,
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
    let drawn = false;
    for (const day of days) {
      const laneStart = dayStarts.get(day) as number;
      const laneEnd = laneStart + DAY_SECONDS;
      const overlaps = startAbs === endAbs ? startAbs >= laneStart && startAbs < laneEnd : startAbs < laneEnd && endAbs > laneStart;
      if (!overlaps) continue;
      const from = Math.max(startAbs, laneStart);
      const to = Math.min(endAbs, laneEnd);
      const startPct = ((from - laneStart) / DAY_SECONDS) * 100;
      const widthPct = Math.min(Math.max(((to - from) / DAY_SECONDS) * 100, MIN_BAR_PCT), 100 - startPct);
      barsByDay.get(day)?.push({
        key: `${f.finding_id}-${day}`,
        findingId: f.finding_id,
        startPct,
        widthPct,
        label: barLabel(f),
        title: barTitle(f, clock(from - laneStart), to === laneEnd ? "24:00" : clock(to - laneStart), title),
        severity: f.severity,
        tone: severityTone(f.severity),
        continuesBefore: startAbs < laneStart,
        continuesAfter: endAbs > laneEnd,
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
    lane.push({ key: `${anchor.at}`, pct: Math.min((t.seconds / DAY_SECONDS) * 100, 100), label: `boot ${clock(t.seconds)}` });
  }

  const windowsByDay = new Map<string, LogCoverageAnswer["windows"][number][]>(days.map((d) => [d, []]));
  for (const w of coverage.windows) {
    const lane = windowsByDay.get(w.window_day);
    if (lane) lane.push(w);
    else outside += 1;
  }

  const lanes = days.map((day): TimelineLane => {
    const windows = windowsByDay.get(day) ?? [];
    const evaluated = windows.filter((w) => coverageEvaluated(w.state)).length;
    const stacked = stack(barsByDay.get(day) ?? []);
    const boots = (bootsByDay.get(day) ?? []).sort((a, b) => a.pct - b.pct);
    const sourceOrder: string[] = [];
    const bySource = new Map<string, TimelineCell[]>();
    windows.forEach((w, i) => {
      if (!bySource.has(w.source_key)) {
        bySource.set(w.source_key, []);
        sourceOrder.push(w.source_key);
      }
      const ok = coverageEvaluated(w.state);
      bySource.get(w.source_key)?.push({
        key: `${w.source_key}-${i}`,
        state: w.state,
        evaluated: ok,
        text: !ok ? `${w.state} · UNKNOWN` : w.state === "EVALUATED" ? w.state : `${w.state} · evaluated`,
        title: coverageWord(w.state, w.reason_sentence),
      });
    });
    const parts: string[] = [];
    if (windows.length === 0) {
      parts.push("no coverage (UNKNOWN)");
    } else {
      const unknown = windows.length - evaluated;
      parts.push(`${plural(windows.length, "window")} recorded, ${evaluated} evaluated${unknown > 0 ? `, ${unknown} UNKNOWN` : ""}`);
    }
    parts.push(`${plural(stacked.bars.length, "finding")} drawn`);
    parts.push(plural(boots.length, "boot anchor"));
    const allSources = sourceOrder.map((sourceKey) => ({ sourceKey, cells: bySource.get(sourceKey) ?? [] }));
    const pureUnsupported = (src: TimelineSource) => src.cells.length > 0 && src.cells.every((c) => c.state === "UNSUPPORTED");
    return {
      day,
      hasCoverage: windows.length > 0,
      windowsTotal: windows.length,
      windowsEvaluated: evaluated,
      bars: stacked.bars,
      rows: stacked.rows,
      boots,
      sources: allSources,
      analysedSources: allSources.filter((src) => !pureUnsupported(src)),
      unsupportedSources: allSources.filter(pureUnsupported),
      summary: parts.join(" · "),
    };
  });

  return {
    lanes,
    unplaced,
    outside,
    someUnknown: lanes.some((l) => !l.hasCoverage || l.windowsEvaluated < l.windowsTotal),
    bootsReported: coverage.boot_anchors !== undefined,
    bootsCounts: coverage.boot_anchors_counts ?? "",
    bootsTruncated: coverage.boot_anchors_truncated === true,
  };
}
