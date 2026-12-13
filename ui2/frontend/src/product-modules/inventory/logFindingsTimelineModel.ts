import type { LogCoverageAnswer, LogFinding, LogFindingSeverity, LogScenarioCard } from "../../auth/adminApi";
import type { Tone } from "../../ui-kit/tone";
import { coverageEvaluated, coverageWord, layerBKinds, severityTone } from "./logFindingsModel";

/**
 * The device timeline of the log detection engine (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9 "Device detail", 7.4,
 * 3.4 rule 1): one lane per device-local day, with the findings as bars, the stored `kern.boot` anchors as markers and the
 * coverage windows of that day as cells. Pure functions over the two answers the panel already holds; no fetch.
 *
 * A coverage window with a stored line-time span (`window_start`..`window_end`: the first and last stored line time of its
 * chunks, never the time the job ran or was analysed) is drawn as a stretch of the 24-hour axis, clipped to each day it
 * touches. A window without a readable span stays a labelled cell of its day ("clock position UNKNOWN"), never placed on the
 * axis. A day without a coverage row is UNKNOWN, never an empty healthy lane.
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
  /** The RAISED scenario cards this finding fed, names joined with " + "; absent when the finding feeds no card in the answer read. */
  readonly cardNames?: string;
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

/** A coverage window drawn at the time span of its stored lines on one lane's 24-hour axis (clipped to the day). */
export interface TimelineStretch {
  readonly key: string;
  readonly state: string;
  readonly evaluated: boolean;
  readonly text: string;
  readonly title: string;
  readonly startPct: number;
  readonly widthPct: number;
  /** Stacking row inside the source's sub-row (stretches of one source that overlap in time sit on different rows). */
  readonly row: number;
  readonly continuesBefore: boolean;
  readonly continuesAfter: boolean;
}

export interface TimelineSource {
  readonly sourceKey: string;
  /** Windows without a readable span: cells of the day, no clock position. */
  readonly cells: readonly TimelineCell[];
  /** Windows with a span, drawn on the axis. */
  readonly stretches: readonly TimelineStretch[];
  /** Number of stacked rows of `stretches` (0 when there are none). */
  readonly stretchRows: number;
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
  /** The RAISED scenario cards of this device-day whose findings are drawn on this lane; absent when the answer carries none. */
  readonly cards?: readonly TimelineLaneCard[];
}

/** One scenario card named on a lane header: its name and the severity word, "suppressed" when its review state says so. */
export interface TimelineLaneCard {
  readonly cardId: string;
  readonly name: string;
  readonly severity: LogFindingSeverity;
  readonly reviewState: string;
  readonly suppressed: boolean;
  /** "card.memory.dimm ATTENTION" or "card.memory.dimm ATTENTION · suppressed": colour is never the only carrier. */
  readonly text: string;
}

/** A RAISED scenario card as the timeline reads it. */
export interface TimelineCardRef {
  readonly cardId: string;
  readonly name: string;
  /** The card's severity; UNKNOWN when the card carries none (never read as INFO or health). */
  readonly severity: LogFindingSeverity;
  readonly reviewState: string;
}

export interface TimelineCardEntry extends TimelineCardRef {
  readonly windowDay: string;
  readonly findingIds: readonly string[];
}

/** What the timeline reads of the scenario cards of the answer it already holds (design section 9; no extra fetch). */
export interface TimelineCardNames {
  /** Per finding id, the RAISED cards whose `finding_ids` contain it. A NOT_EVALUATED card names nothing. */
  readonly byFinding: ReadonlyMap<string, readonly TimelineCardRef[]>;
  /** The distinct RAISED cards (one per card id and day), for the lane chips. */
  readonly cards: readonly TimelineCardEntry[];
  /** True when the answer carried `cards` and said its findings read reached its limit: a card may be missing. */
  readonly incomplete: boolean;
}

export const CARDS_INCOMPLETE_NOTE =
  "The findings read reached its limit: a card may be missing, so a bar without a card name is not proof that no card was built.";

const SEVERITY_ORDER: readonly string[] = ["CRITICAL", "ATTENTION", "INFO", "UNKNOWN"];

function severityIndex(severity: string): number {
  const i = SEVERITY_ORDER.indexOf(severity);
  return i < 0 ? SEVERITY_ORDER.length : i;
}

/**
 * The RAISED scenario cards by the finding ids they are made of. `cards` undefined (a server that predates the cards) gives
 * an empty result that names nothing and claims nothing; `complete === false` with cards present marks the read incomplete.
 */
export function cardNamesByFinding(cards: readonly LogScenarioCard[] | undefined, complete: boolean | undefined): TimelineCardNames {
  const byFinding = new Map<string, TimelineCardRef[]>();
  const entries = new Map<string, TimelineCardEntry>();
  for (const card of cards ?? []) {
    if (card.state !== "RAISED") continue;
    const ref: TimelineCardRef = { cardId: card.card_id, name: card.name, severity: card.severity ?? "UNKNOWN", reviewState: card.review_state };
    entries.set(`${card.card_id}|${card.window_day}`, { ...ref, windowDay: card.window_day, findingIds: card.finding_ids });
    for (const id of card.finding_ids) {
      const list = byFinding.get(id) ?? [];
      if (!list.some((r) => r.cardId === ref.cardId)) list.push(ref);
      byFinding.set(id, list);
    }
  }
  return { byFinding, cards: [...entries.values()], incomplete: cards !== undefined && complete === false };
}

function laneCards(day: string, bars: readonly { readonly findingId: string }[], names: TimelineCardNames | undefined): readonly TimelineLaneCard[] | undefined {
  if (!names || names.cards.length === 0) return undefined;
  const drawn = new Set(bars.map((b) => b.findingId));
  const out = new Map<string, TimelineLaneCard>();
  for (const c of names.cards) {
    if (c.windowDay !== day || !c.findingIds.some((id) => drawn.has(id)) || out.has(c.cardId)) continue;
    const suppressed = c.reviewState === "SUPPRESSED";
    out.set(c.cardId, { cardId: c.cardId, name: c.name, severity: c.severity, reviewState: c.reviewState, suppressed, text: `${c.name} ${c.severity}${suppressed ? " · suppressed" : ""}` });
  }
  const list = [...out.values()].sort((a, b) => severityIndex(a.severity) - severityIndex(b.severity) || a.cardId.localeCompare(b.cardId));
  return list.length === 0 ? undefined : list;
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

/** Lays the bars (or stretches) of one lane out on rows so two never overlap in time on the same row. */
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

const CLOCK_UNKNOWN = "clock position UNKNOWN";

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

/** "HH:MM to HH:MM" of a span; an end on another day than the lane's carries its date. */
function spanText(span: WindowSpanAbs, laneDay: string): string {
  const at = (t: LocalTime) => `${t.day === laneDay ? "" : `${t.day} `}${clock(t.seconds)}`;
  return `${at(span.start)} to ${at(span.end)}`;
}

/**
 * The lanes of the last {@link TIMELINE_DAYS} device-local days ending on `today`, newest first.
 * `findingTitleOf` is the card's title (kept as an argument so this model does not own the wording).
 * `cardNames` (optional) names the RAISED scenario cards on the bars of the findings that raised them and on the day lanes.
 */
export function buildTimeline(
  findings: readonly LogFinding[],
  coverage: LogCoverageAnswer,
  findingTitleOf: (f: LogFinding) => string,
  today: string,
  cardNames?: TimelineCardNames,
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
    const names = fed && fed.length > 0 ? fed.map((c) => c.name).join(" + ") : undefined;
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
        label: names ? `${barLabel(f)} - ${names}` : barLabel(f),
        title: `${barTitle(f, clock(from - laneStart), to === laneEnd ? "24:00" : clock(to - laneStart), title)}${names ? ` - feeds card ${names}` : ""}`,
        severity: f.severity,
        tone: severityTone(f.severity),
        continuesBefore: startAbs < laneStart,
        continuesAfter: endAbs > laneEnd,
        ...(names ? { cardNames: names } : {}),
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

  type Win = LogCoverageAnswer["windows"][number];
  const windowsByDay = new Map<string, { readonly w: Win; readonly index: number }[]>(days.map((d) => [d, []]));
  /** Stretches by lane day and source, in the order the answer gives the windows. */
  const stretchesByDay = new Map<string, Map<string, Omit<TimelineStretch, "row">[]>>(days.map((d) => [d, new Map()]));
  /** Windows (by answer index) whose stretch was drawn on at least one lane, and the days it was drawn on. */
  const drawnOn = new Map<number, string[]>();
  coverage.windows.forEach((w, index) => {
    const lane = windowsByDay.get(w.window_day);
    if (lane) lane.push({ w, index });
    const span = windowSpan(w);
    if (!span) {
      if (!lane) outside += 1;
      return;
    }
    const ok = coverageEvaluated(w.state);
    const baseText = !ok ? `${w.state} · UNKNOWN` : w.state === "EVALUATED" ? w.state : `${w.state} · evaluated`;
    for (const day of days) {
      const laneStart = dayStarts.get(day) as number;
      const laneEnd = laneStart + DAY_SECONDS;
      const overlaps = span.startAbs === span.endAbs ? span.startAbs >= laneStart && span.startAbs < laneEnd : span.startAbs < laneEnd && span.endAbs > laneStart;
      if (!overlaps) continue;
      const from = Math.max(span.startAbs, laneStart);
      const to = Math.min(span.endAbs, laneEnd);
      const startPct = ((from - laneStart) / DAY_SECONDS) * 100;
      const widthPct = Math.min(Math.max(((to - from) / DAY_SECONDS) * 100, MIN_BAR_PCT), 100 - startPct);
      const bySource = stretchesByDay.get(day) as Map<string, Omit<TimelineStretch, "row">[]>;
      if (!bySource.has(w.source_key)) bySource.set(w.source_key, []);
      bySource.get(w.source_key)?.push({
        key: `${w.source_key}-${index}-${day}`,
        state: w.state,
        evaluated: ok,
        text: baseText,
        title: `${coverageWord(w.state, w.reason_sentence, w.reason)}; window ${spanText(span, day)} (device-local), first to last stored line${w.window_day === day ? "" : `; window of ${w.window_day}`}`,
        startPct,
        widthPct,
        continuesBefore: span.startAbs < laneStart,
        continuesAfter: span.endAbs > laneEnd,
      });
      drawnOn.set(index, [...(drawnOn.get(index) ?? []), day]);
    }
    if (!drawnOn.has(index) && !lane) outside += 1;
  });

  const lanes = days.map((day): TimelineLane => {
    const windows = windowsByDay.get(day) ?? [];
    const evaluated = windows.filter(({ w }) => coverageEvaluated(w.state)).length;
    const stacked = stack(barsByDay.get(day) ?? []);
    const boots = (bootsByDay.get(day) ?? []).sort((a, b) => a.pct - b.pct);
    const sourceOrder: string[] = [];
    const cellsBySource = new Map<string, TimelineCell[]>();
    const noteSource = (sourceKey: string) => {
      if (!cellsBySource.has(sourceKey)) {
        cellsBySource.set(sourceKey, []);
        sourceOrder.push(sourceKey);
      }
    };
    windows.forEach(({ w, index }) => {
      noteSource(w.source_key);
      const ok = coverageEvaluated(w.state);
      const text = !ok ? `${w.state} · UNKNOWN` : w.state === "EVALUATED" ? w.state : `${w.state} · evaluated`;
      const drawn = drawnOn.get(index);
      if (drawn?.includes(day)) return; // drawn as a stretch of this lane
      const where = drawn
        ? `${text} · clock position on ${drawn[0]}`
        : windowSpan(w) ? `${text} · clock position outside the drawn days` : text;
      const reason = drawn
        ? `the window's stored lines lie on ${drawn.join(", ")}, drawn there`
        : windowSpan(w) ? "the window's stored lines lie outside the drawn days" : CLOCK_UNKNOWN;
      cellsBySource.get(w.source_key)?.push({
        key: `${w.source_key}-${index}`,
        state: w.state,
        evaluated: ok,
        text: where,
        title: `${coverageWord(w.state, w.reason_sentence, w.reason)}; ${reason}`,
      });
    });
    const laneStretches = stretchesByDay.get(day) as Map<string, Omit<TimelineStretch, "row">[]>;
    for (const sourceKey of laneStretches.keys()) noteSource(sourceKey);
    const stretchStacks = new Map(sourceOrder.map((sourceKey) => [sourceKey, stack(laneStretches.get(sourceKey) ?? [])]));
    const cards = laneCards(day, stacked.bars, cardNames);
    const parts: string[] = [];
    if (windows.length === 0) {
      parts.push("no coverage (UNKNOWN)");
    } else {
      const unknown = windows.length - evaluated;
      parts.push(`${plural(windows.length, "window")} recorded, ${evaluated} evaluated${unknown > 0 ? `, ${unknown} UNKNOWN` : ""}`);
    }
    parts.push(`${plural(stacked.bars.length, "finding")} drawn`);
    parts.push(plural(boots.length, "boot anchor"));
    const allSources = sourceOrder.map((sourceKey): TimelineSource => {
      const stacked = stretchStacks.get(sourceKey);
      const stretches = stacked?.bars ?? [];
      return { sourceKey, cells: cellsBySource.get(sourceKey) ?? [], stretches, stretchRows: stretches.length === 0 ? 0 : (stacked?.rows ?? 0) };
    });
    const pureUnsupported = (src: TimelineSource) =>
      src.cells.length + src.stretches.length > 0 && src.cells.every((c) => c.state === "UNSUPPORTED") && src.stretches.every((c) => c.state === "UNSUPPORTED");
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
      ...(cards ? { cards } : {}),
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
