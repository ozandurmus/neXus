import type { ChangeFeedCoverage, ChangeFeedEvent, ChangeFeedPage, ChangeFeedQuery } from "../auth/adminApi";
import { coverageTone, coverageWord, kindLabel, sourceLabel } from "./ChangeFeedPanel";
import { toCsv } from "./DeviceShared";

/**
 * The Change feed as a CSV an operator can attach to a change ticket. Pure: no React, no clock. The file lists the
 * events only -- `diff` lines (configuration text) are never read here -- and it writes what is unknown, incomplete or
 * not covered into the file itself, so the file is never read as "nothing else changed".
 */

/** One server page is capped at 200 (`ChangeFeedService.MAX_LIMIT`); ten of them are the export's ceiling. */
export const EXPORT_PAGE_LIMIT = 200;
export const EXPORT_MAX_PAGES = 10;
export const EXPORT_MAX_EVENTS = EXPORT_PAGE_LIMIT * EXPORT_MAX_PAGES;
export const EXPORT_INCOMPLETE_REASON = "first 2,000 events of the range; narrow the range or the filters";
export const EXPORT_SENTENCE = "The file lists the events of the chosen range and filters (up to 2,000), without configuration text; times are the ordering instant, with the device's own clock text when it is all the device gave.";

const UNKNOWN = "UNKNOWN";

/** What the export knows about the answer it was built from; the first three are repeated on every row. */
export interface ChangeFeedCsvEnvelope {
  readonly rangeFrom: string | null;
  readonly rangeTo: string | null;
  readonly masked: boolean | null;
  /** Set when a cursor was still open at the page cap: the reason is written into the file's last row. */
  readonly incompleteReason?: string | null;
  /** The coverage list of the first page; a source that is not read is named in the file. */
  readonly coverage?: readonly ChangeFeedCoverage[];
  /** The actor filter the server applied (`unknown`, `known`); the file then says it lists user changes of that kind only. */
  readonly actor?: string | null;
}

const COLUMNS = [
  "Time (ordering instant)", "Time basis", "Device clock text", "Kind", "Source", "Vendor", "Device", "Actor", "Actor state", "Actor reason",
  "What", "Detail", "Changed at", "Changed at basis", "Observed at", "Targets", "Batch", "Range from", "Range to", "Masked session",
] as const;
const ENVELOPE_COLUMNS = 3;

/** A missing value is the word UNKNOWN, never an empty cell that reads as "none". */
const word = (value: string | null | undefined): string => (value === null || value === undefined || value.trim() === "" ? UNKNOWN : value);

function maskedWord(masked: boolean | null): string {
  return masked === null ? UNKNOWN : masked ? "YES" : "NO";
}

function eventRow(event: ChangeFeedEvent, envelope: readonly string[]): string[] {
  return [
    word(event.time), word(event.time_basis), word(event.device_time), kindLabel(event.kind), sourceLabel(event.source), word(event.vendor),
    word(event.device_name), word(event.actor), word(event.actor_state), word(event.actor_reason),
    word(event.what), word(event.detail), word(event.changed_at), word(event.changed_at_basis), word(event.observed_at),
    event.targets && event.targets.length > 0 ? event.targets.join(" | ") : UNKNOWN, word(event.batch?.key),
    ...envelope,
  ];
}

/** A note row: the sentence in the first cell, the envelope in the trailing columns, the cells between left blank. */
function noteRow(note: string, envelope: readonly string[]): string[] {
  return [note, ...Array<string>(COLUMNS.length - 1 - ENVELOPE_COLUMNS).fill(""), ...envelope];
}

export function buildChangeFeedCsv(events: readonly ChangeFeedEvent[], envelope: ChangeFeedCsvEnvelope): string {
  const context = [word(envelope.rangeFrom), word(envelope.rangeTo), maskedWord(envelope.masked)];
  const rows: string[][] = [[...COLUMNS], ...events.map((event) => eventRow(event, context))];
  for (const c of envelope.coverage ?? []) {
    if (coverageTone(c.state) !== "ok") rows.push(noteRow(`COVERAGE: ${sourceLabel(c.source)} ${coverageWord(c.state)}`, context));
  }
  if (envelope.actor) rows.push(noteRow(`FILTER: actor ${envelope.actor}; user changes only, not a count of all changes`, context));
  if (envelope.incompleteReason) rows.push(noteRow(`INCOMPLETE: ${envelope.incompleteReason}`, context));
  return toCsv(rows);
}

/** The UTC date (YYYY-MM-DD) of an ISO instant, or null when it is absent or not a date. */
function utcDate(iso: string | null): string | null {
  if (!iso) return null;
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? null : at.toISOString().slice(0, 10);
}

export function changeFeedCsvFileName(envelope: Pick<ChangeFeedCsvEnvelope, "rangeFrom" | "rangeTo">): string {
  const from = utcDate(envelope.rangeFrom);
  const to = utcDate(envelope.rangeTo);
  return from && to ? `change-feed-${from}-to-${to}.csv` : "change-feed-range-unknown.csv";
}

export interface ChangeFeedExportResult {
  readonly events: readonly ChangeFeedEvent[];
  readonly envelope: ChangeFeedCsvEnvelope;
}

/**
 * Follows `next_cursor` from the start of the CURRENT filters on its own cursor (the panel's paging is untouched), 200 events
 * per page, up to `EXPORT_MAX_PAGES` pages. A failed page throws and nothing is returned, so no partial file is written
 * silently; a cursor still open at the cap is reported in the envelope instead.
 */
export async function collectChangeFeedExport(
  fetchPage: (query: ChangeFeedQuery) => Promise<ChangeFeedPage>,
  query: Omit<ChangeFeedQuery, "cursor" | "limit">,
  onProgress: (events: number) => void = () => undefined,
): Promise<ChangeFeedExportResult> {
  const events: ChangeFeedEvent[] = [];
  let first: ChangeFeedPage | null = null;
  let cursor = "";
  let open = false;
  for (let pages = 0; pages < EXPORT_MAX_PAGES; pages += 1) {
    // Every page of one export reads the window the first answer fixed, so the pages cannot drift apart.
    const fixed = first ? { from: first.range_start, to: first.range_end } : {};
    const page = await fetchPage({ ...query, ...fixed, cursor, limit: EXPORT_PAGE_LIMIT });
    if (!Array.isArray(page.events) || !Array.isArray(page.coverage)) throw new Error("Invalid change feed response");
    if (first === null) first = page;
    events.push(...page.events);
    onProgress(events.length);
    cursor = page.next_cursor ?? "";
    open = cursor !== "";
    if (!open) break;
  }
  const head = first as ChangeFeedPage;
  return {
    events,
    envelope: { rangeFrom: head.range_start ?? null, rangeTo: head.range_end ?? null, masked: typeof head.masked === "boolean" ? head.masked : null,
      incompleteReason: open ? EXPORT_INCOMPLETE_REASON : null, coverage: head.coverage, actor: head.actor ?? null },
  };
}
