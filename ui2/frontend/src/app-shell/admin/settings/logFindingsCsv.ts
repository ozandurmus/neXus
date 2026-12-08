import type { LogRareAnswer } from "../../../auth/adminApi";
import type { LogFleetFindingsAnswer } from "../../../auth/logFleetFindingsApi";
import { systemLogSourceLabel as sourceLabel } from "../../../ui-kit/presenters";
import { toCsv } from "../../../ui-kit/csv";
import { scoreWord } from "./logRareEventsModel";

/**
 * CSV of the rows the Rare log events and Fleet log findings screens show (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md sections 9
 * and 10). Pure functions: the text is built from the answer already on screen, nothing is requested and no template text is
 * altered (a masked session exports exactly what the server sent). Every row repeats the envelope (state, window, evidence age,
 * view, rows shown of total) so a row is never separated from its context; a value the answer does not carry is `UNKNOWN`.
 */

export interface LogFindingsCsvContext {
  /** True when the session is the masked (aiview) persona: the file says which view it was taken from. */
  readonly masked: boolean;
}

export const UNKNOWN_CELL = "UNKNOWN";

const ENVELOPE_HEADER = [
  "state", "window_from", "window_to", "time_basis", "catalog_version", "newest_indexed_day", "rows_shown", "rows_total", "view",
] as const;

const RARE_HEADER = [
  "template_id", "template_text", "source", "s_weight", "class", "provenance", "devices", "cohort_devices", "first_seen_in_fleet",
  "first_seen_basis", "lines", "trend", "highest_score",
] as const;

const FLEET_HEADER = [
  "template_id", "template_text", "vendor", "source", "s_weight", "class", "provenance", "devices", "cohort_devices", "first_day",
  "last_day", "lines", "highest_score", "threshold_state", "threshold_min_devices", "threshold_window_hours",
] as const;

type Cell = string | number | null | undefined;

/** A value the answer does not carry is written as UNKNOWN, never as an empty cell or 0. */
function known(value: Cell): string | number {
  return value === null || value === undefined || value === "" ? UNKNOWN_CELL : value;
}

function envelopeCells(
  a: Pick<LogRareAnswer, "state" | "window" | "time_basis" | "catalog_version" | "newest_indexed_day" | "shown" | "total">,
  ctx: LogFindingsCsvContext,
): Cell[] {
  return [
    a.state, known(a.window?.from), known(a.window?.to), known(a.time_basis), known(a.catalog_version), known(a.newest_indexed_day),
    known(a.shown), known(a.total), ctx.masked ? "masked" : "unmasked",
  ];
}

/** The Rare log events table as CSV: one header row, one data row per shown template. */
export function rareEventsCsv(answer: LogRareAnswer, ctx: LogFindingsCsvContext): string {
  const env = envelopeCells(answer, ctx);
  return toCsv([
    [...ENVELOPE_HEADER, ...RARE_HEADER],
    ...answer.templates.map((t) => [
      ...env, t.template_id, known(t.template_text), sourceLabel(t.source_key), known(t.severity_weight), known(t.template_class),
      known(t.provenance), known(t.devices), known(t.cohort_devices), known(t.fleet_first_seen), known(t.fleet_first_seen_basis),
      known(t.lines), known(t.trend), scoreWord(t.max_score),
    ]),
  ]);
}

/** The Fleet log findings table as CSV: one header row, one data row per shown finding. */
export function fleetFindingsCsv(answer: LogFleetFindingsAnswer, ctx: LogFindingsCsvContext): string {
  const env = envelopeCells(answer, ctx);
  return toCsv([
    [...ENVELOPE_HEADER, ...FLEET_HEADER],
    ...answer.fleet_findings.map((f) => [
      ...env, f.template_id, known(f.template_text), known(f.vendor), sourceLabel(f.source_key), known(f.severity_weight),
      known(f.template_class), known(f.provenance), known(f.devices), known(f.cohort_devices), known(f.first_day), known(f.last_day),
      known(f.lines), scoreWord(f.max_score), "PROVISIONAL", known(answer.threshold?.min_devices), known(answer.threshold?.window_hours),
    ]),
  ]);
}

/** A source key as a file-name part: letters, digits, underscore and hyphen only; empty when there is no filter. */
function sourcePart(source: string): string {
  const s = source.replace(/[^A-Za-z0-9_-]/g, "");
  return s ? `-${s}` : "";
}

/** `log-rare-events-<from>_<to>[-<source>].csv`; the window days are the evidence, no device or host name is in the name. */
export function rareEventsFileName(answer: Pick<LogRareAnswer, "window">, source: string): string {
  return `log-rare-events-${answer.window.from}_${answer.window.to}${sourcePart(source)}.csv`;
}

/** `log-fleet-findings-<yyyy-mm-dd of the export, UTC>[-<source>].csv`. */
export function fleetFindingsFileName(now: Date, source: string): string {
  return `log-fleet-findings-${now.toISOString().slice(0, 10)}${sourcePart(source)}.csv`;
}

/** The title of the export button: names the cut when the list is capped. */
export function exportTitle(a: { readonly shown: number; readonly total: number; readonly more: number }): string {
  return a.more > 0
    ? `Exports the ${a.shown} rows shown, not the ${a.total}; narrow the window or source to see the rest`
    : `Exports the ${a.shown} rows shown as CSV`;
}
