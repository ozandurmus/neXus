import type { LogFinding, LogFindingsAnswer, LogRareAnswer } from "../auth/adminApi";
import type { LogFleetFindingsAnswer } from "../auth/logFleetFindingsApi";
import { systemLogSourceLabel as sourceLabel } from "../ui-kit/presenters";
import { toCsv } from "../ui-kit/csv";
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

/** Narrowing of the device list the file was taken from; an absent one is "any". */
export interface DeviceFindingsCsvContext extends LogFindingsCsvContext {
  readonly severity?: string;
  readonly reviewState?: string;
}

const DEVICE_ENVELOPE_HEADER = [
  "state", "window_days", "severity_filter", "review_state_filter", "window_time_basis", "newest_finding_update", "rows_shown", "list_capped", "findings_left_out", "view",
  "cards_complete",
] as const;

const DEVICE_HEADER = [
  "finding_id", "severity", "severity_rule", "review_state", "kind", "marker", "window_start", "window_end", "time_basis", "lines",
  "baseline_days", "provenance",
  // The rest of the finding record of design section 7.2.
  "layer", "rule_id", "rule_version", "score_s", "score_r", "score_c", "score", "template_id", "template_text", "layer_b_kinds", "z",
  "baseline_median", "baseline_mad", "prevalence", "device_first_seen", "fleet_first_seen", "peak_bucket_lines", "history_days",
  "presence_days", "prevalence_devices", "cohort_devices", "chronic", "fleet_background", "labels", "coverage_state", "evidence_state",
  "masking_rule_set_version", "marker_list_version", "config_version", "catalog_version", "normaliser_version", "first_raised_at",
  "review_at", "acknowledged_by", "acknowledged_at", "suppression_id", "suppression_expires_at", "updated_at", "card_id", "card_name",
] as const;

/** The three words that are not a value: `n/a` (the field does not apply to this finding), `none` (proven absent), `UNKNOWN` (the answer does not carry it). */
export const NOT_APPLICABLE_CELL = "n/a";
export const NONE_CELL = "none";

type DeviceFindingsCsvAnswer = Pick<LogFindingsAnswer, "days" | "truncated" | "time_basis" | "findings">
  & Partial<Pick<LogFindingsAnswer, "overflow_total" | "cards" | "cards_complete">>;

const yesNo = (v: boolean | undefined): string => (v === undefined ? UNKNOWN_CELL : v ? "yes" : "no");

/** A count the answer carries; a missing number is `UNKNOWN`, never 0. */
function num(v: number | null | undefined): Cell {
  return typeof v === "number" && Number.isFinite(v) ? v : UNKNOWN_CELL;
}

/** A list joined with "; "; absent is `UNKNOWN`, an empty list the answer carries is `none`. */
function joined(list: readonly string[] | null | undefined): Cell {
  if (!Array.isArray(list)) return UNKNOWN_CELL;
  return list.length === 0 ? NONE_CELL : list.join("; ");
}

/** Layer B columns of one finding: `n/a` for a finding of another layer, `UNKNOWN` for a layer B finding that lacks the value. */
function layerBCells(f: LogFinding): Cell[] {
  if (f.layer !== "B") return Array.from({ length: 7 }, () => NOT_APPLICABLE_CELL);
  const b = f.layer_b;
  if (!b) return Array.from({ length: 7 }, () => UNKNOWN_CELL);
  return [
    known(b.template_id), known(b.template_text), Array.isArray(b.kinds) && b.kinds.length > 0 ? b.kinds.join("; ") : UNKNOWN_CELL, num(b.z),
    num(b.baseline_median), num(b.baseline_mad), known(b.prevalence),
  ];
}

/** `device_first_seen` and `fleet_first_seen` are layer B facts too. */
function layerBFirstSeen(f: LogFinding): Cell[] {
  if (f.layer !== "B") return [NOT_APPLICABLE_CELL, NOT_APPLICABLE_CELL];
  return [known(f.layer_b?.device_first_seen), known(f.layer_b?.fleet_first_seen)];
}

/** Who acknowledged the finding and when: only for ACKNOWLEDGED; the note is free text and stays on the screen. */
function acknowledgementCells(f: LogFinding): Cell[] {
  if (f.review_state !== "ACKNOWLEDGED") return [NOT_APPLICABLE_CELL, NOT_APPLICABLE_CELL];
  return [known(f.acknowledgement?.by), known(f.acknowledgement?.at)];
}

/** The suppression that holds the finding: only for SUPPRESSED; the reason is free text and stays on the screen. */
function suppressionCells(f: LogFinding): Cell[] {
  if (f.review_state !== "SUPPRESSED") return [NOT_APPLICABLE_CELL, NOT_APPLICABLE_CELL];
  return [known(f.suppression?.suppression_id), known(f.suppression?.expires_at)];
}

/**
 * The RAISED scenario cards that list the finding (id and name, each joined with "; "). A finding no card used is `none` only when the
 * answer carries its cards completely; otherwise a card may be missing and the cell is `UNKNOWN` (a missing card is never a proven absence).
 */
function cardCells(f: LogFinding, a: DeviceFindingsCsvAnswer): Cell[] {
  const mine = (a.cards ?? []).filter((c) => c.state === "RAISED" && Array.isArray(c.finding_ids) && c.finding_ids.includes(f.finding_id));
  if (mine.length > 0) return [mine.map((c) => c.card_id).join("; "), mine.map((c) => known(c.name)).join("; ")];
  const proven = Array.isArray(a.cards) && a.cards_complete !== false;
  return proven ? [NONE_CELL, NONE_CELL] : [UNKNOWN_CELL, UNKNOWN_CELL];
}

/**
 * One device's Log findings list as CSV: one header row, one data row per finding, exactly as the server sent it (severity,
 * rule and review state are never recomputed). A row carries the finding record of design section 7.2: layer, rule and version, the
 * score with S, R and C, the layer B template and statistics, the counts, labels, coverage and evidence state, the four versions,
 * who acknowledged it or which suppression holds it, and the scenario cards that list it. `UNKNOWN` is a value the answer does not
 * carry, `n/a` a field that does not apply to this finding (layer B of a layer A finding, acknowledgement of an unacknowledged one),
 * `none` a proven absence (a finding no card used, in an answer whose cards are complete). Free text and locators (acknowledgement
 * note, suppression reason, incident group, evidence pointers) and the device id stay on the screen. The envelope repeats the state
 * (a readable answer is `OK`), the window in days, the narrowing, the evidence age (the newest `updated_at` among the rows),
 * whether the server capped the list and how many findings it left out (`findings_left_out`; `UNKNOWN` when it could not count
 * them) and whether the cards are complete. No device name or id is in the file: a masked session exports what the server sent.
 */
export function deviceFindingsCsv(answer: DeviceFindingsCsvAnswer, ctx: DeviceFindingsCsvContext): string {
  const newest = answer.findings.reduce<string | null>((a, f) => (f.updated_at && (a === null || f.updated_at > a) ? f.updated_at : a), null);
  const env: Cell[] = [
    "OK", known(answer.days), ctx.severity || "any", ctx.reviewState || "any", known(answer.time_basis), known(newest), answer.findings.length,
    answer.truncated ? "yes" : "no", leftOut(answer), ctx.masked ? "masked" : "unmasked", yesNo(answer.cards_complete),
  ];
  return toCsv([
    [...DEVICE_ENVELOPE_HEADER, ...DEVICE_HEADER],
    ...answer.findings.map((f) => {
      const [bId, bText, bKinds, bZ, bMedian, bMad, bPrevalence] = layerBCells(f);
      const [deviceFirst, fleetFirst] = layerBFirstSeen(f);
      return [
        ...env, f.finding_id, known(f.severity), known(f.severity_rule), known(f.review_state), known(f.kind), known(f.marker_id),
        known(f.window_start), known(f.window_end), known(f.time_basis), known(f.counts?.lines), known(f.counts?.baseline_days),
        known(f.provenance),
        known(f.layer), known(f.rule_id), known(f.rule_version), num(f.score?.s), num(f.score?.r), num(f.score?.c), num(f.score?.score),
        bId, bText, bKinds, bZ, bMedian, bMad, bPrevalence, deviceFirst, fleetFirst,
        num(f.counts?.peak_bucket_lines), num(f.counts?.history_days), num(f.counts?.presence_days), num(f.counts?.prevalence_devices),
        num(f.counts?.cohort_devices), yesNo(f.chronic), yesNo(f.fleet_background), joined(f.labels), known(f.coverage_state),
        known(f.evidence_state), known(f.versions?.masking_rule_set), known(f.versions?.marker_list), known(f.versions?.config),
        known(f.versions?.catalog), known(f.versions?.normaliser), known(f.first_raised_at), known(f.review_at),
        ...acknowledgementCells(f), ...suppressionCells(f), known(f.updated_at), ...cardCells(f, answer),
      ];
    }),
  ]);
}

/** The findings the read limit left out: the server's number, `0` for a list that is complete, `UNKNOWN` for a capped list whose count was not read. */
function leftOut(a: Pick<LogFindingsAnswer, "truncated"> & Partial<Pick<LogFindingsAnswer, "overflow_total">>): Cell {
  if (typeof a.overflow_total === "number") return a.overflow_total;
  return a.truncated ? "UNKNOWN" : 0;
}

/** `log-findings-<yyyy-mm-dd of the export, UTC>.csv`; no device name or id is in the name (a masked view uses pseudonyms). */
export function deviceFindingsFileName(now: Date): string {
  return `log-findings-${now.toISOString().slice(0, 10)}.csv`;
}

/** The title of the device list's export button: names the cut when the server capped the list (its full size is not known). */
export function deviceExportTitle(a: { readonly shown: number; readonly truncated: boolean }): string {
  return a.truncated
    ? `Exports the first ${a.shown} findings of the selection, not all of them; narrow the window, severity or review state to see the rest`
    : exportTitle({ shown: a.shown, total: a.shown, more: 0 });
}

/** The title of the export button: names the cut when the list is capped. */
export function exportTitle(a: { readonly shown: number; readonly total: number; readonly more: number }): string {
  return a.more > 0
    ? `Exports the ${a.shown} rows shown, not the ${a.total}; narrow the window or source to see the rest`
    : `Exports the ${a.shown} rows shown as CSV`;
}
