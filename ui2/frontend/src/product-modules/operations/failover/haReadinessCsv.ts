import type { CpFailoverSummary, FailoverIncident } from "../../../auth/adminApi";
import { isPastFresh } from "../../../ui-kit/freshness";
import { jobOutcomeWord, jobStateWord, readinessReasonLabel } from "../../../ui-kit/presenters";
import { quotedCsvCell as csvCell } from "../../../ui-kit/csv";
import { readinessWarningChecks } from "../readinessWarnings";
import { INCIDENTS_UNREADABLE, incidentsUnreadableRow, rowState, type ListItem, type RowState, type Status } from "./failoverRowModel";

/**
 * The readiness list's own words, handed in by the list so this file imports nothing from it (no import cycle) and the
 * file can never differ from the screen. Nothing here adds a check, a word or a verdict.
 */
export interface ReadinessCsvWords {
  /** The pill label of a row (`pillOf(...).label`). */
  pillLabel(state: RowState, status: Status, warnings: number): string;
  /** `primaryReasonWord`. */
  reason(row?: CpFailoverSummary): string;
  /** `failoverVendorLabel`. */
  vendorLabel(vendor?: string): string;
  /** `failoverExecutionDisabled`. */
  executionDisabled(vendor?: string, executionOffered?: boolean): boolean;
}

export interface ReadinessCsvEntry { item: ListItem; state: RowState }

export const READINESS_CSV_HEADINGS = ["Cluster", "Unit", "Unit kind", "Vendor", "State", "Readiness", "Reason", "Evaluated at", "Evaluation age (hours)",
  "Older than 24 h", "Warnings", "Failover from this screen", "Last run state", "Last run outcome", "Last run at", "Incident open"] as const;

const READINESS_WORD: Record<Status, string> = { READY: "Ready", NOT_READY: "Not ready", UNKNOWN: "Unknown", UNSUPPORTED: "Not supported" };

/** An ISO instant, or "" when the value is absent or not a time (an unreadable time is never zero or now). */
function instant(at: string | null | undefined): string {
  if (!at) return "";
  const t = new Date(at);
  return Number.isNaN(t.getTime()) ? "" : t.toISOString();
}

/** Whole hours since `at`, "" when there is none. Presentation only: an age never changes a status. */
function ageHours(at: string | null | undefined, now: Date): string {
  const iso = instant(at);
  return iso ? String(Math.floor(Math.max(0, now.getTime() - new Date(iso).getTime()) / 3_600_000)) : "";
}

/**
 * What the screen offers for the unit. Absent facts are UNKNOWN, never Offered: only a server `executionOffered: true` on a row
 * the screen shows as able to fail over (not masked) is Offered; a pair that is evaluated for readiness only says so.
 */
function failoverOffer(row: CpFailoverSummary | undefined, vendor: string | undefined, state: RowState, words: ReadinessCsvWords): string {
  if (state === "UNSUPPORTED" || row?.readinessAvailable === false) return "Not offered";
  if (!row) return "UNKNOWN";
  if (words.executionDisabled(vendor, row.executionOffered)) {
    if (vendor !== "fortinet") return "Readiness only";
    return typeof row.executionOffered === "boolean" ? "Execution switched off" : "UNKNOWN";
  }
  if (typeof row.executionOffered !== "boolean") return "UNKNOWN";
  return row.executionOffered && state === "CAN_FAIL_OVER" && !row.masked ? "Offered" : "Not offered";
}

/**
 * The units of the shown clusters as CSV rows (heading first): per cluster its base unit and, when the list lists them, each virtual
 * system unit, in the order of `entries`. Built from the summary the screen already holds; nothing is read or run. A unit with no
 * evaluation, an unreadable summary or an unreadable incident read is never written as Ready.
 */
export function buildReadinessCsv({ entries, now, words, incidents = [], summaryFailed = false, incidentsFailed = false }: {
  entries: readonly ReadinessCsvEntry[]; now: Date; words: ReadinessCsvWords;
  incidents?: readonly FailoverIncident[]; summaryFailed?: boolean; incidentsFailed?: boolean;
}): { fileName: string; rows: string[][] } {
  const rows: string[][] = [];
  for (const { item, state: baseState } of entries) {
    const units: Array<{ row: CpFailoverSummary | undefined; nested: boolean }> = [{ row: item.base, nested: false }];
    if (baseState !== "UNSUPPORTED") for (const unit of item.units) if (unit.unitId !== unit.clusterId) units.push({ row: unit, nested: true });
    for (const { row, nested } of units) {
      const state = nested ? rowState(item, row, incidents, summaryFailed, incidentsFailed) : baseState;
      const status: Status = nested ? row?.readiness?.status ?? "UNKNOWN" : item.status;
      const unreadable = incidentsUnreadableRow(state, status, summaryFailed, incidentsFailed);
      const readiness = summaryFailed || unreadable ? "Unknown" : READINESS_WORD[status];
      const warned = row?.readiness?.checks?.length ? readinessWarningChecks(row.readiness.checks).length : null;
      const at = state !== "UNSUPPORTED" && !summaryFailed ? row?.readiness?.observedAt : null;
      const listedOnly = item.vendor === "cisco_asa" || item.units.some(unit => unit.readinessAvailable === false);
      const reason = summaryFailed ? "Readiness could not be read"
        : unreadable ? `Readiness is Ready, but ${INCIDENTS_UNREADABLE}`
        : state === "UNSUPPORTED" ? listedOnly ? "Readiness not available yet" : readinessReasonLabel("UNSUPPORTED_MODE")
        : words.reason(row);
      const incidentOpen = state === "INCIDENT" ? "YES" : incidentsFailed ? "UNKNOWN" : "NO";
      rows.push([
        item.cluster.title, nested ? `Virtual System ${row?.virtual_system ?? "Unknown"}` : "cluster", row?.unitKind ?? "", words.vendorLabel(item.vendor),
        words.pillLabel(state, status, warned ?? 0), readiness, reason, instant(at), ageHours(at, now),
        instant(at) ? (isPastFresh(at, now) ? "YES" : "NO") : "", warned === null ? "" : String(warned), failoverOffer(row, item.vendor, state, words),
        row?.lastRunState ? jobStateWord(row.lastRunState) : "", jobOutcomeWord(row?.lastRunOutcome) ?? "", instant(row?.lastRunAt), incidentOpen,
      ]);
    }
  }
  return { fileName: `failover-readiness-${now.toISOString().slice(0, 10)}.csv`, rows: [[...READINESS_CSV_HEADINGS], ...rows] };
}

/** The file text: a byte-order mark first so a spreadsheet opens it as UTF-8, every cell quoted and formula-guarded. */
export function readinessCsvText(rows: readonly (readonly string[])[]): string {
  return "﻿" + rows.map(row => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}
