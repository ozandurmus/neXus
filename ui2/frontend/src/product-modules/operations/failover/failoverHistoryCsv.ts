import type { CpFailoverRun, CpFailoverUnit } from "../../../auth/adminApi";
import { runStopLabel } from "../../../ui-kit/presenters";
import { UNLISTED_STOP_PREFIX } from "../../../ui-kit/failoverStopWords";
import { durationCell, finishedCell, releasedCell } from "./runTimes";

/** The screen's own words, handed in by the History section so this file imports nothing from it (no import cycle). */
export interface FailoverHistoryWords {
  /** The run's end in words (`runOutcomeWord`). */
  outcome(run: CpFailoverRun): string;
  /** The stop severity text (`runStopSeverity`); null for a run that is not a stopped failover. */
  stop(run: CpFailoverRun): string | null;
  /** The short resume text (`resumeHistoryShort`); null when the run has none. */
  resume(run: CpFailoverRun): string | null;
}

export const FAILOVER_HISTORY_CSV_HEADINGS = ["Unit", "Vendor", "Run id", "Scheduled for", "Run kind", "State", "Step", "Outcome", "Failed check", "Stop reason",
  "May have changed the device", "Stop severity", "Incident reference", "Resume", "Exported at",
  "released_at", "finished_at", "duration_seconds"] as const;

/** What a stop message that is not a closed code the screen has a label for is written as: the free text is never put in the file. */
export const UNRECOGNISED_STOP_REASON = "UNRECOGNISED";

/**
 * The stop reason of a stopped run: the label of its stop code when the message is a closed upper-case code with a known label,
 * else UNRECOGNISED (free text and unlabelled codes are not written); empty when the run is not stopped or has no message.
 */
export function stopReasonCell(run: CpFailoverRun): string {
  if (run.state !== "STOPPED") return "";
  const message = (run.message ?? "").trim();
  if (!message) return "";
  if (!/^[A-Z][A-Z0-9_]*$/.test(message)) return UNRECOGNISED_STOP_REASON;
  const label = runStopLabel(message);
  return label === message || label.startsWith(UNLISTED_STOP_PREFIX) ? UNRECOGNISED_STOP_REASON : label;
}

/** From `mutationPossible`: absent or null is UNKNOWN, never NO. */
export function mayHaveChangedCell(run: CpFailoverRun): "YES" | "NO" | "UNKNOWN" {
  return run.mutationPossible === true ? "YES" : run.mutationPossible === false ? "NO" : "UNKNOWN";
}

const unitDisplayName = (unit: CpFailoverUnit) => unit.maskedName ?? unit.virtual_system ?? unit.cluster_member_ref;

/** Letters, digits, dash and underscore only. */
const fileSafe = (text: string) => text.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "") || "unit";

/** The rows (header first) and the file name of one unit's failover history; `runs` in the order the screen lists them, all kinds. */
export function failoverHistoryCsv(runs: readonly CpFailoverRun[], unit: CpFailoverUnit, exportedAt: Date, words: FailoverHistoryWords):
  { fileName: string; rows: string[][] } {
  const vendor = unit.vendor ?? "check_point";
  const name = unitDisplayName(unit);
  const stamp = exportedAt.toISOString();
  const rows = runs.map(run => [name, vendor, run.runId, run.scheduledFor ?? "", run.kind === "READINESS" ? "Pre-check" : "Failover", run.state, run.step ?? "",
    words.outcome(run), run.failedCheck ?? "", stopReasonCell(run), mayHaveChangedCell(run), words.stop(run) ?? "", run.incidentRef ?? "", words.resume(run) ?? "", stamp,
    releasedCell(run), finishedCell(run), durationCell(run)]);
  return { fileName: `failover-history-${fileSafe(vendor)}-${fileSafe(name)}-${stamp.slice(0, 10)}.csv`, rows: [[...FAILOVER_HISTORY_CSV_HEADINGS], ...rows] };
}
