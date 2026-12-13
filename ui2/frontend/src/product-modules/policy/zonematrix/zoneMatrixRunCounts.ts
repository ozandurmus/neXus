import type { SummaryRun } from "./zoneMatrixApi";

/**
 * Contract 5.4, 7.1 (ZM-6, ZM-26, ZM-35; Amendment 2026-12-13, coverage run counts): the rule counts a stored run carries, as one
 * neutral line. A figure the run does not carry is `UNKNOWN`, never 0; a run that is not COMPLETE (RUNNING, FAILED, any other
 * state) is `UNKNOWN` as a whole, with its state word beside it. `NOT_APPLICABLE` is counted and says it is not a finding.
 */
export const RUN_COUNTS_PREFIX = "Rules in this run:";

function figure(value: number | null | undefined): string {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? String(value) : "UNKNOWN";
}

/** The sentence for one stored run; `stateWord` is the run's state in words, printed only when the whole line is UNKNOWN. */
export function runCountsLine(run: Pick<SummaryRun, "state" | "counts">, stateWord: string): string {
  const counts = run.state === "COMPLETE" ? run.counts : null;
  if (counts === null || counts === undefined) {
    return `${RUN_COUNTS_PREFIX} UNKNOWN (run state: ${stateWord})`;
  }
  return `${RUN_COUNTS_PREFIX} ${figure(counts.violation)} violation, ${figure(counts.compliant)} allowed by the matrix, `
    + `${figure(counts.not_evaluable)} not evaluable, ${figure(counts.unknown)} outcome unknown, `
    + `${figure(counts.not_applicable)} not applicable (counted, not findings)`;
}
