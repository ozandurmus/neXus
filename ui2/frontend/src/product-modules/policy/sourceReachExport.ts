import { generateReport, getReportRun, reportDownloadHref } from "../../auth/adminApi";
import { browserDownload, policyReportErrorText, reportsHistoryHref } from "./policyReportRun";

/** The screen's Export: the SRC-01 report with the same input, through the ordinary report run (masked, stored, audited). */

export interface SourceReachInput {
  readonly sources: string;
  /** Absent: found from the inventory, as on the screen. */
  readonly policyId?: string;
  /** The stored Tufin runs the screen's answer used, comma separated; the report reads the same ones. */
  readonly tufinRuns?: string;
}

export interface SourceReachExportOutcome {
  readonly historyHref: string;
  /** A sentence for the operator; `failed` marks a run that made no file. */
  readonly words: string;
  readonly failed: boolean;
}

const POLL_MS = 1000;
const POLL_ATTEMPTS = 120;

export async function exportSourceReach(input: SourceReachInput,
  sleep: (ms: number) => Promise<void> = ms => new Promise(resolve => setTimeout(resolve, ms))): Promise<SourceReachExportOutcome> {
  let run = await generateReport({
    template_id: "SRC-01", source_addresses: input.sources, ...(input.policyId ? { policy_id: input.policyId } : {}),
    ...(input.tufinRuns ? { tufin_runs: input.tufinRuns } : {}),
    projection: "MASKED", format: "XLSX",
  });
  for (let attempt = 0; (run.state === "QUEUED" || run.state === "RUNNING") && attempt < POLL_ATTEMPTS; attempt++) {
    await sleep(POLL_MS);
    run = await getReportRun(run.run_id);
  }
  const historyHref = reportsHistoryHref(run.run_id);
  if (run.state === "FAILED") return { historyHref, failed: true, words: `${run.error_code ?? "FAILED"}: the report run failed; no file was made.` };
  if (run.state !== "SUCCEEDED" || run.downloadable === false) {
    return { historyHref, failed: false, words: "The report is still running; it will appear in Reports History when it ends." };
  }
  browserDownload(reportDownloadHref(run.run_id), `SRC-01-${run.run_id.slice(0, 8)}.xlsx`);
  return { historyHref, failed: false, words: "Excel report downloaded." };
}

export const exportErrorText = policyReportErrorText;
