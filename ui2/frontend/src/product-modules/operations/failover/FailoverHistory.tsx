import { useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Typography from "@mui/material/Typography";
import { getCpFailoverRun, type CpFailoverRun, type CpFailoverRunDetail, type CpFailoverUnit } from "../../../auth/adminApi";
import { jobOutcomeWord, requestFailure, runStopLabel, statusWord } from "../../../ui-kit/presenters";
import { m3 } from "../../../theme/m3Theme";
import { formatStamp } from "../../../ui-kit/time";
import { runTimesCompact } from "./runTimes";
import { UNLISTED_STOP_PREFIX } from "../../../ui-kit/failoverStopWords";
import { FailoverRunView } from "./FailoverRunView";
import { failoverOutcomeCodeWord } from "./failoverRowModel";
import { resumeHistoryShort } from "./resumeHistoryLine";
import { failoverHistoryCsv } from "./failoverHistoryCsv";
import { downloadText, toCsv } from "../../../ui-kit/csv";

const PAGE = 10;
/** The run's end in words: the outcome when the server recorded one, else its state; a stop code is shown as its label. */
export function runOutcomeWord(run: CpFailoverRun): string {
  const word = jobOutcomeWord(run.outcome);
  // An outcome code with no outcome word (FAILED_PRECHECK, OUTCOME_UNKNOWN) reads as the readiness list reads it.
  // A stopped run whose outcome is a stop code reads through the stop words; a code with none reads as an unlisted code.
  if (word) return word === run.outcome?.trim() ? failoverOutcomeCodeWord(run.outcome) ?? (run.state === "STOPPED" ? runStopLabel(word) : word) : word;
  if (run.message && run.state === "STOPPED") return runStopLabel(run.message);
  return statusWord(run.state);
}

/** The one filter value for an outcome word the screen cannot read: its own value, never folded into Completed or Failed. */
export const UNRECOGNISED_OUTCOME = "Outcome not recognised";
/**
 * The outcome filter value of a run: the word runOutcomeWord gives it. A word that is still a raw code (no label is known for
 * it) is {@link UNRECOGNISED_OUTCOME}; UNKNOWN stays UNKNOWN; two different words are never merged.
 */
export function runOutcomeFilterValue(run: CpFailoverRun): string {
  const word = runOutcomeWord(run);
  return word !== "UNKNOWN" && (/^[A-Z][A-Z0-9_]*$/.test(word) || word.startsWith(UNLISTED_STOP_PREFIX)) ? UNRECOGNISED_OUTCOME : word;
}
/** Filter values in the order the chips are drawn: the readable words alphabetically, UNKNOWN then the unrecognised value last. */
function filterOrder(a: string, b: string): number {
  const rank = (value: string) => value === UNRECOGNISED_OUTCOME ? 2 : value === "UNKNOWN" || value === statusWord("OUTCOME_UNKNOWN") ? 1 : 0;
  return rank(a) - rank(b) || a.localeCompare(b);
}

/**
 * What a stopped failover run may have done to a device, beside its outcome word (words of `runOutcomeSentence`): null for a run
 * that is not a stopped failover. `mutationPossible` null/absent is "not known", never "nothing sent".
 */
export function runStopSeverity(run: CpFailoverRun): { text: string; actionNeeded: boolean } | null {
  if (run.state !== "STOPPED" || run.kind === "READINESS") return null;
  if (run.mutationPossible === false) return { text: "nothing sent", actionNeeded: false };
  if (run.mutationPossible === true) return { text: "action needed", actionNeeded: true };
  return { text: "action needed - not known whether anything was sent", actionNeeded: true };
}

/**
 * Earlier runs of one unit (REDESIGN section 4): newest first, ten rows, "Show all". Pre-check (READINESS) runs are behind a
 * toggle; an outcome filter narrows the list by the word each run's end is shown with, and the line above the list says what is
 * counted ("Showing 3 of 14 runs"; "+N more" past the ten rows). "Open run" reads that run's detail and shows it under the row; it changes nothing.
 */
export function FailoverHistory({ runs, unit }: { runs: readonly CpFailoverRun[]; unit: CpFailoverUnit }) {
  const [showPreChecks, setShowPreChecks] = useState(false), [showAll, setShowAll] = useState(false);
  const [outcomeFilter, setOutcomeFilter] = useState<string | null>(null);
  const [opened, setOpened] = useState<{ runId: string; detail?: CpFailoverRunDetail; error?: string } | null>(null);
  const failoverRuns = runs.filter(run => run.kind !== "READINESS");
  const preCheckRuns = runs.length - failoverRuns.length;
  const listed = (showPreChecks ? runs : failoverRuns);
  const outcomeCounts = new Map<string, number>();
  for (const run of listed) outcomeCounts.set(runOutcomeFilterValue(run), (outcomeCounts.get(runOutcomeFilterValue(run)) ?? 0) + 1);
  const outcomes = [...outcomeCounts.keys()].sort(filterOrder);
  // A filter whose value is no longer among the listed runs (the pre-check toggle, a refresh) reads as "All", never as an empty list.
  const activeFilter = outcomeFilter !== null && outcomeCounts.has(outcomeFilter) ? outcomeFilter : null;
  const filtered = activeFilter === null ? listed : listed.filter(run => runOutcomeFilterValue(run) === activeFilter);
  const shown = showAll ? filtered : filtered.slice(0, PAGE);
  const hidden = filtered.length - shown.length;
  const open = async (runId: string) => {
    if (opened?.runId === runId) { setOpened(null); return; }
    setOpened({ runId });
    try { setOpened({ runId, detail: await getCpFailoverRun(runId, unit.vendor) }); }
    catch (e) { setOpened({ runId, error: requestFailure(e as Parameters<typeof requestFailure>[0]) }); }
  };
  // The file holds every run the unit has, both kinds: the filter, the page and the pre-check toggle are view choices only.
  const exportCsv = () => {
    const file = failoverHistoryCsv(runs, unit, new Date(), { outcome: runOutcomeWord, stop: run => runStopSeverity(run)?.text ?? null, resume: resumeHistoryShort });
    downloadText(file.fileName, toCsv(file.rows));
  };
  return <Box component="section" aria-label="History" data-failover-history>
    <Box sx={{ display: "flex", gap: 1, alignItems: "center" }}>
      <Typography variant="subtitle2">History</Typography>
      {runs.length > 0 && <Button size="small" aria-label="Export failover history as CSV" onClick={exportCsv} sx={{ textTransform: "none", ml: "auto" }}>Export CSV</Button>}
    </Box>
    {listed.length === 0 && <Typography variant="body2" data-history-empty sx={{ color: m3.onSurfaceVar }}>{failoverRuns.length === 0 && preCheckRuns > 0
      ? `No failover runs of this unit. ${preCheckRuns} pre-check run${preCheckRuns === 1 ? " is" : "s are"} hidden - show them with the button below.`
      : "No earlier failover runs of this unit."}</Typography>}
    {listed.length > 0 && <>
      <Box role="group" aria-label="Filter by outcome" data-history-outcome-filter sx={{ display: "flex", gap: 0.5, flexWrap: "wrap", my: 0.5 }}>
        <Button size="small" variant={activeFilter === null ? "contained" : "outlined"} aria-pressed={activeFilter === null}
          onClick={() => setOutcomeFilter(null)} sx={{ textTransform: "none" }}>All outcomes ({listed.length})</Button>
        {outcomes.map(value => <Button key={value} size="small" variant={activeFilter === value ? "contained" : "outlined"} aria-pressed={activeFilter === value}
          data-outcome-filter={value} onClick={() => setOutcomeFilter(value)} sx={{ textTransform: "none" }}>{value} ({outcomeCounts.get(value)})</Button>)}
      </Box>
      <Typography variant="caption" component="p" data-history-count sx={{ color: m3.onSurfaceVar, m: 0 }}>
        Showing {shown.length} of {filtered.length} runs{activeFilter !== null ? ` with outcome ${activeFilter} (${listed.length} listed in all)` : ""}{hidden > 0 ? ` · +${hidden} more` : ""}</Typography>
    </>}
    {shown.map(run => <Box key={run.runId} data-history-run={run.runId} sx={{ py: 0.5, borderTop: `1px solid ${m3.outlineVar}` }}>
      <Box sx={{ display: "flex", gap: 1.5, alignItems: "baseline", flexWrap: "wrap" }}>
        <Typography variant="body2" component="time">{run.scheduledFor ? formatStamp(run.scheduledFor) : "Time not recorded"}</Typography>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{run.kind === "READINESS" ? "Pre-check run" : "Failover"}</Typography>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>{runOutcomeWord(run)}</Typography>
        <Typography variant="body2" data-history-run-times sx={{ color: m3.onSurfaceVar }}>{runTimesCompact(run)}</Typography>
        {(severity => severity && <Typography variant="body2" data-run-stop-severity={severity.actionNeeded ? "action-needed" : "nothing-sent"}
          sx={{ fontWeight: severity.actionNeeded ? 600 : undefined, color: severity.actionNeeded ? m3.onWarningContainer : m3.onSurfaceVar }}>{severity.text}</Typography>)(runStopSeverity(run))}
        {(text => text && <Typography variant="body2" data-run-resume-short sx={{ color: m3.onSurfaceVar }}>{text}</Typography>)(resumeHistoryShort(run))}
        <Button size="small" aria-expanded={opened?.runId === run.runId} onClick={() => void open(run.runId)} sx={{ textTransform: "none", ml: "auto" }}>Open run</Button>
      </Box>
      {opened?.runId === run.runId && <Box sx={{ mt: 1 }}>
        {opened.error ? <Typography role="alert" color="error">{opened.error}</Typography>
          : opened.detail ? <FailoverRunView run={opened.detail} unit={unit} resumeActions={false} /> : <Typography variant="body2">Reading the run…</Typography>}
      </Box>}
    </Box>)}
    <Box sx={{ display: "flex", gap: 1 }}>
      {filtered.length > PAGE && !showAll && <Button size="small" onClick={() => setShowAll(true)} sx={{ textTransform: "none" }}>Show all ({filtered.length})</Button>}
      {preCheckRuns > 0 && <Button size="small" aria-pressed={showPreChecks} onClick={() => setShowPreChecks(value => !value)} sx={{ textTransform: "none" }}>
        {showPreChecks ? "Hide pre-check runs" : `Show pre-check runs (${preCheckRuns})`}</Button>}
    </Box>
  </Box>;
}
