/** The watch screen: progress above the output window (contract sections 4, 6 and 9). */
import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import LinearProgress from "@mui/material/LinearProgress";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { RuleJobEstimate, RuleJobView, RuleRunView } from "../../modules/change/api";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { formatStamp } from "../../ui-kit/time";
import { LiveJobLog } from "../../shared-domain/LiveJobWindow";
import { cardSx } from "./RuleJobParts";
import { duration } from "./ruleChangeModel";
import { BATCH_WORDS, SESSION_WORDS, counted, explain, handled, isRule } from "./runWords";

/** Codes of a running job that say what it waits for, or what it found on the manager. */
const WAITING: readonly string[] = ["WAITING_FOR_COMMIT_LOCK", "WAITING_FOR_CONFIG_LOCK", "WAITING_FOR_ANOTHER_COMMIT"];

/** From the measured commit figures; the current commit counts as fully left. */
export function timeLeft(run: RuleRunView, estimate: RuleJobEstimate): string {
  const left = run.batches.filter((b) => b.state !== "DONE").length;
  const commits = estimate.paloAltoCommits;
  if (!commits || estimate.checkPointRules > 0) return "Time left: not known, this has not been measured.";
  return `Time left: about ${duration(Math.round((estimate.paloAltoMinSeconds / commits) * left))} to ${duration(Math.round((estimate.paloAltoMaxSeconds / commits) * left))} (estimate).`;
}

function headline(run: RuleRunView): string {
  switch (run.state) {
    case "APPROVED": return "Approved. Waiting for the change program to start.";
    case "RUNNING": return "Running. You can close this page; the job goes on.";
    case "WAITING_FOR_PERSON": return "Waiting for you.";
    case "UNCLEAR": return "Unclear. Nothing more is sent until a security administrator settles it.";
    case "DONE": return "Finished.";
    case "STOPPED": return "Stopped.";
    case "CANCELLED": return "Cancelled.";
    default: return run.state;
  }
}

export function RunWatch({ view, run, canExport }: { readonly view: RuleJobView; readonly run: RuleRunView; readonly canExport: boolean }) {
  const total = run.rules.filter(isRule).length;
  const done = handled(run.rules);
  const current = run.batches.find((b) => b.state !== "DONE");
  const managers = [...new Set(view.parts.map((p) => p.manager))].join(", ");
  // The window follows the newest engine job; a person may look back until a newer one appears.
  const [picked, setPicked] = useState<string | null>(null);
  useEffect(() => setPicked(null), [run.engineJobId]);
  const sessions = run.runs ?? [];
  const shown = picked ?? run.engineJobId;
  return (
    <Card sx={cardSx} data-testid="run-watch">
      <Typography component="h3" sx={{ ...TYPE.section }}>Progress</Typography>
      <Typography sx={{ ...TYPE.body }}>{headline(run)}</Typography>
      {run.state === "RUNNING" && run.reason && WAITING.includes(run.reason) ? (
        <Typography role="status" sx={{ ...TYPE.body }}>
          {explain(run.reason).happened}{run.stateSince ? ` Since ${formatStamp(run.stateSince)}.` : ""} {explain(run.reason).next}
        </Typography>
      ) : null}
      {run.state === "RUNNING" && run.reason === "PENDING_CHANGES_STAY"
        ? <Typography sx={{ ...TYPE.body }}>{explain(run.reason).happened}</Typography> : null}
      <LinearProgress variant="determinate" value={total ? (done / total) * 100 : 0} aria-label="Rules handled" />
      <Typography sx={{ ...TYPE.body }}>
        Rule {done} of {total} handled · {counted(run, "PROVEN")} proven
        {current ? ` · batch ${current.batch} of ${run.batches.length} (${current.target}): ${BATCH_WORDS[current.state] ?? current.state}` : ""}
      </Typography>
      {run.state === "RUNNING" ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{timeLeft(run, view.estimate)}</Typography> : null}
      {run.batches.length > 1 ? (
        <Box component="ul" aria-label="Batches" sx={{ m: 0, pl: 2.5 }}>
          {run.batches.slice(0, 20).map((b) => (
            <Typography component="li" key={b.batch} sx={{ ...TYPE.label }}>Batch {b.batch}, {b.target}, {b.rules} rules: {BATCH_WORDS[b.state] ?? b.state}</Typography>
          ))}
          {run.batches.length > 20 ? <Typography component="li" sx={{ ...TYPE.label }}>+{run.batches.length - 20} more batches</Typography> : null}
        </Box>
      ) : null}
      <Typography component="h3" sx={{ ...TYPE.section }}>Session with {managers}</Typography>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        What is sent and what comes back, in words. Output only: nothing can be typed. Passwords and keys are never shown.
      </Typography>
      {sessions.length > 1 && shown ? (
        <TextField select size="small" label="Session shown" value={shown} sx={{ maxWidth: 420 }}
          onChange={(e) => setPicked(e.target.value === run.engineJobId ? null : e.target.value)}>
          {sessions.map((s) => (
            <MenuItem key={s.engineJobId} value={s.engineJobId}>
              {SESSION_WORDS[s.kind] ?? s.kind}, {formatStamp(s.at)}{s.engineJobId === run.engineJobId ? " (newest)" : ""}
            </MenuItem>
          ))}
        </TextField>
      ) : null}
      {shown
        ? <LiveJobLog jobId={shown} height={360} canExport={canExport} />
        : <Typography sx={{ ...TYPE.body }}>No session was recorded for this job.</Typography>}
    </Card>
  );
}
