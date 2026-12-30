/** What a person decides: a job that waits, one that is unclear, or a settled one compared again (sections 4 and 6). */
import { useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Checkbox from "@mui/material/Checkbox";
import CircularProgress from "@mui/material/CircularProgress";
import FormControlLabel from "@mui/material/FormControlLabel";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { decideRuleJob, type RuleDecision, type RuleRunView } from "../../modules/change/api";
import type { ApiError } from "../../auth/apiClient";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { cardSx } from "./RuleJobParts";
import { ManagerWords, RuleStates } from "./RunDone";
import { errorText, plural } from "./ruleChangeModel";
import { counted, explain, isRule, noteWords, rowName, useSecurityAdmin } from "./runWords";

/** RELEASE_LOCK is never among the offered decisions: it has its own card. */
type Choice = Exclude<RuleDecision, "SETTLE_UNCLEAR" | "RELEASE_LOCK">;

const CHOICES: Readonly<Record<Choice, { readonly button: string; readonly confirm: string; readonly sentence: string }>> = {
  CONTINUE: { button: "Go on", confirm: "Yes, go on", sentence: "Starts the next batch." },
  COMMIT_AGAIN: { button: "Commit again", confirm: "Yes, commit again", sentence: "Checks the change again and sends a new commit for it." },
  COMMIT_ALL: { button: "Commit everything to the manager", confirm: "Yes, commit everything", sentence: "Commits everything that is not committed on the manager, the changes of other administrators included. Nothing is pushed to a firewall." },
  VALIDATION_GO_ON: { button: "Go on", confirm: "Yes, go on", sentence: "The job goes on as if the validation had passed. It is recorded as warned and accepted by you, not as proven clean." },
  VALIDATION_TAKE_BACK: { button: "Stop and take my changes back", confirm: "Yes, stop and take back", sentence: "Takes back what was written, proves it, removes our lock and ends the job." },
  TAKE_BACK: { button: "Take back", confirm: "Yes, take back", sentence: "Undoes what was written and not committed, proves it and removes our lock." },
  COMPARE: { button: "Compare with the manager", confirm: "Yes, compare", sentence: "Reads the rules on the manager and says what was found. It changes nothing." },
};

/** What the read-only comparison of an unclear job found, rule by rule. */
function Comparison({ run }: { readonly run: RuleRunView }) {
  const last = (run.runs ?? []).filter((r) => r.kind === "COMPARE").at(-1);
  if (!last) {
    return <Typography sx={{ ...TYPE.body }}>Not compared with the manager yet. Compare first; settling is offered after it.</Typography>;
  }
  if (last.status === "ACTIVE") {
    return <Typography role="status" sx={{ ...TYPE.body }}>The comparison is running. The session window below shows what is read.</Typography>;
  }
  const compared = run.rules.filter((r) => r.note?.startsWith("COMPARE_"));
  return (
    <Box data-testid="comparison">
      <Typography sx={{ ...TYPE.body }}>
        <strong>Compared {formatStamp(last.at)}.</strong>{" "}
        {last.status !== "COMPLETED" ? "The comparison did not read everything; the session window says why." : ""}
        {compared.length === 0 ? " No rule has a comparison result." : ""}
      </Typography>
      <Box component="ul" aria-label="Comparison result" sx={{ m: 0, pl: 2.5 }}>
        {compared.slice(0, 50).map((r) => (
          <Typography component="li" key={`${r.batch}-${r.line}`} sx={{ ...TYPE.body }}>{rowName(r)}: {noteWords(r.note)}</Typography>
        ))}
        {compared.length > 50 ? <Typography component="li" sx={{ ...TYPE.body }}>+{compared.length - 50} more {compared.every(isRule) ? "rules" : "items"}</Typography> : null}
      </Box>
    </Box>
  );
}

export function RunDecisions({ jobId, run, onRun }: { readonly jobId: string; readonly run: RuleRunView; readonly onRun: (run: RuleRunView) => void }) {
  const admin = useSecurityAdmin();
  const [asking, setAsking] = useState<RuleDecision | null>(null);
  const [reason, setReason] = useState("");
  const [hoursNeeded, setHoursNeeded] = useState(false);
  const [hours, setHours] = useState(false);
  const [busy, setBusy] = useState(false);
  // The server's runs say whether a decision is still on its way.
  const sent = (run.runs ?? []).some((r) => r.kind !== "RUN" && r.status === "ACTIVE");
  const [failure, setFailure] = useState<string | null>(null);
  const unclear = run.state === "UNCLEAR";
  // A settled job: only the comparison is left; what happened to it is told by the finish above.
  const settled = run.state === "STOPPED";
  const words = explain(run.reason);
  // The manager refused the commit of our changes only: the person chooses between everything and nothing.
  const askedForAll = run.decisions.includes("COMMIT_ALL");
  // A validation that ended OK with warning lines: the run holds its lock and what it wrote until a person answers.
  const warned = run.reason === "WAITING_FOR_VALIDATION_ANSWER";
  const askedWithReason = (decision: RuleDecision) => decision === "COMMIT_ALL" || decision === "VALIDATION_GO_ON" || decision === "VALIDATION_TAKE_BACK";
  const reasonNeeded = (decision: RuleDecision) => decision === "SETTLE_UNCLEAR" || askedWithReason(decision);
  const written = counted(run, "WRITTEN") + counted(run, "INTENT");
  const open = counted(run, "UNCLEAR") + written;
  // A write job's label and objects are not rules; the rule counts above never include them.
  const openItems = run.rules.filter((r) => !isRule(r) && ["UNCLEAR", "WRITTEN", "INTENT"].includes(r.state)).length;

  const decide = async (decision: RuleDecision) => {
    setBusy(true);
    setFailure(null);
    try {
      const next = await decideRuleJob(jobId, decision, hours, reasonNeeded(decision) ? reason.trim() : undefined);
      onRun(next);
    } catch (error) {
      if (((error as ApiError).body as { error?: string } | undefined)?.error === "BUSINESS_HOURS_CONFIRM_REQUIRED") setHoursNeeded(true);
      setFailure(errorText(error));
    } finally {
      setBusy(false);
      setAsking(null);
    }
  };

  return (
    <Card sx={cardSx} data-testid="run-decisions">
      <Typography component="h3" sx={{ ...TYPE.section }}>{settled ? "Settled: rules not proven" : unclear ? "Unclear: what was found" : "Waiting for you"}</Typography>
      {settled ? <Typography sx={{ ...TYPE.body }}>
        {plural(open, "rule")} of this job may have been changed and {open === 1 ? "is" : "are"} not proven. Comparing reads them on the manager; a rule found as the job wanted counts as proven. The job stays stopped.
      </Typography> : <>
        <Typography sx={{ ...TYPE.body }}><strong>What happened.</strong> {words.happened}</Typography>
        <Typography sx={{ ...TYPE.body }}><strong>What to do.</strong> {words.next}</Typography>
      </>}
      {settled ? null : warned ? (
        <Typography sx={{ ...TYPE.body }}>
          Stays on the manager while you decide: what the job wrote, not committed, and our lock on the device group. The warning lines are below.
          {run.answerUntil ? ` Everything is taken back when nobody has answered by ${formatStamp(run.answerUntil)}.` : ""}
          {run.decisions.length === 0 ? " An answer is recorded; the job takes it within seconds." : ""}
        </Typography>
      ) : unclear ? (
        <Typography sx={{ ...TYPE.body }}>
          On the manager: {plural(counted(run, "UNCLEAR"), "rule")} unclear, {plural(counted(run, "PROVEN"), "rule")} proven,
          {" "}{plural(written, "rule")} written and not proven, {plural(run.unansweredRequests, "request")} without an answer.
          {openItems ? ` ${plural(openItems, "object or label item")} not proven.` : ""}
          {" "}No new job can run on this manager until this one is settled.
        </Typography>
      ) : run.decisions.includes("COMMIT_AGAIN") ? (
        <Typography sx={{ ...TYPE.body }}>
          Stays on the manager: {plural(written, "rule")} written but not in force, and our lock on the device group.
        </Typography>
      ) : (
        <Typography sx={{ ...TYPE.body }}>Stays on the manager: the committed batches. The other rules are unchanged.</Typography>
      )}
      {askedForAll ? (
        <Typography sx={{ ...TYPE.body }}>
          A full commit takes along: {run.pendingRuleChanges == null ? "an unknown number of rules" : plural(run.pendingRuleChanges, "rule")} of this device group that
          {" "}{run.pendingRuleChanges === 1 ? "was" : "were"} not committed before the job. Changes elsewhere on the manager (other device groups, objects, templates) are not counted and go along too.
        </Typography>
      ) : null}
      {settled ? null : <><RuleStates run={run} /><ManagerWords run={run} /></>}
      {unclear || settled ? <Comparison run={run} /> : null}

      {!admin ? <Typography sx={{ ...TYPE.body }}>Only a security administrator can decide.</Typography> : null}
      {hoursNeeded ? <FormControlLabel control={<Checkbox size="small" checked={hours} onChange={(e) => setHours(e.target.checked)} />}
        label="It is business hours (08:00 to 20:00). This may run now." /> : null}
      {admin && run.decisions.includes("SETTLE_UNCLEAR") ? (
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
          <TextField size="small" fullWidth label="Reason for settling" value={reason} inputProps={{ maxLength: 500 }}
            onChange={(e) => setReason(e.target.value)} />
          <Typography sx={{ ...TYPE.body }}>Settling closes the job as stopped and frees the manager. It sends nothing and changes no rule.</Typography>
          <M3Button emphasis="filled" disabled={busy || reason.trim().length < 5} onClick={() => void decide("SETTLE_UNCLEAR")}>Settle</M3Button>
        </Box>
      ) : null}
      {admin ? run.decisions.filter((d): d is keyof typeof CHOICES => d !== "SETTLE_UNCLEAR").map((d) => (
        <Box key={d} sx={{ display: "flex", gap: 1.5, alignItems: "center", flexWrap: "wrap" }}>
          {askedWithReason(d) && asking === d ? (
            <TextField size="small" fullWidth label={d === "COMMIT_ALL" ? "Reason for committing everything" : "Reason for your answer"} value={reason} inputProps={{ maxLength: 500 }}
              onChange={(e) => setReason(e.target.value)} />
          ) : null}
          {asking === d
            ? <M3Button emphasis="filled" disabled={busy || sent || (reasonNeeded(d) && reason.trim().length < 5)} onClick={() => void decide(d)}>{CHOICES[d].confirm}</M3Button>
            : <M3Button emphasis="outlined" disabled={busy || sent} onClick={() => setAsking(d)}>{d === "TAKE_BACK" && askedForAll ? "Stop and take my changes back" : CHOICES[d].button}</M3Button>}
          <Typography sx={{ ...TYPE.body }}>{CHOICES[d].sentence}</Typography>
        </Box>
      )) : null}
      {busy ? <CircularProgress size={20} aria-label="Sending the decision" /> : null}
      {sent ? <Typography role="status" sx={{ ...TYPE.body }}>
        The decision is queued. The change program takes it; the session window below follows this step.
      </Typography> : null}
      {failure ? <StatePanel variant="error" title="The decision was not taken" body={failure} /> : null}
    </Card>
  );
}
