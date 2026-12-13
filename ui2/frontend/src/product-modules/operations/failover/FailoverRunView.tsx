import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Step from "@mui/material/Step";
import StepLabel from "@mui/material/StepLabel";
import Stepper from "@mui/material/Stepper";
import Typography from "@mui/material/Typography";
import type { CpFailoverCheck, CpFailoverRunDetail, CpFailoverState, CpFailoverUnit, FailoverIncidents } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { runStopLabel, statusWord } from "../../../ui-kit/presenters";
import { formatStamp, relativeAge } from "../../../ui-kit/time";
import { BeforeAfterTable } from "./BeforeAfterTable";
import { ChecksByConsequence } from "./ChecksByConsequence";
import { FINAL_PHASES, runStep } from "./failoverShared";
import { fortigatePairUnit, groupChecks } from "./failoverRowModel";
import { ResumeReturn } from "./ResumeReturn";
import { RunReleaseIncident, runIncidentVendor } from "./RunReleaseIncident";
import { useFallbackIncidents } from "./useFallbackIncidents";
import type { SharedIncidents } from "../FailoverIncidentsPanel";
import { resumeHistoryLine } from "./resumeHistoryLine";
import { sessionsCarriedLine } from "./sessionsCarriedLine";
import { runTimesLine } from "./runTimes";

/** The six steps of a failover run, in plain words (the worker's last two steps are one for the reader: the final checks). */
export const RUN_STEPS = ["Pre-checks", "Switch", "Roles confirmed", "Post-checks", "Return", "Final checks"] as const;
/** FortiGate has no return step (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §8): PRECHECK, FAILOVER, CONFIRM, POSTCHECK. */
export const FGT_RUN_STEPS = ["Pre-checks", "Fail over", "Confirm new roles", "Post-checks"] as const;
const FGT_ACTIVE_SENTENCE = ["Failing over - running the pre-checks", "Failing over - sending the switch to the primary",
  "Failing over - waiting for the former secondary to become primary", "Failing over - checking the cluster after the switch"];
/** Amendment A1 sections 7 and 8: a finished FortiGate run has no return step; failing back is a new failover. Words only, no device number. */
const FGT_FAILBACK_NOTE = "The former primary stays secondary and nothing moves back by itself. Failing back is a new failover on the new primary, "
  + "through a new request and approval. It becomes possible once the new secondary's HA uptime is above the margin (300 s by default).";
/** A FortiGate two-member pair (Amendment A1): the confirmation needs both members' own words. */
const FGT_PAIR_CONFIRMING = "Failing over - waiting for the former secondary to answer as primary on its own address and the former primary to agree";
/**
 * The FortiGate step of a run: the worker's state, or its step while FAILING_OVER (FAILING_OVER, then CONFIRMING) and once
 * stopped (the step it stopped in). SWITCHED means the new roles were confirmed; DONE is past the last step.
 */
export function fgtRunStep(state: string, step: string): number {
  if (state === "DONE") return FGT_RUN_STEPS.length;
  const current = state === "STOPPED" || state === "FAILING_OVER" ? step : state;
  if (current === "CONFIRMING") return 2;
  if (current === "FAILING_OVER") return 1;
  if (current === "SWITCHED" || current === "POSTCHECK") return 3;
  return 0;
}
const ACTIVE_SENTENCE = ["Failing over - running the pre-checks", "Failing over - switching", "Failing over - roles confirmed, checking the cluster",
  "Failing over - checking traffic and cluster after the switch", "Failing over - returning the former active to standby", "Failing over - verifying final cluster health"];
const phaseGroups = [
  { key: "pre", title: "Pre-checks", phases: ["pre"] },
  { key: "post", title: "Post-switch checks", phases: ["post"] },
  { key: "final", title: "Final post-checks", phases: FINAL_PHASES },
] as const;

/** The outcome sentence from the run's state and what it says about a device write (the same three cases as before). */
export function runOutcomeSentence(run: CpFailoverRunDetail, vendor?: string, fgtPair = false): string {
  if (run.state === "DONE") return "Failover verified";
  if (vendor === "fortinet" && run.state !== "STOPPED" && run.state !== "PLANNED") {
    const fgtStep = Math.min(fgtRunStep(run.state, run.step), FGT_ACTIVE_SENTENCE.length - 1);
    return fgtPair && fgtStep === 2 ? FGT_PAIR_CONFIRMING : FGT_ACTIVE_SENTENCE[fgtStep];
  }
  if (run.state === "STOPPED") return run.mutationPossible === false ? "Stopped before anything was sent"
    : run.mutationPossible === true ? "Stopped after the switch - action needed"
    : "Stopped - it is not known whether anything was sent; action needed";
  if (run.state === "PLANNED") return "Queued";
  return ACTIVE_SENTENCE[Math.min(runStep(run.state, run.step), ACTIVE_SENTENCE.length - 1)];
}

/**
 * The incident line of a stopped run that may have sent something. With the incidents read (FortiGate and Palo Alto) it says
 * the state in words; without one it is the reference alone, as before. The reference is the run id; the run drops it on release.
 */
function incidentLine(run: CpFailoverRunDetail, read: FailoverIncidents | null): string {
  if (!read || !Array.isArray(read.incidents)) return `Incident: ${run.incidentRef ?? "Not recorded"}`;
  if (read.incidents.some(i => i.incidentRef === run.runId)) return `Incident ${run.runId}: open`;
  return run.incidentRef ? `Incident ${run.incidentRef}: released` : "No open incident (released, or none was recorded)";
}

/** A run asked for a later time that has not begun: its time is a plan, not a start. */
const NOT_STARTED: ReadonlyArray<CpFailoverState> = ["PLANNED"];

const memberName = (unit: CpFailoverUnit, id: string) => unit.members?.find(m => m.device_id === id)?.hostname ?? "Member";

/** The member a check row belongs to: a hostname the row carries, else the unit's masked label, else its observed name; never the raw reference. */
function checkMemberName(unit: CpFailoverUnit, check: CpFailoverCheck): string {
  return check.hostname || unit.maskedMembers?.find(m => m.device_id === check.device_id)?.maskedLabel
    || unit.members?.find(m => m.device_id === check.device_id)?.hostname || "Unknown member";
}

/** The newest observation time among the checks of a group, or null when none of them carries a readable one. */
function newestObservedAt(checks: CpFailoverCheck[]): string | null {
  let best: { iso: string; time: number } | null = null;
  for (const check of checks) {
    const time = check.observedAt ? new Date(check.observedAt).getTime() : NaN;
    if (!Number.isNaN(time) && (!best || time > best.time)) best = { iso: check.observedAt, time };
  }
  return best?.iso ?? null;
}

/**
 * One failover run (REDESIGN section 6): the outcome sentence first, six steps, the facts, then - when stopped - the server's
 * reason, the failed check, the incident and the next action the server offers. Groups of checks only when they have rows.
 */
export function FailoverRunView({ run, unit, onChanged, resumeActions = true, incidents }: { run: CpFailoverRunDetail; unit: CpFailoverUnit; onChanged?: () => void;
  /** False where the run is only read (the history), so a run is never acted on from two places at once. */
  resumeActions?: boolean;
  /** The screen's one read of the incidents, when it hands one down; without it the release button reads once for itself. */
  incidents?: SharedIncidents }) {
  const stopped = run.state === "STOPPED", done = run.state === "DONE";
  // FortiGate and Palo Alto: the run view names the incident's state and offers the release; with no screen read handed down it reads once.
  const incidentVendor = runIncidentVendor(unit.vendor) && stopped && run.mutationPossible !== false && unit.masked !== true;
  const ownIncidents = useFallbackIncidents(incidentVendor && resumeActions && !incidents);
  const incidentsRead = incidents ?? (incidentVendor ? ownIncidents : undefined);
  const fortigate = unit.vendor === "fortinet";
  // A FortiGate run has one write and no return step: its uncertain outcome is the switch's.
  const stopWords = (code: string) => fortigate && code === "OUTCOME_UNCERTAIN"
    ? "The switch command's outcome is uncertain. It is not resent." : runStopLabel(code);
  const steps: readonly string[] = fortigate ? FGT_RUN_STEPS : RUN_STEPS;
  const step = fortigate ? fgtRunStep(run.state, run.step) : runStep(run.state, run.step);
  const failed = run.checks.filter(c => c.blocking && ["FAIL", "UNKNOWN"].includes(c.status));
  // One entry per failing check, naming every member whose row failed.
  const failedText = [...new Set(failed.map(c => c.checkNo))].map(no => {
    const rows = failed.filter(c => c.checkNo === no);
    return `${rows[0].title} · ${statusWord(rows[0].status)} · ${[...new Set(rows.map(c => checkMemberName(unit, c)))].join(", ")}`;
  }).join("; ") || run.failedCheck || "Not evaluated";
  const roles = Object.entries(run.lastConfirmedRoles ?? {});
  const rolesText = roles.map(([id, role]) => `${memberName(unit, id)} ${role.toLowerCase()}`).join(", ");
  const required = run.checks.filter(c => c.blocking);
  const passedRequired = required.filter(c => c.status === "PASS").length;
  const resume = run.resume;
  // Palo Alto's check 6 compares two session counts and blocks, so its run reports that check; the other vendors do not measure continuity.
  const sessionsLine = unit.vendor === "palo_alto" ? sessionsCarriedLine(run.sessionsCarried) : null;
  // The server says the run cannot be resumed because nothing was switched: there is nothing to offer, so nothing is drawn.
  const showResume = resumeActions && Boolean(resume) && !(resume?.refusal === "RESUME_RUN_NOT_ELIGIBLE" && run.mutationPossible === false);
  const resumeOffered = Boolean(resume?.canResume || resume?.state);
  return <Stack spacing={1.5} aria-label="Failover run">
    <Typography role="status" variant="h6" sx={{ fontWeight: 600, color: stopped ? m3.onErrorContainer : undefined }}>{runOutcomeSentence(run, unit.vendor, fortigatePairUnit(unit.vendor, unit.members ?? []))}</Typography>
    <Stepper activeStep={done ? steps.length : Math.min(step, steps.length - 1)} alternativeLabel data-run-steps={fortigate ? "fortigate" : "standard"}>{steps.map((label, index) =>
      <Step key={label} completed={done || index < step}><StepLabel error={stopped && index === Math.min(step, steps.length - 1)}>{label}</StepLabel></Step>)}</Stepper>
    <Typography variant="body2" data-run-facts>
      {NOT_STARTED.includes(run.state) ? "Scheduled for" : "Started"} {formatStamp(run.scheduledFor)}
      {roles.length > 0 && ` · roles last confirmed: ${rolesText}`}
    </Typography>
    <Typography variant="body2" data-testid="run-times">{runTimesLine(run)}</Typography>
    {(line => line && <Typography variant="body2" data-resume-history-line>{line}</Typography>)(resumeHistoryLine(run, RUN_STEPS))}
    {done && <Box data-run-outcome="verified" sx={{ p: 1.5, borderRadius: 1.5, bgcolor: m3.successContainer, color: m3.onSuccessContainer }}>
      <Typography sx={{ fontWeight: 600 }}>Failover verified{rolesText ? ` · roles now ${rolesText}` : ""}</Typography>
      <Typography variant="body2" data-run-sessions>{passedRequired} of {required.length} required checks passed · {sessionsLine ?? "session continuity not evaluated"}</Typography>
      {fortigate && unit.masked !== true && <Typography variant="body2" data-testid="fgt-failback-note">{FGT_FAILBACK_NOTE}</Typography>}
    </Box>}
    {!done && <Typography variant="body2" data-run-sessions sx={{ color: m3.onSurfaceVar }}>{sessionsLine ?? "Session continuity: not evaluated"}</Typography>}
    {stopped && <Stack spacing={0.5} data-run-stopped>
      {run.mutationPossible === false && <Typography>Nothing was sent to a device.</Typography>}
      <Typography>Reason: {run.message ? <><span title={run.message}>{stopWords(run.message)}</span>{!stopWords(run.message).includes(run.message) && <span> · {run.message}</span>}</> : "Unknown"}</Typography>
      <Typography>Failed or unknown check: {failedText}</Typography>
      {run.mutationPossible !== false && <Typography data-run-incident-state>{incidentLine(run, incidentVendor ? incidentsRead?.data ?? null : null)}</Typography>}
      {(run.mutationPossible === false || !resumeOffered) && <Typography variant="body2">Nothing more is sent.</Typography>}
    </Stack>}
    <BeforeAfterTable checks={run.checks} memberName={check => checkMemberName(unit, check)} planned={run.state === "PLANNED"} />
    {phaseGroups.map(group => {
      const checks = run.checks.filter(c => (group.phases as ReadonlyArray<string>).includes(c.phase));
      if (checks.length === 0) return null;
      const grouped = groupChecks(checks, unit.members ?? [], unit.vendor);
      const bad = grouped.blocking.length, unknown = grouped.unknown.length;
      const newest = newestObservedAt(checks);
      return <Box component="details" key={group.key} data-run-group={group.key} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1.5, px: 1.5, py: 0.75 }}>
        <Box component="summary" sx={{ cursor: "pointer" }}><Box component="span" sx={{ fontWeight: 600 }}>{group.title}</Box>
          {` · ${grouped.passed.length} passed, ${bad} failed${unknown ? `, ${unknown} unknown` : ""}`}
          {" · "}{newest ? <span title={formatStamp(newest)} data-run-group-observed>observed {relativeAge(newest)}</span>
            : <span data-run-group-observed>observation time not recorded</span>}</Box>
        <Box sx={{ mt: 1 }}><ChecksByConsequence checks={checks} members={unit.members ?? []} vendor={unit.vendor} /></Box>
      </Box>;
    })}
    {showResume && <ResumeReturn run={run} unit={unit} onChanged={onChanged ?? (() => {})} />}
    {resumeActions && <RunReleaseIncident run={run} unit={unit} onChanged={onChanged} shared={incidentVendor ? incidentsRead : incidents} />}
    <Box component="details" sx={{ color: m3.onSurfaceVar }}>
      <Box component="summary" sx={{ cursor: "pointer", fontSize: 12 }}>Technical details</Box>
      <Typography variant="caption" component="div">Run: {run.runId} · Phase: {run.step}</Typography>
    </Box>
  </Stack>;
}
