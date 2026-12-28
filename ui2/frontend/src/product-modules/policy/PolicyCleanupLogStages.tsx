/**
 * Stage 1 of the two log-backed cleanup runs: removing cell members the usage ledger did not see (and then the objects nothing
 * refers to), and writing a narrower rule above a broad catch-all rule. Later stages use the common gate.
 */
import { useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import {
  approveCleanupStage, type CleanupFlow, type CleanupLogCandidate, type CleanupLogObject, type CleanupNarrowCandidate,
  type CleanupPlannedRule, type CleanupRunAnswer, type CleanupRunDetail, type CleanupUploadedPlan,
} from "./policyCleanupRunApi";
import { UNOBSERVED_COMBINATIONS_WARNING } from "./policyInsightActions";
import { Entries } from "./PolicyRuleTable";
import { logDaysWords, reasonWords } from "./PolicyRuleTightening";

export const isLogFlow = (flow: CleanupFlow) => flow === "LOG_FINDINGS" || flow === "NARROWING";

const ROWS_SHOWN = 200;
const NOT_PROOF = "Not seen in the covered period. This is not proof that the object is unused.";

type Act = (work: () => Promise<CleanupRunAnswer>) => Promise<void>;
interface Props { readonly run: CleanupRunDetail; readonly mayApprove: boolean; readonly busy: boolean; readonly act: Act }

const toggled = (set: Set<string>, id: string, on: boolean) => { const next = new Set(set); if (on) next.add(id); else next.delete(id); return next; };
const listWords = (values: string[] | string) => (typeof values === "string" ? values : values.join(", ")) || "-";

export function LogRunStage(props: Props) {
  const { run } = props;
  if (run.logCandidates) return <MemberStage {...props} candidates={run.logCandidates} objects={run.logObjects ?? []} />;
  if (run.narrowCandidates) {
    return run.narrowingSource === "UPLOADED_LOG" ? <UploadedNarrowStage {...props} candidates={run.narrowCandidates} />
      : <NarrowStage {...props} candidates={run.narrowCandidates} />;
  }
  return null;
}

/** Nothing is ticked in advance: "not seen" is not proof. */
function MemberStage({ run, mayApprove, busy, act, candidates, objects }: Props & { candidates: CleanupLogCandidate[]; objects: CleanupLogObject[] }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const [deleted, setDeleted] = useState<Set<string>>(() => new Set());
  const shown = candidates.slice(0, ROWS_SHOWN);
  const total = run.candidatesTotal ?? candidates.length;
  const key = (ruleId: string, memberId: string) => `${ruleId}\u0000${memberId}`;
  const selections = shown.map((c) => ({
    ruleId: c.ruleId, option: "REMOVE_MEMBER",
    memberIds: [...new Set(c.members.filter((m) => picked.has(key(c.ruleId, m.memberId))).map((m) => m.memberId))],
  })).filter((s) => s.memberIds.length > 0);
  // Choosing an object to delete chooses every removal of its references: it cannot be deleted while a rule names it.
  const chooseObject = (object: CleanupLogObject, on: boolean) => {
    setDeleted((prev) => toggled(prev, object.objectId, on));
    if (!on) return;
    setPicked((prev) => {
      const next = new Set(prev);
      shown.forEach((c) => c.members.filter((m) => object.memberIds.includes(m.memberId)).forEach((m) => next.add(key(c.ruleId, m.memberId))));
      return next;
    });
  };
  const chooseMember = (ruleId: string, memberId: string, on: boolean) => {
    setPicked((prev) => toggled(prev, key(ruleId, memberId), on));
    if (!on) setDeleted((prev) => new Set([...prev].filter((id) => !objects.find((o) => o.objectId === id)?.memberIds.includes(memberId))));
  };
  return (
    <Box sx={{ mt: 1 }} data-cleanup-log-members>
      <Typography variant="caption" display="block">{NOT_PROOF}</Typography>
      {total === 0 && <Typography variant="body2">No unused cell member is offered by the latest stored collection.</Typography>}
      {shown.map((c) => (
        <Box key={c.ruleId} sx={{ my: 0.5 }} data-cleanup-candidate={c.number}>
          <Typography variant="body2">#{c.number} {c.ruleName || "(no name)"}</Typography>
          {c.members.map((m) => (
            <Stack key={`${m.cell}-${m.memberId}`} direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <Checkbox size="small" checked={picked.has(key(c.ruleId, m.memberId))} disabled={!mayApprove}
                inputProps={{ "aria-label": `Remove ${m.memberName} from rule ${c.number}` }}
                onChange={(e) => chooseMember(c.ruleId, m.memberId, e.target.checked)} />
              <Typography variant="caption">{m.cell} · {m.memberName} · not seen on {m.notSeenCoveredDays} of {m.coveredDays} covered days</Typography>
            </Stack>
          ))}
        </Box>
      ))}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more rules are not listed; only listed rules can be approved here.</Typography>}
      {objects.length > 0 && <Typography variant="body2">Objects that can be deleted in stage 2, once no rule names them:</Typography>}
      {objects.slice(0, ROWS_SHOWN).map((o) => (
        <Stack key={o.objectId} direction="row" gap={1} alignItems="center">
          <Checkbox size="small" checked={deleted.has(o.objectId)} disabled={!mayApprove} inputProps={{ "aria-label": `Delete object ${o.objectName}` }}
            onChange={(e) => chooseObject(o, e.target.checked)} />
          <Typography variant="caption">{o.objectName} · named by {o.ruleCount} rules</Typography>
        </Stack>
      ))}
      {objects.length > ROWS_SHOWN && <Typography variant="body2">+{objects.length - ROWS_SHOWN} more objects are not listed.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections, objectIds: [...deleted] }))}>
          Approve stage 1 ({selections.length} rules)
        </Button>
      )}
    </Box>
  );
}

function NarrowStage({ run, mayApprove, busy, act, candidates }: Props & { candidates: CleanupNarrowCandidate[] }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const shown = candidates.slice(0, ROWS_SHOWN);
  const total = run.candidatesTotal ?? candidates.length;
  const selections = shown.filter((c) => picked.has(c.ruleId)).map((c) => ({ ruleId: c.ruleId, option: "NARROW_RULE" }));
  return (
    <Box sx={{ mt: 1 }} data-cleanup-narrow>
      <Typography variant="caption" display="block">
        Stage 1 writes a narrower rule directly above the broad rule. The broad rule stays enabled and logging; any hit or logged flow on it holds the run.
      </Typography>
      {total === 0 && <Typography variant="body2">No broad rule can be narrowed from the latest stored collection.</Typography>}
      {shown.map((c) => (
        <Stack key={c.ruleId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-candidate={c.number}>
          <Checkbox size="small" checked={picked.has(c.ruleId)} disabled={!mayApprove} inputProps={{ "aria-label": `Narrow rule ${c.number}` }}
            onChange={(e) => setPicked((prev) => toggled(prev, c.ruleId, e.target.checked))} />
          <Typography variant="body2" sx={{ minWidth: 240 }}>#{c.number} {c.ruleName || "(no name)"}</Typography>
          <Typography variant="caption">
            observed {c.observedDays ?? "UNKNOWN"} days
            {c.cells.map((cell) => ` · ${cell.cell}: ${[listWords(cell.objectNames), listWords(cell.entries)].filter((t) => t !== "-").join(", ") || "-"}`).join("")}
          </Typography>
          {c.mayAllowUnobserved !== false && <Alert severity="warning" sx={{ width: "100%" }}>{UNOBSERVED_COMBINATIONS_WARNING}</Alert>}
        </Stack>
      ))}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more rules are not listed; only listed rules can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections }))}>
          Approve stage 1 ({selections.length} rules)
        </Button>
      )}
    </Box>
  );
}

/** Why the stored choice of an uploaded-log run can no longer be used (closed words of the server). */
const STALE_WORDS: Readonly<Record<string, string>> = {
  ANALYSIS_DELETED: "The stored choice was deleted.",
  ANALYSIS_CHANGED: "The stored choice is not the one this run was started with.",
  BROAD_RULE_GONE: "The broad rule is no longer in the stored policy.",
  DISABLED_RULE: "The broad rule is now disabled.",
  TIMED_RULE: "The broad rule now has a time limit.",
  OBJECTS_NOT_RESOLVED: "The objects of the broad rule cannot be resolved, so a change of them would not be seen.",
  RULE_CHANGED: "The broad rule or its objects changed since the analysis.",
};
const PLAN_WARNING_WORDS: Readonly<Record<string, string>> = {
  NOT_PROOF_OF_UNUSED: "Traffic that is not in the log is not proven to be unused.",
  PARTIAL_COVERAGE: "Part of the observed traffic is left out: the planned rules do not allow it.",
};
const OBSERVATION_WORDS: Readonly<Record<string, string>> = {
  CREATED_OBSERVED: "Every planned rule was seen on the firewall.",
  NOT_OBSERVED_YET: "Not every planned rule is seen yet.",
  DRIFTED: "A rule that was not planned is directly above the broad rule.",
  AMBIGUOUS: "A planned rule is there more than once.",
};
const planWarningWords = (code: string) => PLAN_WARNING_WORDS[code] ?? reasonWords(code);

function PlanWarnings({ codes }: { readonly codes: string[] }) {
  if (codes.length === 0) return null;
  return (
    <Box component="ul" aria-label="Warnings of the planned rules" sx={{ m: 0, pl: 2.5 }}>
      {codes.map((code) => <li key={code}><Typography variant="body2">{planWarningWords(code)}</Typography></li>)}
    </Box>
  );
}

function PlannedRules({ rules }: { readonly rules: CleanupPlannedRule[] }) {
  return (
    <Box sx={{ overflowX: "auto" }}>
      <Table size="small" aria-label="Planned rules">
        <TableHead><TableRow>{["#", "Source", "Destination", "Service"].map((t) => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
        <TableBody>
          {rules.map((r) => (
            <TableRow key={r.position}>
              <TableCell>{r.position}</TableCell>
              {([["source", r.source], ["destination", r.destination], ["service", r.service]] as const).map(([word, cell]) => (
                <TableCell key={word} sx={{ overflowWrap: "anywhere", verticalAlign: "top" }}>
                  {cell?.length ? <Entries values={cell} label={`${word} of planned rule ${r.position}`} /> : "-"}
                </TableCell>
              ))}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Box>
  );
}

/** The one broad rule of a run over an uploaded log. Every planned rule is exact, so there is no unobserved warning. */
function UploadedNarrowStage({ run, mayApprove, busy, act, candidates }: Props & { candidates: CleanupNarrowCandidate[] }) {
  const stale = Object.keys(run.excluded ?? {});
  return (
    <Box sx={{ mt: 1 }} data-cleanup-uploaded>
      <Typography variant="caption" display="block">
        Stage 1 plans new rules directly above the broad rule, from an uploaded log. An administrator adds them by hand. The broad rule stays enabled.
      </Typography>
      {candidates.length === 0 && (
        <Alert severity="warning">
          This choice can no longer be used. {stale.map((code) => STALE_WORDS[code] ?? "The reason is unknown.").join(" ")} Run a new analysis of the log and send it again.
        </Alert>
      )}
      {candidates.map((c) => (
        <Box key={c.ruleId} data-cleanup-candidate={c.number}>
          <Typography variant="body2">#{c.number} {c.ruleName || "(no name)"}</Typography>
          <Typography variant="body2">{logDaysWords(c.observedDays)}</Typography>
          <Typography variant="caption" display="block">
            {c.coveredRelations ?? "UNKNOWN"} observed source, destination and port combinations covered
            {" "}· {c.leftOutRelations ?? "UNKNOWN"} left out
          </Typography>
          <PlanWarnings codes={c.warnings ?? []} />
          {c.operatorReason && <Typography variant="body2">Reason given: {c.operatorReason}</Typography>}
          <PlannedRules rules={c.plannedRules ?? []} />
          {mayApprove && (
            <Button sx={{ mt: 1 }} variant="contained" disabled={busy}
              onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections: [{ ruleId: c.ruleId, option: "NARROW_RULE" }] }))}>
              Approve stage 1 (1 rule)
            </Button>
          )}
        </Box>
      ))}
    </Box>
  );
}

/** After the approval: the planned rules and how many of them a later collection showed. */
export function UploadedPlan({ plan }: { readonly plan: CleanupUploadedPlan }) {
  return (
    <Box sx={{ mt: 1 }} data-cleanup-uploaded-plan>
      <Typography variant="body2">
        #{plan.number} {plan.ruleName || "(no name)"}: {plan.observedRules.found} of {plan.observedRules.planned} new rules seen on the firewall
      </Typography>
      <Typography variant="body2">{OBSERVATION_WORDS[plan.observation] ?? "Observation unknown."}</Typography>
      <PlanWarnings codes={plan.warnings ?? []} />
      {plan.operatorReason && <Typography variant="body2">Reason given: {plan.operatorReason}</Typography>}
      {plan.operatorReasonState && (
        <Typography variant="body2">The reason can no longer be read. {STALE_WORDS[plan.operatorReasonState] ?? ""}</Typography>
      )}
      <PlannedRules rules={plan.plannedRules ?? []} />
    </Box>
  );
}
