import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../auth/apiClient";
import {
  approveCleanupStage, closeCleanupRun, generateCleanupReport, getCleanupRun, listCleanupRuns, startCleanupRun,
  type CleanupCandidate, type CleanupFlow, type CleanupGateRow, type CleanupOption, type CleanupRunAnswer,
  type CleanupRunDetail, type CleanupRunList,
} from "./policyCleanupRunApi";

/** The most rules one screen lists; the rest is counted ("+N more"), never silently dropped. */
export const CLEANUP_ROWS_SHOWN = 200;

const FLOW_WORDS: Record<CleanupFlow, string> = { UNUSED: "Unused rules (disable, wait, delete)", LONG_DISABLED: "Long-disabled rules (delete)" };
const OPTION_WORDS: Record<CleanupOption, string> = { DISABLE_RULE: "Disable, then delete", DELETE_RULE: "Delete now", KEEP_WITH_REASON: "Keep (with reason)" };
const PHASE_WORDS: Record<string, string> = {
  SELECTION: "Choose the rules of stage 1",
  WAITING_OBSERVATION: "Waiting for a complete policy collection to show the change",
  WAITING_PERIOD: "The change is observed; the waiting period is running",
  GATE_READY: "The next stage can be reviewed",
  CLOSED_COMPLETE: "Closed: every change observed",
  CLOSED_PARTIAL: "Closed: part of the run observed",
  CANCELLED: "Cancelled",
};
const WARNING_WORDS: Record<string, string> = {
  SEEN_IN_LOGS: "Seen in traffic logs",
  CP_LOG_RETENTION: "Traffic logs may not cover the whole period",
  FIRST_COLLECTION: "Disabled since before the first collection",
};
const EXCLUDED_WORDS: Record<string, string> = {
  TIMED_RULE: "timed rules", UNDER_OBSERVATION: "still under observation", OBSERVATION_UNKNOWN: "observation unknown",
  NO_COUNTER: "no hit counter returned", DISABLED_RULE: "disabled rules", YOUNGER_THAN_THRESHOLD: "disabled for fewer days",
  DISABLED_SINCE_UNKNOWN: "disabled-since unknown",
};

const words = (code: string | null | undefined) => (code ? code.replace(/_/g, " ").toLowerCase() : "unknown");
const day = (at: string | null | undefined) => (at ? at.slice(0, 10) : "UNKNOWN");
const hitsWords = (hits: number | null | undefined, lastHit: string | null | undefined) =>
  `hits ${hits ?? "UNKNOWN"} · last hit ${lastHit ? day(lastHit) : "none recorded"}`;

function errorWords(err: unknown): string {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { message?: string; code?: string };
  return body.message ?? body.code ?? `request failed${e?.status ? ` (status ${e.status})` : ""}`;
}

export function PolicyCleanupRunsPanel({ policyId }: { policyId: string }) {
  const [list, setList] = useState<CleanupRunList | null>(null);
  const [answer, setAnswer] = useState<CleanupRunAnswer | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [flow, setFlow] = useState<CleanupFlow>("UNUSED");
  const [thresholdText, setThresholdText] = useState("");
  const [waitText, setWaitText] = useState("");

  const loadList = useCallback(() => {
    listCleanupRuns(policyId).then(setList).catch((e) => setError(errorWords(e)));
  }, [policyId]);
  useEffect(() => { setList(null); setAnswer(null); setError(""); loadList(); }, [loadList]);

  const act = async (work: () => Promise<CleanupRunAnswer>) => {
    setBusy(true);
    setError("");
    try {
      setAnswer(await work());
      loadList();
    } catch (e) {
      setError(errorWords(e));
    } finally {
      setBusy(false);
    }
  };

  const defaults = list?.cleanupRunDefaults;
  const threshold = Number(thresholdText || (flow === "UNUSED" ? defaults?.unusedThresholdDays : defaults?.disabledCleanupDays));
  const wait = Number(waitText || defaults?.waitDays);
  const minimum = flow === "UNUSED" ? defaults?.minimumUnusedDays ?? 90 : 1;
  const flowOff = flow === "LONG_DISABLED" && defaults?.disabledCleanupEnabled === false;
  const startable = !flowOff && Number.isInteger(threshold) && threshold >= minimum && threshold <= 3650 && Number.isInteger(wait) && wait >= 1 && wait <= 90;

  return (
    <Box data-cleanup-runs sx={{ mb: 2, p: 1.5, border: 1, borderColor: "divider", borderRadius: 1 }}>
      <Typography variant="subtitle1" component="h3">Cleanup runs</Typography>
      <Typography variant="caption" display="block">
        A run records approvals and what later collections show. Overwatch does not change any firewall or management server.
      </Typography>
      {error && <Typography role="alert" variant="body2" color="error">{error}</Typography>}
      {!list && !error && <Typography role="status" variant="body2">Loading cleanup runs…</Typography>}
      {list && (
        <Box sx={{ my: 1 }}>
          <Typography variant="caption" display="block">{list.cleanupRunsNote}</Typography>
          {list.cleanupRuns.length === 0 && <Typography variant="body2">No cleanup run is stored for this policy.</Typography>}
          {list.cleanupRuns.map((r) => (
            <Stack key={r.runId} direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <Typography variant="body2">
                {FLOW_WORDS[r.flow] ?? words(r.flow)} · {words(r.runState)} · over {r.thresholdDays} days · started {day(r.createdAt)}
              </Typography>
              <Button size="small" data-open-cleanup-run={r.runId} disabled={busy} onClick={() => void act(() => getCleanupRun(r.runId))}>Open</Button>
            </Stack>
          ))}
        </Box>
      )}
      {list?.may_write && defaults && (
        <Stack direction="row" gap={1} flexWrap="wrap" alignItems="flex-start" sx={{ my: 1 }}>
          <TextField select size="small" label="Flow" value={flow} sx={{ minWidth: 280 }}
            onChange={(e) => { setFlow(e.target.value as CleanupFlow); setThresholdText(""); }}>
            <MenuItem value="UNUSED">{FLOW_WORDS.UNUSED}</MenuItem>
            <MenuItem value="LONG_DISABLED">{FLOW_WORDS.LONG_DISABLED}</MenuItem>
          </TextField>
          <TextField size="small" type="number" label={flow === "UNUSED" ? "Unused for at least (days)" : "Disabled for at least (days)"}
            value={thresholdText || String(threshold)} onChange={(e) => setThresholdText(e.target.value)}
            helperText={`${minimum} to 3650`} />
          {flow === "UNUSED" && (
            <TextField size="small" type="number" label="Wait between stages (days)" value={waitText || String(wait)}
              onChange={(e) => setWaitText(e.target.value)} helperText="1 to 90" />
          )}
          <Button variant="outlined" disabled={busy || !startable} data-start-cleanup-run
            onClick={() => void act(() => startCleanupRun(policyId, { flow, thresholdDays: threshold, waitDays: wait }))}>Start run</Button>
          {flowOff && <Typography variant="body2" role="status">Cleanup of long-disabled rules is switched off in the policy settings.</Typography>}
        </Stack>
      )}
      {answer && <CleanupRunView key={`${answer.cleanupRun.runId}-${answer.cleanupRun.steps.length}`} answer={answer} busy={busy} act={act} />}
    </Box>
  );
}

function CleanupRunView({ answer, busy, act }: { answer: CleanupRunAnswer; busy: boolean; act: (work: () => Promise<CleanupRunAnswer>) => Promise<void> }) {
  const run = answer.cleanupRun;
  const closed = run.runState.startsWith("CLOSED") || run.runState === "CANCELLED";
  const [reason, setReason] = useState("");
  const approvedStages = run.steps.filter((s) => s.kind === "ACTION").map((s) => s.stage as number);
  const reports = run.steps.filter((s) => s.reportSha256);
  const reported = (stage: number) => reports.some((s) => s.kind === "REPORT" && s.stage === stage);
  return (
    <Box data-cleanup-run={run.runId} sx={{ mt: 1, pt: 1, borderTop: 1, borderColor: "divider" }}>
      <Typography variant="subtitle2">{FLOW_WORDS[run.flow] ?? words(run.flow)}: {PHASE_WORDS[run.phase] ?? words(run.phase)}</Typography>
      <Typography variant="caption" display="block">
        Over {run.thresholdDays} days · wait {run.waitDays} days · evidence collected {day(run.evidenceCollectedAt)}
        {run.evidenceComplete === false ? " (collection incomplete: nothing is concluded from it)" : ""}
      </Typography>
      <Typography variant="body2" data-cleanup-statement>{run.statement}</Typography>
      {answer.report && !answer.report.recorded && answer.report.errorCode && (
        <Typography role="alert" variant="body2">The report was not built ({answer.report.errorCode}). The approval stands; generate it again below.</Typography>
      )}
      {run.excluded && (
        <Typography variant="caption" display="block" data-cleanup-excluded>
          Not offered: {Object.entries(run.excluded).map(([k, n]) => `${n} ${EXCLUDED_WORDS[k] ?? words(k)}`).join(" · ")}
        </Typography>
      )}
      {run.candidates && <CandidateStage run={run} candidates={run.candidates} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {run.gate && !closed && <GateStage run={run} gate={run.gate} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      <Box sx={{ mt: 1 }}>
        {reports.map((s) => (
          <Typography key={s.seq} variant="caption" display="block">
            {s.kind === "FINAL_REPORT" ? "Final report" : `Report.${s.stage}`} recorded {day(s.occurredAt)} · SHA-256 {s.reportSha256?.slice(0, 12)}… (download from Reports)
          </Typography>
        ))}
        {answer.may_write && (
          <Stack direction="row" gap={1} flexWrap="wrap">
            {[0, ...approvedStages].filter((stage) => !reported(stage)).map((stage) => (
              <Button key={stage} size="small" disabled={busy} onClick={() => void act(() => generateCleanupReport(run.runId, stage))}>Generate Report.{stage}</Button>
            ))}
            {closed && approvedStages.length > 0 && !reports.some((s) => s.kind === "FINAL_REPORT") && (
              <Button size="small" disabled={busy} onClick={() => void act(() => generateCleanupReport(run.runId, "final"))}>Generate final report</Button>
            )}
          </Stack>
        )}
      </Box>
      {answer.may_write && !closed && (
        <Stack direction="row" gap={1} flexWrap="wrap" alignItems="flex-start" sx={{ mt: 1 }}>
          <TextField size="small" label="Reason to close or cancel" value={reason} onChange={(e) => setReason(e.target.value)} sx={{ minWidth: 320 }}
            helperText="10 to 2000 characters; needed unless every change is observed" />
          <Button size="small" variant="outlined" disabled={busy} onClick={() => void act(() => closeCleanupRun(run.runId, reason))}>
            {approvedStages.length === 0 ? "Cancel run" : "Close run"}
          </Button>
        </Stack>
      )}
    </Box>
  );
}

type Act = (work: () => Promise<CleanupRunAnswer>) => Promise<void>;

function CandidateStage({ run, candidates, mayApprove, busy, act }: { run: CleanupRunDetail; candidates: CleanupCandidate[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const shown = candidates.slice(0, CLEANUP_ROWS_SHOWN);
  const [picked, setPicked] = useState<Set<string>>(() => new Set(shown.filter((c) => c.preselected).map((c) => c.ruleId)));
  const [options, setOptions] = useState<Record<string, CleanupOption>>({});
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const total = run.candidatesTotal ?? candidates.length;
  const selections = shown.filter((c) => picked.has(c.ruleId)).map((c) => {
    const option = options[c.ruleId] ?? c.defaultOption;
    return { ruleId: c.ruleId, option, ...(option === "KEEP_WITH_REASON" ? { reason: reasons[c.ruleId] ?? "" } : {}) };
  });
  const reasonMissing = selections.some((s) => s.option === "KEEP_WITH_REASON" && (s.reason ?? "").trim().length < 10);
  return (
    <Box sx={{ mt: 1 }}>
      {total === 0 && <Typography variant="body2">No rule is offered by the latest stored collection.</Typography>}
      {shown.map((c) => {
        const option = options[c.ruleId] ?? c.defaultOption;
        return (
          <Stack key={c.ruleId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-candidate={c.number}>
            <Checkbox size="small" checked={picked.has(c.ruleId)} disabled={!mayApprove}
              inputProps={{ "aria-label": `Select rule ${c.number}` }}
              onChange={(e) => setPicked((prev) => { const next = new Set(prev); if (e.target.checked) next.add(c.ruleId); else next.delete(c.ruleId); return next; })} />
            <Typography variant="body2" sx={{ minWidth: 240 }}>#{c.number} {c.ruleName || "(no name)"}</Typography>
            <Typography variant="caption">
              {run.flow === "UNUSED"
                ? `${hitsWords(c.hits, c.lastHit)} · observed ${c.observedDays ?? "UNKNOWN"} days · logs ${words(c.logWord)}`
                : c.disabledSinceState === "OBSERVED" ? `disabled ${c.observedDisabledDays ?? "UNKNOWN"} days` : "disabled-since not observed"}
              {c.warnings.map((w) => ` · ${WARNING_WORDS[w] ?? words(w)}`).join("")}
            </Typography>
            <TextField select size="small" value={option} disabled={!mayApprove} sx={{ minWidth: 200 }} inputProps={{ "aria-label": `Option for rule ${c.number}` }}
              onChange={(e) => setOptions((prev) => ({ ...prev, [c.ruleId]: e.target.value as CleanupOption }))}>
              {c.options.map((o) => <MenuItem key={o} value={o}>{OPTION_WORDS[o] ?? words(o)}</MenuItem>)}
            </TextField>
            {option === "KEEP_WITH_REASON" && picked.has(c.ruleId) && (
              <TextField size="small" label={`Reason for rule ${c.number}`} value={reasons[c.ruleId] ?? ""}
                onChange={(e) => setReasons((prev) => ({ ...prev, [c.ruleId]: e.target.value }))} helperText="At least 10 characters" />
            )}
            {option === "DELETE_RULE" && run.flow === "UNUSED" && <Typography variant="caption" color="warning.main">Warning: deleted without the disable stage.</Typography>}
          </Stack>
        );
      })}
      {total > shown.length && <Typography variant="body2" data-cleanup-more>+{total - shown.length} more eligible rules are not listed; only listed rules can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0 || reasonMissing}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections }))}>
          Approve stage 1 ({selections.length} rules)
        </Button>
      )}
    </Box>
  );
}

function GateStage({ run, gate, mayApprove, busy, act }: { run: CleanupRunDetail; gate: CleanupGateRow[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const [left, setLeft] = useState<Set<string>>(() => new Set());
  const [overrides, setOverrides] = useState<Record<string, string>>({});
  const [overriding, setOverriding] = useState<Set<string>>(() => new Set());
  const shown = gate.slice(0, CLEANUP_ROWS_SHOWN);
  const passing = gate.filter((g) => g.result === "PASS" && !left.has(g.itemId)).length;
  const overridden = gate.filter((g) => overriding.has(g.itemId));
  const reasonMissing = overridden.some((g) => (overrides[g.itemId] ?? "").trim().length < 10);
  const toggle = (set: Set<string>, id: string, on: boolean) => { const next = new Set(set); if (on) next.add(id); else next.delete(id); return next; };
  return (
    <Box sx={{ mt: 1 }} data-cleanup-gate>
      <Typography variant="body2">Stage 2 gate: a held rule is left out unless you override it with a reason.</Typography>
      {shown.map((g) => (
        <Stack key={g.itemId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-gate-row={g.number}>
          <Typography variant="body2" sx={{ minWidth: 240 }}>#{g.number} {g.ruleName || "(no name)"}</Typography>
          <Typography variant="body2" data-cleanup-gate-result={g.result}>{g.result}{g.reason ? `: ${words(g.reason)}` : ""}</Typography>
          <Typography variant="caption">
            {hitsWords(g.hits, g.lastHit)}{g.note ? ` · ${words(g.note)}` : ""}{g.earliestNextStage ? ` · earliest next stage ${day(g.earliestNextStage)}` : ""}
          </Typography>
          {mayApprove && g.result === "PASS" && (
            <Checkbox size="small" checked={!left.has(g.itemId)} inputProps={{ "aria-label": `Include rule ${g.number}` }}
              onChange={(e) => setLeft((prev) => toggle(prev, g.itemId, !e.target.checked))} />
          )}
          {mayApprove && g.result !== "PASS" && g.overridable && (
            <>
              <Checkbox size="small" checked={overriding.has(g.itemId)} inputProps={{ "aria-label": `Override rule ${g.number}` }}
                onChange={(e) => setOverriding((prev) => toggle(prev, g.itemId, e.target.checked))} />
              {overriding.has(g.itemId) && (
                <TextField size="small" label={`Override reason for rule ${g.number}`} value={overrides[g.itemId] ?? ""}
                  onChange={(e) => setOverrides((prev) => ({ ...prev, [g.itemId]: e.target.value }))} helperText="At least 10 characters" />
              )}
            </>
          )}
        </Stack>
      ))}
      {gate.length > shown.length && <Typography variant="body2">+{gate.length - shown.length} more rules of this gate are not listed.</Typography>}
      {mayApprove && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || reasonMissing || passing + overridden.length === 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, {
            stage: 2,
            overrides: overridden.map((g) => ({ itemId: g.itemId, reason: overrides[g.itemId] })),
            excludeItemIds: [...left],
          }))}>
          Approve stage 2: delete {passing + overridden.length} rules
        </Button>
      )}
    </Box>
  );
}
