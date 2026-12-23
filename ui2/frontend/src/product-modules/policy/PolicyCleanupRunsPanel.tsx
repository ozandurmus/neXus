import { Fragment, useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../auth/apiClient";
import {
  approveCleanupStage, closeCleanupRun, generateCleanupReport, getCleanupRun, getCleanupVendorScript, listCleanupRuns, startCleanupRun,
  type CleanupCandidate, type CleanupFlow, type CleanupGateRow, type CleanupGroup, type CleanupOption, type CleanupRunAnswer,
  type CleanupRunDetail, type CleanupRunList, type CleanupVendorScript,
} from "./policyCleanupRunApi";
import { isLogFlow, LogRunStage } from "./PolicyCleanupLogStages";
import { isObjectFlow, ObjectRunStages } from "./PolicyCleanupObjectStages";
import { SCHEDULE_EXTENSION_NOTICE } from "./policyInsightActions";

/** The most rules one screen lists; the rest is counted ("+N more"), never silently dropped. */
export const CLEANUP_ROWS_SHOWN = 200;

const FLOW_WORDS: Record<CleanupFlow, string> = {
  UNUSED: "Unused rules (disable, wait, delete)", LONG_DISABLED: "Long-disabled rules (delete)",
  TIMED: "Timed rules (expired: disable, wait, delete)", SHADOWED: "Shadowed rules (delete, disable or move above)",
  CONSOLIDATION: "Rule consolidation (merge, disable, delete)",
  UNUSED_OBJECTS: "Unused objects (delete, then released members)",
  DUPLICATE_OBJECTS: "Duplicate objects (replace, then delete)",
  LOG_FINDINGS: "Unused members from logs (remove, then delete objects)",
  NARROWING: "Catch-all narrowing from logs (narrower rule, disable, delete)",
};
/** Flows that are offered by an age in days. */
const hasThreshold = (flow: CleanupFlow) => flow !== "SHADOWED" && flow !== "CONSOLIDATION" && !isObjectFlow(flow) && !isLogFlow(flow);
const OPTION_WORDS: Record<CleanupOption, string> = {
  REMOVE_OBJECT: "Delete the object", CONSOLIDATE_OBJECT: "Replace and delete",
  REMOVE_MEMBER: "Remove members", NARROW_RULE: "Write a narrower rule above",
  DISABLE_RULE: "Disable, then delete", DELETE_RULE: "Delete now", REORDER_RULE: "Move above", KEEP_WITH_REASON: "Keep (with reason)",
};
const THRESHOLD_LABEL: Record<CleanupFlow, string> = {
  UNUSED: "Unused for at least (days)", LONG_DISABLED: "Disabled for at least (days)", TIMED: "Expiring within (days)", SHADOWED: "",
  CONSOLIDATION: "", UNUSED_OBJECTS: "", DUPLICATE_OBJECTS: "", LOG_FINDINGS: "", NARROWING: "",
};
const SUB_KINDS = ["EXPIRED", "EXPIRING_14D", "BOUNDED", "OPEN_ENDED_RECURRING", "SCHEDULE_UNKNOWN"];
const subKindWords = (subKind: string, days: number | null) => ({
  EXPIRED: "Expired", EXPIRING_14D: `Expiring within ${days ?? "UNKNOWN"} days`, BOUNDED: `Ends after more than ${days ?? "UNKNOWN"} days`,
  OPEN_ENDED_RECURRING: "Open-ended recurring", SCHEDULE_UNKNOWN: "Schedule unknown",
} as Record<string, string>)[subKind] ?? words(subKind);
const CATEGORY_WORDS: Record<string, string> = { REDUNDANT: "Redundant", CONFLICT: "Conflict", PARTIAL: "Partly shadowed" };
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
  NO_HIT_RECORDED: "No hit recorded by the management server, never pre-selected",
  SCHEDULE_NOT_ENDED: "Schedule has not ended yet: disabling or deleting changes behaviour immediately",
  SCHEDULE_ACTIVE: "Schedule is active or upcoming: disabling or deleting changes behaviour",
  SCHEDULE_UNKNOWN: "The schedule could not be read",
  CONFLICT_INTENT: "The rule expresses an intent that was never enforced",
  PARTIAL_OVERLAP: "Removing it changes behaviour for the part no earlier rule covers",
  SHADOWED_BUT_HIT: "Shadowed but hit: held unless you give a reason",
};
const EXCLUDED_WORDS: Record<string, string> = {
  TIMED_RULE: "timed rules",
  UNDER_OBSERVATION: "with no hit recorded, no date showing the age and watched for too few days",
  OBSERVATION_UNKNOWN: "with no hit recorded, no date showing the age and unreadable watch days",
  NO_COUNTER: "no hit counter returned", DISABLED_RULE: "disabled rules", YOUNGER_THAN_THRESHOLD: "disabled for fewer days",
  DISABLED_SINCE_UNKNOWN: "disabled-since unknown", NOT_EVALUABLE: "rules whose shadowing could not be decided",
  TIME_NOT_COLLECTED: "rules whose time column was not collected", NEGATED_CELL: "rules with a negated cell",
  NOT_READABLE: "rules that could not be read", EFFECT_NOT_ESTABLISHED: "rules whose full effect is unknown",
  APPLY_LAYER: "apply-layer rules", STATE_UNKNOWN: "rules of unknown state",
  CROSSING_NOT_PROVEN: "groups whose placement is not proven", MEMBER_ALREADY_COVERED: "groups with an already covered rule",
  BUDGET: "groups not evaluated (work limit)",
  LAST_MEMBER: "cells where every member is unseen (the last member is never removed)",
  OBJECT_NOT_OFFERED: "objects with a reference that cannot be removed",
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
  const [scopeRef, setScopeRef] = useState("");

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
  const scopes = list?.objectScopes ?? [];
  const threshold = Number(thresholdText || (flow === "UNUSED" ? defaults?.unusedThresholdDays
    : flow === "TIMED" ? defaults?.expiringHorizonDays : defaults?.disabledCleanupDays));
  const wait = Number(waitText || defaults?.waitDays);
  const minimum = flow === "UNUSED" ? defaults?.minimumUnusedDays ?? 90 : 1;
  const narrowingLocked = flow === "NARROWING" && defaults?.narrowingAvailable !== true;
  const flowOff = flow === "LONG_DISABLED" && defaults?.disabledCleanupEnabled === false;
  const maximum = flow === "TIMED" ? 90 : 3650;
  const thresholdFits = !hasThreshold(flow) || (Number.isInteger(threshold) && threshold >= minimum && threshold <= maximum);
  const startable = !flowOff && !narrowingLocked && thresholdFits && Number.isInteger(wait) && wait >= 1 && wait <= 90;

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
                {FLOW_WORDS[r.flow] ?? words(r.flow)} · {words(r.runState)}{thresholdWords(r.flow, r.thresholdDays)} · started {day(r.createdAt)}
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
            <MenuItem value="TIMED">{FLOW_WORDS.TIMED}</MenuItem>
            <MenuItem value="SHADOWED">{FLOW_WORDS.SHADOWED}</MenuItem>
            <MenuItem value="CONSOLIDATION">{FLOW_WORDS.CONSOLIDATION}</MenuItem>
            <MenuItem value="UNUSED_OBJECTS">{FLOW_WORDS.UNUSED_OBJECTS}</MenuItem>
            <MenuItem value="DUPLICATE_OBJECTS">{FLOW_WORDS.DUPLICATE_OBJECTS}</MenuItem>
            <MenuItem value="LOG_FINDINGS">{FLOW_WORDS.LOG_FINDINGS}</MenuItem>
            <MenuItem value="NARROWING">{FLOW_WORDS.NARROWING}</MenuItem>
          </TextField>
          {isObjectFlow(flow) && scopes.length > 1 && (
            <TextField select size="small" label="Object scope" value={scopeRef} sx={{ minWidth: 220 }} SelectProps={{ displayEmpty: true }}
              InputLabelProps={{ shrink: true }} onChange={(e) => setScopeRef(e.target.value)}>
              <MenuItem value="">This package's device group</MenuItem>
              {scopes.map((s) => <MenuItem key={s.scopeRef} value={s.scopeRef}>{s.scopeName}</MenuItem>)}
            </TextField>
          )}
          {hasThreshold(flow) && (
            <TextField size="small" type="number" label={THRESHOLD_LABEL[flow]}
              value={thresholdText || String(threshold)} onChange={(e) => setThresholdText(e.target.value)}
              helperText={`${minimum} to ${maximum}`} />
          )}
          {flow !== "LONG_DISABLED" && !isObjectFlow(flow) && (
            <TextField size="small" type="number" label="Wait between stages (days)" value={waitText || String(wait)}
              onChange={(e) => setWaitText(e.target.value)} helperText="1 to 90" />
          )}
          <Button variant="outlined" disabled={busy || !startable} data-start-cleanup-run
            onClick={() => void act(() => startCleanupRun(policyId, {
              flow, ...(hasThreshold(flow) ? { thresholdDays: threshold } : {}), waitDays: wait,
              ...(isObjectFlow(flow) && scopeRef ? { scopeRef } : {}),
            }))}>Start run</Button>
          {narrowingLocked && (
            <Typography variant="body2" role="status">Narrowing is offered only after the usage ledger is validated in the real environment.</Typography>
          )}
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
        {isObjectFlow(run.flow) ? `Scope ${run.scopeName ?? "UNKNOWN"}` : `Wait ${run.waitDays} days`}{thresholdWords(run.flow, run.thresholdDays)} · evidence collected {day(run.evidenceCollectedAt)}
        {run.evidenceComplete === false ? " (collection incomplete: nothing is concluded from it)" : ""}
      </Typography>
      <Typography variant="body2" data-cleanup-statement>{run.statement}</Typography>
      {answer.report && !answer.report.recorded && answer.report.errorCode && (
        <Typography role="alert" variant="body2">The report was not built ({answer.report.errorCode}). The approval stands; generate it again below.</Typography>
      )}
      {run.excluded && !isObjectFlow(run.flow) && (
        <Typography variant="caption" display="block" data-cleanup-excluded>
          Not offered: {Object.entries(run.excluded).map(([k, n]) => `${n} ${EXCLUDED_WORDS[k] ?? words(k)}`).join(" · ")}
        </Typography>
      )}
      {run.candidates && <CandidateStage run={run} candidates={run.candidates} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {isLogFlow(run.flow) && !closed && <LogRunStage run={run} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {run.groups && <GroupStage run={run} groups={run.groups} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {run.gate && !closed && !isObjectFlow(run.flow) && <GateStage run={run} gate={run.gate} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {isObjectFlow(run.flow) && <ObjectRunStages run={run} closed={closed} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {run.steps.map((s) => s.summary?.movePreview && (
        <Typography key={`preview-${s.seq}`} variant="caption" display="block" data-cleanup-move-preview>
          Stacked preview of the partly shadowed moves: {words(s.summary.movePreview.packageVerdict)} · {s.summary.movePreview.moves} moves,
          {" "}{s.summary.movePreview.notProven} not proven when stacked
        </Typography>
      ))}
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
      {answer.may_write && !closed && approvedStages.length > 0 && <VendorScript run={run} stage={Math.max(...approvedStages)} />}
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

const OMITTED_WORDS: Record<string, string> = {
  NEW_RULE_NOT_SCRIPTED: "a new rule is written by hand from the report",
  NOT_IN_COLLECTION: "not found in the latest collection",
  CHANGED_SINCE_APPROVAL: "changed since the approval (it may already be applied)",
  NOT_AN_ACCESS_RULE: "not an access rule",
  RULE_UID_UNKNOWN: "rule identifier unknown",
  LAYER_UNKNOWN: "layer unknown",
  VALUE_NOT_SAFE_TO_QUOTE: "a name holds a quote, backslash or control character",
  OBJECT_NAME_AMBIGUOUS: "the object name is not unique",
  LAST_MEMBER: "the last member of a cell is never removed",
  OBJECT_TYPE_NOT_SUPPORTED: "object type without a documented command",
  REFERENCE_NOT_SUPPORTED: "a reference the script cannot replace",
  AFTER_AN_OMITTED_MOVE: "a move that follows a left-out move",
  OPTION_NOT_SUPPORTED: "no command for this choice",
};

/** The Check Point script of the latest approved stage: a file to download. Nothing is run by Overwatch. */
function VendorScript({ run, stage }: { run: CleanupRunDetail; stage: number }) {
  const [made, setMade] = useState<CleanupVendorScript | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  if (run.vendor !== "CP") {
    return <Typography variant="caption" display="block">No vendor script: one is generated for Check Point only.</Typography>;
  }
  const download = async () => {
    setBusy(true);
    setError("");
    try {
      const result = await getCleanupVendorScript(run.runId, stage);
      setMade(result);
      const url = URL.createObjectURL(new Blob([result.script], { type: "text/plain" })), link = document.createElement("a");
      link.href = url; link.download = result.fileName; link.click(); URL.revokeObjectURL(url);
    } catch (e) {
      setMade(null);
      setError(errorWords(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Box data-cleanup-vendor-script sx={{ mt: 1 }}>
      <Button size="small" variant="outlined" disabled={busy} onClick={() => void download()}>Download Check Point script (stage {stage})</Button>
      <Typography variant="caption" display="block">You run it by hand with your own login. Overwatch never runs it; it does not publish or install.</Typography>
      {error && <Typography role="alert" variant="body2" color="error">{error}</Typography>}
      {made && (
        <Typography variant="caption" display="block" role="status">
          {made.commandCount} commands · {made.omitted.length} items not in the script · SHA-256 {made.sha256.slice(0, 12)}…
        </Typography>
      )}
      {made?.omitted.slice(0, CLEANUP_ROWS_SHOWN).map((o, i) => (
        <Typography key={`${o.number}-${i}`} variant="caption" display="block" color="warning.main">
          Not in the script: #{o.number} ({OPTION_WORDS[o.option as CleanupOption] ?? words(o.option)}): {OMITTED_WORDS[o.reason] ?? words(o.reason)}
        </Typography>
      ))}
      {made && made.omitted.length > CLEANUP_ROWS_SHOWN && <Typography variant="caption">+{made.omitted.length - CLEANUP_ROWS_SHOWN} more</Typography>}
    </Box>
  );
}

const thresholdWords = (flow: CleanupFlow, days: number | null) =>
  days == null ? "" : flow === "TIMED" ? ` · expiring horizon ${days} days` : ` · over ${days} days`;

/** Why an Unused candidate is offered, from the stored closed word and dates (PO 2026-12-23). */
function offeredWords(c: CleanupCandidate): string {
  switch (c.unusedBasis) {
    case "VENDOR_LAST_HIT": return "offered: last hit older than the window";
    case "VENDOR_RULE_CREATED": return `offered: rule created ${c.createdAt ? day(c.createdAt) : "UNKNOWN"}`;
    case "VENDOR_RULE_MODIFIED": return `offered: rule last changed ${c.modifiedAt ? day(c.modifiedAt) : "UNKNOWN"}`;
    case "OVERWATCH_OBSERVED": return `offered: watched ${c.observedDays ?? "UNKNOWN"} days`;
    default: return "offered: reason not recorded";
  }
}
/** What a rule with no hit recorded does not prove; Check Point also keeps hit data only for a retention period that is not known. */
export const noHitSubListWords = (vendor: string) =>
  "No hit recorded by the management server. Never pre-selected. Not proven: that the counter was never reset"
  + (vendor === "CP" ? ", or that the server keeps hit data for the whole window (its retention period is not known)." : ".");

function evidenceWords(run: CleanupRunDetail, c: CleanupCandidate): string {
  switch (run.flow) {
    case "UNUSED":
      return `${hitsWords(c.hits, c.lastHit)} · ${offeredWords(c)} · logs ${words(c.logWord)}`;
    case "TIMED":
      return `${subKindWords(c.scheduleSubKind ?? "", run.thresholdDays)} · ends ${c.scheduleEnd ? day(c.scheduleEnd) : "UNKNOWN"}`
        + `${c.timezoneKnown === false ? " (time zone unknown: 26 h margin)" : ""} · schedule used by ${c.usedByRules ?? "UNKNOWN"} rules`
        + ` · ${hitsWords(c.hits, c.lastHit)}`;
    case "SHADOWED": {
      const covering = (c.covering ?? []).map((n) => `#${n || "UNKNOWN"}`).join(", ") || "UNKNOWN";
      return `${CATEGORY_WORDS[c.category ?? ""] ?? words(c.category)} · covered by ${covering}`
        + `${c.moreCovering ? ` +${c.moreCovering} more` : ""} · ${hitsWords(c.hits, c.lastHit)}`;
    }
    default:
      return c.disabledSinceState === "OBSERVED" ? `disabled ${c.observedDisabledDays ?? "UNKNOWN"} days` : "disabled-since not observed";
  }
}

function CandidateStage({ run, candidates, mayApprove, busy, act }: { run: CleanupRunDetail; candidates: CleanupCandidate[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const shown = candidates.slice(0, CLEANUP_ROWS_SHOWN);
  const [picked, setPicked] = useState<Set<string>>(() => new Set(shown.filter((c) => c.preselected).map((c) => c.ruleId)));
  const [options, setOptions] = useState<Record<string, CleanupOption>>({});
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [extendFor, setExtendFor] = useState<string | null>(null);
  const total = run.candidatesTotal ?? candidates.length;
  // PO 2026-12-23: rules with no hit recorded are their own sub-list, after the rules with an old last hit.
  const noHit = (c: CleanupCandidate) => c.warnings.includes("NO_HIT_RECORDED");
  const ordered = [...shown.filter((c) => !noHit(c)), ...shown.filter(noHit)];
  const noHitCount = shown.filter(noHit).length;
  const firstNoHit = ordered.find(noHit)?.ruleId;
  const held = new Set(candidates.filter((c) => c.warnings.includes("SHADOWED_BUT_HIT")).map((c) => c.ruleId));
  const needsReason = (ruleId: string, option: CleanupOption) => option === "KEEP_WITH_REASON" || held.has(ruleId);
  const selections = shown.filter((c) => picked.has(c.ruleId)).map((c) => {
    const option = options[c.ruleId] ?? c.defaultOption;
    return { ruleId: c.ruleId, option, ...(needsReason(c.ruleId, option) ? { reason: reasons[c.ruleId] ?? "" } : {}) };
  });
  const reasonMissing = selections.some((s) => needsReason(s.ruleId, s.option) && (s.reason ?? "").trim().length < 10);
  return (
    <Box sx={{ mt: 1 }}>
      {total === 0 && <Typography variant="body2">No rule is offered by the latest stored collection.</Typography>}
      {run.flow === "TIMED" && total > 0 && (
        <Typography variant="caption" display="block" data-cleanup-subkinds>
          Listed timed rules by schedule: {SUB_KINDS.map((k) => `${candidates.filter((c) => c.scheduleSubKind === k).length} ${subKindWords(k, run.thresholdDays).toLowerCase()}`).join(" · ")}
        </Typography>
      )}
      {ordered.map((c) => {
        const option = options[c.ruleId] ?? c.defaultOption;
        return (
          <Fragment key={c.ruleId}>
          {c.ruleId === firstNoHit && <Typography variant="subtitle2" data-cleanup-no-hit sx={{ mt: 1 }}>
            {noHitSubListWords(run.vendor ?? "")} {noHitCount} of the listed rules.
          </Typography>}
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-candidate={c.number}>
            <Checkbox size="small" checked={picked.has(c.ruleId)} disabled={!mayApprove}
              inputProps={{ "aria-label": `Select rule ${c.number}` }}
              onChange={(e) => setPicked((prev) => { const next = new Set(prev); if (e.target.checked) next.add(c.ruleId); else next.delete(c.ruleId); return next; })} />
            <Typography variant="body2" sx={{ minWidth: 240 }}>#{c.number} {c.ruleName || "(no name)"}</Typography>
            <Typography variant="caption">
              {evidenceWords(run, c)}
              {c.warnings.map((w) => ` · ${WARNING_WORDS[w] ?? words(w)}`).join("")}
            </Typography>
            <TextField select size="small" value={option} disabled={!mayApprove} sx={{ minWidth: 200 }} inputProps={{ "aria-label": `Option for rule ${c.number}` }}
              onChange={(e) => setOptions((prev) => ({ ...prev, [c.ruleId]: e.target.value as CleanupOption }))}>
              {c.options.map((o) => (
                <MenuItem key={o} value={o}>
                  {OPTION_WORDS[o] ?? words(o)}{o === "REORDER_RULE" ? ` rule #${c.moveTargetNumber || "UNKNOWN"}` : ""}
                </MenuItem>
              ))}
            </TextField>
            {needsReason(c.ruleId, option) && picked.has(c.ruleId) && (
              <TextField size="small" label={`Reason for rule ${c.number}`} value={reasons[c.ruleId] ?? ""}
                onChange={(e) => setReasons((prev) => ({ ...prev, [c.ruleId]: e.target.value }))} helperText="At least 10 characters" />
            )}
            {option === "DELETE_RULE" && run.flow === "UNUSED" && <Typography variant="caption" color="warning.main">Warning: deleted without the disable stage.</Typography>}
            {option === "REORDER_RULE" && c.category === "CONFLICT" && <Typography variant="caption" color="warning.main">Warning: moving it above changes behaviour.</Typography>}
            {run.flow === "TIMED" && c.scheduleSubKind !== "SCHEDULE_UNKNOWN" && (
              <Button size="small" variant="text" onClick={() => setExtendFor(c.ruleId)} aria-label={`Request extension for rule ${c.number}`}>Request extension</Button>
            )}
            {extendFor === c.ruleId && <Typography role="status" variant="caption">{SCHEDULE_EXTENSION_NOTICE}</Typography>}
          </Stack>
          </Fragment>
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

const listWords = (values: string[] | undefined) => {
  if (!values || values.length === 0) return "-";
  return values.length > 10 ? `${values.slice(0, 10).join(", ")} +${values.length - 10} more` : values.join(", ");
};

function GroupStage({ run, groups, mayApprove, busy, act }: { run: CleanupRunDetail; groups: CleanupGroup[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const [picked, setPicked] = useState<Set<string>>(() => new Set());
  const [dropped, setDropped] = useState<Set<string>>(() => new Set());
  const [names, setNames] = useState<Record<string, string>>({});
  const total = run.groupsTotal ?? groups.length;
  const chosen = groups.filter((g) => picked.has(g.groupId));
  const tooSmall = chosen.some((g) => g.members.filter((m) => !dropped.has(m.ruleId)).length < 2);
  return (
    <Box sx={{ mt: 1 }} data-cleanup-groups>
      {total === 0 && <Typography variant="body2">No group of rules can be merged in the latest stored collection.</Typography>}
      {total > 0 && (
        <Typography variant="caption" display="block">
          Stage 1 writes one new rule above the top-most member; the members stay enabled. A group without a member is checked again.
        </Typography>
      )}
      {groups.map((g, index) => (
        <Box key={g.groupId} data-cleanup-group={index + 1} sx={{ my: 1 }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Checkbox size="small" checked={picked.has(g.groupId)} disabled={!mayApprove} inputProps={{ "aria-label": `Select group ${index + 1}` }}
              onChange={(e) => setPicked((prev) => { const next = new Set(prev); if (e.target.checked) next.add(g.groupId); else next.delete(g.groupId); return next; })} />
            <Typography variant="body2">
              {g.groupSize} rules can merge · {words(g.differingCell)} differs · {g.placement === "ADJACENT" ? "adjacent" : `${g.crossedRules} crossed rules proven`}
            </Typography>
          </Stack>
          <Typography variant="caption" display="block">
            New rule: source {listWords(g.mergedSource)}{g.mergedUsers.length > 0 ? ` · users ${listWords(g.mergedUsers)}` : ""}
            {" "}· destination {listWords(g.mergedDestination)} · service {listWords(g.mergedService)} · comment {g.mergedComment || "-"}
          </Typography>
          {g.members.slice(0, CLEANUP_ROWS_SHOWN).map((m) => (
            <Stack key={m.ruleId} direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <Checkbox size="small" checked={!dropped.has(m.ruleId)} disabled={!mayApprove} inputProps={{ "aria-label": `Keep rule ${m.number} in group ${index + 1}` }}
                onChange={(e) => setDropped((prev) => { const next = new Set(prev); if (e.target.checked) next.delete(m.ruleId); else next.add(m.ruleId); return next; })} />
              <Typography variant="caption">
                #{m.number} {m.ruleName || "(no name)"} · source {listWords(m.source)} · destination {listWords(m.destination)} · service {listWords(m.service)}
              </Typography>
            </Stack>
          ))}
          {g.members.length > CLEANUP_ROWS_SHOWN && <Typography variant="caption">+{g.members.length - CLEANUP_ROWS_SHOWN} more members</Typography>}
          {mayApprove && picked.has(g.groupId) && (
            <TextField size="small" label={`New rule name of group ${index + 1}`} value={names[g.groupId] ?? g.mergedRuleName ?? ""} sx={{ minWidth: 320 }}
              onChange={(e) => setNames((prev) => ({ ...prev, [g.groupId]: e.target.value }))}
              helperText={g.nameCollision ? "Warning: another rule already has the proposed name" : "Vendor length limits are not established"} />
          )}
        </Box>
      ))}
      {total > groups.length && <Typography variant="body2" data-cleanup-more>+{total - groups.length} more groups are not listed; only listed groups can be approved here.</Typography>}
      {mayApprove && total > 0 && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || chosen.length === 0 || tooSmall}
          onClick={() => void act(() => approveCleanupStage(run.runId, {
            stage: 1,
            groups: chosen.map((g) => {
              const drops = g.members.filter((m) => dropped.has(m.ruleId)).map((m) => m.ruleId);
              return { groupId: g.groupId, ...(drops.length ? { dropRuleIds: drops } : {}), ...(g.groupId in names ? { name: names[g.groupId] } : {}) };
            }),
          }))}>
          Approve stage 1 ({chosen.length} groups)
        </Button>
      )}
    </Box>
  );
}

function GateStage({ run, gate, mayApprove, busy, act }: { run: CleanupRunDetail; gate: CleanupGateRow[]; mayApprove: boolean; busy: boolean; act: Act }) {
  const [left, setLeft] = useState<Set<string>>(() => new Set());
  const [overrides, setOverrides] = useState<Record<string, string>>({});
  const [overriding, setOverriding] = useState<Set<string>>(() => new Set());
  const stage = run.gateStage ?? 2;
  const objects = run.flow === "LOG_FINDINGS";
  const action = (run.flow === "CONSOLIDATION" || run.flow === "NARROWING") && stage === 2 ? "disable" : "delete";
  const shown = gate.slice(0, CLEANUP_ROWS_SHOWN);
  const passing = gate.filter((g) => g.result === "PASS" && !left.has(g.itemId)).length;
  const overridden = gate.filter((g) => overriding.has(g.itemId));
  const reasonMissing = overridden.some((g) => (overrides[g.itemId] ?? "").trim().length < 10);
  const toggle = (set: Set<string>, id: string, on: boolean) => { const next = new Set(set); if (on) next.add(id); else next.delete(id); return next; };
  return (
    <Box sx={{ mt: 1 }} data-cleanup-gate>
      <Typography variant="body2">Stage {stage} gate: a held rule is left out unless you override it with a reason.</Typography>
      {run.flow === "CONSOLIDATION" && (
        <Typography variant="caption" display="block">A group moves as a whole. Stage 3 is prepared without a new selection when every rule passes.</Typography>
      )}
      {shown.map((g) => (
        <Stack key={g.itemId} direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-gate-row={g.number}>
          <Typography variant="body2" sx={{ minWidth: 240 }}>{g.group ? `Group ${g.group} · ` : ""}#{g.number} {(objects ? g.objectName : g.ruleName) || "(no name)"}</Typography>
          <Typography variant="body2" data-cleanup-gate-result={g.result}>{g.result}{g.reason ? `: ${words(g.reason)}` : ""}</Typography>
          <Typography variant="caption">
            {objects ? "" : hitsWords(g.hits, g.lastHit)}{g.note ? ` · ${words(g.note)}` : ""}{g.earliestNextStage ? ` · earliest next stage ${day(g.earliestNextStage)}` : ""}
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
            stage,
            overrides: overridden.map((g) => ({ itemId: g.itemId, reason: overrides[g.itemId] })),
            excludeItemIds: [...left],
          }))}>
          Approve stage {stage}: {action} {passing + overridden.length} {objects ? "objects" : "rules"}
        </Button>
      )}
    </Box>
  );
}
