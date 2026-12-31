import { Fragment, memo, useCallback, useEffect, useRef, useState, type Dispatch, type SetStateAction } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import { responsesAreMasked, type ApiError } from "../../auth/apiClient";
import { ruleJobFromCleanupHref } from "../../contracts/links";
import { useRoleAllows } from "../../ui-kit/gateContext";
import {
  approveCleanupStage, closeCleanupRun, generateCleanupReport, getCleanupRun, getCleanupRunPage, getCleanupVendorScript, listCleanupRuns,
  startCleanupRun,
  type CleanupCandidate, type CleanupFlow, type CleanupGateRow, type CleanupGroup, type CleanupOption, type CleanupRunAnswer,
  type CleanupRunDetail, type CleanupRunList, type CleanupVendorScript,
} from "./policyCleanupRunApi";
import { isLogFlow, LogRunStage, UploadedPlan } from "./PolicyCleanupLogStages";
import { isObjectFlow, ObjectRunStages } from "./PolicyCleanupObjectStages";
import { SCHEDULE_EXTENSION_NOTICE } from "./policyInsightActions";

/** The most rules one screen lists; the rest is counted ("+N more"), never silently dropped. */
export const CLEANUP_ROWS_SHOWN = 200;
/** Candidates of one page. */
export const CLEANUP_PAGE_SIZE = 100;
/** The most rules one approval holds; the server refuses more. */
export const CLEANUP_APPROVAL_LIMIT = 1000;
const NOT_APPROVED_WORDS = "Rules you do not approve are not changed. Stage 1 of a run is approved once, so they cannot be added to this run "
  + "later; a new run lists them again while the latest collection still offers them. Until a collection shows an approved change, a new "
  + "run lists the approved rules again too, and rules kept with a reason as well.";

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
  RECENTLY_ADDED_OR_CHANGED: "Added or changed within 90 days, not a removal candidate yet",
  CHANGE_HISTORY_UNREADABLE: "Change history could not be read, not a removal candidate yet",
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
  NARROW_ABOVE_WIDE: "groups with a narrowed rule above its wider rule",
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

export function PolicyCleanupRunsPanel({ policyId, openRun }: { policyId: string; openRun?: { readonly runId: string } | null }) {
  const panel = useRef<HTMLDivElement>(null);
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

  // Declared after the reset above, so a run asked for while the panel is opening is not cleared by it.
  useEffect(() => {
    if (!openRun) return;
    panel.current?.scrollIntoView?.({ block: "start" });
    void act(() => getCleanupRun(openRun.runId));
  }, [openRun]);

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
    <Box ref={panel} data-cleanup-runs sx={{ mb: 2, p: 1.5, border: 1, borderColor: "divider", borderRadius: 1 }}>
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
  // The permission of the rule change screens; the masked persona reads only.
  const mayPrepare = useRoleAllows("Operations") && !responsesAreMasked();
  const jobStages = run.steps.filter((s) => s.kind === "ACTION"
    && (s.summary?.options?.DISABLE_RULE ?? 0) + (s.summary?.options?.DELETE_RULE ?? 0) > 0).map((s) => s.stage as number);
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
      {run.excluded && !isObjectFlow(run.flow) && run.narrowingSource !== "UPLOADED_LOG" && (
        <Typography variant="caption" display="block" data-cleanup-excluded>
          Not offered: {Object.entries(run.excluded).map(([k, n]) => `${n} ${EXCLUDED_WORDS[k] ?? words(k)}`).join(" · ")}
        </Typography>
      )}
      {run.candidates && <CandidateStage key={run.evidenceCollectedAt ?? ""} run={run} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {isLogFlow(run.flow) && !closed && <LogRunStage run={run} mayApprove={answer.may_approve === true} busy={busy} act={act} />}
      {run.uploadedPlan && <UploadedPlan plan={run.uploadedPlan} />}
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
      {mayPrepare && jobStages.length > 0 && (
        <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1 }} data-cleanup-rule-job>
          {jobStages.map((stage) => (
            <Button key={stage} size="small" variant="outlined" onClick={() => navigateTo(ruleJobFromCleanupHref(run.runId, stage))}>
              Open as rule change job{jobStages.length > 1 ? ` (stage ${stage})` : ""}
            </Button>
          ))}
        </Stack>
      )}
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

const noHit = (c: CleanupCandidate) => c.warnings.includes("NO_HIT_RECORDED");
const count = (n: number) => n.toLocaleString("en-US");
/** The server's list order, so an approval holds the rules in the order they are listed whatever order they were ticked in. */
const listRank = (flow: CleanupFlow, c: CleanupCandidate) =>
  flow === "UNUSED" ? Number(noHit(c)) : flow === "TIMED" ? SUB_KINDS.indexOf(c.scheduleSubKind ?? "") : 0;

function Pager({ offset, total, busy, onMove }: { offset: number; total: number; busy: boolean; onMove: (offset: number) => void }) {
  const last = Math.min(offset + CLEANUP_PAGE_SIZE, total);
  return (
    <Stack direction="row" gap={1} alignItems="center" sx={{ my: 0.5 }} data-cleanup-pager>
      <Button size="small" disabled={busy || offset === 0} onClick={() => onMove(Math.max(0, offset - CLEANUP_PAGE_SIZE))}>Previous page</Button>
      <Typography variant="body2">{total === 0 ? "0" : `${count(offset + 1)}-${count(last)}`} of {count(total)}</Typography>
      <Button size="small" disabled={busy || last >= total} onClick={() => onMove(offset + CLEANUP_PAGE_SIZE)}>Next page</Button>
    </Stack>
  );
}

const needsReason = (c: CleanupCandidate, option: CleanupOption) => option === "KEEP_WITH_REASON" || c.warnings.includes("SHADOWED_BUT_HIT");

/** One rule of the list. Memoised: a tick, an option or a reason draws its own row again, not all rows of the page. */
const CandidateRow = memo(function CandidateRow({ run, c, checked, option, reason, extending, mayApprove, setPicked, setOptions, setReasons, setExtendFor }: {
  run: CleanupRunDetail; c: CleanupCandidate; checked: boolean; option: CleanupOption; reason: string; extending: boolean; mayApprove: boolean;
  setPicked: Dispatch<SetStateAction<Map<string, CleanupCandidate>>>; setOptions: Dispatch<SetStateAction<Record<string, CleanupOption>>>;
  setReasons: Dispatch<SetStateAction<Record<string, string>>>; setExtendFor: Dispatch<SetStateAction<string | null>>;
}) {
  const toggle = (on: boolean) => setPicked((prev) => {
    const next = new Map(prev);
    if (on) next.set(c.ruleId, c); else next.delete(c.ruleId);
    return next;
  });
  return (
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-cleanup-candidate={c.number}>
      <Checkbox size="small" checked={checked} disabled={!mayApprove}
        inputProps={{ "aria-label": `Select rule ${c.number}` }} onChange={(e) => toggle(e.target.checked)} />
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
      {needsReason(c, option) && checked && (
        <TextField size="small" label={`Reason for rule ${c.number}`} value={reason}
          onChange={(e) => setReasons((prev) => ({ ...prev, [c.ruleId]: e.target.value }))} helperText="At least 10 characters" />
      )}
      {option === "DELETE_RULE" && run.flow === "UNUSED" && <Typography variant="caption" color="warning.main">Warning: deleted without the disable stage.</Typography>}
      {option === "REORDER_RULE" && c.category === "CONFLICT" && <Typography variant="caption" color="warning.main">Warning: moving it above changes behaviour.</Typography>}
      {run.flow === "TIMED" && c.scheduleSubKind !== "SCHEDULE_UNKNOWN" && (
        <Button size="small" variant="text" onClick={() => setExtendFor(c.ruleId)} aria-label={`Request extension for rule ${c.number}`}>Request extension</Button>
      )}
      {extending && <Typography role="status" variant="caption">{SCHEDULE_EXTENSION_NOTICE}</Typography>}
    </Stack>
  );
});

/**
 * The candidates of stage 1, read page by page. Ticks, options and reasons are kept here by rule, so they survive paging and
 * filtering, and the approval sends every ticked rule, not only those of the open page.
 */
function CandidateStage({ run, mayApprove, busy, act }: { run: CleanupRunDetail; mayApprove: boolean; busy: boolean; act: Act }) {
  const [picked, setPicked] = useState<Map<string, CleanupCandidate>>(() => new Map());
  const [options, setOptions] = useState<Record<string, CleanupOption>>({});
  const [reasons, setReasons] = useState<Record<string, string>>({});
  const [extendFor, setExtendFor] = useState<string | null>(null);
  const [page, setPage] = useState<CleanupRunDetail | null>(null);
  const [offset, setOffset] = useState(0);
  const [typed, setTyped] = useState("");
  const [filter, setFilter] = useState("");
  const [lastHit, setLastHit] = useState<"all" | "old" | "none">("all");
  /** The rules selected when "Show selected" was pressed; an unticked one stays listed until the view is left. */
  const [selectedView, setSelectedView] = useState<CleanupCandidate[] | null>(null);
  const [selectedOffset, setSelectedOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [attempt, setAttempt] = useState(0);
  const seeded = useRef(false);

  useEffect(() => {
    if (typed.trim() === filter) return undefined;
    const timer = setTimeout(() => { setFilter(typed.trim()); setOffset(0); }, 300);
    return () => clearTimeout(timer);
  }, [typed, filter]);

  useEffect(() => {
    let stale = false;
    setLoading(true);
    setError("");
    getCleanupRunPage(run.runId, {
      offset, limit: CLEANUP_PAGE_SIZE, q: filter, lastHit: lastHit === "all" ? undefined : lastHit, preselected: !seeded.current,
    }).then(({ cleanupRun }) => {
      if (stale) return;
      setPage(cleanupRun);
      setLoading(false);
      if (!seeded.current && cleanupRun.preselectedCandidates) {
        seeded.current = true;
        setPicked(new Map(cleanupRun.preselectedCandidates.map((c) => [c.ruleId, c])));
      }
    }).catch((e) => {
      if (stale) return;
      setError(errorWords(e));
      setLoading(false);
    });
    return () => { stale = true; };
  }, [run.runId, offset, filter, lastHit, attempt]);

  const total = page?.candidatesTotal ?? run.candidatesTotal ?? 0;
  if (total === 0) return <Typography variant="body2" sx={{ mt: 1 }}>No rule is offered by the latest stored collection.</Typography>;

  const chosen = [...picked.values()].sort((a, b) => listRank(run.flow, a) - listRank(run.flow, b) || a.number - b.number);
  const selections = chosen.map((c) => {
    const option = options[c.ruleId] ?? c.defaultOption;
    return { ruleId: c.ruleId, option, ...(needsReason(c, option) ? { reason: reasons[c.ruleId] ?? "" } : {}) };
  });
  const reasonsMissing = chosen.filter((c, i) => needsReason(c, selections[i].option) && (selections[i].reason ?? "").trim().length < 10).length;
  const tooMany = chosen.length > CLEANUP_APPROVAL_LIMIT;

  const rows = selectedView ? selectedView.slice(selectedOffset, selectedOffset + CLEANUP_PAGE_SIZE) : page?.candidates ?? [];
  const filtered = page?.candidatesFiltered ?? total;
  const firstNoHit = run.flow === "UNUSED" ? rows.find(noHit)?.ruleId : undefined;
  const numberOnly = page?.candidatesFilterScope === "NUMBER";
  const pager = selectedView
    ? <Pager offset={selectedOffset} total={selectedView.length} busy={false} onMove={setSelectedOffset} />
    : <Pager offset={page?.candidatesOffset ?? offset} total={filtered} busy={loading} onMove={setOffset} />;

  return (
    <Box sx={{ mt: 1 }} data-cleanup-candidates>
      <Typography variant="body2" data-cleanup-counts>
        {count(total)} rules offered
        {page?.candidatesNoHit != null ? `: ${count(page.candidatesOldLastHit ?? 0)} with an old last hit, ${count(page.candidatesNoHit)} with no hit recorded.` : "."}
      </Typography>
      {run.flow === "TIMED" && page?.candidatesBySubKind && (
        <Typography variant="caption" display="block" data-cleanup-subkinds>
          All offered timed rules by schedule: {SUB_KINDS.map((k) => `${page.candidatesBySubKind?.[k] ?? 0} ${subKindWords(k, run.thresholdDays).toLowerCase()}`).join(" · ")}
        </Typography>
      )}
      <Typography variant="caption" display="block" data-cleanup-not-approved>{NOT_APPROVED_WORDS}</Typography>
      {page && page.evidenceCollectedAt !== run.evidenceCollectedAt && (
        <Typography role="alert" variant="body2">A newer policy collection arrived. Open the run again; the ticks then start over.</Typography>
      )}
      <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ my: 1 }}>
        <Typography variant="body2" data-cleanup-selected>{count(chosen.length)} rules selected in all.</Typography>
        <Button size="small" onClick={() => { setSelectedOffset(0); setSelectedView(selectedView ? null : chosen); }}
          disabled={!selectedView && chosen.length === 0}>
          {selectedView ? "Back to all rules" : "Show selected"}
        </Button>
        {mayApprove && chosen.length > 0 && <Button size="small" onClick={() => setPicked(new Map())}>Clear selection</Button>}
      </Stack>
      {!selectedView && (
        <Stack direction="row" gap={1} flexWrap="wrap" alignItems="flex-start">
          <TextField size="small" label={numberOnly ? "Filter by rule number" : "Filter by rule number or name"} value={typed} sx={{ minWidth: 280 }}
            onChange={(e) => setTyped(e.target.value)} inputProps={{ maxLength: 200 }}
            helperText={numberOnly ? "Rule names are masked in this view, so only numbers are searched" : undefined} />
          {run.flow === "UNUSED" && (
            <TextField select size="small" label="Last hit" value={lastHit} sx={{ minWidth: 200 }}
              onChange={(e) => { setLastHit(e.target.value as "all" | "old" | "none"); setOffset(0); }}>
              <MenuItem value="all">All</MenuItem>
              <MenuItem value="old">Old last hit</MenuItem>
              <MenuItem value="none">No hit recorded</MenuItem>
            </TextField>
          )}
        </Stack>
      )}
      {error && (
        <Stack direction="row" gap={1} alignItems="center">
          <Typography role="alert" variant="body2" color="error">{error}</Typography>
          <Button size="small" onClick={() => setAttempt((n) => n + 1)}>Retry</Button>
        </Stack>
      )}
      {loading && <Typography role="status" variant="body2">Loading rules…</Typography>}
      {page && !page.candidates && <Typography role="alert" variant="body2">This run no longer lists rules to choose. Open it again.</Typography>}
      {!selectedView && page?.candidates && filtered === 0 && <Typography variant="body2">No rule matches the filter.</Typography>}
      {!selectedView && filtered !== total && <Typography variant="caption" display="block">{count(filtered)} of {count(total)} rules match the filter.</Typography>}
      {pager}
      {rows.map((c) => {
        const option = options[c.ruleId] ?? c.defaultOption;
        return (
          <Fragment key={c.ruleId}>
          {c.ruleId === firstNoHit && <Typography variant="subtitle2" data-cleanup-no-hit sx={{ mt: 1 }}>
            {noHitSubListWords(run.vendor ?? "")}{" "}
            {selectedView ? `${count(selectedView.filter(noHit).length)} of the selected rules.` : `${count(page?.candidatesNoHit ?? 0)} rules in all.`}
          </Typography>}
          <CandidateRow run={run} c={c} checked={picked.has(c.ruleId)} option={option} reason={reasons[c.ruleId] ?? ""}
            extending={extendFor === c.ruleId} mayApprove={mayApprove} setPicked={setPicked} setOptions={setOptions}
            setReasons={setReasons} setExtendFor={setExtendFor} />
          </Fragment>
        );
      })}
      {rows.length > 0 && pager}
      {mayApprove && tooMany && (
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography role="alert" variant="body2" color="error">
            One approval holds at most {count(CLEANUP_APPROVAL_LIMIT)} rules and {count(chosen.length)} are selected. Untick some to approve.
          </Typography>
          <Button size="small" onClick={() => setPicked(new Map(chosen.slice(0, CLEANUP_APPROVAL_LIMIT).map((c) => [c.ruleId, c])))}>
            Keep the first {count(CLEANUP_APPROVAL_LIMIT)} selected
          </Button>
        </Stack>
      )}
      {mayApprove && reasonsMissing > 0 && (
        <Typography variant="body2" role="status">{count(reasonsMissing)} selected rules still need a reason of at least 10 characters.</Typography>
      )}
      {mayApprove && (
        <Button sx={{ mt: 1 }} variant="contained" disabled={busy || selections.length === 0 || tooMany || reasonsMissing > 0}
          onClick={() => void act(() => approveCleanupStage(run.runId, { stage: 1, selections }))}>
          Approve stage 1 ({count(selections.length)} rules)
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
      {run.narrowingSource === "UPLOADED_LOG" && gate.some((g) => g.result !== "PASS" && !g.overridable) && (
        <Typography variant="body2" data-cleanup-no-override>
          A held rule without an override stays held: every planned rule must be present, enabled and unchanged.
        </Typography>
      )}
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
