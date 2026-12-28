import { Fragment, useState, useEffect, useCallback } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";
import Chip from "@mui/material/Chip";
import TextField from "@mui/material/TextField";
import Button from "@mui/material/Button";
import Paper from "@mui/material/Paper";
import IconButton from "@mui/material/IconButton";
import FormControlLabel from "@mui/material/FormControlLabel";
import Switch from "@mui/material/Switch";
import { useSession, type SessionInfo } from "../../auth/SessionContext";
import { formatBytes } from "../../ui-kit/bytes";
import { StatePanel, RestrictedPanel, VendorBadge, isRestricted } from "../../ui-kit/States";
import { TableFooterBar } from "../../ui-kit/DataTable";
import { SortHeaderCell, useServerTableSort } from "../../ui-kit/tableSort";
import { StatusPill } from "../../ui-kit/StatusPill";
import type { Tone } from "../../ui-kit/tone";
import { Presented, Stamp } from "../../ui-kit/PresentedText";
import { primaryRoleLabel, roleTokenLabel } from "../../app-shell/roleLabel";
import { displayInputToIso, formatDuration, isoToDisplayInput, DISPLAY_TZ_LABEL } from "../../ui-kit/time";
import { completedReasonOutcome, jobOutcomeWord, jobStateWord, objectListsPartial, outcomeEchoesState, outcomeLine, readinessReasonLabel } from "../../ui-kit/presenters";
import { urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { MONO, m3 } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { jobTypeLabel } from "../../ui-kit/presenters";
import { JobTranscriptDrawer } from "../../shared-domain/JobTranscriptDrawer";
import { JobReconcileDialog } from "./JobReconcileDialog";
import { FAILOVER_RELEASE_NOTE, RECONCILE_STATUS_WORD, isFailoverRunJob, isReconcilable } from "../../shared-domain/jobReconcile";
import { PLANE_OPERATIONS, planeGranted, useCanReconcileJobs } from "../../app-shell/actionAccess";
import { describeApiError } from "./ScriptFormHelpers";
import { useOutputRetentionDays } from "./ScriptOutputRetentionControl";
import { scriptRunFailureLine, scriptRunFailureParts, startAttemptRefused } from "./scriptRunFailureWords";
import {
  outputExpiredSentence,
  scriptRunDeviceEgressWarning,
  scriptRunOutputExpired,
  scriptRunStoredOutput,
  scriptRunTriggerLine,
} from "./scriptRunIntegrityLines";
import {
  cancelJob,
  downloadJobsCsv,
  downloadScriptRunOutput,
  getJobStats,
  getScript,
  getScriptRun,
  jobFacets,
  listDevices,
  listJobs,
  listTargetSummaries,
  responsesAreMasked,
  type ApiError,
  type JobEventView,
  type JobFacetsView,
  type JobQueryParams,
  type ScriptRunSummary,
} from "../../auth/adminApi";

/** The state word's colour from the role table: Completed green, Failed red, Running brand, queued or claimed amber, anything else neutral. */
function stateTone(state: string): Tone {
  switch (state) {
    case "COMPLETED":
      return "ok";
    case "FAILED":
      return "bad";
    case "EXECUTING":
      return "brand";
    case "CLAIMED":
    case "REQUESTED":
      return "warn";
    default:
      return "neutral";
  }
}

/** A datetime-local input value, typed in display time (GMT+3), to the ISO instant the API expects; empty stays empty. */
export function localInputToIso(value: string): string | undefined {
  return displayInputToIso(value);
}

const PAGE_SIZES = [25, 50, 100, 200] as const;
/** Security review 2026-11-05 M-2: the server refuses both for the masked view; the panel says so instead of failing. */
export const MASKED_TARGET_SORT_NOTE =
  "Masked view: Target is not sortable — the order would follow the real names, not the pseudonyms shown.";
export const MASKED_SEARCH_NOTE =
  "Masked view: search matches job id and device id only — names and reasons are not searched.";

export { jobTypeLabel } from "../../ui-kit/presenters";

/**
 * The state pills above the job table (UI review 2026-10-18, roadmap 2.4): the old Queue and History tabs as presets
 * of the one table. Each pill is a comma-separated state set the server already accepts; `all` is no state filter.
 * "Other outcome" keeps the sum honest: a job that neither completed nor failed (outcome unknown or reconciled, rejected, cancelled)
 * is in All and in this pill, never hidden.
 */
export type JobPill = "all" | "active" | "finished" | "failed" | "other";
export const JOB_PILLS: ReadonlyArray<{ readonly id: JobPill; readonly label: string; readonly states: string }> = [
  { id: "all", label: "All", states: "" },
  { id: "active", label: "Queued / Running", states: "REQUESTED,CLAIMED,EXECUTING" },
  { id: "finished", label: "Finished", states: "COMPLETED" },
  { id: "failed", label: "Failed", states: "FAILED" },
  { id: "other", label: "Other outcome", states: "OUTCOME_UNKNOWN,RECONCILED,REJECTED,CANCELLED" },
];

/** The pill whose state set is exactly the current filter, if any (the State dropdown can also name a single state). */
export function pillForState(state: string): JobPill | null {
  return JOB_PILLS.find((p) => p.states === state)?.id ?? null;
}

/** A pill's count from the per-state totals; null when the totals have not been read (the pill then shows no number). */
export function pillCount(byState: Readonly<Record<string, number>> | null, pill: JobPill): number | null {
  if (!byState) return null;
  const def = JOB_PILLS.find((p) => p.id === pill)!;
  if (def.id === "all") return Object.values(byState).reduce((n, c) => n + c, 0);
  return def.states.split(",").reduce((n, s) => n + (byState[s] ?? 0), 0);
}

/** The Failed pill opens on the last seven days, not on every failure ever recorded (UI review 2026-11-05, B6; Fable F-7). */
export const FAILED_DEFAULT_HOURS = 168;
/** Failed jobs read for the reason summary: the newest of the window, in one page. */
export const REASON_SAMPLE = 200;
const FAILED_STATES = JOB_PILLS.find((p) => p.id === "failed")!.states;

export interface FailureReason { readonly key: string; readonly label: string; readonly count: number }
/**
 * The most frequent failure reasons among failed jobs, most frequent first, at most `limit`. A reason is the job's recorded
 * terminal reason with an identifier masked out (so one failure on forty devices is one reason, not forty), worded as the
 * table words it. A failed job that recorded no reason counts as "No reason recorded", never dropped.
 */
export function topFailureReasons(jobs: ReadonlyArray<Pick<JobEventView, "state" | "terminal_reason">>, limit = 5): FailureReason[] {
  const counts = new Map<string, number>();
  for (const job of jobs) {
    if (job.state !== "FAILED") continue;
    const key = (job.terminal_reason ?? "").trim().replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, "<id>") || "";
    counts.set(key, (counts.get(key) ?? 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([key, count]) => ({ key, count, label: key === "" ? "No reason recorded" : readinessReasonLabel(key) }));
}

/**
 * The RESULT cell's words: the recorded outcome when it says more than the state, then the reason where there is one,
 * and for a log collection the lines its run stored (`Collected · 1,234 lines`; absent when the run has no chunk row).
 */
export function resultWords(job: Pick<JobEventView, "state" | "outcome" | "terminal_reason" | "lines_stored">): { outcome: string | null; reason: string | null; lines?: string } {
  const lines = typeof job.lines_stored === "number" ? `${job.lines_stored.toLocaleString("en-US")} ${job.lines_stored === 1 ? "line" : "lines"}` : undefined;
  const base = resultOutcomeWords(job);
  return lines === undefined ? base : { ...base, lines };
}

function resultOutcomeWords(job: Pick<JobEventView, "state" | "outcome" | "terminal_reason">): { outcome: string | null; reason: string | null } {
  const recorded = jobOutcomeWord(job.outcome);
  const showOutcome = recorded !== null && !outcomeEchoesState(job.outcome, job.state);
  // The API's terminal_reason repeats the terminal state on a clean run (review §3); a completed job has nothing to
  // explain, so the reason is kept only where it is one -- a failure, rejection or unknown outcome. The exception is a
  // reason that IS the outcome: a readiness check writes READY / NOT_READY / UNKNOWN there and a log collection writes
  // that it collected (post-release review 2026-10-18, 2.4) -- that word goes in the outcome slot, never hidden.
  const completed = job.state === "COMPLETED";
  const fromReason = completed && !showOutcome ? completedReasonOutcome(job.terminal_reason) : null;
  const reason = completed ? null : (job.terminal_reason || null);
  return { outcome: showOutcome ? recorded : fromReason, reason };
}

/**
 * Jobs screen (Product Owner P0, 2026-09-22): the whole history, not the last
 * 50; filters on the server (state, type, device, time window, free text);
 * numbered pages; CSV export of the current filter. Live polling refreshes
 * the page being looked at and never resets the filters.
 */
/** "datetime-local" input value, in display time (GMT+3), for a moment {@code hours} ago. */
function hoursAgoLocal(hours: number): string {
  return isoToDisplayInput(new Date(Date.now() - hours * 3600 * 1000).toISOString());
}

/** Compact list mode (UI review 2026-10-18 §6): 32 px one-line rows, machine values in mono. */
const COMPACT_TABLE = {
  "& th, & td": { height: 32, py: 0.25, px: 1.25, whiteSpace: "nowrap", fontSize: 13, lineHeight: "18px" },
  "& th": { fontWeight: 600 },
} as const;

export interface JobDeviceEntry {
  readonly name?: string;
  readonly cluster?: string;
  readonly vendor: string;
}

const FAILOVER_JOB_TYPES = new Set([
  "cp_failover_readiness",
  "pan_failover_readiness",
  "asa_cluster_failover",
  "fgt_failover_readiness",
  "cp_cluster_failover",
  "pan_cluster_failover",
  "fgt_cluster_failover",
  "cp_failover_resume",
  "pan_failover_config_sync",
]);

function cleanTargetWord(value: string | null | undefined): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed === "Unknown device" || trimmed === "Unknown") return null;
  return trimmed;
}

/**
 * Names what a job row acted on: a device, a cluster or failover unit, a policy source or container,
 * `Fleet (N devices)`, or `No target recorded` when the record truly has no target.
 */
export function jobTargetLabel(
  job: Pick<
    JobEventView,
    | "job_type"
    | "target_device_id"
    | "device_name"
    | "target_kind"
    | "target_name"
    | "target_ref"
    | "cluster_member_ref"
    | "container_name"
    | "source_name"
    | "target_device_count"
    | "device_count"
  >,
  devices: Readonly<Record<string, JobDeviceEntry>> = {},
): string {
  const count = typeof job.target_device_count === "number" && job.target_device_count > 0
    ? job.target_device_count
    : typeof job.device_count === "number" && job.device_count > 0
      ? job.device_count
      : job.target_kind === "fleet" && job.target_ref && /^\d+$/.test(job.target_ref.trim())
        ? Number(job.target_ref.trim())
        : null;
  if (count !== null && count > 0) {
    return cleanTargetWord(job.device_name) ?? `Fleet (${count} devices)`;
  }

  const targetId = job.target_device_id?.trim() ?? "";
  const device = targetId ? devices[targetId] : undefined;
  const isClusterJob = job.target_kind === "cluster"
    || job.target_kind === "failover_unit"
    || FAILOVER_JOB_TYPES.has(job.job_type);

  if (isClusterJob) {
    return cleanTargetWord(job.device_name)
      ?? cleanTargetWord(job.target_name)
      ?? cleanTargetWord(job.cluster_member_ref)
      ?? cleanTargetWord(device?.cluster)
      ?? cleanTargetWord(device?.name)
      ?? "No target recorded";
  }

  return cleanTargetWord(job.device_name)
    ?? cleanTargetWord(job.target_name)
    ?? cleanTargetWord(job.container_name)
    ?? cleanTargetWord(job.source_name)
    ?? cleanTargetWord(device?.name)
    ?? cleanTargetWord(job.cluster_member_ref)
    ?? cleanTargetWord(device?.cluster)
    ?? (isScriptRunJob(job) ? cleanTargetWord(job.target_ref) : null)
    ?? "No target recorded";
}

function isScriptRunJob(job: Pick<JobEventView, "job_type" | "target_kind">): boolean {
  return job.job_type === "script_run" || job.target_kind === "script";
}

const SCRIPT_OUTPUT_ROLE_LABELS = new Set(["Security Admin", "Operation Admin", "Operator"]);

function canSessionReadScriptOutput(
  session: SessionInfo | null,
  isMasked: boolean,
  detail: ScriptRunSummary,
): boolean {
  if (isMasked) return false;
  if (!session) return detail.output_tail !== null;
  if (primaryRoleLabel(session.roleTokens).startsWith("aiview")) return false;
  if (session.canReadAdministration) return true;
  if (session.roleTokens.length > 0) {
    return session.roleTokens.some((token) => SCRIPT_OUTPUT_ROLE_LABELS.has(roleTokenLabel(token)));
  }
  return planeGranted(session.permissions, PLANE_OPERATIONS) && detail.output_tail !== null;
}

function triggerScriptOutputDownload(content: string, fileName: string): void {
  if (typeof URL.createObjectURL !== "function") return;
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => {
    if (typeof URL.revokeObjectURL === "function") {
      URL.revokeObjectURL(url);
    }
  }, 1000);
}

function JobScriptRunDetail({
  jobId,
  pageMasked,
}: {
  readonly jobId: string;
  readonly pageMasked: boolean;
}) {
  const session = useSession();
  const [detail, setDetail] = useState<ScriptRunSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [reloadSeq, setReloadSeq] = useState(0);
  const [downloadBusy, setDownloadBusy] = useState(false);
  const [downloadNote, setDownloadNote] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  // The retention number is read only for a run whose output expired; without it the sentence names no number.
  const outputExpired = detail !== null && scriptRunOutputExpired(detail);
  const retentionDays = useOutputRetentionDays(outputExpired);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(null);
    setDetail(null);
    setDownloadNote(null);
    setDownloadError(null);
    getScriptRun(jobId)
      .then((res) => {
        if (active) {
          setDetail(res);
          setLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setError(err);
          setLoading(false);
        }
      });
    return () => {
      active = false;
    };
  }, [jobId, reloadSeq]);

  if (error) {
    return (
      <Alert
        severity="error"
        data-testid="job-script-run-error"
        sx={{ mb: 1 }}
        action={
          <Button
            size="small"
            color="inherit"
            onClick={(event) => {
              event.stopPropagation();
              setReloadSeq((n) => n + 1);
            }}
            sx={{ textTransform: "none" }}
          >
            Retry
          </Button>
        }
      >
        Could not load script run details: {describeApiError(error)}
      </Alert>
    );
  }

  if (loading || !detail) {
    return (
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar, mb: 1 }} data-testid="job-script-run-loading">
        Loading script run details…
      </Typography>
    );
  }

  const sessionMasked = Boolean(session && primaryRoleLabel(session.roleTokens).startsWith("aiview"));
  const isMasked = pageMasked || sessionMasked || (session === null && responsesAreMasked());
  const canReadOutput = canSessionReadScriptOutput(session, isMasked, detail);
  const storedOutput = scriptRunStoredOutput(detail, isMasked, retentionDays);
  const deviceEgressWarning = scriptRunDeviceEgressWarning(detail);

  const handleDownload = async () => {
    if (!detail.has_output || downloadBusy) return;
    setDownloadBusy(true);
    setDownloadError(null);
    setDownloadNote(null);
    try {
      const content = await downloadScriptRunOutput(jobId);
      const fileName = `script-run-${jobId}.log`;
      triggerScriptOutputDownload(content, fileName);
      setDownloadNote(
        `Downloaded ${fileName} (${formatBytes(new Blob([content]).size)}) — recorded in the server audit log.`,
      );
    } catch (err) {
      const status = (err as ApiError | undefined)?.status;
      const msg = describeApiError(err);
      setDownloadError(
        status === 403
          ? `Output download refused (HTTP 403): ${msg}`
          : `Could not download script output: ${msg}`,
      );
    } finally {
      setDownloadBusy(false);
    }
  };

  return (
    <Stack spacing={1} sx={{ mb: 1 }} data-testid="job-script-run-detail">
      <Stack direction="row" spacing={1.5} flexWrap="wrap" useFlexGap alignItems="center" data-testid="job-script-run-meta">
        <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurface }}>
          v{detail.version}
        </Typography>
        <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurfaceVar }}>
          {detail.trigger_kind}
        </Typography>
        {detail.exit_code !== null && detail.exit_code !== undefined && (
          <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurface }}>
            Exit {detail.exit_code}
          </Typography>
        )}
        <Typography variant="caption" sx={{ fontFamily: MONO, color: m3.onSurfaceVar }}>
          stdout {formatBytes(detail.stdout_bytes)}
          {detail.stdout_truncated ? " (truncated)" : ""} · stderr {formatBytes(detail.stderr_bytes)}
          {detail.stderr_truncated ? " (truncated)" : ""}
        </Typography>
      </Stack>

      <Stack spacing={0.25} data-testid="job-script-integrity">
        <Box data-testid="job-script-trigger">
          <Typography component="span" variant="caption" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mr: 1 }}>
            Trigger
          </Typography>
          <Typography component="span" variant="body2">
            {scriptRunTriggerLine(detail, isMasked)}
          </Typography>
        </Box>
        <Box data-testid="job-script-credential-refs">
          <Typography component="span" variant="caption" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mr: 1 }}>
            Credential refs injected
          </Typography>
          <Typography component="span" variant="body2" sx={{ fontFamily: MONO }}>
            {detail.credential_refs_used.length > 0 ? detail.credential_refs_used.join(", ") : "None"}
          </Typography>
        </Box>
        {deviceEgressWarning === null ? null : (
          <Box data-testid="job-script-device-egress">
            <Typography component="span" variant="caption" sx={{ ...LABEL_UPPER, color: m3.warningInk, mr: 1 }}>
              Device egress
            </Typography>
            <Typography component="span" variant="body2" sx={{ fontWeight: 600, color: m3.warningInk }}>
              {deviceEgressWarning.headline}
            </Typography>
            <Typography component="div" variant="body2" sx={{ fontFamily: MONO }} data-testid="job-script-device-egress-ids">
              {deviceEgressWarning.ids.join(", ")}
            </Typography>
          </Box>
        )}
        <Box data-testid="job-script-stored-output">
          <Typography component="span" variant="caption" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mr: 1 }}>
            Stored output
          </Typography>
          {storedOutput.kind !== "stored" ? (
            <Typography component="span" variant="body2">
              {storedOutput.sentence}
            </Typography>
          ) : (
            <>
              <Typography component="span" variant="body2" sx={{ fontFamily: MONO }} data-testid="job-script-stored-output-size">
                {storedOutput.sizeLine}
              </Typography>
              <Typography component="div" variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {storedOutput.checksumLabel}
              </Typography>
              <Typography
                component="div"
                variant="body2"
                sx={{ fontFamily: MONO, wordBreak: "break-all" }}
                data-testid="job-script-stored-output-checksum"
              >
                {storedOutput.checksum}
              </Typography>
            </>
          )}
        </Box>
      </Stack>

      {detail.failure_reason ? (
        <Alert severity="warning" data-testid="job-script-failure-reason">
          <Box>Failure reason:</Box>
          {startAttemptRefused(detail.failure_reason) !== null ? (
            <Box data-testid="job-script-failure-attempt-refused">{startAttemptRefused(detail.failure_reason)}</Box>
          ) : null}
          {scriptRunFailureParts(detail.failure_reason).map((part, index) => (
            <Box key={`${index}:${part.token}`} data-testid="job-script-failure-part">
              {scriptRunFailureLine(part)}
            </Box>
          ))}
        </Alert>
      ) : null}

      {canReadOutput && outputExpired ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="job-script-output-expired">
          {outputExpiredSentence(retentionDays)}
        </Typography>
      ) : canReadOutput && typeof detail.output_tail === "string" && detail.output_tail.length > 0 ? (
        <Box>
          <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mb: 0.5 }}>
            Captured output tail (masked, up to 4 KiB)
          </Typography>
          <Box
            component="pre"
            data-testid="job-script-output-tail"
            aria-label="Captured output tail (masked, up to 4 KiB)"
            sx={{
              m: 0,
              p: 1.5,
              maxHeight: 220,
              overflow: "auto",
              borderRadius: `${RADIUS.card}px`,
              bgcolor: m3.scLow,
              border: `1px solid ${m3.outlineVar}`,
              fontFamily: MONO,
              fontSize: TYPE.mono.fontSize,
              whiteSpace: "pre-wrap",
              wordBreak: "break-word",
            }}
          >
            {detail.output_tail}
          </Box>
        </Box>
      ) : !canReadOutput ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="job-script-output-gated">
          {isMasked
            ? "Captured script output tail and full output download are withheld in masked (aiview) inspection mode (requires Operator role or above; downloads are audited server-side)."
            : "Captured script output tail and full output download require Operator role or above (withheld for this session; downloads are audited server-side)."}
        </Typography>
      ) : (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="job-script-output-empty">
          {["REQUESTED", "CLAIMED", "EXECUTING", "RUNNING"].includes(detail.state.toUpperCase())
            ? "No captured script output yet (run is still in progress)."
            : detail.has_output
              ? "No inline output tail captured for this run."
              : "No captured output stored for this run."}
        </Typography>
      )}

      {canReadOutput && detail.has_output && !outputExpired ? (
        <Stack spacing={0.75} data-testid="job-script-output-download-section">
          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
            <Button
              size="small"
              variant="outlined"
              disabled={downloadBusy}
              onClick={(event) => {
                event.stopPropagation();
                void handleDownload();
              }}
              sx={{ textTransform: "none" }}
            >
              {downloadBusy ? "Downloading…" : "Download run output"}
            </Button>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="job-script-output-audit-note">
              Full output download is recorded in the server audit log before the first byte.
            </Typography>
          </Stack>
          {downloadError ? <Alert severity="error">{downloadError}</Alert> : null}
          {downloadNote ? <Alert severity="success">{downloadNote}</Alert> : null}
        </Stack>
      ) : null}
    </Stack>
  );
}

export function JobLogsPanel({
  initialState = "",
  initialJobType = "",
  initialSinceHours,
  initialText = "",
  emptyTitle,
  emptyBody,
  pillRequest,
}: {
  readonly initialState?: string;
  readonly initialJobType?: string;
  readonly initialSinceHours?: number;
  readonly initialText?: string;
  /** Overrides the generic empty-result message while the filter is unchanged from this panel's own default
      (e.g. the Queue tab's "Queue empty · 0 requested · 0 claimed · 0 executing", review §3) -- never shown
      once the viewer narrows the filter further, since the breakdown would no longer be provably zero. */
  readonly emptyTitle?: string;
  readonly emptyBody?: string;
  /** A pill the owner asks for (a KPI card link, an old `tab=queue` route); `seq` lets the same pill be asked twice. */
  readonly pillRequest?: { readonly pill: JobPill; readonly seq: number } | null;
} = {}) {
  // `?job=<id>` is the addressable job detail (roadmap 3.6): the row is fetched by its id and opened on load.
  const [linkedJob] = useState(() => urlParam("job"));
  const [page, setPage] = useState<{ items: readonly JobEventView[]; total: number; canCancel: boolean;
    targetSortable: boolean; idsOnlySearch: boolean } | null>(null);
  const [devices, setDevices] = useState<Record<string, JobDeviceEntry>>({});
  const [facets, setFacets] = useState<JobFacetsView>({ states: [], job_types: [] });
  const [byState, setByState] = useState<Readonly<Record<string, number>> | null | "failed">(null);
  const [error, setError] = useState<ApiError | string | null>(null);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [expandedJobId, setExpandedJobId] = useState<string | null>(linkedJob);
  const [cancelling, setCancelling] = useState<string[]>([]);
  const [exportBusy, setExportBusy] = useState(false);
  // The job the Reconcile dialog is open for. The action is offered by plane (presentation only); the server decides.
  const canReconcile = useCanReconcileJobs();
  const [reconcilingJobId, setReconcilingJobId] = useState<string | null>(null);

  const [state, setState] = useState(pillRequest ? JOB_PILLS.find((p) => p.id === pillRequest.pill)!.states : initialState);
  const [jobType, setJobType] = useState(initialJobType);
  const [deviceId, setDeviceId] = useState("");
  // `?script_id=<id>` narrows the list to the runs of one script (Script Execution contract 3.6); the address owns it, so
  // the chip, the link in the script's run history and Back / Forward agree.
  const [scriptId, setScriptId] = useState(() => urlParam("script_id") ?? "");
  const [scriptName, setScriptName] = useState<string | null>(null);
  // The Failed pill defaults to the last seven days (B6) unless the address names a window of its own.
  const startsOnFailed = (pillRequest ? JOB_PILLS.find((p) => p.id === pillRequest.pill)!.states : initialState) === FAILED_STATES && !initialSinceHours;
  const [sinceLocal, setSinceLocal] = useState(initialSinceHours ? hoursAgoLocal(initialSinceHours) : startsOnFailed ? hoursAgoLocal(FAILED_DEFAULT_HOURS) : "");
  // True while the window in "From" is the Failed default rather than the viewer's own choice.
  const [defaultWindow, setDefaultWindow] = useState(startsOnFailed);
  const [untilLocal, setUntilLocal] = useState("");
  const [text, setText] = useState(linkedJob ?? initialText);
  const [pageNumber, setPageNumber] = useState(1);
  const [pageSize, setPageSize] = useState<number>(50);
  const resetToFirstPage = useCallback(() => setPageNumber(1), []);
  const tableSort = useServerTableSort({ onChange: resetToFirstPage });

  /** Selecting the Failed state opens its seven-day window; leaving it takes back a window the default set, never one the viewer typed. */
  const applyState = (next: string) => {
    setState(next);
    resetToFirstPage();
    if (next === FAILED_STATES && !sinceLocal) {
      setSinceLocal(hoursAgoLocal(FAILED_DEFAULT_HOURS));
      setDefaultWindow(true);
    } else if (next !== FAILED_STATES && defaultWindow) {
      setSinceLocal("");
      setDefaultWindow(false);
    }
  };

  const params: JobQueryParams = {
    state: state || undefined,
    job_type: jobType || undefined,
    device_id: deviceId || undefined,
    script_id: scriptId || undefined,
    since: localInputToIso(sinceLocal),
    until: localInputToIso(untilLocal),
    q: text.trim() || undefined,
    page: pageNumber,
    page_size: pageSize,
    sort: tableSort.sort?.key,
    order: tableSort.sort?.direction,
  };
  const paramsKey = JSON.stringify(params);

  const fetchJobs = useCallback(() => {
    const current = JSON.parse(paramsKey) as JobQueryParams;
    listJobs(current)
      .then((data) => {
        // What the masked view may sort and search comes from the server, never from a role (AG-J3).
        setPage({ items: data.items ?? [], total: data.total ?? 0, canCancel: data.can_cancel === true,
          targetSortable: data.target_sortable !== false, idsOnlySearch: data.search_scope === "ids" });
        setError(null);
      })
      .catch((err: ApiError) => setError(err));
    // The pill counts come from the same store at the same moment as the page; a failed read says UNKNOWN, never 0.
    getJobStats().then((s) => setByState(s.by_state ?? "failed")).catch(() => setByState("failed"));
  }, [paramsKey]);

  const fetchDeviceNames = useCallback(() => {
    listDevices()
      .then(({ devices }) => {
        setDevices(Object.fromEntries(
          (devices ?? []).map((device) => [
            device.device_id,
            {
              name: cleanTargetWord(device.hostname) ?? cleanTargetWord(device.management_ip) ?? undefined,
              cluster: cleanTargetWord(device.cluster_member_ref) ?? undefined,
              vendor: device.vendor_hint,
            },
          ]),
        ));
      })
      // A role without the inventory read (backup_admin; module structure step 2) reads the names from the narrow target
      // summary instead. The identifier is the record; a name we could not read stays unknown rather than blanking the log
      // or failing the panel.
      .catch((err: unknown) => {
        if (!isRestricted(err)) { setDevices({}); return; }
        listTargetSummaries()
          .then(({ targets }) => setDevices(Object.fromEntries((targets ?? []).map((t) => [
            t.device_id,
            { name: cleanTargetWord(t.display_name) ?? undefined, cluster: cleanTargetWord(t.cluster_member_ref) ?? undefined, vendor: t.vendor_hint },
          ]))))
          .catch(() => setDevices({}));
      });
  }, []);

  useEffect(() => {
    fetchDeviceNames();
    jobFacets().then(setFacets).catch(() => setFacets({ states: [], job_types: [] }));
  }, [fetchDeviceNames]);

  useEffect(() => {
    fetchJobs();
    if (!autoRefresh) return;
    const interval = setInterval(fetchJobs, 4000);
    return () => clearInterval(interval);
  }, [fetchJobs, autoRefresh]);

  // Top failure reasons (B6): while the Failed state is selected, the newest failed jobs of the same window and filters are
  // read once per change of filter (not on the live-polling tick) and counted by reason.
  const reasonKey = state === FAILED_STATES
    ? JSON.stringify({ job_type: params.job_type, device_id: params.device_id, script_id: params.script_id, since: params.since, until: params.until, q: params.q }) : null;
  const [reasons, setReasons] = useState<{ readonly top: readonly FailureReason[]; readonly read: number; readonly total: number } | "failed" | null>(null);
  useEffect(() => {
    if (reasonKey === null) { setReasons(null); return; }
    let active = true;
    setReasons(null);
    listJobs({ ...(JSON.parse(reasonKey) as JobQueryParams), state: FAILED_STATES, page: 1, page_size: REASON_SAMPLE })
      .then((data) => { if (active) setReasons({ top: topFailureReasons(data.items ?? []), read: (data.items ?? []).length, total: data.total ?? 0 }); })
      .catch(() => { if (active) setReasons("failed"); });
    return () => { active = false; };
  }, [reasonKey]);

  // The owner asked for a pill after mount (a KPI card, a route): the filter follows; the first request is the initial state.
  useEffect(() => {
    if (!pillRequest || pillRequest.seq === 0) return;
    applyState(JOB_PILLS.find((p) => p.id === pillRequest.pill)!.states);
  }, [pillRequest?.pill, pillRequest?.seq]);

  // The script the chip names: its name when readable, its id otherwise (never a blank chip).
  useEffect(() => {
    setScriptName(null);
    if (!scriptId) return;
    let active = true;
    getScript(scriptId)
      .then((script) => { if (active) setScriptName(typeof script.name === "string" && script.name.trim() ? script.name.trim() : null); })
      .catch(() => { if (active) setScriptName(null); });
    return () => { active = false; };
  }, [scriptId]);
  // Back / Forward and an in-app link follow the address: the script filter is whatever `script_id` says now.
  useUrlParamSync("script_id", useCallback((value: string | null) => { setScriptId(value ?? ""); setPageNumber(1); }, []));
  const clearScriptFilter = () => {
    setScriptId("");
    resetToFirstPage();
    writeUrlParams({ script_id: null }, "replace");
  };

  // Back / Forward re-open or close the job detail the URL names.
  useUrlParamSync("job", useCallback((value: string | null) => setExpandedJobId(value), []));
  const toggleJob = (id: string) => {
    const next = expandedJobId === id ? null : id;
    setExpandedJobId(next);
    writeUrlParams({ job: next }, next ? "push" : "replace");
  };

  const handleExport = async () => {
    setExportBusy(true);
    try {
      const { blob, fileName } = await downloadJobsCsv(params);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = fileName;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setExportBusy(false);
    }
  };

  const handleCancel = async (id: string) => {
    setCancelling(current => [...current, id]);
    try {
      await cancelJob(id);
      fetchJobs();
    } catch (err) {
      setCancelling(current => current.filter(job => job !== id));
      setError(err as ApiError);
    }
  };

  /** A human sentence for an error/restriction StatePanel; the raw status stays in the mono code line. */
  function errorMessage(err: ApiError | string): string {
    if (typeof err === "string") return err;
    return typeof err.body?.error === "string" ? err.body.error : "The job log read failed.";
  }
  function errorCode(err: ApiError | string): string | undefined {
    return typeof err === "string" ? undefined : err.status ? `HTTP ${err.status}` : undefined;
  }

  if (error && !page) {
    return isRestricted(error)
      ? <RestrictedPanel area="Job logs" />
      : <StatePanel variant="error" title="Job logs unavailable" body={errorMessage(error)} code={errorCode(error)}
          action={<Stack direction="row" spacing={1}>
            <Button size="small" variant="outlined" onClick={fetchJobs} sx={{ textTransform: "none" }}>Retry</Button>
            {scriptId && <Button size="small" variant="outlined" onClick={clearScriptFilter} sx={{ textTransform: "none" }}>Remove script filter</Button>}
          </Stack>} />;
  }
  if (page === null) return <StatePanel variant="empty" title="Job logs" body="Loading…" />;

  const pageCount = Math.max(1, Math.ceil(page.total / pageSize));
  const deviceOptions = Object.entries(devices)
    .filter((entry): entry is [string, JobDeviceEntry & { name: string }] => Boolean(entry[1].name))
    .sort((a, b) => a[1].name.localeCompare(b[1].name));
  const isDefaultFilter = state === initialState && !jobType && !deviceId && !scriptId && !sinceLocal && !untilLocal && !text.trim();
  const activePill = pillForState(state);
  const counts = byState === "failed" ? null : byState;
  // The column exists only while a row on this page can open a transcript (P1-4B): an empty column says nothing.
  const transcriptColumn = page.items.some((job) => /backup|snapshot|export/i.test(job.job_type) && job.has_transcript);
  // The Actions column exists while a row on this page can offer Cancel or Reconcile: an empty column says nothing.
  const actionsColumn = page.canCancel || (canReconcile && page.items.some(isReconcilable));
  const columnCount = 6 + (transcriptColumn ? 1 : 0) + (actionsColumn ? 1 : 0);

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <Stack role="group" aria-label="Job state" direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        {JOB_PILLS.map((pill) => {
          const selected = activePill === pill.id;
          const count = pillCount(counts, pill.id);
          const countText = byState === "failed" ? "UNKNOWN" : count === null ? null : count.toLocaleString("en-US");
          return <Chip key={pill.id} clickable role="button" aria-pressed={selected} data-pill={pill.id}
            label={countText === null ? pill.label : `${pill.label} · ${countText}`}
            onClick={() => applyState(pill.states)}
            sx={{ borderRadius: "8px", height: 28, fontSize: 13, fontWeight: 500,
              bgcolor: selected ? m3.primary : m3.scHigh, color: selected ? m3.onPrimary : m3.onSurface,
              "&:hover": { bgcolor: selected ? m3.primary : m3.scHighest } }} />;
        })}
        {byState !== null && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>counts: every recorded job</Typography>}
      </Stack>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <TextField
          select
          size="small"
          label="State"
          value={state}
          onChange={(e) => applyState(e.target.value)}
          SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 150 }}
        >
          <option value="">Any</option>
          {state.includes(",") && <option value={state} title={state}>{state.split(",").map(jobStateWord).join(" | ")}</option>}
          {facets.states.map((s) => <option key={s} value={s}>{jobStateWord(s)}</option>)}
        </TextField>
        <TextField
          select
          size="small"
          label="Type"
          value={jobType}
          onChange={(e) => { setJobType(e.target.value); resetToFirstPage(); }}
          SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 220 }}
        >
          <option value="">Any</option>
          {initialJobType && !facets.job_types.includes(initialJobType) && <option value={initialJobType}>any *_{initialJobType}</option>}
          {facets.job_types.map((t) => {
            const label = jobTypeLabel(t);
            return <option key={t} value={t}>{label === t ? t : `${label} · ${t}`}</option>;
          })}
        </TextField>
        <TextField
          select
          size="small"
          label="Device"
          value={deviceId}
          onChange={(e) => { setDeviceId(e.target.value); resetToFirstPage(); }}
          SelectProps={{ native: true }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 220 }}
        >
          <option value="">Any</option>
          {deviceOptions.map(([id, device]) => <option key={id} value={id}>{device.name}</option>)}
        </TextField>
        <TextField
          size="small"
          type="datetime-local"
          label={`From (${DISPLAY_TZ_LABEL})`}
          value={sinceLocal}
          onChange={(e) => { setSinceLocal(e.target.value); setDefaultWindow(false); resetToFirstPage(); }}
          InputLabelProps={{ shrink: true }}
        />
        <TextField
          size="small"
          type="datetime-local"
          label={`To (${DISPLAY_TZ_LABEL})`}
          value={untilLocal}
          onChange={(e) => { setUntilLocal(e.target.value); resetToFirstPage(); }}
          InputLabelProps={{ shrink: true }}
        />
        <TextField
          size="small"
          label="Search"
          placeholder={page.idsOnlySearch ? "job id or device id…" : "job id, device id or reason…"}
          value={text}
          onChange={(e) => { setText(e.target.value); resetToFirstPage(); }}
          InputLabelProps={{ shrink: true }}
          sx={{ minWidth: 260 }}
        />
        <Box sx={{ flexGrow: 1 }} />
        {/* One order everywhere this panel is used -- Jobs, History and Admin Job Logs (review §3/§4):
            Refresh, Export CSV, then Live polling. */}
        <Button size="small" variant="outlined" onClick={fetchJobs} sx={{ textTransform: "none" }}>
          Refresh
        </Button>
        <Button size="small" variant="outlined" disabled={exportBusy} onClick={() => void handleExport()} sx={{ textTransform: "none" }}>
          {exportBusy ? "Exporting…" : "Export CSV"}
        </Button>
        {/* A state, not a call to action: a labelled switch, so it never outranks Refresh and Export CSV. */}
        <FormControlLabel
          control={<Switch size="small" checked={autoRefresh} onChange={(_event, checked) => setAutoRefresh(checked)} />}
          label={<Typography variant="body2">Live polling</Typography>}
          sx={{ m: 0 }}
        />
      </Stack>

      {scriptId && (
        <Stack direction="row" spacing={1} alignItems="center" data-testid="script-filter">
          <Chip size="small" label={`Script: ${scriptName ?? scriptId}`} onDelete={clearScriptFilter}
            deleteIcon={<span aria-label="Remove script filter" role="img">×</span>}
            sx={{ borderRadius: "8px", height: 28, fontSize: 13, fontWeight: 500, bgcolor: m3.scHigh, color: m3.onSurface }} />
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>script_run jobs of this script only</Typography>
        </Stack>
      )}

      {(!page.targetSortable || page.idsOnlySearch) && (
        <Typography variant="caption" data-masked-note sx={{ color: m3.onSurfaceVar, mt: -1 }}>
          {[!page.targetSortable ? MASKED_TARGET_SORT_NOTE : null, page.idsOnlySearch ? MASKED_SEARCH_NOTE : null]
            .filter(Boolean).join(" ")}
        </Typography>
      )}

      {state === FAILED_STATES && <Box data-testid="failed-summary" sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
          {defaultWindow
            ? <>Failed jobs of the last 7 days (the default window). <Box component="button" type="button" onClick={() => { setSinceLocal(""); setDefaultWindow(false); resetToFirstPage(); }}
                sx={{ all: "unset", cursor: "pointer", color: m3.primary, fontWeight: 500 }}>Show all time</Box></>
            : "Failed jobs in the window chosen below."}
        </Typography>
        {reasons === "failed"
          ? <Typography variant="body2" role="status">Top failure reasons: UNKNOWN (the read failed)</Typography>
          : reasons && reasons.top.length > 0 && <Box component="section" aria-label="Top failure reasons" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: "10px", p: 1.5, bgcolor: m3.scLowest }}>
            <Typography sx={{ fontSize: 11, fontWeight: 600, letterSpacing: "0.04em", textTransform: "uppercase", color: m3.onSurfaceVar }}>Top failure reasons</Typography>
            <Box component="ol" sx={{ m: 0, mt: 0.5, pl: 2.5 }}>
              {reasons.top.map((r) => <Box component="li" key={r.key} sx={{ fontSize: 13 }}><Presented label={r.label} raw={r.key || "no reason recorded"} /> · {r.count.toLocaleString("en-US")}</Box>)}
            </Box>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
              {reasons.total > reasons.read ? `Counted over the newest ${reasons.read.toLocaleString("en-US")} of ${reasons.total.toLocaleString("en-US")} failed jobs.` : `Counted over all ${reasons.total.toLocaleString("en-US")} failed jobs.`}
            </Typography>
          </Box>}
      </Box>}

      {error && (
        isRestricted(error)
          ? <RestrictedPanel area="Job logs" />
          : <StatePanel variant="error" title="Job logs read failed" body={errorMessage(error)} code={errorCode(error)}
              action={<Button size="small" variant="outlined" onClick={fetchJobs} sx={{ textTransform: "none" }}>Retry</Button>} />
      )}

      {page.items.length === 0 ? (
        emptyTitle && isDefaultFilter
          ? <StatePanel variant="empty" title={emptyTitle} body={emptyBody} />
          : activePill === "active" && isDefaultFilter
            ? <StatePanel variant="empty" title="Queue empty" body="0 queued · 0 claimed · 0 running" />
            : <StatePanel variant="empty" title="No jobs match this filter" body="No background job matched the current filter." />
      ) : (
        <>
          <TableContainer component={Paper} variant="outlined">
            <Table size="small" aria-label="Job logs" sx={COMPACT_TABLE}>
              <TableHead>
                <TableRow sx={{ bgcolor: "action.hover" }}>
                  {page.targetSortable
                    ? <SortHeaderCell label="Target Device" state={tableSort.header("device")} />
                    : <TableCell title={MASKED_TARGET_SORT_NOTE} data-target-sort="unavailable">Target Device</TableCell>}
                  <SortHeaderCell label="Type" state={tableSort.header("job_type")} />
                  <SortHeaderCell label="State" state={tableSort.header("state")} />
                  <SortHeaderCell label="Duration" state={tableSort.header("duration")} words={{ asc: "shortest first", desc: "longest first" }} />
                  <SortHeaderCell label="Result" state={tableSort.header("result")} />
                  <SortHeaderCell label="Submitted At" state={tableSort.header("submitted_at")} words={{ asc: "oldest first", desc: "newest first" }} />
                  {transcriptColumn && <TableCell>Transcript</TableCell>}
                  {actionsColumn && <TableCell>Actions</TableCell>}
                </TableRow>
              </TableHead>
              <TableBody>
                {page.items.map((job) => {
                  const isExpanded = expandedJobId === job.job_id;
                  const targetId = job.target_device_id?.trim() ?? "";
                  const vendor = targetId ? devices[targetId]?.vendor : undefined;
                  const isBackupJob = /backup|snapshot|export/i.test(job.job_type);
                  const result = resultWords(job);
                  return (
                    <Fragment key={job.job_id}>
                    <TableRow
                      hover
                      onClick={() => toggleJob(job.job_id)}
                      sx={{ cursor: "pointer" }}
                      aria-expanded={isExpanded}
                      data-job-id={job.job_id}
                    >
                      <TableCell sx={{ fontWeight: 500 }}>
                        {vendor ? (
                          <Box sx={{ display: "inline-flex", alignItems: "center", gap: 0.75 }}>
                            <VendorBadge vendor={vendor} size={22} />
                            <span>{jobTargetLabel(job, devices)}</span>
                          </Box>
                        ) : jobTargetLabel(job, devices)}
                      </TableCell>
                      <TableCell><Presented label={jobTypeLabel(job.job_type, vendor)} raw={job.job_type} /></TableCell>
                      <TableCell>
                        {isReconcilable(job)
                          ? <StatusPill tone="unknown" word={RECONCILE_STATUS_WORD} title={job.state} fact="needs-reconciliation" />
                          : <StatusPill tone={job.state === "COMPLETED" && objectListsPartial(job.terminal_reason) ? "warn" : stateTone(job.state)} word={jobStateWord(job.state)} title={job.state} />}
                      </TableCell>
                      {/* Duration is neutral -- never red; red is reserved for the state word, shown in the
                          State column above (review §3 "Duration is red on every completed job"). */}
                      <TableCell sx={{ fontFamily: MONO, fontVariantNumeric: "tabular-nums", color: m3.onSurface }}>
                        {formatDuration(job.duration_ms)}
                      </TableCell>
                      {/* The outcome word the record carries (readiness: Ready / Not ready; log collection: Collected / Partial),
                          then the reason where there is one (P1-4B); the raw code is on hover (R8). */}
                      <TableCell
                        data-result
                        sx={{
                          maxWidth: 360,
                          overflow: "hidden",
                          textOverflow: "ellipsis",
                          whiteSpace: isExpanded ? "normal" : "nowrap",
                          color: job.state === "FAILED" ? "error.main" : "text.secondary",
                        }}
                      >
                        {result.outcome && <Presented label={result.outcome} raw={job.outcome ?? job.terminal_reason} />}
                        {result.outcome && result.reason && " · "}
                        {result.reason && <Presented label={readinessReasonLabel(result.reason)} raw={result.reason} />}
                        {result.lines && (result.outcome || result.reason) && " · "}
                        {result.lines && <span title="Log lines this run stored, from its chunk ledger">{result.lines}</span>}
                        {!result.outcome && !result.reason && !result.lines && "—"}
                      </TableCell>
                      <TableCell sx={{ fontFamily: MONO }}>
                        <Stamp at={job.submitted_at} />
                      </TableCell>
                      {transcriptColumn && <TableCell><JobTranscriptDrawer jobId={job.job_id} jobType={job.job_type} submittedAt={job.submitted_at} hasTranscript={isBackupJob && job.has_transcript} /></TableCell>}
                      {actionsColumn && <TableCell>
                        {page.canCancel && ["REQUESTED", "CLAIMED", "EXECUTING"].includes(job.state) && <Button size="small"
                          disabled={cancelling.includes(job.job_id)} onClick={event => {
                            event.stopPropagation(); void handleCancel(job.job_id);
                          }}>{cancelling.includes(job.job_id) ? "Cancel requested" : "Cancel"}</Button>}
                        {canReconcile && isReconcilable(job) && <Button size="small" sx={{ textTransform: "none" }}
                          aria-label={`Reconcile job ${job.job_id}`} onClick={event => {
                            event.stopPropagation(); setReconcilingJobId(job.job_id);
                          }}>Reconcile</Button>}
                      </TableCell>}
                    </TableRow>
                    {isExpanded && <TableRow key={`${job.job_id}-details`} data-job-detail={job.job_id}>
                      <TableCell colSpan={columnCount} sx={{ height: "auto !important", whiteSpace: "normal !important", py: "12px !important" }}>
                        <Typography variant="body2" sx={{ mb: 0.75 }} data-outcome-line>
                          {outcomeLine({ state: job.state, durationMs: job.duration_ms, at: job.finished_at ?? job.submitted_at })}
                          <Box component="span" sx={{ ml: 1, color: m3.onSurfaceVar }}>
                            <Presented label={jobTypeLabel(job.job_type, vendor)} raw={job.job_type} suffix />
                          </Box>
                        </Typography>
                        {job.state === "OUTCOME_UNKNOWN" && (
                          <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mb: 0.75 }} data-reconcile-detail={job.job_id}>
                            {isFailoverRunJob(job.job_type)
                              ? <Typography variant="body2" role="status">{FAILOVER_RELEASE_NOTE}</Typography>
                              : <>
                                  <Typography variant="body2" role="status" sx={{ fontWeight: 500 }}>{RECONCILE_STATUS_WORD}</Typography>
                                  {canReconcile && <Button size="small" variant="outlined" sx={{ textTransform: "none" }}
                                    aria-label={`Reconcile job ${job.job_id} (details)`} onClick={event => {
                                      event.stopPropagation(); setReconcilingJobId(job.job_id);
                                    }}>Reconcile</Button>}
                                </>}
                          </Stack>
                        )}
                        {isScriptRunJob(job) && (
                          <JobScriptRunDetail
                            key={job.job_id}
                            jobId={job.job_id}
                            pageMasked={!page.targetSortable || page.idsOnlySearch}
                          />
                        )}
                        <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap alignItems="center">
                          {([["Job ID", job.job_id], ...(targetId ? [["Device ID", targetId] as const] : [])] as const).map(([label, value]) => (
                            <Stack key={label} direction="row" spacing={0.5} alignItems="center">
                              <Typography variant="caption">{label}: <span style={{ fontFamily: MONO }}>{value}</span></Typography>
                              <IconButton size="small" aria-label={`Copy ${label}`} onClick={(event) => {
                                event.stopPropagation();
                                void navigator.clipboard.writeText(value);
                              }}>⧉</IconButton>
                            </Stack>
                          ))}
                          <Button size="small" sx={{ textTransform: "none" }} onClick={(event) => {
                            event.stopPropagation();
                            void navigator.clipboard.writeText(window.location.href);
                          }}>Copy link to this job</Button>
                        </Stack>
                      </TableCell>
                    </TableRow>}
                    </Fragment>
                  );
                })}
              </TableBody>
            </Table>
          </TableContainer>

          {/* The one pagination footer (post-release review 2026-10-20, N15): `1–50 of 137 jobs`, Per page, and first/last
              beside previous/next because the history runs to hundreds of pages. */}
          <TableFooterBar page={{ offset: (Math.min(pageNumber, pageCount) - 1) * pageSize, size: pageSize, total: page.total, noun: "jobs", jump: true,
            onPage: (offset) => setPageNumber(Math.floor(offset / pageSize) + 1),
            sizes: PAGE_SIZES, onSize: (n) => { setPageSize(n); resetToFirstPage(); } }} />
        </>
      )}
      {reconcilingJobId && <JobReconcileDialog jobId={reconcilingJobId} onClose={() => setReconcilingJobId(null)}
        onReconciled={fetchJobs} onStale={fetchJobs} />}
    </Box>
  );
}
