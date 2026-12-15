import { useCallback, useEffect, useRef, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import {
  downloadScriptRunOutput,
  getScriptRun,
  listScriptRuns,
  runScriptNow,
  SCRIPT_RUNS_MAX_LIMIT,
  type ScriptRunSummary,
  type ScriptSummary,
} from "../../auth/adminApi";
import { formatBytes } from "../../ui-kit/bytes";
import { M3Button } from "../../ui-kit/M3Widgets";
import { actorLabel } from "../../ui-kit/presenters";
import { StatusPill } from "../../ui-kit/StatusPill";
import { Timestamp } from "../../ui-kit/Timestamp";
import { m3, MONO } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { describeApiError, describeRunNotification, formatRunAs, runStatusPill } from "./ScriptFormHelpers";
import { FOLLOW_CAP_SENTENCE, FOLLOW_INTERVAL_MS, useScriptRunFollow, type ScriptRunsPage } from "./scriptRunFollow";
import { scriptRunFailureLine, scriptRunFailureParts, startAttemptRefused } from "./scriptRunFailureWords";
import {
  outputExpiredSentence,
  scriptRunDeviceEgressWarning,
  scriptRunDownloadSizeNote,
  scriptRunOutputExpired,
  scriptRunStoredOutput,
  scriptRunTriggerLine,
} from "./scriptRunIntegrityLines";

function formatDurationMs(durationMs: number | null | undefined): string {
  if (durationMs === null || durationMs === undefined) return "—";
  if (durationMs < 1000) return `${durationMs} ms`;
  return `${(durationMs / 1000).toFixed(1)} s`;
}

function triggerBrowserTextDownload(content: string, fileName: string): void {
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

/** Why Run now is unavailable for a disabled script; also the sentence for a server answer 409 SCRIPT_DISABLED. */
const RUN_NOW_DISABLED_SCRIPT_SENTENCE =
  "Run now is unavailable: this script is disabled. Enable it in its settings to start a manual run.";

/** True when the server refused the run because the script is disabled (matched on the error code, not the text). */
function isScriptDisabledRefusal(err: unknown): boolean {
  const apiErr = err as { status?: unknown; body?: { code?: unknown } } | undefined;
  return apiErr?.status === 409 && apiErr?.body?.code === "SCRIPT_DISABLED";
}

export function ScriptRunsSection({
  script,
  canRun,
  runnerAvailable,
  canReadOutput,
  isMasked,
  externalRun,
  outputRetentionDays = null,
  onRunFinished,
}: {
  readonly script: ScriptSummary;
  readonly canRun: boolean;
  readonly runnerAvailable: boolean;
  readonly canReadOutput: boolean;
  readonly isMasked: boolean;
  readonly externalRun: ScriptRunSummary | null;
  /** The stored output retention in days; null while unknown (the expired sentence then names no number). */
  readonly outputRetentionDays?: number | null;
  /** Called once when a run this section followed reaches a final state (the list refreshes its "Last run" column). */
  readonly onRunFinished?: () => void;
}) {
  const [runs, setRuns] = useState<readonly ScriptRunSummary[]>([]);
  // The cut of the run history: null reads the server's default (100); the operator may widen it to the largest (499).
  const [runsLimit, setRunsLimit] = useState<number | null>(null);
  const runsLimitRef = useRef<number | null>(null);
  const [runsPage, setRunsPage] = useState<ScriptRunsPage>({ limit: null, truncated: false });
  const [runsLoading, setRunsLoading] = useState(true);
  const [runsError, setRunsError] = useState<string | null>(null);
  const [runBusy, setRunBusy] = useState(false);
  const [runActionNote, setRunActionNote] = useState<string | null>(null);
  const [runActionError, setRunActionError] = useState<string | null>(null);
  const [selectedRunId, setSelectedRunId] = useState<string | null>(null);
  const [selectedRunDetail, setSelectedRunDetail] = useState<ScriptRunSummary | null>(null);
  const [runDetailLoading, setRunDetailLoading] = useState(false);
  const [runDetailError, setRunDetailError] = useState<string | null>(null);
  const [downloadBusy, setDownloadBusy] = useState(false);
  const [downloadNote, setDownloadNote] = useState<string | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);
  const [runFinishedNote, setRunFinishedNote] = useState<string | null>(null);

  // A run in progress is followed: the history and the open detail are re-read until it is final (contract 3.3, 3.6).
  const follow = useScriptRunFollow({
    scriptId: script.script_id,
    runs,
    selectedRunId,
    selectedRunDetail,
    limit: runsLimit,
    applyRuns: (next, page) => {
      setRuns(next);
      setRunsPage(page);
      setRunsError(null);
    },
    applyDetail: (detail) => {
      setSelectedRunDetail((prev) => (prev && prev.run_id === detail.run_id ? detail : prev));
      setRunDetailError(null);
    },
    failRuns: setRunsError,
    failDetail: setRunDetailError,
    onRunFinished: (run) => {
      setRunFinishedNote(`Run ${run.run_id} finished: ${runStatusPill(run).word}.`);
      onRunFinished?.();
    },
  });
  const { manualRead: followManualRead, restart: followRestart } = follow;

  const loadRuns = useCallback(async () => {
    followManualRead();
    setRunsLoading(true);
    setRunsError(null);
    try {
      const response = await listScriptRuns(script.script_id, runsLimitRef.current ?? undefined);
      setRuns(response.runs);
      setRunsPage({ limit: response.limit, truncated: response.truncated });
    } catch (err) {
      setRunsError(describeApiError(err));
    } finally {
      setRunsLoading(false);
    }
  }, [script.script_id, followManualRead]);

  useEffect(() => {
    setRuns([]);
    runsLimitRef.current = null;
    setRunsLimit(null);
    setRunsPage({ limit: null, truncated: false });
    setRunFinishedNote(null);
    setSelectedRunId(null);
    setSelectedRunDetail(null);
    setRunActionNote(null);
    setRunActionError(null);
    setDownloadNote(null);
    setDownloadError(null);
    void loadRuns();
  }, [loadRuns]);

  const showMoreRuns = () => {
    runsLimitRef.current = SCRIPT_RUNS_MAX_LIMIT;
    setRunsLimit(SCRIPT_RUNS_MAX_LIMIT);
    void loadRuns();
  };

  const inspectRun = useCallback(async (runId: string, fallback?: ScriptRunSummary) => {
    followManualRead();
    setSelectedRunId(runId);
    if (fallback) setSelectedRunDetail(fallback);
    setRunDetailLoading(true);
    setRunDetailError(null);
    setDownloadNote(null);
    setDownloadError(null);
    try {
      const detail = await getScriptRun(runId);
      setSelectedRunDetail(detail);
    } catch (err) {
      setRunDetailError(describeApiError(err));
    } finally {
      setRunDetailLoading(false);
    }
  }, [followManualRead]);

  useEffect(() => {
    if (externalRun && externalRun.script_id === script.script_id) {
      setRunActionNote(`Submitted manual run ${externalRun.run_id} (v${externalRun.version}).`);
      setRunFinishedNote(null);
      followRestart();
      void loadRuns();
      void inspectRun(externalRun.run_id, externalRun);
    }
  }, [externalRun, script.script_id, loadRuns, inspectRun, followRestart]);

  const canRunNow = !isMasked && canRun && runnerAvailable && script.enabled;
  const storedOutput = selectedRunDetail ? scriptRunStoredOutput(selectedRunDetail, isMasked, outputRetentionDays) : null;
  const deviceEgressWarning = selectedRunDetail ? scriptRunDeviceEgressWarning(selectedRunDetail) : null;

  const handleRunNow = async () => {
    if (!canRunNow || runBusy) return;
    setRunBusy(true);
    setRunActionError(null);
    setRunActionNote(null);
    try {
      const submitted = await runScriptNow(script.script_id);
      setRunActionNote(`Submitted manual run ${submitted.run_id} (v${submitted.version}).`);
      setRunFinishedNote(null);
      followRestart();
      await loadRuns();
      await inspectRun(submitted.run_id, submitted);
    } catch (err) {
      setRunActionError(isScriptDisabledRefusal(err) ? RUN_NOW_DISABLED_SCRIPT_SENTENCE : describeApiError(err));
    } finally {
      setRunBusy(false);
    }
  };

  const handleDownloadOutput = async (run: ScriptRunSummary) => {
    if (!canReadOutput || !run.has_output || scriptRunOutputExpired(run) || downloadBusy) return;
    setDownloadBusy(true);
    setDownloadError(null);
    setDownloadNote(null);
    try {
      const text = await downloadScriptRunOutput(run.run_id);
      const fileName = `script-run-${run.run_id}.log`;
      triggerBrowserTextDownload(text, fileName);
      const downloadedBytes = new Blob([text]).size;
      const sizeNote = scriptRunDownloadSizeNote(run, downloadedBytes);
      setDownloadNote(
        `Downloaded ${fileName} (${formatBytes(downloadedBytes)}) — recorded in the server audit log.${sizeNote ? ` ${sizeNote}` : ""}`,
      );
    } catch (err) {
      setDownloadError(describeApiError(err));
    } finally {
      setDownloadBusy(false);
    }
  };

  return (
    <Box
      data-testid="script-run-history"
      sx={{
        p: 2,
        borderRadius: `${RADIUS.card}px`,
        bgcolor: m3.scLow,
        border: `1px solid ${m3.outlineVar}`,
      }}
    >
      <Stack spacing={1.75}>
        <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1.5}>
          <Box>
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>
                Run history and manual execution
              </Typography>
              <StatusPill
                tone={runnerAvailable ? "ok" : "neutral"}
                word={runnerAvailable ? "Runner online" : "Runner offline"}
                dense
              />
            </Stack>
            <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar, mt: 0.25 }}>
              {canRunNow
                ? `Submits an immediate manual script_run job for v${script.current_version} in an isolated execution pod.`
                : isMasked || !canRun
                  ? "Run now requires the Script Executor permission or the Security Admin role (read-only execution status for this account)."
                  : !runnerAvailable
                    ? "Run now is disabled because the script runner broker has no active heartbeat."
                    : RUN_NOW_DISABLED_SCRIPT_SENTENCE}
            </Typography>
          </Box>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <M3Button
              emphasis="outlined"
              href={`?screen=operations&tab=jobs&script_id=${encodeURIComponent(script.script_id)}`}
            >
              Open all runs in Jobs
            </M3Button>
            <M3Button emphasis="outlined" disabled={runsLoading} onClick={() => void loadRuns()}>
              Refresh runs
            </M3Button>
            {!isMasked && canRun ? (
              <M3Button
                emphasis="filled"
                disabled={!canRunNow || runBusy}
                onClick={() => void handleRunNow()}
              >
                {runBusy ? "Starting…" : "Run now"}
              </M3Button>
            ) : null}
          </Stack>
        </Stack>

        {runActionError ? <Alert severity="error">{runActionError}</Alert> : null}
        {runActionNote ? <Alert severity="success">{runActionNote}</Alert> : null}
        {runFinishedNote ? (
          <Alert severity="info" data-testid="script-run-finished-note">
            {runFinishedNote}
          </Alert>
        ) : null}
        {follow.halted ? (
          <Alert severity="warning" data-testid="script-run-follow-halted">
            Stopped refreshing after a failed read. The states shown may be out of date; use Refresh runs.
          </Alert>
        ) : null}
        {follow.capped ? (
          <Alert severity="info" data-testid="script-run-follow-capped">
            {FOLLOW_CAP_SENTENCE}
          </Alert>
        ) : null}
        {follow.following ? (
          <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="script-run-follow-line">
            {follow.runInProgress
              ? `Refreshing every ${FOLLOW_INTERVAL_MS / 1000} s while a run is in progress.`
              : `Refreshing every ${FOLLOW_INTERVAL_MS / 1000} s until the run-end notification is recorded.`}
          </Typography>
        ) : null}

        {!runsError && runsPage.truncated && runs.length > 0 ? (
          <Alert
            severity="info"
            data-testid="script-runs-truncated"
            action={
              <Stack direction="row" spacing={1} alignItems="center">
                {runs.length < SCRIPT_RUNS_MAX_LIMIT ? (
                  <M3Button emphasis="text" disabled={runsLoading} onClick={showMoreRuns}>
                    Show up to {SCRIPT_RUNS_MAX_LIMIT}
                  </M3Button>
                ) : null}
                <M3Button
                  emphasis="text"
                  href={`?screen=operations&tab=jobs&script_id=${encodeURIComponent(script.script_id)}`}
                >
                  Open all runs in Jobs
                </M3Button>
              </Stack>
            }
          >
            Showing the newest {runs.length} runs; older runs exist.
          </Alert>
        ) : null}

        {runsError ? (
          <Alert
            severity="error"
            action={
              <M3Button emphasis="text" onClick={() => void loadRuns()}>
                Retry
              </M3Button>
            }
          >
            Could not load run history: {runsError}
          </Alert>
        ) : runsLoading && runs.length === 0 ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Loading run history…</Typography>
        ) : runs.length === 0 ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-runs-empty">
            No runs recorded for this script yet.
          </Typography>
        ) : (
          <Box sx={{ overflowX: "auto", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` }}>
            <Table size="small" aria-label="Script runs table">
              <TableHead>
                <TableRow>
                  <TableCell>Run</TableCell>
                  <TableCell>Version</TableCell>
                  <TableCell>Trigger</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell>Exit</TableCell>
                  <TableCell>Duration</TableCell>
                  <TableCell>Notified</TableCell>
                  <TableCell>Requested by</TableCell>
                  <TableCell>Requested at</TableCell>
                  <TableCell align="right">Details</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {runs.map((run) => {
                  const pill = runStatusPill(run);
                  const notified = describeRunNotification(run);
                  const isSelected = selectedRunId === run.run_id;
                  return (
                    <TableRow key={run.run_id} hover selected={isSelected} data-run-id={run.run_id}>
                      <TableCell sx={{ whiteSpace: "nowrap" }}>
                        <Box
                          component="button"
                          type="button"
                          onClick={() => void inspectRun(run.run_id, run)}
                          sx={{
                            all: "unset",
                            cursor: "pointer",
                            ...TYPE.mono,
                            fontWeight: 600,
                            color: m3.primary,
                            "&:hover": { textDecoration: "underline" },
                            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
                          }}
                        >
                          {run.run_id}
                        </Box>
                        {(run.egress_device_targets?.length ?? 0) > 0 ? (
                          <Box data-testid="script-run-row-device-egress" sx={{ mt: 0.25 }}>
                            <StatusPill
                              tone="warn"
                              word="Device egress"
                              count={run.egress_device_targets.length}
                              title={`Enrolled device target(s): ${run.egress_device_targets.join(", ")}`}
                              dense
                            />
                          </Box>
                        ) : null}
                      </TableCell>
                      <TableCell sx={{ ...TYPE.mono, whiteSpace: "nowrap" }}>v{run.version}</TableCell>
                      <TableCell sx={{ ...TYPE.mono, whiteSpace: "nowrap" }}>{run.trigger_kind}</TableCell>
                      <TableCell sx={{ whiteSpace: "nowrap" }}>
                        <StatusPill tone={pill.tone} word={pill.word} dense />
                      </TableCell>
                      <TableCell sx={{ ...TYPE.mono, whiteSpace: "nowrap" }}>
                        {run.exit_code !== null && run.exit_code !== undefined ? run.exit_code : "—"}
                      </TableCell>
                      <TableCell sx={{ ...TYPE.mono, whiteSpace: "nowrap" }}>
                        {formatDurationMs(run.duration_ms)}
                      </TableCell>
                      <TableCell sx={{ whiteSpace: "nowrap" }} data-testid="script-run-notified">
                        <StatusPill tone={notified.tone} word={notified.word} title={notified.title} dense />
                      </TableCell>
                      <TableCell sx={{ whiteSpace: "nowrap" }}>{actorLabel(run.requested_by).label}</TableCell>
                      <TableCell sx={{ whiteSpace: "nowrap" }}>
                        <Timestamp at={run.requested_at} />
                      </TableCell>
                      <TableCell align="right" sx={{ whiteSpace: "nowrap" }}>
                        <Stack direction="row" spacing={0.5} justifyContent="flex-end" alignItems="center">
                          <M3Button emphasis="text" onClick={() => void inspectRun(run.run_id, run)}>
                            Inspect run
                          </M3Button>
                          <M3Button
                            emphasis="text"
                            href={`?screen=operations&tab=jobs&job=${encodeURIComponent(run.run_id)}`}
                          >
                            Open job row
                          </M3Button>
                        </Stack>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </Box>
        )}

        {selectedRunId ? (
          <Card
            data-testid="script-run-detail"
            sx={{
              p: 2,
              bgcolor: m3.scLowest,
              boxShadow: "none",
              border: `1px solid ${m3.outlineVar}`,
              borderRadius: `${RADIUS.card}px`,
            }}
          >
            {runDetailError ? (
              <Alert severity="error">Could not load run {selectedRunId}: {runDetailError}</Alert>
            ) : !selectedRunDetail ? (
              <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Loading run details…</Typography>
            ) : (
              <Stack spacing={1.5}>
                <Stack direction="row" justifyContent="space-between" alignItems="center" flexWrap="wrap" gap={1}>
                  <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <Typography sx={{ ...TYPE.section, fontFamily: MONO, color: m3.onSurface }}>
                      Run {selectedRunDetail.run_id}
                    </Typography>
                    <StatusPill
                      tone={runStatusPill(selectedRunDetail).tone}
                      word={runStatusPill(selectedRunDetail).word}
                      dense
                    />
                    <Typography sx={{ ...TYPE.mono, color: m3.onSurfaceVar }}>
                      v{selectedRunDetail.version} · {selectedRunDetail.trigger_kind}
                    </Typography>
                  </Stack>
                  <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
                    <M3Button
                      emphasis="text"
                      href={`?screen=operations&tab=jobs&job=${encodeURIComponent(selectedRunDetail.run_id)}`}
                    >
                      Open job row
                    </M3Button>
                    <M3Button
                      emphasis="text"
                      disabled={runDetailLoading}
                      onClick={() => void inspectRun(selectedRunDetail.run_id, selectedRunDetail)}
                    >
                      Refresh run
                    </M3Button>
                    <M3Button
                      emphasis="text"
                      onClick={() => {
                        setSelectedRunId(null);
                        setSelectedRunDetail(null);
                      }}
                    >
                      Close run
                    </M3Button>
                  </Stack>
                </Stack>

                <Box
                  sx={{
                    display: "grid",
                    gridTemplateColumns: { xs: "1fr", sm: "repeat(3, minmax(0, 1fr))" },
                    gap: 1.25,
                  }}
                >
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Run as</Typography>
                    <Typography sx={{ ...TYPE.mono }}>{formatRunAs(selectedRunDetail.run_as)}</Typography>
                  </Box>
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Requested by</Typography>
                    <Typography sx={{ ...TYPE.body }}>{actorLabel(selectedRunDetail.requested_by).label}</Typography>
                  </Box>
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Exit / Duration</Typography>
                    <Typography sx={{ ...TYPE.mono }}>
                      Exit {selectedRunDetail.exit_code !== null ? selectedRunDetail.exit_code : "—"} ·{" "}
                      {formatDurationMs(selectedRunDetail.duration_ms)}
                    </Typography>
                  </Box>
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Captured streams</Typography>
                    <Typography sx={{ ...TYPE.mono }}>
                      stdout {formatBytes(selectedRunDetail.stdout_bytes)}
                      {selectedRunDetail.stdout_truncated ? " (truncated)" : ""} · stderr{" "}
                      {formatBytes(selectedRunDetail.stderr_bytes)}
                      {selectedRunDetail.stderr_truncated ? " (truncated)" : ""}
                    </Typography>
                  </Box>
                  <Box data-testid="script-run-trigger">
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Trigger</Typography>
                    <Typography sx={{ ...TYPE.body }}>{scriptRunTriggerLine(selectedRunDetail, isMasked)}</Typography>
                  </Box>
                  <Box data-testid="script-run-stored-output">
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Stored output</Typography>
                    {storedOutput === null ? null : storedOutput.kind !== "stored" ? (
                      <Typography sx={{ ...TYPE.body }}>{storedOutput.sentence}</Typography>
                    ) : (
                      <>
                        <Typography sx={{ ...TYPE.mono }} data-testid="script-run-stored-output-size">
                          {storedOutput.sizeLine}
                        </Typography>
                        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{storedOutput.checksumLabel}</Typography>
                        <Typography
                          sx={{ ...TYPE.mono, wordBreak: "break-all" }}
                          data-testid="script-run-stored-output-checksum"
                        >
                          {storedOutput.checksum}
                        </Typography>
                      </>
                    )}
                  </Box>
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Declared egress</Typography>
                    <Typography sx={{ ...TYPE.mono }}>
                      {selectedRunDetail.egress.length > 0 ? selectedRunDetail.egress.join(", ") : "None"}
                    </Typography>
                  </Box>
                  {deviceEgressWarning === null ? null : (
                    <Box data-testid="script-run-device-egress" sx={{ gridColumn: { xs: "auto", sm: "1 / -1" } }}>
                      <Typography sx={{ ...LABEL_UPPER, color: m3.warningInk }}>Device egress</Typography>
                      <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.warningInk }}>
                        {deviceEgressWarning.headline}
                      </Typography>
                      <Typography sx={{ ...TYPE.mono }} data-testid="script-run-device-egress-ids">
                        {deviceEgressWarning.ids.join(", ")}
                      </Typography>
                    </Box>
                  )}
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Credential refs injected</Typography>
                    <Typography sx={{ ...TYPE.mono }}>
                      {selectedRunDetail.credential_refs_used.length > 0
                        ? selectedRunDetail.credential_refs_used.join(", ")
                        : "None"}
                    </Typography>
                  </Box>
                </Box>

                {selectedRunDetail.failure_reason ? (
                  <Alert severity="warning" data-testid="script-run-failure-reason">
                    <Box>Failure reason:</Box>
                    {startAttemptRefused(selectedRunDetail.failure_reason) !== null ? (
                      <Box data-testid="script-run-failure-attempt-refused">
                        {startAttemptRefused(selectedRunDetail.failure_reason)}
                      </Box>
                    ) : null}
                    {scriptRunFailureParts(selectedRunDetail.failure_reason).map((part, index) => (
                      <Box key={`${index}:${part.token}`} data-testid="script-run-failure-part">
                        {scriptRunFailureLine(part)}
                      </Box>
                    ))}
                  </Alert>
                ) : null}

                {canReadOutput && !isMasked && scriptRunOutputExpired(selectedRunDetail) ? (
                  <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-run-output-expired">
                    {outputExpiredSentence(outputRetentionDays)}
                  </Typography>
                ) : canReadOutput && !isMasked && selectedRunDetail.output_tail ? (
                  <Box>
                    <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar, mb: 0.5 }}>
                      Captured output tail (masked, up to 4 KiB)
                    </Typography>
                    <Box
                      component="pre"
                      data-testid="script-run-output-tail"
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
                      {selectedRunDetail.output_tail}
                    </Box>
                  </Box>
                ) : null}

                <Box
                  data-testid="script-run-output-download-section"
                  sx={{
                    p: 1.5,
                    borderRadius: `${RADIUS.pill}px`,
                    bgcolor: m3.scLow,
                    border: `1px solid ${m3.outlineVar}`,
                  }}
                >
                  {canReadOutput ? (
                    <Stack spacing={1}>
                      <Stack
                        direction="row"
                        justifyContent="space-between"
                        alignItems="center"
                        flexWrap="wrap"
                        gap={1}
                      >
                        <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="script-output-audit-notice">
                          <strong>Audited output download:</strong> Full run output downloads require Operator or above and are audited server-side (one audit entry recorded per download before the first byte).
                        </Typography>
                        {selectedRunDetail.has_output && !scriptRunOutputExpired(selectedRunDetail) ? (
                          <M3Button
                            emphasis="outlined"
                            disabled={downloadBusy}
                            onClick={() => void handleDownloadOutput(selectedRunDetail)}
                          >
                            {downloadBusy ? "Downloading…" : "Download run output"}
                          </M3Button>
                        ) : null}
                      </Stack>
                      {downloadError ? <Alert severity="error">{downloadError}</Alert> : null}
                      {downloadNote ? <Alert severity="success">{downloadNote}</Alert> : null}
                    </Stack>
                  ) : (
                    <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-output-gated-note">
                      Full output download requires Operator role or above (<code>can_read_output</code>; downloads are audited server-side).
                      {isMasked ? " Output download is never available in masked inspection mode." : ""}
                    </Typography>
                  )}
                </Box>
              </Stack>
            )}
          </Card>
        ) : null}
      </Stack>
    </Box>
  );
}
