import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import Box from "@mui/material/Box";
import FormControlLabel from "@mui/material/FormControlLabel";
import IconButton from "@mui/material/IconButton";
import Stack from "@mui/material/Stack";
import Switch from "@mui/material/Switch";
import TextField from "@mui/material/TextField";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";

import {
  getSystemLogChunks, getSystemLogCrashFiles, getSystemLogGaps, getSystemLogHcp, getSystemLogSources, getSystemLogSpikeData,
  getSystemLogText, listJobs, requestSystemLogCollect, type ApiError, type SystemLogChunk, type SystemLogCollectOutcome,
  type SystemLogCrashFiles, type SystemLogGap, type SystemLogHcp, type SystemLogHcpFile, type SystemLogSource, type SystemLogSources, type SystemLogSpikeData,
} from "../../auth/adminApi";
import { EmptyPanel } from "../../ui-kit/ScreenLayout";
import { Icon } from "../../ui-kit/Icon";
import { M3Button, M3Tabs, StatusChip } from "../../ui-kit/M3Widgets";
import { PLANE_OPERATIONS, useRoleAllows } from "../../app-shell/actionAccess";
import { usePreferenceFlag } from "../../ui-kit/preference";
import { RestrictedPanel, StatePanel, Ts, Unknown, isRestricted } from "../../ui-kit/States";
import { useJobWindow } from "../../app-shell/JobWindow";
import type { Tone } from "../../ui-kit/tone";
import { formatStamp, formatTime, relativeAge } from "../../ui-kit/time";
import { lineDeviceTime, lineSeverity, windowWords, type LineSeverity } from "./logLineTime";
import { gapKindLabel, jobStateWord, statusWord, panKeygenWords } from "../../ui-kit/presenters";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../../theme/m3Theme";
import type { LogFocusRequest } from "../../ui-kit/LogViewerFocus";

/**
 * Device > Logs (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 14). Everything here is read from the service's
 * `/api/v2/system-logs/*` routes and nothing is derived that the data cannot support:
 *
 *  - the line viewer shows the text route's pages, masked unless the server says otherwise; the "show unmasked" control
 *    exists only when the server's own flag `can_view_unmasked` is true (the browser holds no role concept) and says
 *    that every page is recorded on the audit ledger;
 *  - the status pill of a source is the server's reading of its newest run (OK, BACKLOG, GAP, UNKNOWN, ...);
 *  - left out on purpose, because the backend has no data for them yet: error/warning line counts against the previous
 *    window, process restarts from cpwd, the HCP test verdicts, and the HCP archive member listing.
 */

/** A page that holds more than this many lines stops loading more: narrow with the filter or pick another chunk. */
export const MAX_LOADED_LINES = 5000;

const LINE_SOURCES = ["cp_messages", "cp_fwd_elg", "cp_cpd_elg", "cp_cpwd_elg", "cp_fwk_elg", "cp_mq_mng_elg", "cp_spike_log",
  "cp_spike_csv", "pan_system", "pan_config"] as const;

const SOURCE_LABELS: Record<string, string> = {
  cp_messages: "messages", cp_fwd_elg: "fwd.elg", cp_cpd_elg: "cpd.elg", cp_cpwd_elg: "cpwd.elg", cp_fwk_elg: "fwk.elg",
  cp_mq_mng_elg: "mq_mng.elg", cp_spike_log: "spike log", cp_spike_csv: "spike csv", pan_system: "system", pan_config: "config",
  cp_sar_daily: "sar (daily)", cp_hcp_report: "HCP report", cp_spike_data: "Spike data", cp_crash_listing: "Crash listing",
};

/** A chunk id shortened for a sentence; the full id stays in the pointer. */
function shortChunkId(chunkId: string): string {
  return chunkId.length > 14 ? `${chunkId.slice(0, 12)}…` : chunkId;
}

export function sourceLabel(key: string): string {
  return SOURCE_LABELS[key] ?? key;
}

export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

/** A source status in sentence case (R7): `GAP` becomes "Gap", `TOO_LARGE` "Too large"; `OK` and `UNKNOWN` stay the words they are. */
export function sourceStatusWord(status: string): string {
  const value = (status ?? "").trim();
  if (!value) return "UNKNOWN";
  if (value === "OK" || value === "UNKNOWN") return value;
  const words = value.replace(/_/g, " ").toLowerCase();
  return words.charAt(0).toUpperCase() + words.slice(1);
}

export function statusTone(status: string): Tone {
  switch (status) {
    case "OK": return "ok";
    case "BACKLOG": case "TOO_LARGE": return "warn";
    case "GAP": return "attn";
    case "UNKNOWN": case "STORAGE_REFUSED": return "bad";
    default: return "neutral";
  }
}

/** A gap, in plain words, with its byte count. */
export function gapWords(g: SystemLogGap): string {
  const lost = formatBytes(g.known_lost_bytes);
  const more = g.extent_unknown ? " More may be missing." : "";
  switch (g.kind) {
    case "ROTATED_AWAY": return `Rotated away on the device before it was read: ${lost} lost.${more}`;
    case "TRUNCATED": return `The file was truncated on the device: up to ${lost} lost.${more}`;
    case "ANCHOR_MISMATCH": return "The file no longer matched the saved position, so reading restarted. The amount lost is not known.";
    case "INITIAL_BASELINE": return `First collection started here: ${lost} of older content was skipped.`;
    case "BACKLOG": return `Still waiting on the device: ${formatBytes(g.pending_bytes)} left to read.`;
    case "COLLECTION_FAILED": return "Collection failed in this window. Any loss shows up in the next run.";
    case "PAGE_STALL": return "Paging stalled in this window; the rest waits for the next run.";
    case "SEQ_GAP_SUSPECTED": return "A gap in the sequence numbers was suspected; some entries may be missing.";
    case "RETENTION_SHORTENED_BY_CAP": return `The oldest chunks were removed early because the device reached its storage cap: ${lost} removed.`;
    default: return `${g.kind}: ${lost} lost.${more}`;
  }
}

/** The gap-kind label now lives in `src/ui-kit/presenters.ts` (`gapKindLabel`); re-exported here for existing importers. */
export { gapKindLabel };

/** Grey for what is informational, amber for a suspected gap or a backlog, red-tinted only for bytes known to be lost. */
export function gapTone(kind: string): Tone {
  switch (kind) {
    case "INITIAL_BASELINE": return "neutral";
    case "SEQ_GAP_SUSPECTED": case "BACKLOG": return "warn";
    default: return "attn";
  }
}

const DIRECTORY_LABELS: Record<string, string> = { crash: "Kernel crash", dump_usermode: "User-mode dump" };
const CRASH_STATE_LABELS: Record<string, string> = {
  NEW: "New", PRESENT: "Present", PRESENT_BEFORE_MONITORING: "Present before monitoring", REMOVED: "Removed",
};

interface Refusal { readonly status: number; readonly code: string }

function refusalOf(err: unknown): Refusal {
  const e = err as Partial<ApiError> | null;
  const body = (e?.body ?? {}) as Record<string, unknown>;
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : "";
  return { status: typeof e?.status === "number" ? e.status : 0, code };
}

function describe(err: unknown): string {
  const r = refusalOf(err);
  return r.code || `request failed${r.status ? ` (status ${r.status})` : ""}`;
}

function epochIso(epoch: number): string {
  return new Date(epoch * 1000).toISOString();
}

/** The newest system-log collection job of the device as the Jobs list records it (state, when, why it ended). */
export interface LatestCollection {
  readonly state: string;
  readonly at: string;
  readonly reason: string | null;
}

const COLLECT_JOB_TYPES: Readonly<Record<string, readonly string[]>> = {
  check_point: ["cp_system_log_collect"], palo_alto: ["pan_system_log_collect"],
};

/** Read from the same role-gated Jobs list as every other screen; a failed read is "unknown", never an error banner. */
async function latestCollection(deviceId: string, vendorHint: string | null | undefined): Promise<LatestCollection | null> {
  const types = COLLECT_JOB_TYPES[vendorHint ?? ""] ?? ["cp_system_log_collect", "pan_system_log_collect"];
  const pages = await Promise.all(types.map((type) => listJobs({ device_id: deviceId, job_type: type, page: 1, page_size: 1 }).catch(() => null)));
  const newest = pages.flatMap((page) => page?.items ?? []).sort((a, b) => b.submitted_at.localeCompare(a.submitted_at))[0];
  return newest ? { state: newest.state, at: newest.finished_at ?? newest.submitted_at, reason: newest.terminal_reason ?? null } : null;
}

/** A source whose newest run did not end cleanly: nothing could be read from it. */
const FAILED_SOURCE_STATUSES: ReadonlySet<string> = new Set(["UNKNOWN", "STORAGE_REFUSED"]);
const FAILED_JOB_STATES: ReadonlySet<string> = new Set(["FAILED", "REJECTED", "OUTCOME_UNKNOWN", "CANCELLED"]);

export type CollectionSubState =
  /** No run on record for this device and no collection job either. */
  | { readonly kind: "none" }
  /** A run (or a completed job) is on record and stored no line. `unrecorded`: the job completed but left no source row for this device. */
  | { readonly kind: "zero"; readonly unrecorded: boolean }
  | { readonly kind: "failed"; readonly reason: string }
  | { readonly kind: "stored" };

/** `partial:CONNECTION_FAILED` and the like, without the `partial:` echo. */
function jobReason(reason: string | null | undefined): string | null {
  const text = (reason ?? "").replace(/^partial:\s*/i, "").trim();
  return text.length > 0 ? panKeygenWords(text) ?? text : null;
}

/**
 * The Logs tab's three empty sub-states (UI review 2026-10-18, F-6): no collection yet, collected with 0 lines, and
 * collection failed with its reason; anything else has lines to show. The decision uses only what the read routes and
 * the Jobs list already say. A completed collection job for THIS device with no stored run row is shown as
 * "collected, nothing recorded" rather than "No collection yet", so a run that happened is never denied.
 */
export function classifyCollection(data: SystemLogSources, latest: LatestCollection | null): CollectionSubState {
  const failedJob = latest !== null && FAILED_JOB_STATES.has(latest.state);
  if (data.collection_state === "NO_COLLECTION_YET") {
    if (latest === null) return { kind: "none" };
    if (failedJob) return { kind: "failed", reason: jobReason(latest.reason) ?? latest.state.toLowerCase().replace(/_/g, " ") };
    return latest.state === "COMPLETED" ? { kind: "zero", unrecorded: true } : { kind: "none" };
  }
  const lines = data.sources.reduce((n, source) => n + source.stored.lines, 0);
  if (lines > 0) return { kind: "stored" };
  const everySourceFailed = data.sources.length > 0 && data.sources.every((source) => FAILED_SOURCE_STATUSES.has(source.status));
  if (everySourceFailed || failedJob) {
    return { kind: "failed", reason: jobReason(latest?.reason) ?? (everySourceFailed ? "no source could be read" : "the collection job did not complete") };
  }
  return { kind: "zero", unrecorded: false };
}

/** `Next window: 12:00` as the title tail `next window 12:00`; null when the window is open or unknown. */
function nextWindowWords(label: string | null): string | null {
  const time = label?.match(/(\d{2}:\d{2})/)?.[1];
  return time ? `next window ${time}` : null;
}

export function explainSystemLogRefusalCode(code: string, nextWindowStart?: string | null): string {
  switch (code) {
    case "OUTSIDE_JOB_WINDOW": {
      const next = nextWindowStart ? formatStamp(nextWindowStart.replace(/\[.*\]$/, "")) : null;
      return next && next !== "UNKNOWN"
        ? `Refused: outside the job window (next window at ${next})`
        : "Refused: outside the job window";
    }
    case "SYSTEM_LOG_VENDOR_UNSUPPORTED":
      return "Refused: unsupported vendor (system logs are collected from Check Point and Palo Alto gateways only)";
    case "SYSTEM_LOG_DISABLED_ON_MANAGEMENT":
      return "Refused: system-log collection is disabled on management servers";
    case "DEVICE_NOT_FOUND":
      return "Refused: device not found";
    case "BUSINESS_HOURS_CONFIRM_REQUIRED":
      return "Not started: business hours were not confirmed";
    default:
      return `Refused: ${code}`;
  }
}

export interface SystemLogCollectMessage {
  readonly tone: "ok" | "warn" | "bad";
  readonly text: string;
}

export function describeSystemLogCollectOutcome(
  outcome: Partial<SystemLogCollectOutcome> & { readonly next_window_start?: string | null },
): SystemLogCollectMessage {
  if ((outcome.admitted ?? 0) > 0) {
    return { tone: "ok", text: "System-log collection queued as a new job. It starts as soon as a worker is free and reads only data newer than the last stored position." };
  }
  if ((outcome.deduplicated ?? 0) > 0) {
    return { tone: "warn", text: "No new job was created: the request matched a job that already exists. See the job state below." };
  }
  const codes = Array.isArray(outcome.refusal_codes) ? outcome.refusal_codes.filter((c): c is string => typeof c === "string") : [];
  if (codes.length > 0) {
    return { tone: "bad", text: codes.map((c) => explainSystemLogRefusalCode(c, outcome.next_window_start)).join(" · ") };
  }
  return { tone: "bad", text: "System-log collection refused." };
}

export function describeSystemLogCollectError(err: unknown): SystemLogCollectMessage {
  const e = err as Partial<ApiError> | null;
  const body = (e?.body ?? {}) as Record<string, unknown>;
  const nextWindow = typeof body.next_window_start === "string" ? body.next_window_start : null;
  const refusalCodes = Array.isArray(body.refusal_codes)
    ? body.refusal_codes.filter((c): c is string => typeof c === "string")
    : [];
  const code = typeof body.code === "string" ? body.code : typeof body.error === "string" ? body.error : "";
  const codes = refusalCodes.length > 0 ? refusalCodes : code ? [code] : [];
  if (codes.length > 0) {
    return { tone: "bad", text: codes.map((c) => explainSystemLogRefusalCode(c, nextWindow)).join(" · ") };
  }
  const reason = typeof body.reason === "string" ? body.reason : "";
  return { tone: "bad", text: reason ? `Refused: ${reason}` : describe(err) };
}

function CollectionStateCard({ state, data, latest, onRefresh, collectAction }: {
  readonly state: Exclude<CollectionSubState, { kind: "stored" }>;
  readonly data: SystemLogSources;
  readonly latest: LatestCollection | null;
  readonly onRefresh: () => void;
  readonly collectAction?: React.ReactNode;
}) {
  const window = useJobWindow();
  const refresh = (
    <Box sx={{ display: "inline-flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
      {collectAction}
      <M3Button emphasis="outlined" onClick={onRefresh}>Refresh</M3Button>
    </Box>
  );
  const lastAt = data.last_job?.at ?? latest?.at ?? null;
  const zone = "Times are Europe/Istanbul (GMT+3).";
  if (state.kind === "none") {
    const next = nextWindowWords(window.label);
    return (
      <StatePanel variant="empty" title={`No collection yet${next ? ` · ${next}` : ""}`}
        body="No system log has been collected from this device yet. Collection runs in the shared job windows (00:00, 06:00, 12:00 and 18:00 Europe/Istanbul); this tab fills in after the first run."
        action={refresh} />
    );
  }
  if (state.kind === "failed") {
    return (
      // A failed collection is a finding about the device, not a failed screen: announced as a status, never as an alert.
      <StatePanel variant="error" announce="status" title={`Collection failed · ${state.reason}`}
        body={<>Last collection {lastAt ? <Ts at={lastAt} relative /> : "time UNKNOWN"}{latest ? ` · ${jobStateWord(latest.state)}` : ""}: nothing was stored from it. The next window retries. {zone}</>}
        action={refresh} />
    );
  }
  return (
    <StatePanel variant="empty" title="Collected · 0 lines"
      body={state.unrecorded
        ? <>A collection job completed {latest ? <Ts at={latest.at} relative /> : null} but left no source record under this device, so no line is stored for it. If the job names a similar device (a cluster and its member carry different names), open that one. {zone}</>
        : <>Last collection {lastAt ? <Ts at={lastAt} relative /> : "time UNKNOWN"}{latest ? ` · ${jobStateWord(latest.state)}` : ""}: the device had no new log lines to read, so none is stored. The run is recorded; sources and gaps are below. {zone}</>}
      action={refresh} />
  );
}

export function DeviceLogsPanel({ deviceId, vendorHint, focus, onFocusHandled }: {
  readonly deviceId: string;
  readonly vendorHint?: string | null;
  /** A request to show one line (chunk and offset) of this device, from a finding's evidence line; see `LogViewerFocus.tsx`. */
  readonly focus?: LogFocusRequest | null;
  /** Called once the viewer has accepted the request (it keeps it until its chunk list has arrived). */
  readonly onFocusHandled?: () => void;
}) {
  const sources = useFetchOnMount<SystemLogSources>(() => getSystemLogSources(deviceId), describe);
  // Wrapped so "no job on record" (null) is told apart from "not read yet" (no data).
  const latestJob = useFetchOnMount<{ readonly job: LatestCollection | null }>(() => latestCollection(deviceId, vendorHint).then((job) => ({ job })), describe);
  const refreshAll = () => { sources.refresh(); latestJob.refresh(); };
  const canCollect = useRoleAllows(PLANE_OPERATIONS);
  const [collecting, setCollecting] = useState(false);
  const [collectMessage, setCollectMessage] = useState<SystemLogCollectMessage | null>(null);

  useEffect(() => {
    setCollectMessage(null);
    setCollecting(false);
  }, [deviceId]);

  const handleCollectNow = async () => {
    setCollecting(true);
    setCollectMessage(null);
    try {
      const outcome = await requestSystemLogCollect(deviceId);
      setCollectMessage(describeSystemLogCollectOutcome(outcome));
    } catch (err) {
      setCollectMessage(describeSystemLogCollectError(err));
    } finally {
      setCollecting(false);
      refreshAll();
    }
  };

  const collectButton = canCollect ? (
    <M3Button
      deviceJob
      plane={PLANE_OPERATIONS}
      emphasis="tonal"
      icon="download"
      disabled={collecting}
      onClick={handleCollectNow}
    >
      Collect logs now
    </M3Button>
  ) : null;

  const outcomeBanner = collectMessage ? (
    <Typography
      variant="body2"
      data-testid="system-log-collect-outcome"
      color={collectMessage.tone === "bad" ? "error" : collectMessage.tone === "warn" ? "warning.main" : "success.main"}
    >
      {collectMessage.text}
    </Typography>
  ) : null;

  if (sources.error) {
    if (isRestricted(sources.rawError)) return <RestrictedPanel area="System logs" />;
    return (
      <StatePanel variant="error" title="Logs unavailable" body="The log summary could not be read." code={sources.error}
        action={<M3Button emphasis="outlined" onClick={sources.refresh}>Retry</M3Button>} />
    );
  }
  // A device the collection does not cover is an answer of the read (200 with a state), not a refusal.
  if (sources.data?.collection_state === "DISABLED_ON_MANAGEMENT") {
    return (
      <Stack spacing={1}>
        <StatePanel variant="empty" title="Collection disabled for management servers"
          body="System logs are not collected from management servers (the setting that allows it is off). Gateways managed by this server are collected on their own."
          code="SYSTEM_LOG_DISABLED_ON_MANAGEMENT"
          action={collectButton ?? undefined} />
        {outcomeBanner}
      </Stack>
    );
  }
  if (sources.data?.collection_state === "VENDOR_UNSUPPORTED") {
    return (
      <Stack spacing={1}>
        <StatePanel variant="empty" title="Logs are not collected for this device" body="System-log collection covers Check Point and Palo Alto gateways." code="SYSTEM_LOG_VENDOR_UNSUPPORTED"
          action={collectButton ?? undefined} />
        {outcomeBanner}
      </Stack>
    );
  }
  // The latest job read has no say until it has landed or failed (a failed read is unknown, not an error banner).
  if (!sources.data || (latestJob.data === null && latestJob.error === null)) return <EmptyPanel title="Logs" body="Loading…" />;
  const latest = latestJob.data?.job ?? null;
  const sub = classifyCollection(sources.data, latest);
  if (sub.kind !== "stored" && sources.data.collection_state === "NO_COLLECTION_YET") {
    return (
      <Stack spacing={1}>
        <CollectionStateCard state={sub} data={sources.data} latest={latest} onRefresh={refreshAll} collectAction={collectButton} />
        {outcomeBanner}
      </Stack>
    );
  }
  return <LogsBody key={deviceId} deviceId={deviceId} data={sources.data} latest={latest} onRefresh={refreshAll} focus={focus} onFocusHandled={onFocusHandled}
    collectAction={collectButton} outcomeBanner={outcomeBanner}
    emptyState={sub.kind === "stored" ? undefined : <CollectionStateCard state={sub} data={sources.data} latest={latest} onRefresh={refreshAll} />} />;
}

const SIDE_ID = { gaps: "logs-gaps", crash: "logs-crash", hcp: "logs-hcp", spike: "logs-spike" } as const;

/** The Logs view tabs, by position: the line viewer first, the collection health panels beside it. */
const VIEW = { lines: 0, health: 1 } as const;

function jumpTo(id: string): void {
  document.getElementById(id)?.scrollIntoView?.({ behavior: "smooth", block: "start" });
}

/** A phrase that is also the way to the panel it talks about: it opens Collection health and scrolls to that panel. */
function JumpLink({ target, onJump, title, children }: { readonly target: string; readonly onJump: (id: string) => void; readonly title?: string; readonly children: React.ReactNode }) {
  return (
    <Box component="button" type="button" onClick={() => onJump(target)} title={title}
      sx={{ all: "unset", cursor: "pointer", color: "inherit", textDecoration: "underline", textDecorationColor: m3.outline, textUnderlineOffset: 3,
        "&:hover": { color: m3.primary }, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
      {children}
    </Box>
  );
}

/** A small text control that opens or hides something on the same card (`Run details`, `Wrap`). */
function TextToggle({ pressed, label, onClick, expands = false, children }: {
  readonly pressed: boolean; readonly label?: string; readonly onClick: () => void;
  /** True when the control discloses content below it (aria-expanded) rather than switching a mode (aria-pressed). */
  readonly expands?: boolean; readonly children: React.ReactNode;
}) {
  const state = expands ? { "aria-expanded": pressed } : { "aria-pressed": pressed };
  return (
    <Box component="button" type="button" aria-label={label} onClick={onClick} {...state}
      sx={{ all: "unset", cursor: "pointer", display: "inline-flex", alignItems: "center", gap: 0.5, fontSize: 13, fontWeight: 500, lineHeight: "20px",
        px: 1, py: "3px", borderRadius: "8px", color: pressed && !expands ? m3.onSecondaryContainer : m3.primary,
        bgcolor: pressed && !expands ? m3.secondaryContainer : "transparent", border: `1px solid ${pressed && !expands ? m3.secondaryContainer : "transparent"}`,
        whiteSpace: "nowrap", "&:hover": { bgcolor: pressed && !expands ? m3.secondaryContainer : m3.scHigh },
        "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 1 } }}>
      {children}
    </Box>
  );
}

function LogsBody({ deviceId, data, latest, onRefresh, collectAction, outcomeBanner, emptyState, focus, onFocusHandled }: {
  readonly deviceId: string; readonly data: SystemLogSources; readonly latest: LatestCollection | null; readonly onRefresh: () => void;
  readonly focus?: LogFocusRequest | null;
  readonly onFocusHandled?: () => void;
  readonly collectAction?: React.ReactNode;
  readonly outcomeBanner?: React.ReactNode;
  /** Collected but nothing stored, or every source failed: this card takes the place of the line viewer. */
  readonly emptyState?: React.ReactNode;
}) {
  const gaps = useFetchOnMount(() => getSystemLogGaps(deviceId), describe);
  const crash = useFetchOnMount<SystemLogCrashFiles>(() => getSystemLogCrashFiles(deviceId), describe);
  const hcp = useFetchOnMount<SystemLogHcp>(() => getSystemLogHcp(deviceId), describe);
  const otherSources = data.sources.filter((s) => !(LINE_SOURCES as readonly string[]).includes(s.source_key));
  const lineSources = data.sources.filter((s) => (LINE_SOURCES as readonly string[]).includes(s.source_key));
  // The viewer's state lives here, above the tabs, so a look at Collection health and back costs no reload and loses no filter.
  const vm = useLogViewer(deviceId, lineSources, focus ?? null, onFocusHandled);
  const [view, setView] = useState<number>(VIEW.lines);
  const rootRef = useRef<HTMLDivElement>(null);
  // A request to show an evidence line brings the viewer's tab and the viewer itself into view (the findings sit above it).
  useEffect(() => {
    if (!focus) return;
    setView(VIEW.lines);
    rootRef.current?.scrollIntoView?.({ behavior: "smooth", block: "start" });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus?.token]);
  const [jumpReq, setJumpReq] = useState<{ readonly id: string; readonly seq: number } | null>(null);
  const jump = useCallback((id: string) => {
    setView(VIEW.health);
    setJumpReq((prev) => ({ id, seq: (prev?.seq ?? 0) + 1 }));
  }, []);
  useEffect(() => {
    if (jumpReq && view === VIEW.health) jumpTo(jumpReq.id);
  }, [jumpReq, view]);
  const levels = useMemo(() => countLevels(vm.text.lines), [vm.text.lines]);
  const [detailsOpen, setDetailsOpen] = useState(false);

  return (
    // One layout for Check Point and Palo Alto (the source set is the only difference). The lines are the content
    // (PO 2026-10-20): one summary line, one attention sentence, then the viewer on its own tab with the room; the
    // gaps, crash files, HCP reports and other collection sit on the Collection health tab and never squeeze it.
    <Stack ref={rootRef} spacing={1.5} data-testid="device-logs" sx={{ containerType: "inline-size", minWidth: 0, flex: 1, minHeight: 0 }}>
      {/* UI review 2026-11-05, B5 (R-17): one status line -- the facts, the attention words and the actions -- so the
          viewer below keeps the height; every detail is on hover or on Collection health. */}
      <Box sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 1.5, rowGap: 0.5 }}>
        <LogFacts data={data} latest={latest} crash={crash} levels={levels} loaded={vm.text.lines.length} loading={vm.text.loading} />
        <Box sx={{ flex: "1 1 220px", minWidth: 0 }}><AttentionLine gaps={gaps} crash={crash} onJump={jump} /></Box>
        <Box sx={{ ml: "auto", display: "flex", alignItems: "center", gap: 0.5 }}>
          <TextToggle pressed={detailsOpen} expands onClick={() => setDetailsOpen((v) => !v)}>Run details <Icon name={detailsOpen ? "chevron-left" : "chevron-right"} size={14} /></TextToggle>
          {collectAction}
          <M3Button emphasis="text" onClick={onRefresh}>Refresh</M3Button>
        </Box>
      </Box>
      {outcomeBanner}
      {/* Lines of an earlier run stay on screen, so a newest run that got no API key says so here. */}
      {!emptyState && latest && FAILED_JOB_STATES.has(latest.state) && panKeygenWords(latest.reason) && (
        <Typography variant="body2" color="error" data-testid="last-collection-failure">
          Last collection failed · {panKeygenWords(latest.reason)}
        </Typography>
      )}
      {detailsOpen && <RunDetails data={data} />}
      <M3Tabs ariaLabel="Logs view" value={view} onChange={setView} tabs={[
        { label: "Lines", panel: emptyState ?? <LogViewer vm={vm} sources={lineSources} canViewUnmasked={data.can_view_unmasked} maxPageBytes={data.max_page_bytes} gaps={gaps.data?.gaps ?? []} onJump={jump} /> },
        { label: "Collection health", panel: <CollectionHealth deviceId={deviceId} data={data} gaps={gaps} crash={crash} hcp={hcp} otherSources={otherSources} /> },
      ]} />
    </Stack>
  );
}

/** The gaps, crash files, HCP reports, Spike data and whole-file sources: two columns when the pane is wide, one otherwise. */
function CollectionHealth({ deviceId, data, gaps, crash, hcp, otherSources }: {
  readonly deviceId: string; readonly data: SystemLogSources;
  readonly gaps: { readonly data: { readonly gaps: readonly SystemLogGap[]; readonly truncated: boolean } | null; readonly error: string | null };
  readonly crash: { readonly data: SystemLogCrashFiles | null; readonly error: string | null };
  readonly hcp: { readonly data: SystemLogHcp | null; readonly error: string | null };
  readonly otherSources: readonly SystemLogSource[];
}) {
  return (
    <Box data-testid="collection-health" sx={{ display: "grid", gap: 2, gridTemplateColumns: "minmax(0, 1fr)", alignItems: "start",
      "@container (min-width: 900px)": { gridTemplateColumns: "repeat(2, minmax(0, 1fr))" } }}>
      <SidePanel id={SIDE_ID.gaps} title="Gaps">
        {gaps.error ? <Typography variant="body2" color="text.secondary">Gaps unavailable ({gaps.error}).</Typography>
          : !gaps.data ? <Typography variant="body2">Loading…</Typography>
          : gaps.data.gaps.length === 0 ? <Typography variant="body2" color="text.secondary">No gaps recorded.</Typography>
          : <Stack spacing={1.25}>{gaps.data.gaps.map((g) => <GapRow key={g.gap_id} gap={g} />)}</Stack>}
        {gaps.data?.truncated && <Typography variant="caption" color="text.secondary">Showing the newest gaps only.</Typography>}
      </SidePanel>
      <SidePanel id={SIDE_ID.crash} title="Crash and dump files">
        {crash.error ? <Typography variant="body2" color="text.secondary">Crash files unavailable ({crash.error}).</Typography>
          : !crash.data ? <Typography variant="body2">Loading…</Typography>
          : crash.data.files.length === 0 ? <Typography variant="body2" color="text.secondary">No crash or dump files listed.</Typography>
          : <Stack spacing={1}>{crash.data.files.map((f) => (
              <Box key={f.entry_id} sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
                <StatusChip tone={f.state === "NEW" ? "bad" : "neutral"} label={CRASH_STATE_LABELS[f.state] ?? f.state} dense />
                <Typography variant="body2" sx={{ fontWeight: 500 }}>{f.process === "UNKNOWN" ? "Unknown process" : f.process}</Typography>
                <Typography variant="caption" color="text.secondary">
                  {DIRECTORY_LABELS[f.directory] ?? f.directory} · {formatBytes(f.size)} · <Ts at={epochIso(f.mtime_epoch)} seconds={false} />
                </Typography>
              </Box>
            ))}</Stack>}
        <Typography variant="caption" color="text.secondary">
          Files are listed by process and size only; the product never reads their content. Files present before monitoring began raise no alert.
        </Typography>
      </SidePanel>
      <SidePanel id={SIDE_ID.hcp} title="HCP reports">
        {hcp.error ? <Typography variant="body2" color="text.secondary">HCP reports unavailable ({hcp.error}).</Typography>
          : !hcp.data ? <Typography variant="body2">Loading…</Typography>
          : hcp.data.files.length === 0 ? <Typography variant="body2" color="text.secondary">No HCP report has been collected.</Typography>
          : <Stack spacing={1}>
              {hcp.data.member_listing === "PARTIAL" && <Typography variant="body2" color="text.secondary">Some archives could not be listed; see each file.</Typography>}
              {hcp.data.files.map((f) => (
                <Box key={f.file_id}>
                  <Box sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
                    <StatusChip tone={f.status === "STORED" ? "neutral" : "bad"} label={f.status === "STORED" ? "Stored" : f.status === "CORRUPT" ? "Unreadable archive" : f.status} dense />
                    {f.flags.includes("NAME_SHAPE_UNEXPECTED") && <StatusChip tone="warn" label="Unexpected file name" dense />}
                    {f.pruned && <StatusChip tone="neutral" label="Removed by retention" dense />}
                    <Typography variant="caption" color="text.secondary">
                      {f.name_time ? `${f.name_time} (device time)` : "time unknown"} · {formatBytes(f.size)}
                    </Typography>
                  </Box>
                  {f.member_listing_state && <HcpMembers file={f} />}
                </Box>
              ))}
            </Stack>}
        {hcp.data?.member_listing === "NOT_AVAILABLE" && <Typography variant="body2" color="text.secondary">The member listing is not available for this device.</Typography>}
        <Typography variant="caption" color="text.secondary">
          Archives are kept encrypted and are not served from this screen.
          {hcp.data?.member_listing === "NOT_AVAILABLE" ? "" : " Member names are masked and no member content is shown."}
        </Typography>
      </SidePanel>
      {data.sources.some((s) => s.source_key === "cp_spike_data") && <SpikeDataPanel deviceId={deviceId} />}
      {otherSources.length > 0 && (
        <SidePanel title="Other collection">
          <Stack spacing={0.75}>
            {otherSources.map((s) => (
              <Box key={s.source_key} sx={{ display: "flex", alignItems: "center", gap: 1 }}>
                <Typography variant="body2" sx={{ minWidth: 110 }}>{sourceLabel(s.source_key)}</Typography>
                <StatusChip tone={statusTone(s.status)} label={sourceStatusWord(s.status)} dense />
                <Typography variant="caption" color="text.secondary">{s.last_run_at ? <Ts at={s.last_run_at} relative seconds={false} /> : "never run"}</Typography>
              </Box>
            ))}
          </Stack>
        </SidePanel>
      )}
    </Box>
  );
}

const HCP_LISTING_WORDS: Record<string, string> = {
  PRUNED: "Removed by retention; there is no listing",
  CORRUPT: "Unreadable archive; not opened",
  NOT_LISTED_BOUND: "Not listed: only the newest 10 archives are opened per read",
};
const HCP_UNREADABLE_WORDS: Record<string, string> = {
  STORE_UNAVAILABLE: "The artefact store is not available",
  ARTEFACT_MISSING: "The stored archive is missing",
  ARTEFACT_UNREADABLE: "The stored archive could not be opened",
  ARCHIVE_UNREADABLE: "The archive is not a readable tar.gz or failed its integrity check",
  MASKING_UNAVAILABLE: "Masking is not available, so nothing is listed",
};

/** Why an archive has no member listing, in words; null for a LISTED archive. */
export function hcpListingReason(state: string, code: string | null | undefined): string | null {
  if (state === "LISTED") return null;
  if (state === "UNREADABLE") return (code ? HCP_UNREADABLE_WORDS[code] : undefined) ?? "Not listed (UNKNOWN)";
  return HCP_LISTING_WORDS[state] ?? "Not listed (UNKNOWN)";
}

/** The collapsed "Members" toggle of one stored HCP archive: masked names, types and sizes as the server sent them. */
function HcpMembers({ file }: { readonly file: SystemLogHcpFile }) {
  const [open, setOpen] = useState(false);
  const state = file.member_listing_state ?? "";
  const reason = hcpListingReason(state, file.member_listing_code);
  const regionId = `hcp-members-${file.file_id}`;
  const members = file.members ?? [];
  const truncated = file.members_truncated ?? 0;
  const dropped = file.members_dropped ?? 0;
  const count = file.member_count;
  return (
    <Box sx={{ mt: 0.5 }}>
      <Box component="button" type="button" aria-expanded={open} aria-controls={regionId} onClick={() => setOpen((v) => !v)}
        sx={{ background: "none", border: 0, p: 0, cursor: "pointer", color: m3.primary, font: "inherit", fontSize: 12, display: "inline-flex", alignItems: "center", gap: 0.5 }}>
        <span aria-hidden="true">{open ? "▾" : "▸"}</span>Members
      </Box>
      {open && (
        <Box id={regionId} sx={{ mt: 0.5, pl: 1.5 }}>
          {reason !== null ? <Typography variant="caption" color="text.secondary">{reason}</Typography>
            : (
              <Stack spacing={0.25}>
                <Typography variant="caption" sx={{ fontWeight: 500 }}>
                  {count === 0 ? "No members" : typeof count === "number" ? `${count} ${count === 1 ? "member" : "members"}` : "Members"}
                </Typography>
                {members.map((m, i) => (
                  <Box key={`${i}-${m.name}`} sx={{ display: "flex", gap: 1, alignItems: "baseline", flexWrap: "wrap" }}>
                    <Typography variant="caption" sx={{ fontFamily: MONO, wordBreak: "break-all" }}>{m.name}</Typography>
                    <Typography variant="caption" color="text.secondary">{m.type} · {formatBytes(m.size)}</Typography>
                  </Box>
                ))}
                {truncated > 0 && <Typography variant="caption" color="text.secondary">+{truncated} more members not shown</Typography>}
                {dropped > 0 && <Typography variant="caption" color="text.secondary">{dropped} members hidden: their names could not be masked</Typography>}
              </Stack>
            )}
        </Box>
      )}
    </Box>
  );
}

const SPIKE_STATE_LABELS: Record<string, string> = {
  COLLECTED: "Collected", NOTHING_TO_FETCH: "Nothing to fetch", TOO_LARGE: "Too large, not fetched",
  NAME_REJECTED: "Unexpected name, not listed", ABSENT: "Gone before it was read",
};

/**
 * Spike Detective data (section 8.3): the directories collected since monitoring began, by name class, device time and
 * size. Directories present before monitoring are counted only; the archives stay encrypted and are not served here.
 */
function SpikeDataPanel({ deviceId }: { readonly deviceId: string }) {
  const spike = useFetchOnMount<SystemLogSpikeData>(() => getSystemLogSpikeData(deviceId), describe);
  const baseline = spike.data?.counts.BASELINE ?? 0;
  return (
    <SidePanel id={SIDE_ID.spike} title="Spike Detective data">
      {spike.error ? <Typography variant="body2" color="text.secondary">Spike Detective data unavailable ({spike.error}).</Typography>
        : !spike.data ? <Typography variant="body2">Loading…</Typography>
        : spike.data.directories.length === 0 ? <Typography variant="body2" color="text.secondary">No new Spike Detective directory has been collected.</Typography>
        : <Stack spacing={1}>{spike.data.directories.map((d) => (
            <Box key={d.directory_id} sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
              <Box sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
                <StatusChip tone={d.state === "TOO_LARGE" || d.state === "NAME_REJECTED" ? "warn" : "neutral"}
                  label={SPIKE_STATE_LABELS[d.state] ?? d.state} dense />
                {d.pruned && <StatusChip tone="neutral" label="Removed by retention" dense />}
                <Typography variant="caption" color="text.secondary">
                  <Ts at={epochIso(d.mtime_epoch)} seconds={false} /> · {d.fetched_files} of {d.member_count} files · {formatBytes(d.fetched_bytes)}
                </Typography>
              </Box>
              {d.member_classes.length > 0 && (
                <Typography variant="caption" color="text.secondary" sx={{ fontFamily: MONO, overflowWrap: "anywhere" }}>
                  {d.member_classes.map((c) => `${c.class}${c.count > 1 ? ` ×${c.count}` : ""} ${formatBytes(c.bytes)}${c.fetched > 0 ? " (stored)" : ""}`).join(" · ")}
                </Typography>
              )}
            </Box>
          ))}</Stack>}
      <Typography variant="caption" color="text.secondary">
        {baseline > 0 ? `${baseline} director${baseline === 1 ? "y was" : "ies were"} present before monitoring and ${baseline === 1 ? "is" : "are"} not fetched. ` : ""}
        Names are shown as classes. Archives are kept encrypted{spike.data?.retention_days ? ` for ${spike.data.retention_days} days` : ""} and are not served from this screen.
      </Typography>
    </SidePanel>
  );
}

function SidePanel({ title, id, children }: { readonly title: string; readonly id?: string; readonly children: React.ReactNode }) {
  return (
    <Box id={id} sx={{ bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, borderRadius: "10px", p: 2, display: "flex", flexDirection: "column", gap: 1.25, scrollMarginTop: 16, minWidth: 0 }}>
      <Typography variant="subtitle2">{title}</Typography>
      {children}
    </Box>
  );
}

function GapRow({ gap }: { readonly gap: SystemLogGap }) {
  return (
    <Box>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap" }}>
        <StatusChip tone={gapTone(gap.kind)} label={gapKindLabel(gap.kind)} dense />
        <Typography variant="caption" color="text.secondary">{sourceLabel(gap.source_key)} · <Ts at={gap.recorded_at} seconds={false} /></Typography>
      </Box>
      <Typography variant="body2">{gapWords(gap)}</Typography>
    </Box>
  );
}

/** `HH:MM` of an instant in the display zone, for a short clause such as "(config 00:15)". */
function clock(at: string | null | undefined): string {
  return at ? formatTime(at, false).slice(11) : "time UNKNOWN";
}

/**
 * Gaps and the crash check as one neutral sentence, each part a link to its panel on Collection health (UI review
 * 2026-10-18, F-8). Grey on purpose: a first collection or a quiet crash directory is not an alarm. Only a NEW crash or
 * dump file adds a red word, because that is a finding about the device.
 */
function AttentionLine({ gaps, crash, onJump }: {
  readonly gaps: { readonly data: { readonly gaps: readonly SystemLogGap[] } | null; readonly error: string | null };
  readonly crash: { readonly data: SystemLogCrashFiles | null; readonly error: string | null };
  readonly onJump: (id: string) => void;
}) {
  const kinds = new Map<string, SystemLogGap[]>();
  for (const g of gaps.data?.gaps ?? []) kinds.set(g.kind, [...(kinds.get(g.kind) ?? []), g]);
  const newCrash = crash.data?.counts?.NEW ?? 0;
  const parts: React.ReactNode[] = [];
  if (gaps.error) parts.push(<span key="g">Gaps unavailable</span>);
  else if (!gaps.data) parts.push(<span key="g">Gaps loading…</span>);
  else if (kinds.size === 0) parts.push(<JumpLink key="g" target={SIDE_ID.gaps} onJump={onJump}>No gaps recorded</JumpLink>);
  else {
    for (const [kind, list] of kinds) {
      // The per-file list (one entry per gap) lives on Collection health; here the kind and its count, the list on hover.
      const where = list.map((g) => `${sourceLabel(g.source_key)} ${clock(g.recorded_at)}`).join(", ");
      parts.push(<JumpLink key={kind} target={SIDE_ID.gaps} onJump={onJump} title={where}>{gapKindLabel(kind)}{list.length > 1 ? ` ×${list.length}` : ""}</JumpLink>);
    }
  }
  if (crash.error) parts.push(<span key="c">Crash and dump check unavailable</span>);
  else if (!crash.data) parts.push(<span key="c">Crash and dump check loading…</span>);
  else if (newCrash === 0) parts.push(<JumpLink key="c" target={SIDE_ID.crash} onJump={onJump}>No new crash or dump files</JumpLink>);
  return (
    <Box role="region" aria-label="Attention" sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 1, rowGap: 0.5, color: m3.onSurfaceVar, fontSize: 13.5, px: 0.5 }}>
      {parts.map((part, i) => (
        <Box component="span" key={i} sx={{ display: "inline-flex", alignItems: "center", columnGap: 1 }}>
          {i > 0 && <Box component="span" aria-hidden sx={{ color: m3.outline }}>·</Box>}
          {part}
        </Box>
      ))}
      {newCrash > 0 && (
        <Box component="span" sx={{ display: "inline-flex", alignItems: "center", columnGap: 1 }}>
          {parts.length > 0 && <Box component="span" aria-hidden sx={{ color: m3.outline }}>·</Box>}
          <JumpLink target={SIDE_ID.crash} onJump={onJump}><StatusChip tone="bad" label={`${newCrash} new crash or dump file${newCrash === 1 ? "" : "s"}`} dense /></JumpLink>
        </Box>
      )}
    </Box>
  );
}

/** How many loaded lines write an error-class or a warning-class level token of their own (never inferred). */
export interface LevelCounts { readonly error: number; readonly warning: number }

export function countLevels(lines: readonly string[]): LevelCounts {
  let error = 0;
  let warning = 0;
  for (const line of lines) {
    const tone = lineSeverity(line)?.tone;
    if (tone === "bad") error++;
    else if (tone === "warn") warning++;
  }
  return { error, warning };
}

/** `06:13` of an instant in the display zone, for a KPI figure; the full stamp goes on hover. */
function clockFigure(at: string | null | undefined): string | null {
  return at ? formatTime(at, false).slice(11, 16) : null;
}

/**
 * The four facts of the 2026-10-17 device-logs mockup, as one status line (UI review 2026-11-05, B5) and only as far
 * as the stored data supports them (coordinator 2026-10-20): the last collection with its device-time window; the
 * error and warning lines counted from the level tokens the loaded lines themselves write (the previous window is not
 * loaded, so no comparison is claimed); process restarts, UNKNOWN until the contract documents a cpwd restart line
 * shape (vendor semantics law: nothing is counted from a guessed text); and the new crash or dump files, red only
 * when there is one.
 */
function LogFacts({ data, latest, crash, levels, loaded, loading }: {
  readonly data: SystemLogSources; readonly latest: LatestCollection | null;
  readonly crash: { readonly data: SystemLogCrashFiles | null; readonly error: string | null };
  readonly levels: LevelCounts; readonly loaded: number; readonly loading: boolean;
}) {
  const job = data.last_job;
  const totals = data.sources.reduce((acc, s) => ({ chunks: acc.chunks + s.stored.chunks, bytes: acc.bytes + s.stored.bytes, lines: acc.lines + s.stored.lines }), { chunks: 0, bytes: 0, lines: 0 });
  const window = windowWords(job?.window_from, job?.window_to);
  const stateWord = latest ? jobStateWord(latest.state) : "job state UNKNOWN";
  const stored = `${totals.lines.toLocaleString("en-US")} lines · ${formatBytes(totals.bytes)} in ${totals.chunks} chunks`;
  const newCrash = crash.data?.counts?.NEW ?? null;
  const before = crash.data?.counts?.PRESENT_BEFORE_MONITORING ?? 0;
  return (
    // One status line (UI review 2026-11-05, B5): the four facts inline, each with its figure; the window, what is
    // stored and the denominators are on hover. The data hooks stay those of the KPI cards it replaced.
    <Box role="region" aria-label="Log summary" sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 1, rowGap: 0.5, fontSize: 13.5, minWidth: 0 }}>
      <LogFact label="Last collection" testId="last-collection"
        title={`${window ? `window ${window} device time` : "window of the newest lines not known"} · ${stateWord} · ${stored}`}
        figure={clockFigure(job?.at)} unit={job?.at ? relativeAge(job.at) : undefined} reason="No collection time is recorded for the newest run." />
      <Dot />
      <LogFact label="Error / warning lines" figure={loaded > 0 ? `${levels.error} / ${levels.warning}` : null}
        title={`${loaded > 0 ? `of ${loaded.toLocaleString("en-US")} loaded lines of this run · ` : ""}from the lines' own level tokens · no previous window loaded`}
        reason={loading ? "Lines are still loading." : "No line of this run is loaded yet."} />
      <Dot />
      <LogFact label="Process restarts" figure={null} title="cpwd.elg · line shape not documented; not counted"
        reason="The contract documents no cpwd restart line shape yet, so nothing is counted from a guessed text." />
      <Dot />
      <LogFact label="New crash / dump files" figure={crash.error || newCrash === null ? null : String(newCrash)}
        title={crash.data ? `${before} present before monitoring · new within ${crash.data.new_window_days} days · by process and size` : "by process and size"}
        reason={crash.error ? `The crash and dump check could not be read (${crash.error}).` : "The crash and dump check has not answered yet."}
        badge={newCrash !== null && newCrash > 0 && !crash.error ? <StatusChip tone="bad" label="Alarm" dense /> : undefined} />
    </Box>
  );
}

function Dot() {
  return <Box component="span" aria-hidden sx={{ color: m3.outline }}>·</Box>;
}

/** One fact of the status line: its label, the figure (or UNKNOWN with the reason on hover), the details on hover. */
function LogFact({ label, figure, unit, title, reason, badge, testId }: {
  readonly label: string; readonly figure: string | null; readonly unit?: string; readonly title: string; readonly reason: string;
  readonly badge?: React.ReactNode; readonly testId?: string;
}) {
  return (
    <Box component="span" data-kpi={label} data-testid={testId} title={title} sx={{ display: "inline-flex", alignItems: "baseline", columnGap: 0.5, whiteSpace: "nowrap", color: m3.onSurfaceVar }}>
      {label}
      {figure !== null
        ? <Box component="span" data-kpi-figure sx={{ fontWeight: 600, color: m3.onSurface, fontVariantNumeric: "tabular-nums" }}>{figure}</Box>
        : <Box component="span" title={reason} sx={{ fontWeight: 600, color: m3.neutralInk }}>UNKNOWN</Box>}
      {figure !== null && unit ? <Box component="span">{unit}</Box> : null}
      {badge ? <Box component="span" sx={{ alignSelf: "center" }}>{badge}</Box> : null}
    </Box>
  );
}

/** What the run said per source (the outcome counts and a row per source with its state word, stored lines and last run), on demand. */
function RunDetails({ data }: { readonly data: SystemLogSources }) {
  const job = data.last_job;
  const outcomes = job ? Object.entries(job.outcomes) : [];
  return (
    <Box data-testid="run-details" sx={{ display: "flex", flexDirection: "column", gap: 1, bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, borderRadius: "10px", px: 2, py: 1.25 }}>
      <Box sx={{ display: "inline-flex", alignItems: "center", gap: 0.75, flexWrap: "wrap" }}>
        <Typography variant="caption" color="text.secondary">Sources in that run</Typography>
        {outcomes.length > 0
          // a count is grey; a source that did not end cleanly keeps its state colour and its word
          ? outcomes.map(([outcome, n]) => (
              <StatusChip key={outcome} tone={outcome === "COLLECTED" || outcome === "NO_NEW_DATA" ? "neutral" : statusTone(outcome)}
                label={`${outcome.replace(/_/g, " ").toLowerCase()} ${n}`} dense />))
          : <Typography variant="body2">UNKNOWN</Typography>}
      </Box>
      <Box component="table" aria-label="Sources" sx={{ borderCollapse: "collapse", fontSize: 13, "& td, & th": { textAlign: "left", py: 0.375, pr: 2, verticalAlign: "middle", whiteSpace: "nowrap" },
        "& th": { color: m3.onSurfaceVar, fontWeight: 500, fontSize: 12 } }}>
        <thead><tr><th>Source</th><th>State</th><th>Stored</th><th>Last run</th><th>Note</th></tr></thead>
        <tbody>
          {data.sources.map((s) => (
            <tr key={s.source_key}>
              <td>{sourceLabel(s.source_key)}</td>
              <td><StatusChip tone={statusTone(s.status)} label={sourceStatusWord(s.status)} dense /></td>
              <td><StatusChip tone="neutral" label={`${s.stored.lines.toLocaleString("en-US")} lines`} dense /> <Box component="span" sx={{ color: m3.onSurfaceVar }}>· {s.stored.chunks} chunks · {formatBytes(s.stored.bytes)}</Box></td>
              <td>{s.last_run_at ? <Ts at={s.last_run_at} relative seconds={false} /> : "never run"}</td>
              <td>
                <Box sx={{ display: "inline-flex", alignItems: "center", gap: 0.75, flexWrap: "wrap", color: m3.onSurfaceVar }}>
                  {s.fast_rotating && (
                    <span title={`The device keeps about ${s.retention_horizon_seconds === null ? "an unknown amount" : `${(s.retention_horizon_seconds / 3600).toFixed(1)} h`} of this log, less than the collection interval allows for; gaps are likely.`}>
                      <StatusChip tone="warn" label="fast rotating" dense />
                    </span>
                  )}
                  {s.pending_bytes > 0 ? `${formatBytes(s.pending_bytes)} still waiting on the device` : ""}
                  {s.retention_horizon_seconds !== null ? `device keeps about ${(s.retention_horizon_seconds / 3600).toFixed(1)} h` : ""}
                </Box>
              </td>
            </tr>
          ))}
        </tbody>
      </Box>
    </Box>
  );
}

interface TextState {
  readonly chunkId: string | null;
  /** The byte offset the first loaded line starts at: 0 for a page read from the start, the evidence offset for a focused page. */
  readonly startOffset: number;
  readonly lines: readonly string[];
  /** Parallel to `lines` on an unmasked page: each line's masked projection from the server; empty on a masked page. */
  readonly maskedLines: readonly string[];
  readonly nextOffset: number;
  readonly eof: boolean;
  readonly masked: boolean | null;
  /** The masking rule set of the last masked page (`logmask-v5`); null when unknown. */
  readonly maskRules: string | null;
  readonly loading: boolean;
  readonly error: string | null;
  readonly capped: boolean;
}

const EMPTY_TEXT: TextState = { chunkId: null, startOffset: 0, lines: [], maskedLines: [], nextOffset: 0, eof: false, masked: null, maskRules: null, loading: false, error: null, capped: false };

function splitLines(text: string): string[] {
  if (text === "") return [];
  const lines = text.split("\n");
  if (lines[lines.length - 1] === "") lines.pop();
  return lines;
}

export type LevelFilter = "all" | "error" | "warning";

/** Everything the viewer holds: the chosen source, day and run, the filter, the masked/unmasked choice and the loaded page. */
interface LogViewerModel {
  readonly source: string | null; readonly setSource: (key: string) => void;
  readonly chunks: readonly SystemLogChunk[] | null; readonly chunksError: string | null;
  readonly day: string | null; readonly setDay: (day: string | null) => void; readonly days: readonly string[];
  readonly dayChunks: readonly SystemLogChunk[]; readonly chunkId: string | null; readonly setChunkId: (id: string | null) => void;
  readonly chunk: SystemLogChunk | null; readonly chunkIndex: number;
  readonly filter: string; readonly setFilter: (value: string) => void;
  /** Lines to show by the level they write: every line, or only error-class or warning-class ones. */
  readonly level: LevelFilter; readonly setLevel: (next: LevelFilter) => void;
  readonly unmasked: boolean; readonly setUnmasked: (on: boolean) => void;
  readonly text: TextState;
  readonly loadPage: (target: SystemLogChunk, offset: number, replace: boolean) => void;
  readonly searchWholeRun: (target: SystemLogChunk) => void;
  /** The evidence line a finding asked this viewer to show, once its page is loaded; null when none (or after another chunk is chosen). */
  readonly focusMark: FocusMark | null;
  /** A request whose chunk is not in the stored list of its source: the viewer says so instead of showing an empty chunk. */
  readonly focusMiss: FocusMark | null;
  readonly clearFocusMiss: () => void;
  readonly clearFocusMark: () => void;
}

/** The place of an evidence line: its chunk, its byte offset and the request token (a new click is a new token). */
interface FocusMark { readonly chunkId: string; readonly offset: number; readonly token: number }

function useLogViewer(
  deviceId: string, sources: readonly SystemLogSource[], focus: LogFocusRequest | null = null, onFocusHandled?: () => void,
): LogViewerModel {
  const [source, setSource] = useState<string | null>(() => (sources.find((s) => s.stored.chunks > 0) ?? sources[0])?.source_key ?? null);
  const [chunks, setChunks] = useState<readonly SystemLogChunk[] | null>(null);
  const [chunksError, setChunksError] = useState<string | null>(null);
  const [day, setDay] = useState<string | null>(null);
  const [chunkId, setChunkId] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [level, setLevel] = useState<LevelFilter>("all");
  const [unmasked, setUnmasked] = useState(false);
  const [text, setText] = useState<TextState>(EMPTY_TEXT);
  const requestSeq = useRef(0);
  // The source the held chunk list belongs to: right after a source switch the old list is still held for one render.
  const [chunksSource, setChunksSource] = useState<string | null>(null);
  const [pending, setPending] = useState<LogFocusRequest | null>(null);
  const [focusMark, setFocusMark] = useState<FocusMark | null>(null);
  const [focusMiss, setFocusMiss] = useState<FocusMark | null>(null);
  // The focused page to load as soon as its chunk is the selected one (a chunk change loads page 0 otherwise).
  const focusTarget = useRef<FocusMark | null>(null);

  // The chunks of the selected source (newest first from the server); the days and the chunk list derive from them.
  useEffect(() => {
    if (!source) return;
    let cancelled = false;
    setChunks(null);
    setChunksSource(null);
    setChunksError(null);
    setDay(null);
    setChunkId(null);
    setText(EMPTY_TEXT);
    getSystemLogChunks(deviceId, source)
      .then((r) => { if (!cancelled) { setChunks(r.chunks); setChunksSource(source); } })
      .catch((err: unknown) => { if (!cancelled) setChunksError(describe(err)); });
    return () => { cancelled = true; };
  }, [deviceId, source]);

  const days = useMemo(() => Array.from(new Set((chunks ?? []).map((c) => c.log_day))).sort().reverse(), [chunks]);
  useEffect(() => {
    if (chunks && day === null && days.length > 0) setDay(days[0]);
  }, [chunks, day, days]);
  const dayChunks = useMemo(
    () => (chunks ?? []).filter((c) => c.log_day === day)
      .sort((a, b) => (a.collected_at ?? "").localeCompare(b.collected_at ?? "") || a.start_offset - b.start_offset),
    [chunks, day],
  );
  useEffect(() => {
    if (dayChunks.length > 0 && !dayChunks.some((c) => c.chunk_id === chunkId)) setChunkId(dayChunks[dayChunks.length - 1].chunk_id);
  }, [dayChunks, chunkId]);
  const chunk = dayChunks.find((c) => c.chunk_id === chunkId) ?? null;

  const loadPage = useCallback((target: SystemLogChunk, offset: number, replace: boolean) => {
    const seq = ++requestSeq.current;
    setText((prev) => ({ ...(replace ? { ...EMPTY_TEXT, startOffset: offset } : prev), chunkId: target.chunk_id, loading: true, error: null }));
    getSystemLogText(target.chunk_id, { offset, unmasked })
      .then((page) => {
        if (seq !== requestSeq.current) return;
        setText((prev) => {
          const pageLines = splitLines(page.text);
          const pageMasked = !page.masked && page.masked_text ? splitLines(page.masked_text) : [];
          const merged = [...(replace ? [] : prev.lines), ...pageLines];
          const mergedMasked = page.masked ? [] : [...(replace ? [] : prev.maskedLines), ...pageLines.map((_, i) => pageMasked[i] ?? "")];
          const capped = merged.length >= MAX_LOADED_LINES;
          return {
            chunkId: target.chunk_id, startOffset: replace ? offset : prev.startOffset, lines: merged, maskedLines: mergedMasked, nextOffset: page.next_offset,
            eof: page.eof, masked: page.masked, maskRules: page.mask_rules, loading: false, error: null, capped,
          };
        });
      })
      .catch((err: unknown) => {
        if (seq !== requestSeq.current) return;
        const r = refusalOf(err);
        if (r.code === "SYSTEM_LOG_UNMASKED_NOT_PERMITTED") setUnmasked(false);
        setText((prev) => ({ ...prev, loading: false, error: r.code === "SYSTEM_LOG_CHUNK_PRUNED" ? "The bytes of this chunk were removed by retention." : describe(err) }));
      });
  }, [unmasked]);

  const searchWholeRun = useCallback((target: SystemLogChunk) => {
    const seq = ++requestSeq.current;
    const sameChunk = text.chunkId === target.chunk_id && text.lines.length > 0;
    let lines = sameChunk ? [...text.lines] : [];
    let maskedLines = sameChunk ? [...text.maskedLines] : [];
    let nextOffset = sameChunk ? text.nextOffset : 0;
    let eof = sameChunk ? text.eof : false;
    if (eof || lines.length >= MAX_LOADED_LINES) return;
    setText((prev) => ({ ...(sameChunk ? prev : EMPTY_TEXT), chunkId: target.chunk_id, loading: true, error: null }));
    (async () => {
      try {
        while (!eof && lines.length < MAX_LOADED_LINES) {
          const prevOffset = nextOffset;
          const page = await getSystemLogText(target.chunk_id, { offset: nextOffset, unmasked });
          if (seq !== requestSeq.current) return;
          const pageLines = splitLines(page.text);
          const pageMasked = !page.masked && page.masked_text ? splitLines(page.masked_text) : [];
          lines = [...lines, ...pageLines];
          maskedLines = page.masked ? [] : [...maskedLines, ...pageLines.map((_, i) => pageMasked[i] ?? "")];
          nextOffset = page.next_offset;
          eof = page.eof || nextOffset <= prevOffset;
          const capped = lines.length >= MAX_LOADED_LINES;
          setText({
            chunkId: target.chunk_id, startOffset: sameChunk ? text.startOffset : 0, lines, maskedLines, nextOffset, eof,
            masked: page.masked, maskRules: page.mask_rules, loading: !eof && !capped, error: null, capped,
          });
          if (capped) break;
        }
      } catch (err: unknown) {
        if (seq !== requestSeq.current) return;
        const r = refusalOf(err);
        if (r.code === "SYSTEM_LOG_UNMASKED_NOT_PERMITTED") setUnmasked(false);
        setText((prev) => ({
          ...prev, loading: false,
          error: r.code === "SYSTEM_LOG_CHUNK_PRUNED" ? "The bytes of this chunk were removed by retention." : describe(err),
        }));
      }
    })();
  }, [text, unmasked]);

  // First page of the selected chunk, again whenever the chunk or the masked/unmasked choice changes. A chunk chosen for an evidence
  // line (and the same chunk read again after the masked/unmasked switch) starts at that line instead: the same masked read path.
  useEffect(() => {
    if (!chunk || chunk.pruned) { setText(EMPTY_TEXT); setFocusMark(null); focusTarget.current = null; return; }
    const wanted = focusTarget.current ?? (focusMark && focusMark.chunkId === chunk.chunk_id ? focusMark : null);
    focusTarget.current = null;
    if (wanted && wanted.chunkId === chunk.chunk_id) {
      setFocusMark(wanted);
      loadPage(chunk, wanted.offset, true);
      return;
    }
    setFocusMark(null);
    loadPage(chunk, 0, true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [chunk?.chunk_id, chunk?.pruned, loadPage]);

  // A new request is taken over at once (the parent may drop it); it waits here until the chunk list of its source has arrived.
  useEffect(() => {
    if (!focus) return;
    setPending(focus);
    setFocusMiss(null);
    if (focus.source && focus.source !== source && sources.some((s) => s.source_key === focus.source)) setSource(focus.source);
    onFocusHandled?.();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus?.token]);
  useEffect(() => {
    if (!pending || !chunks || chunksSource !== source) return;
    const waitingForSource = pending.source !== null && pending.source !== source && sources.some((s) => s.source_key === pending.source);
    if (waitingForSource) return;
    setPending(null);
    const target = chunks.find((c) => c.chunk_id === pending.chunkId);
    if (!target) {
      // Pruned and expired chunks are not in the list: say so, never leave an empty viewer that reads as "no lines".
      focusTarget.current = null;
      setFocusMark(null);
      setFocusMiss({ chunkId: pending.chunkId, offset: pending.offset, token: pending.token });
      return;
    }
    const mark = { chunkId: target.chunk_id, offset: pending.offset, token: pending.token };
    setFocusMiss(null);
    setDay(target.log_day);
    setChunkId(target.chunk_id);
    if (chunk?.chunk_id === target.chunk_id) {
      // Already the selected chunk: no chunk change will load it, so load the focused page now.
      if (!target.pruned) { setFocusMark(mark); loadPage(target, mark.offset, true); }
    } else {
      focusTarget.current = mark;
    }
  }, [pending, chunks, chunksSource, source, sources, chunk, loadPage]);

  return {
    source, setSource, chunks, chunksError, day, setDay, days, dayChunks, chunkId, setChunkId, chunk,
    chunkIndex: dayChunks.findIndex((c) => c.chunk_id === chunkId), filter, setFilter, level, setLevel, unmasked, setUnmasked, text, loadPage, searchWholeRun,
    focusMark, focusMiss, clearFocusMiss: () => setFocusMiss(null), clearFocusMark: () => setFocusMark(null),
  };
}

interface AlignToken {
  readonly text: string;
  readonly start: number;
  readonly end: number;
  readonly word: boolean;
}

interface AlignedSegment {
  readonly rawStart: number;
  readonly rawEnd: number;
  readonly maskStart: number;
  readonly maskEnd: number;
  readonly same: boolean;
}

const ALIGN_TOKEN_RE = /(?:USR|SN|ID|POL|RUL|OBJ|ZON|VSN|DMN)-[0-9A-Za-z]+|[hH]-[0-9a-fA-F]{8,}|(?:FW|CLS|VS|DOM|MD)-[A-Z]+-\d{2}(?:-(?:M\d{1,2}|\d{2}))?|<ip>|[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}\.[0-9A-Fa-f]{4}|\d{1,3}(?:\.\d{1,3}){3}|\d{1,3}(?:-\d{1,3}){3}|[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*|\s+|./g;

function tokenizeForAlign(text: string): AlignToken[] {
  const out: AlignToken[] = [];
  for (const m of text.matchAll(ALIGN_TOKEN_RE)) {
    const token = m[0];
    const start = m.index ?? 0;
    out.push({ text: token, start, end: start + token.length, word: /^[A-Za-z0-9<]/.test(token) });
  }
  return out;
}

function lcsTokenPairs(raw: readonly AlignToken[], mask: readonly AlignToken[]): [number, number][] {
  const n = raw.length;
  const m = mask.length;
  if (n === 0 || m === 0) return [];
  const dp: Int32Array[] = Array.from({ length: n + 1 }, () => new Int32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    const rText = raw[i].text;
    const row = dp[i];
    const nextRow = dp[i + 1];
    for (let j = m - 1; j >= 0; j--) {
      if (rText === mask[j].text) {
        row[j] = 1 + nextRow[j + 1];
      } else {
        const down = nextRow[j];
        const right = row[j + 1];
        row[j] = down >= right ? down : right;
      }
    }
  }
  const pairs: [number, number][] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (raw[i].text === mask[j].text && dp[i][j] === 1 + dp[i + 1][j + 1]) {
      pairs.push([i, j]);
      i++;
      j++;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      i++;
    } else {
      j++;
    }
  }
  return pairs;
}

function alignGap(
  rawTokens: readonly AlignToken[], rFrom: number, rTo: number,
  maskTokens: readonly AlignToken[], mFrom: number, mTo: number,
  out: AlignedSegment[], allowSubSplit: boolean,
): void {
  let rStart = rFrom;
  let rEnd = rTo;
  let mStart = mFrom;
  let mEnd = mTo;
  while (rStart < rEnd && mStart < mEnd && rawTokens[rStart].text === maskTokens[mStart].text) {
    out.push({
      rawStart: rawTokens[rStart].start, rawEnd: rawTokens[rStart].end,
      maskStart: maskTokens[mStart].start, maskEnd: maskTokens[mStart].end, same: true,
    });
    rStart++;
    mStart++;
  }
  const suffix: AlignedSegment[] = [];
  while (rStart < rEnd && mStart < mEnd && rawTokens[rEnd - 1].text === maskTokens[mEnd - 1].text) {
    rEnd--;
    mEnd--;
    suffix.push({
      rawStart: rawTokens[rEnd].start, rawEnd: rawTokens[rEnd].end,
      maskStart: maskTokens[mEnd].start, maskEnd: maskTokens[mEnd].end, same: true,
    });
  }
  if (rStart < rEnd && mStart < mEnd) {
    if (allowSubSplit && mEnd - mStart > 1 && rEnd - rStart > 1) {
      const subRaw = rawTokens.slice(rStart, rEnd);
      const subMask = maskTokens.slice(mStart, mEnd);
      const subPairs = lcsTokenPairs(subRaw, subMask);
      if (subPairs.length > 0) {
        let sr = 0;
        let sm = 0;
        for (const [pr, pm] of subPairs) {
          alignGap(subRaw, sr, pr, subMask, sm, pm, out, false);
          out.push({
            rawStart: subRaw[pr].start, rawEnd: subRaw[pr].end,
            maskStart: subMask[pm].start, maskEnd: subMask[pm].end, same: true,
          });
          sr = pr + 1;
          sm = pm + 1;
        }
        alignGap(subRaw, sr, subRaw.length, subMask, sm, subMask.length, out, false);
      } else {
        out.push({
          rawStart: rawTokens[rStart].start, rawEnd: rawTokens[rEnd - 1].end,
          maskStart: maskTokens[mStart].start, maskEnd: maskTokens[mEnd - 1].end, same: false,
        });
      }
    } else {
      out.push({
        rawStart: rawTokens[rStart].start, rawEnd: rawTokens[rEnd - 1].end,
        maskStart: maskTokens[mStart].start, maskEnd: maskTokens[mEnd - 1].end, same: false,
      });
    }
  }
  for (let k = suffix.length - 1; k >= 0; k--) {
    out.push(suffix[k]);
  }
}

function alignRawAndMasked(rawLine: string, maskedLine: string): AlignedSegment[] {
  const rawTokens = tokenizeForAlign(rawLine);
  const maskTokens = tokenizeForAlign(maskedLine);
  const rawWordIdx: number[] = [];
  const rawWords: AlignToken[] = [];
  rawTokens.forEach((t, idx) => { if (t.word) { rawWordIdx.push(idx); rawWords.push(t); } });
  const maskWordIdx: number[] = [];
  const maskWords: AlignToken[] = [];
  maskTokens.forEach((t, idx) => { if (t.word) { maskWordIdx.push(idx); maskWords.push(t); } });
  const wordPairs = lcsTokenPairs(rawWords, maskWords);
  const out: AlignedSegment[] = [];
  let rCursor = 0;
  let mCursor = 0;
  for (const [rw, mw] of wordPairs) {
    const rIdx = rawWordIdx[rw];
    const mIdx = maskWordIdx[mw];
    alignGap(rawTokens, rCursor, rIdx, maskTokens, mCursor, mIdx, out, true);
    out.push({
      rawStart: rawTokens[rIdx].start, rawEnd: rawTokens[rIdx].end,
      maskStart: maskTokens[mIdx].start, maskEnd: maskTokens[mIdx].end, same: true,
    });
    rCursor = rIdx + 1;
    mCursor = mIdx + 1;
  }
  alignGap(rawTokens, rCursor, rawTokens.length, maskTokens, mCursor, maskTokens.length, out, true);
  return out;
}

/**
 * Character ranges `[start, end)` in `line` that match `needle` (already lower-cased): direct substring matches in
 * `line`, plus any match in `maskedLine` projected back onto the real value in `line` that produced that masked span.
 */
export function matchRanges(line: string, maskedLine: string | null | undefined, needle: string): [number, number][] {
  if (!needle) return [];
  const rawIntervals: [number, number][] = [];
  const lowerLine = line.toLowerCase();
  for (let from = 0, at = lowerLine.indexOf(needle, from); at >= 0; at = lowerLine.indexOf(needle, from)) {
    rawIntervals.push([at, at + needle.length]);
    from = at + needle.length;
  }
  if (maskedLine && maskedLine !== line) {
    const lowerMasked = maskedLine.toLowerCase();
    let at = lowerMasked.indexOf(needle, 0);
    if (at >= 0) {
      const segments = alignRawAndMasked(line, maskedLine);
      while (at >= 0) {
        const mStart = at;
        const mEnd = at + needle.length;
        let mappedStart = -1;
        let mappedEnd = -1;
        for (const seg of segments) {
          if (seg.maskEnd <= mStart || seg.maskStart >= mEnd) continue;
          const s = seg.same ? seg.rawStart + Math.max(0, mStart - seg.maskStart) : seg.rawStart;
          const e = seg.same ? seg.rawStart + Math.min(seg.maskEnd - seg.maskStart, mEnd - seg.maskStart) : seg.rawEnd;
          if (e > s) {
            if (mappedStart < 0 || s < mappedStart) mappedStart = s;
            if (e > mappedEnd) mappedEnd = e;
          }
        }
        if (mappedStart >= 0 && mappedEnd > mappedStart) {
          rawIntervals.push([mappedStart, mappedEnd]);
        }
        at = lowerMasked.indexOf(needle, mEnd);
      }
    }
  }
  if (rawIntervals.length <= 1) return rawIntervals;
  rawIntervals.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: [number, number][] = [rawIntervals[0]];
  for (let i = 1; i < rawIntervals.length; i++) {
    const prev = merged[merged.length - 1];
    const cur = rawIntervals[i];
    if (cur[0] < prev[1]) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      merged.push(cur);
    }
  }
  return merged;
}

/** A slice `[sliceStart, sliceEnd)` of `text` with every overlapping match range wrapped in a `mark`; the text itself is never changed. */
function highlightRanges(text: string, ranges: readonly (readonly [number, number])[], sliceStart: number, sliceEnd: number, keyBase: string): React.ReactNode[] {
  const slice = text.slice(sliceStart, sliceEnd);
  if (ranges.length === 0 || sliceStart >= sliceEnd) return [slice];
  const out: React.ReactNode[] = [];
  let from = sliceStart;
  let n = 0;
  for (const [rStart, rEnd] of ranges) {
    if (rEnd <= sliceStart || rStart >= sliceEnd) continue;
    const start = Math.max(rStart, sliceStart);
    const end = Math.min(rEnd, sliceEnd);
    if (start > from) out.push(text.slice(from, start));
    out.push(<Box component="mark" key={`${keyBase}-${n++}`} sx={{ bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer, borderRadius: "2px" }}>{text.slice(start, end)}</Box>);
    from = end;
  }
  if (from === sliceStart) return [slice];
  if (from < sliceEnd) out.push(text.slice(from, sliceEnd));
  return out;
}

/**
 * One raw line: the device time in a fixed column, then the line, wrapped (default) or on one row that scrolls sideways.
 * Nothing is cut away. A severity the line itself writes gets its colour on that word alone (design language: a state
 * is a word with a colour); a filter match is marked (on the real value when a pseudonym matched in the unmasked view).
 * Neither is ever invented.
 */
function RawLine({ line, maskedLine, needle, wrap, focusToken }: {
  readonly line: string; readonly maskedLine?: string | null; readonly needle: string; readonly wrap: boolean;
  /** Set on the evidence line a finding asked for: it is highlighted and scrolled into view (a new token scrolls again). */
  readonly focusToken?: number;
}) {
  const rowRef = useRef<HTMLDivElement>(null);
  const focused = focusToken !== undefined;
  useEffect(() => {
    if (focused) rowRef.current?.scrollIntoView?.({ block: "center" });
  }, [focused, focusToken]);
  const time = lineDeviceTime(line);
  const severity = lineSeverity(line);
  const ranges = useMemo(() => matchRanges(line, maskedLine, needle), [line, maskedLine, needle]);
  let body: React.ReactNode[];
  if (severity && severity.tone) {
    const end = severity.index + severity.token.length;
    body = [
      ...highlightRanges(line, ranges, 0, severity.index, "a"),
      <Box component="span" key="sev" data-severity={severity.token} title="Severity as the line writes it"
        sx={{ color: severity.tone === "bad" ? m3.criticalInk : m3.warningInk, fontWeight: 600 }}>{highlightRanges(line, ranges, severity.index, end, "s")}</Box>,
      ...highlightRanges(line, ranges, end, line.length, "b"),
    ];
  } else {
    body = highlightRanges(line, ranges, 0, line.length, "l");
  }
  return (
    <Box ref={rowRef} data-testid="log-line" data-wrap={wrap ? "on" : "off"} data-focus={focused ? "true" : undefined}
      sx={{ display: "grid", gridTemplateColumns: wrap ? "150px minmax(0, 1fr)" : "150px max-content", columnGap: 1.5, borderRadius: "4px", px: 0.5,
        width: wrap ? "auto" : "max-content", minWidth: "100%", boxSizing: "border-box", "&:hover": { bgcolor: m3.scHighest },
        ...(focused ? { bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer, outline: `2px solid ${m3.primary}`, outlineOffset: -1 } : {}) }}>
      <Box component="span" data-testid="log-line-time" title={time ? "Device time of this line" : "No device time on this line"}
        sx={{ color: m3.onSurfaceVar, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{time ?? ""}</Box>
      <Box component="span" sx={wrap ? { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } : { whiteSpace: "pre" }}>{body}</Box>
    </Box>
  );
}

/**
 * A gap of this source recorded by the run that stored this chunk, shown in the stream where it belongs: before the
 * lines for content lost before they were read, after them for a backlog still waiting on the device. A gap whose
 * place in the stream is not known stays on Collection health only.
 */
function GapMarker({ gap, where, onJump }: { readonly gap: SystemLogGap; readonly where: "before" | "after"; readonly onJump: (id: string) => void }) {
  const tone = gapTone(gap.kind);
  return (
    <Box role="note" data-testid="gap-marker" data-where={where}
      sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 1, rowGap: 0.5, my: 0.5, px: 1, py: 0.5, borderRadius: "6px", fontSize: 12.5, lineHeight: 1.4,
        fontFamily: (t) => t.typography.fontFamily, color: m3.onSurface, bgcolor: m3.scLow,
        border: `1px dashed ${tone === "attn" ? m3.attention : tone === "warn" ? m3.warning : m3.outline}` }}>
      <Box component="span" sx={{ fontWeight: 600 }}>{where === "before" ? "Gap before these lines" : "Backlog after these lines"}</Box>
      <StatusChip tone={tone} label={gapKindLabel(gap.kind)} dense />
      <Box component="span" sx={{ color: m3.onSurfaceVar }}>{gapWords(gap)}</Box>
      <JumpLink target={SIDE_ID.gaps} onJump={onJump}>Collection health</JumpLink>
    </Box>
  );
}

/** The one-line selects of the run header share this look. */
const SELECT_SX = { minWidth: 0, "& .MuiInputBase-root": { fontSize: 13 }, "& .MuiInputLabel-root": { fontSize: 13 } } as const;

function LogViewer({ vm, sources, canViewUnmasked, maxPageBytes, gaps, onJump }: {
  readonly vm: LogViewerModel;
  readonly sources: readonly SystemLogSource[];
  readonly canViewUnmasked: boolean;
  readonly maxPageBytes: number;
  readonly gaps: readonly SystemLogGap[];
  readonly onJump: (id: string) => void;
}) {
  const { source, setSource, chunks, chunksError, day, setDay, days, dayChunks, chunkId, setChunkId, chunk, chunkIndex, filter, setFilter, level, setLevel, unmasked, setUnmasked, text, loadPage, searchWholeRun, focusMark, focusMiss, clearFocusMiss, clearFocusMark } = vm;
  const [wrap, setWrap] = usePreferenceFlag("nx.logs.wrap", true);
  const [fullscreen, setFullscreen] = useState(false);
  const linesRef = useRef<HTMLDivElement>(null);
  // The viewer takes the rest of the viewport: its own top edge on the page decides how much that is.
  const [top, setTop] = useState(0);
  useLayoutEffect(() => {
    const measure = () => {
      const rect = linesRef.current?.getBoundingClientRect();
      if (rect) setTop(Math.max(0, Math.round(rect.top + window.scrollY)));
    };
    measure();
    window.addEventListener("resize", measure);
    return () => window.removeEventListener("resize", measure);
  }, [fullscreen, canViewUnmasked, chunk?.chunk_id]);
  useEffect(() => {
    if (!fullscreen) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setFullscreen(false); };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [fullscreen]);

  const needle = filter.trim().toLowerCase();
  const levels = useMemo(() => countLevels(text.lines), [text.lines]);
  const levelOf = (line: string): LineSeverity["tone"] => lineSeverity(line)?.tone ?? null;
  const shown: { readonly line: string; readonly maskedLine: string | null; readonly index: number }[] = [];
  for (let i = 0; i < text.lines.length; i++) {
    const l = text.lines[i];
    const m = text.masked === false ? (text.maskedLines[i] || null) : null;
    const textMatch = !needle || l.toLowerCase().includes(needle) || (m !== null && m.toLowerCase().includes(needle));
    const levelMatch = level === "all" || (level === "error" ? levelOf(l) === "bad" : levelOf(l) === "warn");
    if (textMatch && levelMatch) {
      shown.push({ line: l, maskedLine: m, index: i });
    }
  }
  const filtered = Boolean(needle) || level !== "all";
  // The evidence line is the first line of a page read at its offset; any other page (a retry from the start) never carries the mark.
  const focusedHere = chunk !== null && focusMark !== null && focusMark.chunkId === chunk.chunk_id
    && text.chunkId === chunk.chunk_id && text.startOffset === focusMark.offset && !text.error;
  const runLines = chunk ? Math.max(chunk.lines, text.lines.length) : text.lines.length;
  const selected = sources.find((s) => s.source_key === source) ?? null;
  // Gaps recorded by the run that stored this chunk, for this source: their place in the stream is known.
  const chunkGaps = chunk ? gaps.filter((g) => g.source_key === source && g.job_id === chunk.job_id) : [];
  const before = chunkGaps.filter((g) => g.kind !== "BACKLOG");
  const after = chunkGaps.filter((g) => g.kind === "BACKLOG");

  if (sources.length === 0) {
    return <EmptyPanel title="No line sources" body="This device has no source whose lines can be viewed here." />;
  }

  return (
    <Box data-testid="log-viewer" data-fullscreen={fullscreen ? "true" : "false"}
      sx={fullscreen
        ? { position: "fixed", inset: 0, zIndex: 1300, bgcolor: m3.surface, p: 2, display: "flex", flexDirection: "column", gap: 1, minWidth: 0, overflow: "hidden" }
        : { bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, borderRadius: "10px", p: 1.5, display: "flex", flexDirection: "column", gap: 1, minWidth: 0 }}>
      {/* The run header (PO 2026-10-20): source, day, run, filter and the masked state on one line that wraps when narrow. */}
      <Box data-testid="run-header" sx={{ display: "flex", gap: 1, flexWrap: "wrap", alignItems: "center" }}>
        <TextField select size="small" label="Source" value={source ?? ""} SelectProps={{ native: true }} sx={{ ...SELECT_SX, minWidth: 170 }}
          onChange={(e) => { clearFocusMiss(); setSource(e.target.value); }}>
          {sources.map((s) => (
            <option key={s.source_key} value={s.source_key}>
              {`${sourceLabel(s.source_key)} · ${sourceStatusWord(s.status)} · ${s.stored.lines.toLocaleString("en-US")} lines`}
            </option>
          ))}
        </TextField>
        {selected && (
          <Box data-testid="source-state" sx={{ display: "inline-flex", alignItems: "center", gap: 0.75 }}>
            <StatusChip tone={statusTone(selected.status)} label={sourceStatusWord(selected.status)} dense
              title={selected.last_run_at ? `Last run ${formatTime(selected.last_run_at, false)}${selected.pending_bytes > 0 ? ` · ${formatBytes(selected.pending_bytes)} still waiting on the device` : ""}` : "Never run"} />
            {selected.fast_rotating && (
              <span title={`The device keeps about ${selected.retention_horizon_seconds === null ? "an unknown amount" : `${(selected.retention_horizon_seconds / 3600).toFixed(1)} h`} of this log, less than the collection interval allows for; gaps are likely.`}>
                <StatusChip tone="warn" label="fast rotating" dense />
              </span>
            )}
          </Box>
        )}
        <TextField select size="small" label="Day" value={day ?? ""} SelectProps={{ native: true }} sx={{ ...SELECT_SX, minWidth: 130 }}
          onChange={(e) => { clearFocusMiss(); setDay(e.target.value || null); setChunkId(null); }} disabled={days.length === 0}>
          {days.length === 0 ? <option value="">No chunks</option> : days.map((d) => <option key={d} value={d}>{d}</option>)}
        </TextField>
        <TextField select size="small" label="Run" value={chunkId ?? ""} SelectProps={{ native: true }} sx={{ ...SELECT_SX, minWidth: 220 }}
          onChange={(e) => { clearFocusMiss(); setChunkId(e.target.value || null); }} disabled={dayChunks.length === 0}>
          {dayChunks.length === 0 ? <option value="">No chunks</option> : dayChunks.map((c, i) => (
            <option key={c.chunk_id} value={c.chunk_id}>
              {`${i + 1} of ${dayChunks.length} · ${clock(c.collected_at)} · ${c.lines.toLocaleString("en-US")} lines · ${formatBytes(c.bytes)}${c.outcome ? ` · ${statusWord(c.outcome)}` : ""}${c.pruned ? " · removed" : ""}`}
            </option>
          ))}
        </TextField>
        <TextField size="small" label="Filter lines" value={filter} onChange={(e) => setFilter(e.target.value)} sx={{ ...SELECT_SX, minWidth: 160, flex: "1 1 160px" }}
          inputProps={{ "aria-label": "Filter lines" }} />
        {(levels.error > 0 || levels.warning > 0) && (
          // Level chips only for the levels the loaded lines write (mockup 2026-10-17: Hepsi / Hata / Uyarı); none are invented.
          <Box role="group" aria-label="Severity" sx={{ display: "inline-flex", alignItems: "center", gap: 0.5 }}>
            <TextToggle pressed={level === "all"} onClick={() => setLevel("all")}>All</TextToggle>
            {levels.error > 0 && <TextToggle pressed={level === "error"} onClick={() => setLevel("error")}>Error <Box component="span" sx={{ color: level === "error" ? "inherit" : m3.criticalInk }}>{levels.error}</Box></TextToggle>}
            {levels.warning > 0 && <TextToggle pressed={level === "warning"} onClick={() => setLevel("warning")}>Warning <Box component="span" sx={{ color: level === "warning" ? "inherit" : m3.warningInk }}>{levels.warning}</Box></TextToggle>}
          </Box>
        )}
        {chunk && text.masked !== null && (text.masked
          ? <StatusChip tone="neutral" label={text.maskRules ? `Masked view · rules ${text.maskRules}` : "Masked view"} dense />
          : <StatusChip tone="warn" label="Unmasked view · recorded on the audit ledger" dense />)}
        <Box sx={{ display: "inline-flex", alignItems: "center", gap: 0.5, ml: "auto" }}>
          <TextToggle pressed={wrap} label="Wrap lines" onClick={() => setWrap(!wrap)}>Wrap</TextToggle>
          <Tooltip title={fullscreen ? "Exit full screen (Esc)" : "Expand the viewer to the whole window"}>
            <IconButton size="small" aria-label={fullscreen ? "Exit full screen" : "Expand viewer"} aria-pressed={fullscreen} onClick={() => setFullscreen((v) => !v)}
              sx={{ color: m3.primary, borderRadius: "8px" }}>
              <Icon name={fullscreen ? "collapse" : "expand"} size={18} />
            </IconButton>
          </Tooltip>
        </Box>
      </Box>
      {chunk && day && (
        <Typography variant="caption" data-testid="picker-sentence" sx={{ color: m3.onSurfaceVar, px: 0.5 }}>
          Day {day} · run {chunkIndex + 1} of {dayChunks.length} · {clock(chunk.collected_at)} · {chunk.lines.toLocaleString("en-US")} lines · {formatBytes(chunk.bytes)}
          {` · ${chunk.redaction_count} secret value${chunk.redaction_count === 1 ? "" : "s"} redacted`}
          {chunk.first_line_time && chunk.last_line_time ? ` · lines ${chunk.first_line_time} to ${chunk.last_line_time} (device time)` : ""}
          {chunk.flags.includes("LINE_SPLIT") ? " · begins or ends inside a line" : ""}
        </Typography>
      )}

      {canViewUnmasked && (
        // The audit warning stays, on one line with its icon; the switch is still the only way to an unmasked page.
        <Box data-testid="unmasked-control" sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap", px: 0.5 }}>
          <FormControlLabel sx={{ mr: 0, "& .MuiFormControlLabel-label": { fontSize: 13 } }}
            control={<Switch size="small" checked={unmasked} onChange={(e) => setUnmasked(e.target.checked)} inputProps={{ "aria-label": "Show unmasked" }} />}
            label="Show unmasked" />
          <Box component="span" aria-hidden sx={{ display: "inline-flex", color: m3.warningInk }}><Icon name="warning" size={16} /></Box>
          <Typography variant="caption" color="text.secondary">
            Unmasked lines show real addresses and names. Every page you load this way is recorded on the audit ledger.
          </Typography>
        </Box>
      )}

      {chunksError && <StatePanel variant="error" title="Chunks unavailable" body="The chunk list could not be read." code={chunksError} />}
      {chunks && chunks.length === 0 && !chunksError && (
        <StatePanel variant="empty" title="Nothing stored for this source" body="No chunk is stored for this source yet, or retention removed them all." />
      )}
      {focusMiss && (
        <Box data-testid="focus-miss">
          <StatePanel variant="empty" title="Evidence expired"
            body="The chunk of this evidence line is not among the stored chunks of its source: retention removed it, or it was never stored for this device. The finding keeps its numbers; no line can be shown."
            code={`chunk ${shortChunkId(focusMiss.chunkId)} · offset ${focusMiss.offset}`} />
        </Box>
      )}
      {chunk?.pruned && <StatePanel variant="empty" title="Removed by retention" body="The bytes of this chunk were removed. Its index row is kept as the record." />}
      {text.error && <StatePanel variant="error" title="Lines unavailable" body="The lines of this chunk could not be read." code={text.error}
        action={chunk ? <M3Button emphasis="outlined" onClick={() => loadPage(chunk, text.lines.length === 0 ? 0 : text.nextOffset, text.lines.length === 0)}>Retry</M3Button> : undefined} />}

      {chunk && !chunk.pruned && !text.error && (
        <>
          <Box ref={linesRef} data-testid="log-lines" data-fill={fullscreen ? "screen" : "viewport"} data-wrap={wrap ? "on" : "off"} role="log" aria-label="Log lines" sx={{
            fontFamily: MONO, fontSize: 12.5, lineHeight: 1.6, bgcolor: m3.scHigh, borderRadius: "8px", p: 1.25, overflow: "auto", minWidth: 0,
            ...(fullscreen ? { flex: "1 1 auto", minHeight: 0 } : { height: `calc(100vh - ${top}px - 88px)`, minHeight: 320 }),
          }}>
            {before.map((g) => <GapMarker key={g.gap_id} gap={g} where="before" onJump={onJump} />)}
            {text.loading && text.lines.length === 0 ? "Loading…" : shown.length === 0 ? (filtered ? "No loaded line matches the filter." : "This chunk holds no lines.") :
              shown.map((item) => <RawLine key={`${chunk.chunk_id}:${item.index}`} line={item.line} maskedLine={item.maskedLine} needle={needle} wrap={wrap}
                focusToken={focusedHere && item.index === 0 && focusMark ? focusMark.token : undefined} />)}
            {after.map((g) => <GapMarker key={g.gap_id} gap={g} where="after" onJump={onJump} />)}
          </Box>
          {focusedHere && focusMark && focusMark.offset > 0 && (
            <Box data-testid="focus-note" sx={{ display: "flex", alignItems: "center", gap: 1, flexWrap: "wrap", px: 0.5 }}>
              <Typography variant="caption" color="text.secondary">
                {`Showing the evidence line (highlighted) and the lines after it, from byte ${focusMark.offset} of the chunk; the lines before it are not loaded.`}
              </Typography>
              <M3Button emphasis="text" disabled={text.loading} onClick={() => { clearFocusMark(); loadPage(chunk, 0, true); }}>Show the chunk from its start</M3Button>
            </Box>
          )}
          <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, flexWrap: "wrap", px: 0.5 }}>
            <Typography variant="caption" color="text.secondary">
              {filtered ? `${shown.length} of ${text.lines.length} loaded lines match` : `${text.lines.length.toLocaleString("en-US")} of ${runLines.toLocaleString("en-US")} lines in the run loaded`}
              {text.capped ? ` (stopped at ${MAX_LOADED_LINES.toLocaleString("en-US")}; filter, or open another chunk)` : ""}
            </Typography>
            {filtered && (
              <Typography variant="caption" color="text.secondary">
                {`${text.lines.length.toLocaleString("en-US")} of ${runLines.toLocaleString("en-US")} lines in the run loaded`}
              </Typography>
            )}
            {!text.eof && !text.capped && (
              <M3Button emphasis="outlined" disabled={text.loading} onClick={() => loadPage(chunk, text.nextOffset, false)}>
                {text.loading ? "Loading…" : "Load more"}
              </M3Button>
            )}
            {!text.eof && !text.capped && (
              <M3Button emphasis="text" disabled={text.loading} onClick={() => searchWholeRun(chunk)}>
                Search the whole run
              </M3Button>
            )}
            {text.eof && chunkIndex >= 0 && chunkIndex < dayChunks.length - 1 && (
              <M3Button emphasis="text" onClick={() => { clearFocusMiss(); setChunkId(dayChunks[chunkIndex + 1].chunk_id); }}>Next chunk</M3Button>
            )}
            {text.eof && <Typography variant="caption" color="text.secondary">End of chunk</Typography>}
            <Typography variant="caption" color="text.secondary">Pages are at most {formatBytes(maxPageBytes)}.</Typography>
          </Box>
        </>
      )}
    </Box>
  );
}
