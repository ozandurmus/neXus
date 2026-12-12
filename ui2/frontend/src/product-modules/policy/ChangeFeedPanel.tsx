import { canonicalAdminHref, operationsJobsHref } from "../../contracts/links";
import { PLANE_COLLECT, planeGranted } from "../../app-shell/actionAccess";
import { useSession } from "../../ui-kit/gateContext";
import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import MenuItem from "@mui/material/MenuItem";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { getChangeFeedSettings } from "../../auth/changeFeedSettingsApi";
import { getChangeFeed, listDevices, type ChangeFeedActor, type ChangeFeedAutomaticReads, type ChangeFeedCoverage, type ChangeFeedEvent, type ChangeFeedPage, type ChangeFeedReadBlock, type ChangeKind, type DeviceSummary } from "../../auth/adminApi";
import { PRODUCT_NAME } from "../../brand/product";
import { Loadable, Skeleton } from "../../ui-kit/Loadable";
import { M3Button } from "../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../ui-kit/States";
import { PillRow, StatusPill } from "../../ui-kit/StatusPill";
import { Timestamp } from "../../ui-kit/Timestamp";
import { DISPLAY_TZ_LABEL, displayInputToIso, formatStamp, isoToDisplayInput } from "../../ui-kit/time";
import { jobTypeLabel, vendorLabel } from "../../ui-kit/presenters";
import { m3, MONO } from "../../theme/m3Theme";
import { RADIUS, ROLE_COLORS, TYPE, type StateRole } from "../../theme/tokens";
import { RuleDiff } from "../../ui-kit/RuleDiff";
import { urlParam, useUrlParamSync, writeUrlParams } from "../../ui-kit/locationStore";
import { EXPORT_SENTENCE, buildChangeFeedCsv, changeFeedCsvFileName, collectChangeFeedExport } from "./changeFeedCsv";
import { downloadText } from "../../ui-kit/csv";
import { ActorBadge, GatewayPill, timeBasisWord } from "./changeProvenance";
import {
  CONFIG_SOURCE, DETECTED_BETWEEN_COLLECTIONS, automaticReadWords, PARTIAL_READ_WORDS, READ_ROWS_SHOWN, isPartialSnapshot, plainTokens, STALE_AFTER_HOURS_DEFAULT, countsLine, failedReadsNote, moreWords, policyLink, readWords, sectionLineWord,
} from "./changeFeedConfigModel";
import { intakeWords, showIntakeBadge } from "./changeFeedIntakeWords";

/**
 * Operations > Change feed (mockup "Cihaz logları için dört ekran" 2026-10-17, screen 3; PO 2026-10-20): one vertical
 * timeline across the estate, newest first -- user changes (who, device, what, when, with the stored diff), neXus's
 * own jobs in a neutral colour, and device events (process restarts, new crash/dump files). Filters: time range
 * (the server's default range -- 24 h unless a security_admin changed it -- 7 d, custom in GMT+3), kinds, vendor, device. The feed orders and shows; it never says what caused what.
 *
 * Everything shown is what `GET /api/v2/changes/feed` returns from stored data: the server names each source and
 * its state in `coverage`, so an absent source reads as a note, never as "no changes". The aiview persona receives
 * the masked projection from the server; this panel renders names as they arrive and decides nothing by role.
 */

/** "default" is the range the server opens on (a security_admin setting, 24 h until changed): the panel sends no from/to for it. */
export type RangePreset = "default" | "7d" | "custom";
export const KINDS: readonly { readonly id: ChangeKind; readonly label: string }[] = [
  { id: "USER", label: "User" },
  { id: "NEXUS_JOB", label: `${PRODUCT_NAME} job` },
  { id: "DEVICE_EVENT", label: "Device event" },
];
const VENDORS = [["", "All vendors"], ["check_point", "Check Point"], ["palo_alto", "Palo Alto"], ["cisco_asa", "Cisco ASA"], ["fortinet", "FortiGate"]] as const;
/** After this long the loading line says the estate-wide read is still running (it is given up at the 20 s client timeout). */
export const SLOW_AFTER_MS = 5_000;
/** Component-level bounded wait so the panel never stays in "Loading changes…" forever. */
export const LOAD_TIMEOUT_MS = 20_000;

/** The one source whose diff lines are `field: <JSON>` by contract (ChangeFeedService.policyHistory); the others are free text. */
const READABLE_DIFF_SOURCE = "policy_rule_history";

const SOURCE_LABELS: Readonly<Record<string, string>> = {
  policy_rule_history: "Policy rule history",
  pan_config: "Palo Alto config log",
  device_policy_install: "Policy installs",
  policy_change_evidence: "Policy change evidence",
  [CONFIG_SOURCE]: "Device configuration",
  jobs: `${PRODUCT_NAME} jobs`,
  cp_cpwd_elg: "Check Point cpwd",
  device_crash_alert: "Crash and dump alerts",
};
export function sourceLabel(source: string): string {
  return SOURCE_LABELS[source] ?? source;
}

/** The mockup's palette mapped onto the role table: user = brand blue, neXus job = neutral slate, device event = its own state. */
export function kindTone(event: Pick<ChangeFeedEvent, "kind" | "tone">): StateRole {
  if (event.kind === "USER") return event.tone === "BAD" ? "bad" : "brand";
  if (event.kind === "NEXUS_JOB") return event.tone === "UNKNOWN" ? "unknown" : "neutral";
  return event.tone === "BAD" ? "bad" : event.tone === "WARN" ? "warn" : event.tone === "UNKNOWN" ? "unknown" : "neutral";
}
export function kindLabel(kind: ChangeKind): string {
  return KINDS.find((k) => k.id === kind)?.label ?? kind;
}
/** A source's coverage state as a pill tone: PARTIAL amber, UNAVAILABLE hatched unknown, the rest neutral (a read count is not a success colour). */
export function coverageTone(state: string): StateRole {
  switch (state) {
    case "PARTIAL": return "warn";
    case "UNAVAILABLE": return "unknown";
    default: return "neutral";
  }
}
export function coverageWord(state: string): string {
  switch (state) {
    case "OK": return "Read";
    case "PARTIAL": return "Partial";
    case "UNAVAILABLE": return "UNKNOWN";
    case "NOT_PERMITTED": return "Not permitted";
    case "OFF": return "Reader off";
    case "EMPTY": return "Nothing stored";
    default: return state;
  }
}

/** The ISO instants a preset stands for, computed when the filters are applied; the default range is the server's own (no from/to sent). */
export function rangeToQuery(preset: RangePreset, custom: { readonly from: string; readonly to: string }, now: Date = new Date()): { from?: string; to?: string } {
  if (preset === "default") return {};
  if (preset === "7d") return { from: new Date(now.getTime() - 7 * 24 * 3600_000).toISOString(), to: now.toISOString() };
  return { from: custom.from || undefined, to: custom.to || undefined };
}

/** The actor choices: no filter, or the user changes whose actor is unknown or known (the server judges, the same rule as the Overview). */
const ACTORS = [["", "Any"], ["unknown", "Unknown"], ["known", "Known"]] as const;
export const ACTOR_KINDS_TITLE = "The actor filter shows user changes only";
export function actorFromAddress(value: string | null): ChangeFeedActor | "" {
  return value === "unknown" || value === "known" ? value : "";
}

export interface Filters {
  readonly preset: RangePreset; readonly from: string; readonly to: string; readonly kinds: readonly ChangeKind[]; readonly vendor: string; readonly device: string;
  readonly actor: ChangeFeedActor | "";
  /** The kinds chosen before an actor filter narrowed them to USER; "Any" restores them. */
  readonly kindsBeforeActor?: readonly ChangeKind[];
}
const initialFilters: Filters = { preset: "default", from: "", to: "", kinds: KINDS.map((k) => k.id), vendor: "", device: "", actor: "" };

/** Sets the actor filter on a filter set: a named actor choice shows user changes only, "Any" gives the previous kinds back. */
export function withActor(filters: Filters, actor: ChangeFeedActor | ""): Filters {
  if (actor === filters.actor) return filters;
  if (actor) return { ...filters, actor, kinds: ["USER"], kindsBeforeActor: filters.actor ? filters.kindsBeforeActor : filters.kinds };
  return { ...filters, actor: "", kinds: filters.kindsBeforeActor ?? KINDS.map((k) => k.id), kindsBeforeActor: undefined };
}

/** The label of the default-range chip: the server's hours (24 until the setting is read), whole days from two days up. */
export function defaultRangeLabel(hours: number | null): string {
  if (hours === null) return "Default range";
  return hours >= 48 && hours % 24 === 0 ? `Last ${hours / 24} d` : `Last ${hours} h`;
}

/** What the server says about the ranges it serves; null until read (or when the read failed: the chips then stay as they were). */
interface ServedRanges { readonly defaultRangeHours: number; readonly maxRangeDays: number }

export function ChangeFeedPanel({ initialDevice = "", initialVendor = "", initialActor = "" }: { readonly initialDevice?: string; readonly initialVendor?: string; readonly initialActor?: string } = {}) {
  const [draft, setDraft] = useState<Filters>(() => {
    const base: Filters = { ...initialFilters, device: initialDevice, vendor: initialVendor };
    const actor = actorFromAddress(initialActor);
    // The Overview row counts the last 7 days; the list it opens covers the same window.
    return actor ? { ...withActor(base, actor), preset: "7d" } : base;
  });
  const [filters, setFilters] = useState<Filters>(draft);
  const [range, setRange] = useState<{ from?: string; to?: string }>(() => rangeToQuery(draft.preset, draft));
  const [cursors, setCursors] = useState<string[]>([""]);
  const [data, setData] = useState<ChangeFeedPage | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [slow, setSlow] = useState(false);
  const [revision, setRevision] = useState(0);
  const [devices, setDevices] = useState<readonly DeviceSummary[]>([]);
  const [served, setServed] = useState<ServedRanges | null>(null);
  const cursor = cursors[cursors.length - 1];
  const failed = error !== null;
  const [exportCount, setExportCount] = useState<number | null>(null);
  const [exportNote, setExportNote] = useState<string | null>(null);

  useEffect(() => {
    listDevices().then(({ devices: list }) => setDevices([...(list ?? [])].sort((a, b) => (a.hostname ?? a.device_id).localeCompare(b.hostname ?? b.device_id))))
      .catch(() => setDevices([]));
  }, []);

  useEffect(() => {
    getChangeFeedSettings().then((view) => {
      if (typeof view.default_range_hours === "number" && typeof view.max_range_days === "number") {
        setServed({ defaultRangeHours: view.default_range_hours, maxRangeDays: view.max_range_days });
      }
    }).catch(() => setServed(null));
  }, []);

  useEffect(() => {
    let active = true;
    setData(null); setError(null); setSlow(false);
    const slowTimer = window.setTimeout(() => { if (active) setSlow(true); }, SLOW_AFTER_MS);
    const timeoutTimer = window.setTimeout(() => {
      if (!active) return;
      active = false;
      window.clearTimeout(slowTimer);
      setSlow(false);
      setError({ status: 0, body: { error: "TIMEOUT" } });
    }, LOAD_TIMEOUT_MS);
    getChangeFeed({ ...range, kinds: filters.kinds, vendor: filters.vendor, device: filters.device, actor: filters.actor || undefined, cursor, limit: 50 })
      .then((page) => {
        if (!Array.isArray(page.events) || !Array.isArray(page.coverage)) throw new Error("Invalid change feed response");
        if (active) { setRange({ from: page.range_start, to: page.range_end }); setData(page); }
      })
      .catch((failure: unknown) => { if (active) setError(failure ?? new Error("Could not load the change feed")); })
      .finally(() => { window.clearTimeout(slowTimer); window.clearTimeout(timeoutTimer); if (active) setSlow(false); });
    return () => { active = false; window.clearTimeout(slowTimer); window.clearTimeout(timeoutTimer); };
    // `range` is set from the response so the pages of one read share one window; it must not retrigger the read.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, cursor, revision]);

  const apply = () => {
    const kinds = draft.kinds.length === 0 ? KINDS.map((k) => k.id) : draft.kinds;
    const next = { ...draft, kinds };
    setDraft(next); setFilters(next); setRange(rangeToQuery(next.preset, next)); setCursors([""]);
    writeUrlParams({ actor: next.actor || null });
  };
  // A link or the browser's Back changes `actor` in the address: the panel follows it (an actor link means the 7-day window).
  useUrlParamSync("actor", (value) => {
    const actor = actorFromAddress(value);
    if (actor === filters.actor) return;
    const next = actor ? { ...withActor(filters, actor), preset: "7d" as RangePreset } : withActor(filters, "");
    setDraft(next); setFilters(next); setRange(rangeToQuery(next.preset, next)); setCursors([""]);
  });
  useEffect(() => { if (draft.actor !== "" && urlParam("actor") === null) writeUrlParams({ actor: draft.actor }); }, []); // eslint-disable-line react-hooks/exhaustive-deps
  /** Reads every page of the current filters on its own cursor (the panel's paging is untouched) and hands one CSV over. */
  const exportCsv = async () => {
    setExportNote(null); setExportCount(0);
    try {
      const { events, envelope } = await collectChangeFeedExport(getChangeFeed, { ...range, kinds: filters.kinds, vendor: filters.vendor, device: filters.device, actor: filters.actor || undefined }, setExportCount);
      downloadText(changeFeedCsvFileName(envelope), buildChangeFeedCsv(events, envelope));
      if (envelope.incompleteReason) setExportNote(`INCOMPLETE: ${envelope.incompleteReason}`);
    } catch (failure) {
      const body = (failure as { body?: { error?: string; message?: string; reason?: string } } | null)?.body;
      const timeout = (failure as { status?: number } | null)?.status === 0 || body?.error === "TIMEOUT";
      const reason = body?.message ?? body?.reason ?? (failure instanceof Error ? failure.message : null);
      setExportNote(`Export stopped, no file written: ${timeout ? "Could not load the change feed · the read timed out after 20 s" : "Could not load the change feed"}${reason ? ` (${reason})` : ""}`);
    } finally { setExportCount(null); }
  };
  const exportBlocked = !data ? (failed ? "The change feed did not load; retry it first." : "The change feed is still loading.") : null;
  // With an actor filter the kinds are fixed at USER (the server judges an actor on user changes only).
  const toggleKind = (kind: ChangeKind) => setDraft((d) => d.actor !== "" ? d : ({ ...d, kinds: d.kinds.includes(kind) ? d.kinds.filter((k) => k !== kind) : [...d.kinds, kind] }));

  const chip = (pressed: boolean, label: string, onClick: () => void, disabled = false, title?: string) => (
    <Box component="button" type="button" aria-pressed={pressed} onClick={onClick} disabled={disabled} title={title}
      sx={{ font: "inherit", fontSize: TYPE.label.fontSize, fontWeight: 500, lineHeight: "20px", px: 1.25, py: 0.25, cursor: "pointer",
            borderRadius: `${RADIUS.pill}px`, border: `1px solid ${pressed ? m3.primary : m3.outlineVar}`,
            bgcolor: pressed ? m3.primaryContainer : m3.scLowest, color: pressed ? m3.onPrimaryContainer : m3.onSurface,
            "&:disabled": { cursor: "not-allowed", opacity: 0.6 },
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
      {label}
    </Box>
  );

  const errorBody = (error as { body?: { code?: string; error?: string; message?: string; reason?: string } } | null)?.body;
  const timedOut = (error as { status?: number; name?: string } | null)?.status === 0
    || (error as { name?: string } | null)?.name === "AbortError"
    || errorBody?.error === "TIMEOUT";
  const errorCode = errorBody?.code ?? errorBody?.error ?? null;
  const errorReason = errorBody?.message ?? errorBody?.reason
    ?? (error instanceof Error && error.message !== "Could not load the change feed" ? error.message : null);

  return (
    <Box role="region" aria-label="Change feed" data-testid="change-feed" sx={{ display: "flex", flexDirection: "column", gap: 1.5, minWidth: 0, maxWidth: "100%" }}>
      <Box component="form" aria-label="Change feed filters" onSubmit={(event) => { event.preventDefault(); apply(); }}>
        <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center">
          <Box role="group" aria-label="Time range" sx={{ display: "flex", gap: 0.75, alignItems: "center" }}>
            {chip(draft.preset === "default", defaultRangeLabel(served?.defaultRangeHours ?? null), () => setDraft((d) => ({ ...d, preset: "default" })))}
            {/* 7 d is offered only while the server serves it, and not twice when the default range already is 7 days (an actor link selects it, so it then stays visible) */}
            {(served === null || (served.maxRangeDays >= 7 && served.defaultRangeHours !== 168) || draft.preset === "7d")
              && chip(draft.preset === "7d", "7 d", () => setDraft((d) => ({ ...d, preset: "7d" })))}
            {chip(draft.preset === "custom", "Custom", () => setDraft((d) => ({ ...d, preset: "custom" })))}
          </Box>
          {draft.preset === "custom" && (["from", "to"] as const).map((field) => (
            <TextField key={field} size="small" type="datetime-local" InputLabelProps={{ shrink: true }}
              label={field === "from" ? `From (${DISPLAY_TZ_LABEL})` : `Until (${DISPLAY_TZ_LABEL}, exclusive)`}
              value={isoToDisplayInput(draft[field])} onChange={(e) => setDraft((d) => ({ ...d, [field]: displayInputToIso(e.target.value) ?? "" }))} />
          ))}
          <Box role="group" aria-label="Kinds" sx={{ display: "flex", gap: 0.75, alignItems: "center" }}>
            {KINDS.map((k) => {
              const locked = draft.actor !== "" && k.id !== "USER";
              return <span key={k.id} title={locked ? ACTOR_KINDS_TITLE : undefined}>{chip(draft.kinds.includes(k.id), k.label, () => toggleKind(k.id), locked, locked ? ACTOR_KINDS_TITLE : undefined)}</span>;
            })}
          </Box>
          <TextField select size="small" label="Vendor" value={draft.vendor} sx={{ minWidth: 150 }} onChange={(e) => setDraft((d) => ({ ...d, vendor: e.target.value }))}>
            {VENDORS.map(([id, label]) => <MenuItem key={id || "all"} value={id}>{label}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Actor" value={draft.actor} sx={{ minWidth: 120 }} onChange={(e) => setDraft((d) => withActor(d, actorFromAddress(e.target.value)))}>
            {ACTORS.map(([id, label]) => <MenuItem key={id || "any"} value={id}>{label}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Device" value={draft.device} sx={{ minWidth: 180 }} onChange={(e) => setDraft((d) => ({ ...d, device: e.target.value }))}>
            <MenuItem value="">All devices</MenuItem>
            {devices.map((d) => <MenuItem key={d.device_id} value={d.device_id}>{d.hostname ?? d.device_id}</MenuItem>)}
          </TextField>
          <M3Button emphasis="tonal" onClick={apply}>Apply feed filters</M3Button>
          <Box component="span" title={exportBlocked ?? undefined}>
            <M3Button emphasis="outlined" disabled={exportBlocked !== null || exportCount !== null} onClick={() => { void exportCsv(); }}>
              {exportCount !== null ? `Exporting... ${exportCount} events` : "Export CSV"}
            </M3Button>
          </Box>
        </Stack>
        <Typography variant="caption" sx={{ display: "block", mt: 0.5, color: m3.onSurfaceVar, maxWidth: 820 }}>{EXPORT_SENTENCE}</Typography>
        {exportNote && <Typography role="status" variant="caption" data-testid="change-feed-export-note" sx={{ display: "block", color: m3.onSurface }}>{exportNote}</Typography>}
      </Box>

      {data && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
          {formatStamp(data.range_start)} — {formatStamp(data.range_end)} · page {cursors.length}
          {data.masked ? " · masked view" : ""}
        </Typography>
      )}

      <Loadable loading={!data && !failed} label={slow ? "Loading changes… the estate-wide read is still running (given up after 20 s)." : "Loading changes…"}
        skeleton={<Skeleton rows={5} />}>
        {failed && isRestricted(error) && <RestrictedPanel area="Change feed" role="Security Administrator" nextStep="Policy > Changes is gated the same way." />}
        {failed && !isRestricted(error) && (
          <StatePanel variant="error" announce="status" title={timedOut ? "Could not load the change feed · the read timed out after 20 s" : "Could not load the change feed"}
            body={errorReason} code={errorCode} action={<M3Button emphasis="outlined" onClick={() => setRevision((n) => n + 1)}>Retry</M3Button>} />
        )}

        {data && <ReadCoverage data={data} />}
        {data && showIntakeBadge(data) && <EventTriggerIntakeBadge page={data} />}

        {data && data.events.length === 0 && (
          <StatePanel variant="empty" title="No stored change in this range"
            body="Nothing the covered sources stored falls in the range and filters. A source listed above as UNKNOWN, Partial or Not permitted may still hold changes." />
        )}

        {data && data.events.length > 0 && (
          <Box component="ol" aria-label="Change timeline" sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", minWidth: 0 }}>
            {foldJobRuns(foldBatches(data.events)).map((entry) => entry.type === "batch"
              ? <BatchCard key={entry.key} batch={entry} />
              : entry.type === "jobs" ? <JobRunCard key={entry.key} run={entry} />
              : <TimelineItem key={entry.event.key} event={entry.event} />)}
          </Box>
        )}

        {data && (
          <Stack direction="row" alignItems="center" gap={1}>
            <M3Button emphasis="text" disabled={cursors.length === 1} onClick={() => setCursors((c) => c.slice(0, -1))}>Newer changes</M3Button>
            <M3Button emphasis="text" disabled={!data.next_cursor} onClick={() => setCursors((c) => [...c, data.next_cursor])}>Older changes</M3Button>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{data.events.length} on this page</Typography>
          </Stack>
        )}
      </Loadable>
    </Box>
  );
}

/** Each source and its state, as a row of pills with the note on hover; a live region so a change of coverage is announced. */
function Coverage({ coverage, orderingNote, actorNote }: { readonly coverage: readonly ChangeFeedCoverage[]; readonly orderingNote: string; readonly actorNote?: string }) {
  return (
    <Box role="status" aria-label="Coverage" sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
      <PillRow ariaLabel="Sources">
        {coverage.map((c) => (
          <StatusPill key={c.source} tone={coverageTone(c.state)} word={coverageWord(c.state)} suffix={sourceLabel(c.source)}
            count={c.state === "OK" || c.state === "PARTIAL" ? c.events : null} title={c.note} dense fact={`coverage:${c.source}`} />
        ))}
      </PillRow>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{plainTokens(orderingNote)}</Typography>
      {actorNote && <Typography variant="caption" data-testid="actor-filter-note" sx={{ color: m3.onSurfaceVar }}>{plainTokens(actorNote)}</Typography>}
    </Box>
  );
}

/** One collection batch of one policy: the stored rule revisions that one collection recorded together. */
export interface BatchGroup { readonly type: "batch"; readonly key: string; readonly events: readonly ChangeFeedEvent[] }
/** Consecutive product jobs of one type, folded into one line so jobs do not dominate the feed. */
export interface JobRun { readonly type: "jobs"; readonly key: string; readonly events: readonly ChangeFeedEvent[] }
export type TimelineEntry = BatchGroup | JobRun | { readonly type: "event"; readonly event: ChangeFeedEvent };
/** A run of this many consecutive jobs of one type folds. */
export const JOB_RUN_MIN = 3;
const isJob = (e: ChangeFeedEvent) => e.kind === "NEXUS_JOB" && e.source === "jobs" && Boolean(e.links.job_type);
/** Folds runs of at least {@link JOB_RUN_MIN} consecutive product jobs of the same type; every other entry passes through. */
export function foldJobRuns(entries: readonly TimelineEntry[]): TimelineEntry[] {
  const out: TimelineEntry[] = [];
  let run: ChangeFeedEvent[] = [];
  const flush = () => {
    if (run.length >= JOB_RUN_MIN) out.push({ type: "jobs", key: `jobs:${run[0].key}`, events: run });
    else for (const event of run) out.push({ type: "event", event });
    run = [];
  };
  for (const entry of entries) {
    if (entry.type === "event" && isJob(entry.event) && (run.length === 0 || run[0].links.job_type === entry.event.links.job_type)) { run.push(entry.event); continue; }
    flush();
    if (entry.type === "event" && isJob(entry.event)) { run.push(entry.event); continue; }
    out.push(entry);
  }
  flush();
  return out;
}
/**
 * Folds the revisions that share a `(policy, collection)` batch key into one entry, placed where the batch first
 * appears; a batch of one stays a plain event. Only `policy_rule_history` carries a batch key, so nothing else folds.
 */
export function foldBatches(events: readonly ChangeFeedEvent[]): TimelineEntry[] {
  const sizes = new Map<string, number>();
  for (const e of events) if (e.batch?.key) sizes.set(e.batch.key, (sizes.get(e.batch.key) ?? 0) + 1);
  const groups = new Map<string, ChangeFeedEvent[]>();
  const out: TimelineEntry[] = [];
  for (const event of events) {
    const key = event.batch?.key;
    if (!key || (sizes.get(key) ?? 0) < 2) { out.push({ type: "event", event }); continue; }
    const existing = groups.get(key);
    if (existing) { existing.push(event); continue; }
    const members = [event];
    groups.set(key, members);
    out.push({ type: "batch", key, events: members });
  }
  return out;
}
/** "N added, M modified, K removed" from the change type each stored revision's sentence starts with. */
export function batchCounts(events: readonly ChangeFeedEvent[]): string {
  const count = (word: string) => events.filter((e) => e.what.startsWith(`${word} `)).length;
  return (["added", "modified", "removed"] as const).map((w) => [w, count(w)] as const).filter(([, n]) => n > 0).map(([w, n]) => `${n} ${w}`).join(", ");
}

function BatchCard({ batch }: { readonly batch: BatchGroup }) {
  const [open, setOpen] = useState(false);
  const first = batch.events[0];
  const gateways = first.targets ?? [];
  const policyWord = first.what.split(" · policy ").slice(1).join(" · policy ");
  return (
    <Box component="li" data-batch={batch.key} sx={{ display: "grid", gridTemplateColumns: "168px 18px minmax(0, 1fr)", gap: 1.25, alignItems: "start" }}>
      <Box sx={{ pt: 0.25, textAlign: "right" }}>
        <Timestamp at={first.time} seconds stacked />
        <Box component="span" sx={{ display: "block", fontSize: TYPE.label.fontSize, color: m3.onSurfaceVar }}>{timeBasisWord(first.changed_at_basis)}</Box>
      </Box>
      <Box aria-hidden sx={{ position: "relative", alignSelf: "stretch", minHeight: 40 }}>
        <Box sx={{ position: "absolute", left: 8, top: 0, bottom: 0, width: 2, bgcolor: m3.outlineVar }} />
        <Box data-dot="brand" sx={{ position: "absolute", left: 3, top: 8, width: 12, height: 12, borderRadius: "50%", bgcolor: ROLE_COLORS.brand.fg, border: `2px solid ${m3.scLowest}` }} />
      </Box>
      <Box sx={{ pb: 1.75, minWidth: 0, display: "flex", flexDirection: "column", gap: 0.75 }}>
        <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
          <Box component="button" type="button" aria-expanded={open} onClick={() => setOpen((on) => !on)}
            sx={{ font: "inherit", fontWeight: 600, background: "none", border: 0, p: 0, cursor: "pointer", color: m3.onSurface, textAlign: "left",
                  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
            {`${open ? "▾" : "▸"} Collection batch · ${policyWord || "policy"}`}
          </Box>
          <Box component="span" data-batch-counts sx={{ fontSize: TYPE.label.fontSize, color: m3.onSurfaceVar }}>{`${plural(batch.events.length, "rule change")}: ${batchCounts(batch.events)}`}</Box>
          <GatewayPill names={gateways} />
        </Box>
        {open && (
          <Box component="ol" aria-label="Batch changes" sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", minWidth: 0 }}>
            {batch.events.map((event) => <TimelineItem key={event.key} event={event} />)}
          </Box>
        )}
      </Box>
    </Box>
  );
}
function JobRunCard({ run }: { readonly run: JobRun }) {
  const [open, setOpen] = useState(false);
  const first = run.events[0];
  const failed = run.events.filter((e) => e.tone === "BAD").length;
  const label = jobTypeLabel(first.links.job_type ?? "", first.vendor ?? undefined);
  return (
    <Box component="li" data-job-run={run.key} sx={{ display: "grid", gridTemplateColumns: "168px 18px minmax(0, 1fr)", gap: 1.25, alignItems: "start" }}>
      <Box sx={{ pt: 0.25, textAlign: "right", minWidth: 0 }}><Timestamp at={first.time} seconds stacked /></Box>
      <Box aria-hidden sx={{ position: "relative", alignSelf: "stretch", minHeight: 40 }}>
        <Box sx={{ position: "absolute", left: 8, top: 0, bottom: 0, width: 2, bgcolor: m3.outlineVar }} />
        <Box sx={{ position: "absolute", left: 3, top: 8, width: 12, height: 12, borderRadius: "50%", bgcolor: m3.onSurfaceVar, border: `2px solid ${m3.scLowest}` }} />
      </Box>
      <Box sx={{ pb: 1.75, minWidth: 0, display: "flex", flexDirection: "column", gap: 0.75 }}>
        <Box sx={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 1 }}>
          <Box component="button" type="button" aria-expanded={open} onClick={() => setOpen((on) => !on)}
            sx={{ font: "inherit", fontWeight: 600, background: "none", border: 0, p: 0, cursor: "pointer", color: m3.onSurface, textAlign: "left",
                  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
            {`${open ? "▾" : "▸"} ${label} · ${plural(run.events.length, "job")}`}
          </Box>
          {failed > 0 && <StatusPill tone="bad" word="Failed" count={failed} dense />}
        </Box>
        {open && (
          <Box component="ol" aria-label="Folded jobs" sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", minWidth: 0 }}>
            {run.events.map((event) => <TimelineItem key={event.key} event={event} />)}
          </Box>
        )}
      </Box>
    </Box>
  );
}
const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;
/**
 * When each kind of change is next read on a schedule, and whether that schedule is on. Only the family window is known: a
 * device read is queued with the job queue, and a manual or event-triggered read is not predicted. A block from an older
 * server is simply absent, so nothing is drawn for it.
 */
function NextAutomaticReads({ block }: { readonly block: ChangeFeedAutomaticReads }) {
  return (
    <Box component="section" aria-label="Automatic reads" data-testid="automatic-reads"
      sx={{ display: "flex", flexDirection: "column", gap: 0.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLowest }}>
      <Typography variant="subtitle2" sx={{ color: m3.onSurface }}>Automatic reads</Typography>
      <Box component="ul" aria-label="Scheduled reads" sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gap: 0.75 }}>
        {block.items.map((item) => {
          const words = automaticReadWords(item);
          return (
            <Box component="li" key={item.family} data-family={item.family} data-read-state={words.state.toUpperCase()}
              sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
              <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1, alignItems: "baseline" }}>
                <Box component="span" sx={{ fontWeight: 600 }}>{item.label}</Box>
                <StatusPill tone={words.tone} word={words.state} dense fact={`automatic:${item.family}`} />
                <Box component="span">{words.text}</Box>
              </Box>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{plainTokens(item.feeds)}</Typography>
              {words.reads && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{plainTokens(words.reads)}</Typography>}
            </Box>
          );
        })}
      </Box>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>as of {formatStamp(block.as_of)}. {block.note}</Typography>
    </Box>
  );
}

/** The newest successful configuration read of every device the filters select; an unread or stale device is named, never "no changes". */
function LastReadPerDevice({ block }: { readonly block: ChangeFeedReadBlock }) {
  const nowMs = Date.now();
  const staleAfter = block.stale_after_hours ?? STALE_AFTER_HOURS_DEFAULT;
  const rows = block.rows.slice(0, READ_ROWS_SHOWN);
  const hidden = block.more + (block.rows.length - rows.length);
  const failedNote = failedReadsNote(block.failed_reads);
  return (
    <Box component="section" aria-label="Last successful read per device" data-testid="last-read-per-device"
      sx={{ display: "flex", flexDirection: "column", gap: 0.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLowest }}>
      <Typography variant="subtitle2" sx={{ color: m3.onSurface }}>Last successful read per device</Typography>
      {block.state !== "OK" ? (
        <Typography variant="caption" role="status" sx={{ color: m3.onSurfaceVar }}>
          UNKNOWN: the per-device configuration read state is unavailable ({block.note}). Changes may be missing.
        </Typography>
      ) : (
        <>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{countsLine(block.counts, block.total, staleAfter)}</Typography>
          {failedNote && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{failedNote}</Typography>}
          {block.rows.length === 0 && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>No enrolled device matches the vendor and device filters.</Typography>}
          <Box component="ul" aria-label="Devices" sx={{ listStyle: "none", m: 0, p: 0, display: "grid", gap: 0.5 }}>
            {rows.map((row) => {
              const words = readWords(row, nowMs, staleAfter);
              return (
                <Box component="li" key={row.device_id} data-device-state={row.state} data-stale={words.flag ? "true" : "false"}
                  sx={{ display: "flex", flexWrap: "wrap", gap: 1, alignItems: "baseline" }}>
                  <Box component="span" sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>{row.device_name}</Box>
                  <StatusPill tone={words.tone} word={words.text} dense fact={`read:${row.state}`} />
                  {words.flag && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{words.flag}</Typography>}
                </Box>
              );
            })}
          </Box>
          {moreWords(hidden) && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{moreWords(hidden)} (devices not listed; the counts above cover all {block.total})</Typography>}
        </>
      )}
    </Box>
  );
}

/** The sections of one stored configuration run, in words: names and entry counts only, never a value. */
function SectionLines({ lines }: { readonly lines: ChangeFeedEvent["diff"] }) {
  return (
    <Box component="ul" aria-label="Changed sections" sx={{ m: 0, pl: 2.5, display: "grid", gap: 0.25 }}>
      {lines.map((line, index) => (
        <Box component="li" key={index} data-section-op={sectionLineWord(line.op)}
          sx={{ fontSize: TYPE.mono.fontSize, lineHeight: TYPE.mono.lineHeight, color: line.op === "+" ? m3.onSuccessContainer : line.op === "-" ? m3.onErrorContainer : m3.onSurface, overflowWrap: "anywhere" }}>
          {line.text}
        </Box>
      ))}
    </Box>
  );
}

/** The sentence of one event: a job is named by its label, raw job tokens are words, an internal partial-read line is a plain sentence. */
function eventWhat(event: ChangeFeedEvent): string {
  if (isPartialSnapshot(event.what)) return PARTIAL_READ_WORDS;
  const what = event.kind === "NEXUS_JOB" ? plainTokens(event.what) : event.what;
  return event.source === "jobs" && event.links.job_type ? `${jobTypeLabel(event.links.job_type, event.vendor ?? undefined)} · ${what}` : what;
}

/** The detail line; an internal partial-read reason shows a sentence with the stored line behind a disclosure. */
function EventDetail({ text }: { readonly text: string }) {
  if (!isPartialSnapshot(text)) return <Typography variant="caption" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>{text}</Typography>;
  return (
    <Box component="details" sx={{ color: m3.onSurfaceVar, fontSize: TYPE.label.fontSize }}>
      <Box component="summary" sx={{ cursor: "pointer" }}>{PARTIAL_READ_WORDS}</Box>
      <Box component="span" sx={{ display: "block", overflowWrap: "anywhere" }}>{text}</Box>
    </Box>
  );
}

/**
 * The quiet event-driven pull intake line, from the feed's own identity-free `event_trigger_summary` (no Operations route is called).
 * It is a link to Collection and intake only for a session that explicitly holds the Operations or Admin plane; otherwise plain text.
 */
function EventTriggerIntakeBadge({ page }: { readonly page: ChangeFeedPage }) {
  const session = useSession();
  const words = intakeWords(page.event_trigger_summary);
  const canOpen = Boolean(session && session.permissions.length > 0 && planeGranted(session.permissions, PLANE_COLLECT));
  return (
    <PillRow testId="event-trigger-badge" ariaLabel="Event-driven pull intake">
      <StatusPill tone={words.tone} word={words.text} dense fact={`event-trigger:${words.state}`} title={words.title}
        href={canOpen ? canonicalAdminHref("collection", "event-trigger") : undefined} />
    </PillRow>
  );
}

/** One "Read coverage" line (sources, automatic reads, last read per device) with the three blocks behind one disclosure. */
function ReadCoverage({ data }: { readonly data: ChangeFeedPage }) {
  const read = data.coverage.filter((c) => c.state === "OK").length;
  const unknown = data.coverage.filter((c) => c.state === "UNAVAILABLE").length;
  const partial = data.coverage.filter((c) => c.state === "PARTIAL").length;
  const other = data.coverage.length - read - unknown - partial;
  const parts = [`${read} of ${plural(data.coverage.length, "source")} read`];
  if (partial > 0) parts.push(`${partial} partial`);
  if (unknown > 0) parts.push(`${unknown} UNKNOWN`);
  if (other > 0) parts.push(`${other} not read`);
  const block = data.coverage_by_device;
  if (block && block.state === "OK" && block.counts) parts.push(`${plural(block.total, "device")}, ${block.counts.never_read} never read, ${block.counts.stale} stale`);
  return (
    <Box component="details" data-testid="read-coverage" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLowest, px: 1.25, py: 0.5 }}>
      <Box component="summary" sx={{ cursor: "pointer", fontSize: TYPE.label.fontSize, color: m3.onSurface, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
        <Box component="span" sx={{ fontWeight: 600 }}>Read coverage</Box>{` · ${parts.join(" · ")}`}
      </Box>
      <Box sx={{ display: "flex", flexDirection: "column", gap: 1.25, mt: 1 }}>
        <Coverage coverage={data.coverage} orderingNote={data.ordering_note} actorNote={data.actor_filter} />
        {data.automatic_reads && <NextAutomaticReads block={data.automatic_reads} />}
        {block && <LastReadPerDevice block={block} />}
      </Box>
    </Box>
  );
}

function TimelineItem({ event }: { readonly event: ChangeFeedEvent }) {
  const tone = kindTone(event);
  const dot = ROLE_COLORS[tone];
  const deviceLink = event.links.device;
  const deviceWord = event.device_name ?? (event.device_id ? event.device_id : null);
  const policy = policyLink(event.links);
  const isConfig = event.source === CONFIG_SOURCE;
  return (
    <Box component="li" data-kind={event.kind} data-source={event.source}
      sx={{ display: "grid", gridTemplateColumns: "168px 18px minmax(0, 1fr)", gap: 1.25, alignItems: "start" }}>
      <Box sx={{ pt: 0.25, textAlign: "right", minWidth: 0 }}>
        {event.time_basis === "DEVICE_LOCAL"
          ? <Box component="time" dateTime={event.time} title={`device clock; ordered as ${event.time} (Europe/Istanbul assumed)`}
              sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize, lineHeight: TYPE.mono.lineHeight, whiteSpace: "nowrap", display: "block" }}>
              {event.device_time}
              <Box component="span" sx={{ display: "block", fontFamily: "Roboto, sans-serif", fontSize: TYPE.label.fontSize, color: m3.onSurfaceVar }}>device clock</Box>
            </Box>
          : <Timestamp at={event.time} seconds stacked />}
        {event.changed_at_basis && <Box component="span" data-time-basis={event.changed_at_basis} sx={{ display: "block", fontSize: TYPE.label.fontSize, color: m3.onSurfaceVar }}>{timeBasisWord(event.changed_at_basis)}</Box>}
      </Box>
      <Box aria-hidden sx={{ position: "relative", alignSelf: "stretch", minHeight: 40 }}>
        <Box sx={{ position: "absolute", left: 8, top: 0, bottom: 0, width: 2, bgcolor: m3.outlineVar }} />
        <Box data-dot={tone} sx={{ position: "absolute", left: 3, top: 8, width: 12, height: 12, borderRadius: "50%", bgcolor: tone === "unknown" ? m3.neutralInk : tone === "neutral" ? m3.onSurfaceVar : dot.fg, border: `2px solid ${m3.scLowest}` }} />
      </Box>
      <Box sx={{ pb: 1.75, minWidth: 0, display: "flex", flexDirection: "column", gap: 0.5 }}>
        <Typography variant="body2" sx={{ color: m3.onSurface, overflowWrap: "anywhere" }}>
          {event.actor_state
            ? <ActorBadge name={event.actor_state === "VENDOR_STAMPED" || event.actor_state === "MATCHED" ? event.actor : null} state={event.actor_state} reason={event.actor_reason} />
            : <Box component="span" sx={{ fontWeight: 600 }}>{event.actor ?? "UNKNOWN"}</Box>}
          {event.targets && event.targets.length > 0 && <>{" · "}<GatewayPill names={event.targets} /></>}
          {deviceWord && !(event.targets && event.targets.length > 0) && <>
            {" · "}
            {deviceLink ? <Box component="a" href={deviceLink} sx={{ color: m3.primary, fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>{deviceWord}</Box>
              : <Box component="span" sx={{ fontFamily: MONO, fontSize: TYPE.mono.fontSize }}>{deviceWord}</Box>}
          </>}
          {" · "}
          {eventWhat(event)}
        </Typography>
        <PillRow>
          <StatusPill tone={tone} word={kindLabel(event.kind)} dense fact={`kind:${event.kind}`} />
          {event.kind === "NEXUS_JOB" && event.tone === "BAD" && <StatusPill tone="bad" word="Failed" dense />}
          {!(event.kind === "NEXUS_JOB" && event.source === "jobs") && <StatusPill tone="neutral" word={sourceLabel(event.source)} dense />}
          {event.vendor && <StatusPill tone="neutral" word={vendorLabel(event.vendor)} dense />}
          {policy && <StatusPill tone="brand" word={policy.word} dense href={policy.href} />}
          {event.links.job_id && <StatusPill tone="brand" word="Job" dense href={operationsJobsHref({ jobId: event.links.job_id })} />}
          {!event.links.job_id && event.links.job_type && <StatusPill tone="brand" word="Jobs of this type" dense href={operationsJobsHref({ jobType: event.links.job_type })} />}
        </PillRow>
        {event.detail && !event.actor_state && <EventDetail text={event.detail} />}
        {isConfig && <Typography variant="caption" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>{DETECTED_BETWEEN_COLLECTIONS}</Typography>}
        {isConfig && event.diff.length > 0 && <SectionLines lines={event.diff} />}
        {!isConfig && event.diff.length > 0 && <RuleDiff lines={event.diff} readable={event.source === READABLE_DIFF_SOURCE} />}
      </Box>
    </Box>
  );
}
