import { useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { getEventTriggerStatus, type EventTriggerStatus, type EventTriggerStatusOutcomeWindow, type EventTriggerStatusSourceRow, type EventTriggerStatusTraffic } from "../../../auth/adminApi";
import { isRecord, malformedResponse } from "../../../ui-kit/malformedResponse";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatePanel, isRestricted } from "../../../ui-kit/States";
import { StatusPill } from "../../../ui-kit/StatusPill";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { useFetchOnMount } from "../../../ui-kit/useFetchOnMount";
import { m3 } from "../../../theme/m3Theme";
import { DENSITY, LABEL_UPPER, RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerKillSwitchControls } from "./EventTriggerKillSwitchControls";
import { EventTriggerLimitsCard } from "./EventTriggerLimitsCard";
import { EventTriggerTimingCard } from "./EventTriggerTimingCard";
import { EventTriggerPilotCard } from "./EventTriggerPilotCard";
import { EventTriggerSilentTrialCard } from "./EventTriggerSilentTrialCard";
import { EventTriggerReceiverCard } from "./EventTriggerReceiverCard";
import { EventTriggerSilenceCard } from "./EventTriggerSilenceCard";
import { EventTriggerRetentionCards } from "./EventTriggerRetentionCard";
import { BindSourceDialog, EnrollSourceDialog, RemoveSourceDialog } from "./EventTriggerSourceDialogs";
import { EventTriggerStatusPanel } from "./EventTriggerStatusPanel";
import { describeEventsStored, describeScope, NOT_REPORTED } from "./eventTriggerPilotModel";
import {
  describeCounts,
  describeLiveness,
  eventSourceVendorLabel,
  safeUnitDisplayName,
  type EventTriggerKillSwitchSummary,
  type EventTriggerProjection,
} from "./eventTriggerModel";
import { describeOutcomeWindow, isIdentityOnlyWindow } from "./eventTriggerOutcomeWords";
import { LOOKBACK_LIMITED_LINE } from "./eventTriggerSilenceModel";

/** The receiver stores its counters at this interval (`EventIntakeCounterFlusher.FLUSH_INTERVAL_MS`), so the newest counted hour can be short by it. */
export const COUNTER_FLUSH_SECONDS = 30;

/**
 * Operations › Event trigger: the operator view of the policy-change event trigger
 * (`POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md` §7; PO record 2026-11-26 Q4 and Q6 safeguard 4). It says in words
 * whether the trigger may start a collection, how each event source is alive, what each unit is doing and what traffic
 * was refused; the scheduled collection stays the fallback and is said so. Everything is the server's
 * `/api/v2/event-trigger/status` body; a fact the server could not read is UNKNOWN, never healthy or zero.
 */

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

export function isEventTriggerStatus(v: unknown): v is EventTriggerStatus {
  if (!isRecord(v) || !isRecord(v.killSwitch) || !isRecord(v.projection)) return false;
  const k = v.killSwitch;
  const p = v.projection;
  return typeof v.masked === "boolean"
    && typeof v.sourceStatusAvailable === "boolean" && typeof v.eventSourceConfigured === "boolean"
    && typeof v.fallbackMessage === "string"
    && typeof k.failClosedUnknown === "boolean" && typeof k.globalEnabled === "boolean"
    && Array.isArray(k.haltedVendors) && Array.isArray(k.haltedSources)
    && Array.isArray(v.sources) && Array.isArray(p.units) && isRecord(p.fleetCoverageByVendor)
    && typeof p.masked === "boolean"
    // `receiver` is optional: an older server omits it, and a missing or null receiver reads as UNKNOWN.
    && (v.receiver === undefined || v.receiver === null || isRecord(v.receiver));
}

async function readEventTriggerStatus(): Promise<EventTriggerStatus> {
  const next: unknown = await getEventTriggerStatus();
  if (!isEventTriggerStatus(next)) throw malformedResponse("event trigger status read");
  return next;
}

export function describeEventTriggerError(err: unknown): string {
  if (isRestricted(err)) return "restricted";
  const e = err as { body?: { code?: string; message?: string; reason?: string; error?: string } };
  const body = e?.body;
  return body?.message ?? body?.reason ?? body?.error ?? body?.code ?? "The event trigger status query failed.";
}

/** `+N more` for a capped list, empty when nothing was left out. */
export function moreLine(more: number | null | undefined, noun: string): string | null {
  return isCount(more) && more > 0 ? `+${more} more ${noun} not shown` : null;
}

function countWord(value: unknown): string {
  return isCount(value) ? value.toLocaleString("en-US") : "UNKNOWN";
}

const CARD_SX = {
  p: 2,
  bgcolor: m3.scLowest,
  boxShadow: "none",
  border: `1px solid ${m3.outlineVar}`,
  borderRadius: `${RADIUS.card}px`,
} as const;

function CountsCell({ counts }: { readonly counts: Readonly<Record<string, number>> | null | undefined }) {
  const { chips, more } = describeCounts(counts);
  if (chips === null) {
    return <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-counts-not-measured">not measured</Typography>;
  }
  if (chips.length === 0) {
    return <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-counts-none">none counted</Typography>;
  }
  return (
    <Stack direction="row" useFlexGap flexWrap="wrap" spacing={0.5} data-testid="source-counts">
      {chips.map((chip) => (
        <Box key={chip} component="span" sx={{ ...TYPE.label, px: 0.75, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, color: m3.onSurface }}>{chip}</Box>
      ))}
      {more > 0 ? <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-counts-more">{`+${more} more`}</Typography> : null}
    </Stack>
  );
}

/**
 * What one source's frames became over the whole lookback, from the stored hourly counters (they survive a pod restart): a one-sentence
 * verdict in closed words, the non-zero words as chips with their sentence in the title, and the age of the evidence. A window the server
 * could not read is "Not measured", never zeros.
 */
function OutcomeWindowCell({ outcomes, fallbackDays, now }: {
  readonly outcomes: EventTriggerStatusOutcomeWindow | null | undefined;
  readonly fallbackDays?: number;
  readonly now?: Date;
}) {
  const meta = describeOutcomeWindow(outcomes, fallbackDays);
  const days = meta.days ?? fallbackDays ?? null;
  return (
    <Stack spacing={0.5} alignItems="flex-start" sx={{ maxWidth: 360 }} data-testid="source-outcome-window" data-outcome-shape={meta.shape}>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-outcome-heading">
        {`Frames in the last ${days === null ? "?" : days} ${days === 1 ? "day" : "days"}`}
      </Typography>
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="source-outcome-verdict">{meta.verdict}</Typography>
      {meta.notMeasuredReason ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-outcome-reason">{meta.notMeasuredReason}</Typography> : null}
      {meta.chips.length > 0 ? (
        <Stack direction="row" useFlexGap flexWrap="wrap" spacing={0.5} data-testid="source-outcome-chips">
          {meta.chips.map((chip) => (
            <Box key={chip.word} component="span" title={chip.title}
              sx={{ ...TYPE.label, px: 0.75, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, color: m3.onSurface }}>{chip.text}</Box>
          ))}
          {meta.more > 0 ? <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-outcome-more">{`+${meta.more} more`}</Typography> : null}
        </Stack>
      ) : null}
      {meta.shape !== "NOT_MEASURED" ? (
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-outcome-age">
          Counted through the hour of <Timestamp at={meta.newestHourCounted} now={now} />
        </Typography>
      ) : null}
    </Stack>
  );
}

/** An older server sends no key; a source with no counters is not measured; neither is ever shown as "none". */
function LastReceivedCell({ row, now }: { readonly row: EventTriggerStatusSourceRow; readonly now?: Date }) {
  if (row.lastReceivedAt) return <Timestamp at={row.lastReceivedAt} now={now} />;
  const word = row.lastReceivedAt === undefined ? NOT_REPORTED
    : row.countsSinceStart == null ? "not measured" : "none since the pod started";
  return <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{word}</Typography>;
}

function EventsStoredCell({ value }: { readonly value: unknown }) {
  const word = describeEventsStored(value);
  return (
    <Typography sx={{ ...(word === null ? TYPE.label : TYPE.mono), color: word === null ? m3.onSurfaceVar : m3.onSurface }} data-testid="source-events-stored">
      {word ?? NOT_REPORTED}
    </Typography>
  );
}

/** The newest read an event of the source started: its job state and age. Nothing is printed when none is reported. */
function TriggeredReadLine({ trigger, now }: { readonly trigger: EventTriggerStatusSourceRow["trigger"]; readonly now?: Date }) {
  const read = trigger?.latestRead;
  if (!read) return null;
  return (
    <Stack direction="row" spacing={0.5} useFlexGap flexWrap="wrap" alignItems="center" data-testid="source-triggered-read">
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{`Last read started by an event: ${read.state}`}</Typography>
      <Timestamp at={read.submittedAt} now={now} />
    </Stack>
  );
}

/** The debounce scope of one source: its state word, the due times, why nothing was started and the server note. */
function ScopeCell({ scope, now }: { readonly scope: EventTriggerStatusSourceRow["scope"]; readonly now?: Date }) {
  const meta = describeScope(scope);
  if (meta === null) {
    return <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="source-scope-not-reported">{NOT_REPORTED}</Typography>;
  }
  return (
    <Stack spacing={0.5} alignItems="flex-start" data-testid="source-scope" data-scope-state={meta.word}>
      <StatusPill tone={meta.tone} word={meta.word} dense title={meta.note ?? undefined} />
      {meta.reason ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{`Reason: ${meta.reason}`}</Typography> : null}
      {meta.triggerDueAt ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Due <Timestamp at={meta.triggerDueAt} now={now} /></Typography> : null}
      {meta.maxDueAt ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Latest due <Timestamp at={meta.maxDueAt} now={now} /></Typography> : null}
      {meta.note ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 260 }} data-testid="source-scope-note">{meta.note}</Typography> : null}
    </Stack>
  );
}

function SourcesCard({ data, now, onChanged }: { readonly data: EventTriggerStatus; readonly now?: Date; readonly onChanged?: () => void }) {
  const [enrolling, setEnrolling] = useState(false);
  const [removing, setRemoving] = useState<string | null>(null);
  const [binding, setBinding] = useState<EventTriggerStatusSourceRow | null>(null);
  const mayWrite = data.receiver?.mayWrite === true;
  const enrollButton = mayWrite ? <M3Button emphasis="tonal" onClick={() => setEnrolling(true)}>Enroll source</M3Button> : null;
  const dialogs = (
    <>
      {binding !== null ? <BindSourceDialog sourceId={binding.sourceRef} binding={binding.trigger?.binding ?? null} managers={data.managerOptions ?? []} onClose={() => setBinding(null)} onChanged={() => { setBinding(null); onChanged?.(); }} /> : null}
      {enrolling ? <EnrollSourceDialog managers={data.managerOptions ?? []} onClose={() => setEnrolling(false)} onChanged={() => { setEnrolling(false); onChanged?.(); }} /> : null}
      {removing !== null ? <RemoveSourceDialog sourceId={removing} onClose={() => setRemoving(null)} onChanged={() => { setRemoving(null); onChanged?.(); }} /> : null}
    </>
  );
  if (!data.sourceStatusAvailable) {
    return (
      <StatePanel variant="unknown" title="Event source status unavailable" announce="status"
        body="The event source status is unavailable, so nothing is claimed about configured sources or their liveness." />
    );
  }
  if (!data.eventSourceConfigured && data.sources.length === 0) {
    return (
      <>
        <StatePanel variant="empty" title="No event source" announce="status" nextStep={null} action={enrollButton}
          body={data.emptyStateMessage ?? "No event source is configured; policy is collected on the 6-hourly schedule only"} />
        {dialogs}
      </>
    );
  }
  const density = DENSITY.compact;
  const more = moreLine(data.sourcesMore, "event sources");
  return (
    <Card role="region" aria-label="Event sources" data-testid="event-trigger-sources" sx={CARD_SX}>
      <Stack spacing={1.25}>
        <Stack direction="row" spacing={1} alignItems="flex-start">
          <Box sx={{ flex: 1 }}>
            <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Event sources ({data.sources.length} shown)</Typography>
            <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
              Pipeline liveness of each enrolled event source, with the age of the newest frame received from it, of its newest recorded event and of its heartbeat.
            </Typography>
          </Box>
          {enrollButton}
        </Stack>
        <TableContainer sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="Event source liveness table"
            sx={{ "& th, & td": { px: `${density.gutter}px`, py: `${density.cellY}px`, borderColor: m3.outlineVar, verticalAlign: "top" } }}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Source</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Transport</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Pipeline liveness</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>
                  Last received
                  <Typography component="span" sx={{ ...TYPE.label, display: "block", textTransform: "none", color: m3.onSurfaceVar }}>
                    any frame, since the pod started
                  </Typography>
                </TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Last event</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Last heartbeat</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Domain label</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>
                  Frames by outcome word
                  <Typography component="span" sx={{ ...TYPE.label, display: "block", textTransform: "none", color: m3.onSurfaceVar }}>
                    stored hourly counters of the lookback
                  </Typography>
                </TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>
                  Events by word
                  <Typography component="span" sx={{ ...TYPE.label, display: "block", textTransform: "none", color: m3.onSurfaceVar }}>
                    since the pod started (not stored)
                  </Typography>
                </TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>
                  Events stored (24 h)
                  <Typography component="span" sx={{ ...TYPE.label, display: "block", textTransform: "none", color: m3.onSurfaceVar }}>
                    rows in the durable store
                  </Typography>
                </TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Debounce scope</TableCell>
                {mayWrite ? <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Actions</TableCell> : null}
              </TableRow>
            </TableHead>
            <TableBody>
              {data.sources.map((row, index) => {
                const liveness = describeLiveness(row.livenessState, data.degradedLookbackDays, isIdentityOnlyWindow(row.outcomeWindow));
                return (
                  <TableRow key={`${row.sourceRef}:${index}`} data-testid={`event-trigger-source-${index}`}>
                    <TableCell>
                      <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface }}>{safeUnitDisplayName(row.sourceRef)}</Typography>
                      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{eventSourceVendorLabel(row.vendor)}</Typography>
                    </TableCell>
                    <TableCell data-testid="source-transport"><Typography sx={{ ...TYPE.label, color: m3.onSurface }}>{row.transport || "UNKNOWN"}</Typography></TableCell>
                    <TableCell data-liveness-state={liveness.state}>
                      <Stack spacing={0.5} alignItems="flex-start">
                        <StatusPill tone={liveness.tone} word={liveness.label} title={liveness.state} dense />
                        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 320 }}>{liveness.wording}</Typography>
                        {row.livenessWindowNote
                          ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 320 }} data-testid="source-liveness-window">{row.livenessWindowNote}</Typography> : null}
                      </Stack>
                    </TableCell>
                    <TableCell data-testid="source-last-received"><LastReceivedCell row={row} now={now} /></TableCell>
                    <TableCell><Timestamp at={row.lastEventAt} now={now} /></TableCell>
                    <TableCell>
                      {row.livenessState === "PASSIVE_NO_HEARTBEAT"
                        ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>No heartbeat configured</Typography>
                        : <Timestamp at={row.lastHeartbeatAt} now={now} />}
                    </TableCell>
                    <TableCell>
                      <Typography sx={{ ...TYPE.label, color: m3.onSurface }}>{row.domainLabel ? row.domainLabel : "—"}</Typography>
                    </TableCell>
                    <TableCell><OutcomeWindowCell outcomes={row.outcomeWindow} fallbackDays={data.degradedLookbackDays} now={now} /></TableCell>
                    <TableCell><CountsCell counts={row.countsSinceStart} /></TableCell>
                    <TableCell><EventsStoredCell value={row.eventsStoredTotal24h} /></TableCell>
                    <TableCell><ScopeCell scope={row.scope} now={now} /><TriggeredReadLine trigger={row.trigger} now={now} /></TableCell>
                    {mayWrite ? (
                      <TableCell>
                        <M3Button emphasis="text" onClick={() => setRemoving(row.sourceRef)}>{`Remove ${row.sourceRef}`}</M3Button>
                        {row.vendor === "CHECK_POINT" && row.trigger ? (
                          <M3Button emphasis="text" onClick={() => setBinding(row)}>{`Set server ${row.sourceRef}`}</M3Button>
                        ) : null}
                      </TableCell>
                    ) : null}
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </TableContainer>
        {more ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="event-trigger-sources-more">{more}</Typography> : null}
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="event-trigger-outcome-caption">
          {`Frames by outcome word are summed from the receiver's stored hourly counters over the last ${data.degradedLookbackDays ?? "?"} days (the DEGRADED lookback) and survive a pod restart. The counters are stored every ${COUNTER_FLUSH_SECONDS} seconds, so the newest counted hour can be short by the last ${COUNTER_FLUSH_SECONDS} seconds; the age shown is that of the newest stored hour. A frame from an address that is not enrolled belongs to no source and is counted in the traffic card.`}
        </Typography>
        {data.degradedLookbackLimitedByRetention === true
          ? <Typography sx={{ ...TYPE.label, color: m3.onSurface }} role="status" data-testid="event-trigger-lookback-limited">
            {`${LOOKBACK_LIMITED_LINE} Degraded is read over the last ${data.degradedLookbackDays ?? "?"} days only.`}
          </Typography> : null}
      </Stack>
      {dialogs}
    </Card>
  );
}

function TrafficCard({ traffic, now }: { readonly traffic: EventTriggerStatusTraffic | null; readonly now?: Date }) {
  if (!traffic) {
    return (
      <StatePanel variant="unknown" title="Refused and unenrolled traffic not measured" announce="status"
        body="No event listener reports traffic counters, so no count is shown (not zero)." />
    );
  }
  const rows: ReadonlyArray<readonly [string, string, number]> = [
    ["unenrolled-rfc1918", "Dropped from unenrolled senders with a private (RFC 1918) address", traffic.unenrolledRfc1918],
    ["unenrolled-other-ipv4", "Dropped from unenrolled senders with another IPv4 address", traffic.unenrolledOtherIpv4],
    ["unenrolled-ipv6", "Dropped from unenrolled senders with an IPv6 address", traffic.unenrolledIpv6],
    ["refused-rate", "Frames refused by the rate limit", traffic.refusedRateLimited],
    ["refused-queue", "Frames refused because the queue was full", traffic.refusedQueueFull],
    ["refused-flood", "Frames refused while the flood fuse was tripped", traffic.refusedFloodFuse],
  ];
  return (
    <Card role="region" aria-label="Refused and unenrolled traffic" data-testid="event-trigger-traffic" sx={CARD_SX}>
      <Stack spacing={1}>
        <Box>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Refused and unenrolled traffic</Typography>
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
            Counted since <Timestamp at={traffic.countedSince} now={now} /> (in memory; the count restarts with the service).
            No sender address is kept, only its class.
          </Typography>
        </Box>
        <Stack spacing={0.5}>
          {rows.map(([key, label, value]) => (
            <Stack key={key} direction="row" spacing={1.5} alignItems="baseline" data-testid={`traffic-${key}`}>
              <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface, minWidth: 72, textAlign: "right" }}>{countWord(value)}</Typography>
              <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>{label}</Typography>
            </Stack>
          ))}
        </Stack>
      </Stack>
    </Card>
  );
}

const OUTCOME_LABELS: ReadonlyArray<readonly [string, string]> = [
  ["SUBMIT", "Submitted for collection"],
  ["DEFERRED_BACKUP_WINDOW", "Held for the backup window (01:45 to 04:00) or a running backup"],
  ["DEFERRED_WINDOW_GUARD", "Held before a scheduled 00:00, 06:00, 12:00 or 18:00 run"],
  ["DEFERRED_SOURCE_BUSY", "Held because the source was busy"],
  ["DEBOUNCED", "Merged into an earlier event (debounce)"],
];

function DecisionOutcomesCard({ outcomes, now }: {
  readonly outcomes: EventTriggerStatus["decisionOutcomes"];
  readonly now?: Date;
}) {
  if (!outcomes) {
    return (
      <StatePanel variant="unknown" title="Event decisions not measured" announce="status"
        body="No decision counts are reported, so none is shown (not zero)." />
    );
  }
  return (
    <Card role="region" aria-label="Events by decision, last 24 hours" data-testid="event-trigger-decisions" sx={CARD_SX}>
      <Stack spacing={1}>
        <Box>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Events by decision, last 24 hours</Typography>
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
            Events decided in the last 24 hours, counted since <Timestamp at={outcomes.countedSince} now={now} /> (in memory;
            the count restarts with the service). Counts only; a held event is collected later, never dropped.
          </Typography>
        </Box>
        <Stack spacing={0.5}>
          {OUTCOME_LABELS.map(([key, label]) => {
            const value = outcomes.last24h[key];
            return (
              <Stack key={key} direction="row" spacing={1.5} alignItems="baseline" data-testid={`decision-${key}`}>
                <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface, minWidth: 72, textAlign: "right" }}>
                  {value === undefined ? "UNKNOWN" : countWord(value)}
                </Typography>
                <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>{label}</Typography>
              </Stack>
            );
          })}
        </Stack>
      </Stack>
    </Card>
  );
}

export function EventTriggerStatusBody({ data, now, onChanged }: {
  readonly data: EventTriggerStatus;
  readonly now?: Date;
  /** Re-reads the status after a successful write; the status is the only source of truth. */
  readonly onChanged?: () => void;
}) {
  const killSwitch: EventTriggerKillSwitchSummary = data.killSwitch;
  const projection = data.projection as unknown as EventTriggerProjection;
  const unitsMore = moreLine(data.unitsMore, "units");
  const receiverListening = data.receiver?.listening === true;
  return (
    <EventTriggerStatusPanel
      projection={projection}
      killSwitch={killSwitch}
      now={now}
      allowUnmasked
      degradedLookbackDays={data.degradedLookbackDays}
      eventSources={!data.sourceStatusAvailable ? "UNKNOWN" : data.eventSourceConfigured ? "CONFIGURED" : "NONE"}
      controlsSlot={data.receiver?.mayWrite === true ? <EventTriggerKillSwitchControls killSwitch={killSwitch} sources={data.sources} sourcesMore={data.sourcesMore} onChanged={onChanged} /> : null}
      sourcesSlot={
        <Stack spacing={2}>
          <EventTriggerReceiverCard
            receiver={data.receiver}
            onChanged={onChanged}
            collapsedRateCaps={receiverListening ? undefined : <EventTriggerLimitsCard now={now} embedded />}
          />
          {receiverListening ? <EventTriggerLimitsCard now={now} /> : null}
          <EventTriggerTimingCard now={now} />
          <SourcesCard data={data} now={now} onChanged={onChanged} />
          <EventTriggerSilenceCard now={now} />
          <EventTriggerRetentionCards now={now} />
        </Stack>
      }
      footerSlot={
        <Stack spacing={2}>
          {unitsMore ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="event-trigger-units-more">{unitsMore}</Typography> : null}
          <EventTriggerPilotCard now={now} />
          <TrafficCard traffic={data.traffic} now={now} />
          <DecisionOutcomesCard outcomes={data.decisionOutcomes} now={now} />
          <EventTriggerSilentTrialCard trial={data.silentTrial} />
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="event-trigger-fallback">{data.fallbackMessage}</Typography>
        </Stack>
      }
    />
  );
}

export function EventTriggerStatusView({ now }: { readonly now?: Date }) {
  const { data, error, rawError, refresh } = useFetchOnMount<EventTriggerStatus>(readEventTriggerStatus, describeEventTriggerError);
  if (error && isRestricted(rawError)) {
    return <StatePanel variant="restricted" title="Event trigger status is not available for this role" announce="status"
      body="The event trigger view needs the system-log read permission (operator and above, aiview included)." />;
  }
  if (error) {
    const code = (rawError as { body?: { code?: string; error?: string } } | null)?.body?.code
      ?? (rawError as { body?: { error?: string } } | null)?.body?.error
      ?? "EVENT_TRIGGER_STATUS_READ_FAILED";
    return <StatePanel variant="error" title="Event trigger status is unavailable" body={error} announce="status" code={code}
      action={<M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>} />;
  }
  if (!data) return <StatePanel variant="empty" title="Reading event trigger status…" announce="status" />;
  return <EventTriggerStatusBody data={data} now={now} onChanged={refresh} />;
}
