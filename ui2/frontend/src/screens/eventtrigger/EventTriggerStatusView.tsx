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

import { getEventTriggerStatus, type EventTriggerStatus, type EventTriggerStatusTraffic } from "../../auth/adminApi";
import { isRecord, malformedResponse } from "../../shell/malformedResponse";
import { M3Button } from "../../shell/M3Widgets";
import { StatePanel, isRestricted } from "../../shell/States";
import { StatusPill } from "../../shell/StatusPill";
import { Timestamp } from "../../shell/Timestamp";
import { useFetchOnMount } from "../../shell/useFetchOnMount";
import { m3 } from "../../theme/m3Theme";
import { DENSITY, LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { EventTriggerStatusPanel } from "./EventTriggerStatusPanel";
import {
  describeLiveness,
  eventTriggerVendorLabel,
  safeUnitDisplayName,
  type EventTriggerKillSwitchSummary,
  type EventTriggerProjection,
} from "./eventTriggerModel";

/**
 * Operations › Event trigger: the read-only operator view of the policy-change event trigger
 * (`POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md` §7; PO record 2026-11-26 Q4 and Q6 safeguard 4). It says in words
 * whether the trigger may start a collection, how each event source is alive, what each unit is doing and what traffic
 * was refused; the scheduled collection stays the fallback and is said so. Everything is the server's
 * `/api/v2/event-trigger/status` body; a fact the server could not read is UNKNOWN, never healthy or zero.
 */

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function isEventTriggerStatus(v: unknown): v is EventTriggerStatus {
  if (!isRecord(v) || !isRecord(v.killSwitch) || !isRecord(v.projection)) return false;
  const k = v.killSwitch;
  const p = v.projection;
  return typeof v.masked === "boolean"
    && typeof v.sourceStatusAvailable === "boolean" && typeof v.eventSourceConfigured === "boolean"
    && typeof v.fallbackMessage === "string"
    && typeof k.failClosedUnknown === "boolean" && typeof k.globalEnabled === "boolean"
    && Array.isArray(k.haltedVendors) && Array.isArray(k.haltedSources)
    && Array.isArray(v.sources) && Array.isArray(p.units) && isRecord(p.fleetCoverageByVendor)
    && typeof p.masked === "boolean";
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

function SourcesCard({ data, now }: { readonly data: EventTriggerStatus; readonly now?: Date }) {
  if (!data.sourceStatusAvailable) {
    return (
      <StatePanel variant="unknown" title="Event source status unavailable" announce="status"
        body="The event source status is unavailable, so nothing is claimed about configured sources or their liveness." />
    );
  }
  if (!data.eventSourceConfigured && data.sources.length === 0) {
    return (
      <StatePanel variant="empty" title="No event source" announce="status" nextStep={null}
        body={data.emptyStateMessage ?? "No event source is configured; policy is collected on the 6-hourly schedule only"} />
    );
  }
  const density = DENSITY.compact;
  const more = moreLine(data.sourcesMore, "event sources");
  return (
    <Card role="region" aria-label="Event sources" data-testid="event-trigger-sources" sx={CARD_SX}>
      <Stack spacing={1.25}>
        <Box>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Event sources ({data.sources.length} shown)</Typography>
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
            Pipeline liveness of each enrolled event source, with the age of its newest policy-install event and heartbeat.
          </Typography>
        </Box>
        <TableContainer sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="Event source liveness table"
            sx={{ "& th, & td": { px: `${density.gutter}px`, py: `${density.cellY}px`, borderColor: m3.outlineVar, verticalAlign: "top" } }}>
            <TableHead>
              <TableRow>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Source</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Transport</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Pipeline liveness</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Last event</TableCell>
                <TableCell sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Last heartbeat</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {data.sources.map((row, index) => {
                const liveness = describeLiveness(row.livenessState);
                return (
                  <TableRow key={`${row.sourceRef}:${index}`} data-testid={`event-trigger-source-${index}`}>
                    <TableCell>
                      <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface }}>{safeUnitDisplayName(row.sourceRef)}</Typography>
                      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{eventTriggerVendorLabel(row.vendor)}</Typography>
                    </TableCell>
                    <TableCell><Typography sx={{ ...TYPE.label, color: m3.onSurface }}>{row.transport || "UNKNOWN"}</Typography></TableCell>
                    <TableCell data-liveness-state={liveness.state}>
                      <Stack spacing={0.5} alignItems="flex-start">
                        <StatusPill tone={liveness.tone} word={liveness.label} dense />
                        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 320 }}>{liveness.wording}</Typography>
                      </Stack>
                    </TableCell>
                    <TableCell><Timestamp at={row.lastEventAt} now={now} /></TableCell>
                    <TableCell>
                      {row.livenessState === "PASSIVE_NO_HEARTBEAT"
                        ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>No heartbeat configured</Typography>
                        : <Timestamp at={row.lastHeartbeatAt} now={now} />}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </TableContainer>
        {more ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="event-trigger-sources-more">{more}</Typography> : null}
      </Stack>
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

export function EventTriggerStatusBody({ data, now }: { readonly data: EventTriggerStatus; readonly now?: Date }) {
  const killSwitch: EventTriggerKillSwitchSummary = data.killSwitch;
  const projection = data.projection as unknown as EventTriggerProjection;
  const unitsMore = moreLine(data.unitsMore, "units");
  return (
    <EventTriggerStatusPanel
      projection={projection}
      killSwitch={killSwitch}
      now={now}
      allowUnmasked
      eventSources={!data.sourceStatusAvailable ? "UNKNOWN" : data.eventSourceConfigured ? "CONFIGURED" : "NONE"}
      sourcesSlot={<SourcesCard data={data} now={now} />}
      footerSlot={
        <Stack spacing={2}>
          {unitsMore ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="event-trigger-units-more">{unitsMore}</Typography> : null}
          <TrafficCard traffic={data.traffic} now={now} />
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
  return <EventTriggerStatusBody data={data} now={now} />;
}
