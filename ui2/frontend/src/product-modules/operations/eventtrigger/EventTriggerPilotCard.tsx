import { Fragment, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { getEventTriggerPilotMeasurement, type EventTriggerPilotDay, type EventTriggerPilotMeasurement } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { StatusPill } from "../../../ui-kit/StatusPill";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { DENSITY, LABEL_UPPER, RADIUS, TYPE } from "../../../theme/tokens";
import {
  NOT_REPORTED,
  PILOT_DAYS_DEFAULT,
  PILOT_DAYS_MAX,
  PILOT_DAYS_MIN,
  describePilotDay,
  describePilotError,
  describeTimeBasis,
  formatPilotNote,
  groupPilotDays,
  orderedOutcomes,
  pilotSourcesMore,
  readPilotMeasurement,
  type PilotTableEntry,
} from "./eventTriggerPilotModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;
const HEAD_SX = { ...LABEL_UPPER, color: m3.onSurfaceVar } as const;

/** `ACCEPTED: 12 · DUPLICATE: 0 ...`, the closed outcome words in display order; `null` counts are "not reported", never zero. */
function Outcomes({ frames, testId }: { readonly frames: Readonly<Record<string, number>> | null | undefined; readonly testId: string }) {
  const entries = orderedOutcomes(frames);
  if (entries === null) {
    return <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid={testId}>{NOT_REPORTED}</Typography>;
  }
  return (
    <Stack direction="row" useFlexGap flexWrap="wrap" spacing={0.5} data-testid={testId}>
      {entries.map(([word, count]) => (
        <Box key={word} component="span" sx={{ ...TYPE.label, px: 0.75, borderRadius: `${RADIUS.pill}px`, bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, color: m3.onSurface }}>
          {`${word}: ${count.toLocaleString("en-US")}`}
        </Box>
      ))}
    </Stack>
  );
}

function DaySources({ day }: { readonly day: EventTriggerPilotDay }) {
  const rows = day.source_frames_by_outcome;
  const more = pilotSourcesMore(day);
  return (
    <Stack spacing={1} data-testid={`pilot-sources-${day.date}`}>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Frames by source (opaque references, busiest first)</Typography>
      {rows == null ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{`Sources: ${NOT_REPORTED}`}</Typography> : null}
      {rows?.length === 0 ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>No enrolled source counted a frame on this day.</Typography> : null}
      {rows?.map((row) => (
        <Stack key={row.source_ref} spacing={0.25} data-testid="pilot-source-row">
          <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface }}>{row.source_ref}</Typography>
          <Outcomes frames={row.frames_by_outcome} testId="pilot-source-frames" />
        </Stack>
      ))}
      {more ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-sources-more">{more}</Typography> : null}
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Senders that are not enrolled</Typography>
      <Outcomes frames={day.unenrolled_frames_by_outcome} testId="pilot-unenrolled-frames" />
    </Stack>
  );
}

function DayRow({ day, open, onToggle }: { readonly day: EventTriggerPilotDay; readonly open: boolean; readonly onToggle: () => void }) {
  const meta = describePilotDay(day);
  const expandable = meta.recorded;
  return (
    <Fragment>
      <TableRow data-testid={`pilot-day-${day.date}`} data-day-state={meta.stateWord}>
        <TableCell>
          <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface }}>{day.date}</Typography>
          {meta.soFar ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-so-far">so far</Typography> : null}
        </TableCell>
        <TableCell>
          <Stack spacing={0.5} alignItems="flex-start">
            <StatusPill tone={meta.tone} word={meta.label} title={meta.stateWord} dense />
            {meta.detail ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 280 }} data-testid="pilot-day-detail">{meta.detail}</Typography> : null}
          </Stack>
        </TableCell>
        <TableCell>
          <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="pilot-day-share">{meta.share ?? "—"}</Typography>
        </TableCell>
        <TableCell>
          {meta.recorded
            ? <Outcomes frames={day.frames_by_outcome} testId="pilot-day-frames" />
            : <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-day-frames">Frames: unknown (not zero)</Typography>}
        </TableCell>
        <TableCell>
          {expandable
            ? <M3Button emphasis="text" onClick={onToggle}>{open ? `Hide sources ${day.date}` : `Show sources ${day.date}`}</M3Button>
            : null}
        </TableCell>
      </TableRow>
      {expandable && open ? (
        <TableRow data-testid={`pilot-day-expanded-${day.date}`}>
          <TableCell colSpan={5}><DaySources day={day} /></TableCell>
        </TableRow>
      ) : null}
    </Fragment>
  );
}

function NotRecordedRunRow({ entry }: { readonly entry: Extract<PilotTableEntry, { kind: "not_recorded_run" }> }) {
  return (
    <TableRow
      data-testid={`pilot-not-recorded-run-${entry.firstDate}-${entry.lastDate}`}
      data-day-state="NOT_RECORDED"
      data-day-count={entry.days.length}
    >
      <TableCell>
        <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface, whiteSpace: "nowrap" }}>
          {`${entry.firstDate} → ${entry.lastDate}`}
        </Typography>
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
          {`${entry.days.length} days${entry.includesPartial ? " · includes today so far" : ""}`}
        </Typography>
      </TableCell>
      <TableCell>
        <Stack spacing={0.5} alignItems="flex-start">
          <StatusPill tone="unknown" word="Not recorded" title="NOT_RECORDED" dense />
          <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar, maxWidth: 320 }} data-testid="pilot-day-detail">
            {`Not recorded: ${entry.firstDate} → ${entry.lastDate}, unknown, not zero`}
          </Typography>
        </Stack>
      </TableCell>
      <TableCell>
        <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="pilot-day-share">—</Typography>
      </TableCell>
      <TableCell>
        <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-day-frames">
          Frames: unknown (not zero)
        </Typography>
      </TableCell>
      <TableCell />
    </TableRow>
  );
}

function PilotHeader({ data, now }: { readonly data: EventTriggerPilotMeasurement; readonly now?: Date }) {
  return (
    <Stack spacing={0.25} data-testid="pilot-header">
      <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="pilot-note">{formatPilotNote(data.frames_by_outcome_note)}</Typography>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-basis">
        {`One row per ${describeTimeBasis(data.time_basis)}. Counts are kept for ${data.retention_days} days.`}
      </Typography>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="pilot-generated">
        Read <Timestamp at={data.generated_at} now={now} />
      </Typography>
    </Stack>
  );
}

/**
 * The 14-day pilot measurement (design section 8 step 2): one row per UTC day with the recorded and missing hours stated, the
 * frames by closed outcome word and, per day, the per-source rows. Read-only for every role. A day without a recorded heartbeat
 * is "not recorded", unknown and never zero; a failed counter read is unknown, never an empty table; a server without the route
 * is "not reported".
 */
export function EventTriggerPilotCard({ now }: { readonly now?: Date }) {
  const [days, setDays] = useState(PILOT_DAYS_DEFAULT);
  const [attempt, setAttempt] = useState(0);
  const [data, setData] = useState<EventTriggerPilotMeasurement | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());

  useEffect(() => {
    let cancelled = false;
    setData(null);
    setProblem(null);
    getEventTriggerPilotMeasurement(days)
      .then((answer) => {
        if (cancelled) return;
        const read = readPilotMeasurement(answer);
        if (read === null) setProblem("The pilot measurement came back in a shape this page cannot show: not reported.");
        else setData(read);
      })
      .catch((err: unknown) => { if (!cancelled) setProblem(describePilotError(err)); });
    return () => { cancelled = true; };
  }, [days, attempt]);

  const toggle = (date: string) => setOpen((prev) => {
    const next = new Set(prev);
    if (!next.delete(date)) next.add(date);
    return next;
  });
  const density = DENSITY.compact;
  return (
    <Card role="region" aria-label="Pilot measurement" data-testid="event-trigger-pilot" sx={CARD_SX}>
      <Stack spacing={1.25}>
        <Stack direction="row" spacing={1.5} alignItems="flex-start" flexWrap="wrap" useFlexGap>
          <Box sx={{ flex: 1, minWidth: 240 }}>
            <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Pilot measurement</Typography>
            <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
              What the receiver counted each day, with the hours that were recorded. Read-only.
            </Typography>
          </Box>
          <TextField label="Window (days)" select size="small" value={String(days)} sx={{ minWidth: 140 }}
            onChange={(e) => setDays(Number(e.target.value))} SelectProps={{ native: true }}>
            {Array.from({ length: PILOT_DAYS_MAX - PILOT_DAYS_MIN + 1 }, (_, i) => PILOT_DAYS_MIN + i).map((n) => (
              <option key={n} value={String(n)}>{String(n)}</option>
            ))}
          </TextField>
        </Stack>
        {problem ? (
          <Stack spacing={0.75} alignItems="flex-start" data-testid="pilot-problem">
            <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>{problem}</Typography>
            <M3Button emphasis="outlined" onClick={() => setAttempt((n) => n + 1)}>Retry</M3Button>
          </Stack>
        ) : null}
        {!problem && !data ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Reading the pilot measurement…</Typography> : null}
        {data ? (
          <>
            <PilotHeader data={data} now={now} />
            <TableContainer sx={{ overflowX: "auto" }}>
              <Table size="small" aria-label="Pilot measurement table"
                sx={{ "& th, & td": { px: `${density.gutter}px`, py: `${density.cellY}px`, borderColor: m3.outlineVar, verticalAlign: "top" } }}>
                <TableHead>
                  <TableRow>
                    <TableCell sx={HEAD_SX}>Day (UTC)</TableCell>
                    <TableCell sx={HEAD_SX}>Recording</TableCell>
                    <TableCell sx={HEAD_SX}>Accepted share</TableCell>
                    <TableCell sx={HEAD_SX}>Frames by outcome</TableCell>
                    <TableCell sx={HEAD_SX}>Sources</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {groupPilotDays(data.days).map((entry) =>
                    entry.kind === "day"
                      ? <DayRow key={entry.day.date} day={entry.day} open={open.has(entry.day.date)} onToggle={() => toggle(entry.day.date)} />
                      : <NotRecordedRunRow key={`${entry.firstDate}:${entry.lastDate}`} entry={entry} />
                  )}
                </TableBody>
              </Table>
            </TableContainer>
          </>
        ) : null}
      </Stack>
    </Card>
  );
}
