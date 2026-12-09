import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { getEventTriggerTiming, putEventTriggerTiming, type EventTriggerTiming, type EventTriggerTimingKey } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import {
  TIMING_CAPTIONS,
  TIMING_DEFAULT_SENTENCE,
  TIMING_KEYS,
  TIMING_LABELS,
  TIMING_READ_ONLY_SENTENCE,
  TIMING_STRICTER_SENTENCE,
  TIMING_UNKNOWN_SENTENCE,
  boundWord,
  changedTiming,
  describeTimingReadError,
  hasNonShippedValue,
  readTiming,
  timingDraftText,
  timingFieldsProblem,
  timingHelp,
  timingStart,
  timingWord,
} from "./eventTriggerTimingModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;
const HEAD_SX = { ...LABEL_UPPER, color: m3.onSurfaceVar } as const;

interface SavedNotice {
  readonly changed: boolean;
  readonly warning: string | null;
}

function noticeOf(answer: { readonly timing?: EventTriggerTiming } | null | undefined): SavedNotice {
  const body = answer?.timing;
  return { changed: body?.changed !== false, warning: typeof body?.warning === "string" && body.warning ? body.warning : null };
}

function EditTimingDialog({ timing, onClose, onSaved }: {
  readonly timing: EventTriggerTiming;
  readonly onClose: () => void;
  /** Called with the server's PUT answer after a save; the caller re-reads the timing. */
  readonly onSaved: (notice: SavedNotice) => void;
}) {
  const [drafts, setDrafts] = useState<Record<EventTriggerTimingKey, string>>(() => {
    const start = {} as Record<EventTriggerTimingKey, string>;
    for (const key of TIMING_KEYS) start[key] = timingDraftText(key, timingStart(timing, key));
    return start;
  });
  const saved = useRef<SavedNotice>({ changed: false, warning: null });
  return (
    <EventTriggerWriteDialog title="Make the event trigger timing stricter" submitLabel="Save timing" fieldsProblem={timingFieldsProblem(timing, drafts)}
      onSubmit={async (reason) => {
        const answer = await putEventTriggerTiming({ ...changedTiming(timing, drafts), reason });
        saved.current = noticeOf(answer);
        return answer;
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{TIMING_STRICTER_SENTENCE}</Typography>}>
      {TIMING_KEYS.map((key) => (
        <TextField key={key} label={TIMING_LABELS[key]} size="small" fullWidth value={drafts[key]}
          onChange={(e) => setDrafts((prev) => ({ ...prev, [key]: e.target.value }))}
          inputProps={{ inputMode: key.startsWith("blackout") ? "text" : "numeric" }}
          helperText={timingHelp(key, timing.settings[key])} />
      ))}
    </EventTriggerWriteDialog>
  );
}

function ShippedDialog({ onClose, onSaved }: { readonly onClose: () => void; readonly onSaved: (notice: SavedNotice) => void }) {
  const saved = useRef<SavedNotice>({ changed: false, warning: null });
  return (
    <EventTriggerWriteDialog title="Use the shipped timing values" submitLabel="Write the shipped values"
      onSubmit={async (reason) => {
        const answer = await putEventTriggerTiming({ default: true, reason });
        saved.current = noticeOf(answer);
        return answer;
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>The shipped values are the loosest the event trigger allows: the 01:45 to 03:00 blackout, the guard from minute 45, 90 s quiet time, 10 min longest wait, 10 min cooldown, 6 collections per unit and 30 fleet-wide per hour.</Typography>}>
      <Typography sx={{ ...TYPE.body, color: m3.onSurface }}>
        Every timing value goes back to its shipped value. Event-triggered collections then wait and run as they did before any value was tightened.
      </Typography>
    </EventTriggerWriteDialog>
  );
}

function TimingTable({ timing }: { readonly timing: EventTriggerTiming }) {
  return (
    <Table size="small" aria-label="Event trigger timing table" sx={{ "& th, & td": { px: 1, py: 0.5, borderColor: m3.outlineVar } }}>
      <TableHead>
        <TableRow>
          <TableCell sx={HEAD_SX}>Setting</TableCell>
          <TableCell sx={HEAD_SX}>In force</TableCell>
          <TableCell sx={HEAD_SX}>Shipped</TableCell>
          <TableCell sx={HEAD_SX}>Allowed</TableCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {TIMING_KEYS.map((key) => {
          const setting = timing.settings[key];
          return (
            <TableRow key={key} data-testid={`timing-${key}`}>
              <TableCell>
                <Typography sx={{ ...TYPE.label, color: m3.onSurface }}>{TIMING_LABELS[key]}</Typography>
                <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{TIMING_CAPTIONS[key]}</Typography>
              </TableCell>
              <TableCell><Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="timing-value">
                {setting.value === null ? "unknown" : timingWord(key, setting.value)}
                {setting.value !== null ? ` (${setting.source === "SETTING" ? "stored" : "shipped"})` : ""}
              </Typography></TableCell>
              <TableCell><Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="timing-shipped">{timingWord(key, setting.shipped)}</Typography></TableCell>
              <TableCell><Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="timing-bound">{boundWord(key, setting)}</Typography></TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

/**
 * The event trigger timing (PO rule 2026-12-02 01:00): the backup blackout, the pre-window guard, the debounce, the cooldown and the
 * two hourly caps, each with the value in force, the shipped value and the bound. Only a security_admin (`may_write` from the server)
 * sees the edit controls, and a value can only be made stricter: the input accepts nothing looser than the shipped value, which is
 * also what the server enforces. A server without the route is "not reported"; an unreadable store is unknown, never the shipped value.
 */
export function EventTriggerTimingCard({ now }: { readonly now?: Date }) {
  const [timing, setTiming] = useState<EventTriggerTiming | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [dialog, setDialog] = useState<"edit" | "shipped" | null>(null);
  const [notice, setNotice] = useState<SavedNotice | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    getEventTriggerTiming()
      .then((answer) => {
        if (cancelled) return;
        const read = readTiming(answer);
        if (read === null) { setProblem("The event trigger timing came back in a shape this page cannot show: not reported."); setTiming(null); }
        else { setTiming(read); setProblem(null); }
      })
      .catch((err: unknown) => { if (!cancelled) { setProblem(describeTimingReadError(err)); setTiming(null); } });
    return () => { cancelled = true; };
  }, [attempt]);
  const reread = useCallback(() => setAttempt((n) => n + 1), []);

  const editable = timing?.may_write === true && timing.source !== "UNKNOWN";
  return (
    <Card role="region" aria-label="Event trigger timing" data-testid="event-trigger-timing" sx={CARD_SX}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Timing</Typography>
          <Box sx={{ flex: 1 }} />
          {editable ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setDialog("edit"); }}>Edit timing</M3Button> : null}
          {editable && timing && hasNonShippedValue(timing)
            ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setDialog("shipped"); }}>Use the shipped values</M3Button> : null}
        </Stack>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
          When an event-triggered collection may start: the backup blackout and the pre-window guard (local time, Europe/Istanbul), how long events are grouped, and how often one unit and the whole fleet may be collected.
        </Typography>
        {problem ? <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="timing-problem">{problem}</Typography> : null}
        {!problem && !timing ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Reading the event trigger timing…</Typography> : null}
        {timing ? (
          <>
            {timing.source === "DEFAULT" ? <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="timing-default">{TIMING_DEFAULT_SENTENCE}</Typography> : null}
            {timing.source === "UNKNOWN" ? <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="timing-unknown">{TIMING_UNKNOWN_SENTENCE}</Typography> : null}
            {timing.source === "SETTING" && timing.updated_at
              ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Stored timing updated <Timestamp at={timing.updated_at} now={now} /></Typography> : null}
            {!timing.may_write ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="timing-read-only">{TIMING_READ_ONLY_SENTENCE}</Typography> : null}
            <TimingTable timing={timing} />
          </>
        ) : null}
        {notice?.warning ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="timing-warning">{notice.warning}</Typography> : null}
        {notice && !notice.changed ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="timing-unchanged">The timing already had these values; nothing was changed.</Typography> : null}
      </Stack>
      {dialog === "edit" && timing ? (
        <EditTimingDialog timing={timing} onClose={() => setDialog(null)}
          onSaved={(saved) => { setDialog(null); setNotice(saved); reread(); }} />
      ) : null}
      {dialog === "shipped" ? (
        <ShippedDialog onClose={() => setDialog(null)} onSaved={(saved) => { setDialog(null); setNotice(saved); reread(); }} />
      ) : null}
    </Card>
  );
}
