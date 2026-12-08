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

import { getEventTriggerLimits, putEventTriggerLimits, type EventTriggerLimitKey, type EventTriggerLimits } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import {
  LIMITS_CEILING_SENTENCE,
  LIMITS_DEFAULT_SENTENCE,
  LIMIT_KEYS,
  LIMIT_LABELS,
  changedLimits,
  describeLimitsReadError,
  limitStart,
  limitWord,
  limitsFieldsProblem,
  readLimits,
} from "./eventTriggerPilotModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;
const HEAD_SX = { ...LABEL_UPPER, color: m3.onSurfaceVar } as const;

function EditLimitsDialog({ limits, onClose, onSaved }: {
  readonly limits: EventTriggerLimits;
  readonly onClose: () => void;
  /** Called with the server's PUT answer after a save; the caller re-reads the limits. */
  readonly onSaved: (answer: { readonly changed: boolean; readonly warning: string | null }) => void;
}) {
  const [drafts, setDrafts] = useState<Record<EventTriggerLimitKey, string>>(() => ({
    per_source_rate_per_sec: String(limitStart(limits, "per_source_rate_per_sec")),
    per_source_burst: String(limitStart(limits, "per_source_burst")),
    global_rate_per_sec: String(limitStart(limits, "global_rate_per_sec")),
    global_burst: String(limitStart(limits, "global_burst")),
  }));
  const saved = useRef<{ readonly changed: boolean; readonly warning: string | null }>({ changed: false, warning: null });
  return (
    <EventTriggerWriteDialog title="Lower receiver rate caps" submitLabel="Save caps" fieldsProblem={limitsFieldsProblem(limits, drafts)}
      onSubmit={async (reason) => {
        const answer = await putEventTriggerLimits({ ...changedLimits(limits, drafts), reason });
        const body = answer?.limits;
        saved.current = { changed: body?.changed !== false, warning: typeof body?.warning === "string" && body.warning ? body.warning : null };
        return answer;
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{LIMITS_CEILING_SENTENCE}</Typography>}>
      {LIMIT_KEYS.map((key) => (
        <TextField key={key} label={LIMIT_LABELS[key]} size="small" fullWidth value={drafts[key]}
          onChange={(e) => setDrafts((prev) => ({ ...prev, [key]: e.target.value }))}
          inputProps={{ inputMode: "numeric", min: 1, max: limits.ceilings[key] }}
          helperText={`1 to ${limits.ceilings[key]} (the ceiling)`} />
      ))}
    </EventTriggerWriteDialog>
  );
}

function LimitsTable({ limits }: { readonly limits: EventTriggerLimits }) {
  return (
    <Table size="small" aria-label="Receiver rate caps table"
      sx={{ "& th, & td": { px: 1, py: 0.5, borderColor: m3.outlineVar } }}>
      <TableHead>
        <TableRow>
          <TableCell sx={HEAD_SX}>Cap</TableCell>
          <TableCell sx={HEAD_SX}>Stored</TableCell>
          <TableCell sx={HEAD_SX}>In effect now</TableCell>
          <TableCell sx={HEAD_SX}>Ceiling</TableCell>
        </TableRow>
      </TableHead>
      <TableBody>
        {LIMIT_KEYS.map((key) => (
          <TableRow key={key} data-testid={`limit-${key}`}>
            <TableCell><Typography sx={{ ...TYPE.label, color: m3.onSurface }}>{LIMIT_LABELS[key]}</Typography></TableCell>
            <TableCell><Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="limit-stored">
              {limits.source === "DEFAULT" ? "not stored" : limitWord(limits[key])}
            </Typography></TableCell>
            <TableCell><Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="limit-effective">
              {limitWord(limits[`effective_${key}` as const])}
            </Typography></TableCell>
            <TableCell><Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="limit-ceiling">{limitWord(limits.ceilings[key])}</Typography></TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

/**
 * The receiver rate caps (PO record 2026-12-02 section 2.1): the stored value, the value in effect and the ceiling of each of the
 * four caps. Only a security_admin (`may_write` from the server) sees the edit control, and it can only lower a cap: the input is
 * bounded 1 to the ceiling, which is the value the receiver ships with. A server without the route is "not reported".
 */
export function EventTriggerLimitsCard({ now, embedded = false }: { readonly now?: Date; readonly embedded?: boolean }) {
  const [limits, setLimits] = useState<EventTriggerLimits | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState<{ readonly changed: boolean; readonly warning: string | null } | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    getEventTriggerLimits()
      .then((answer) => {
        if (cancelled) return;
        const read = readLimits(answer);
        if (read === null) { setProblem("The receiver rate caps came back in a shape this page cannot show: not reported."); setLimits(null); }
        else { setLimits(read); setProblem(null); }
      })
      .catch((err: unknown) => { if (!cancelled) { setProblem(describeLimitsReadError(err)); setLimits(null); } });
    return () => { cancelled = true; };
  }, [attempt]);
  const reread = useCallback(() => setAttempt((n) => n + 1), []);

  const content = (
    <>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          {!embedded ? <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Receiver rate caps</Typography> : null}
          <Box sx={{ flex: 1 }} />
          {limits?.may_write === true ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setEditing(true); }}>Edit rate caps</M3Button> : null}
        </Stack>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
          How many frames per second the receiver accepts from one sender and in total; frames above a cap are dropped and counted.
        </Typography>
        {problem ? <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="limits-problem">{problem}</Typography> : null}
        {!problem && !limits ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Reading the receiver rate caps…</Typography> : null}
        {limits ? (
          <>
            {limits.source === "DEFAULT" ? <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="limits-default">{LIMITS_DEFAULT_SENTENCE}</Typography> : null}
            {limits.source === "UNKNOWN" ? <Typography sx={{ ...TYPE.label, color: m3.onSurface }} data-testid="limits-unknown">The stored caps could not be read: nothing is claimed about them.</Typography> : null}
            {limits.source === "STORED" && limits.updated_at
              ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Stored caps updated <Timestamp at={limits.updated_at} now={now} /></Typography> : null}
            <LimitsTable limits={limits} />
          </>
        ) : null}
        {notice?.warning ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="limits-warning">{notice.warning}</Typography> : null}
        {notice && !notice.changed ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="limits-unchanged">The caps already had these values; nothing was changed.</Typography> : null}
      </Stack>
      {editing && limits ? (
        <EditLimitsDialog limits={limits} onClose={() => setEditing(false)}
          onSaved={(answer) => { setEditing(false); setNotice(answer); reread(); }} />
      ) : null}
    </>
  );

  if (embedded) {
    return (
      <Box role="region" aria-label="Receiver rate caps" data-testid="event-trigger-limits" sx={{ pt: 1.25 }}>
        {content}
      </Box>
    );
  }

  return (
    <Card role="region" aria-label="Receiver rate caps" data-testid="event-trigger-limits" sx={CARD_SX}>
      {content}
    </Card>
  );
}
