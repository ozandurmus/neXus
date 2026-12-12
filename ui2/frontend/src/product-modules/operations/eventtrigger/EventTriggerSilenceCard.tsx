import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getEventTriggerSilenceDays,
  putEventTriggerSilenceDays,
  type EventTriggerSilenceSetting,
} from "../../../auth/eventTriggerSilenceApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import {
  GRACE_CAPTION,
  HEARTBEAT_CAPTION,
  LOOKBACK_CAPTION,
  LOOKBACK_LIMITED_LINE,
  SILENCE_CAPTION,
  SILENCE_READ_ONLY,
  SILENCE_UNREADABLE_LINE,
  changedNumbers,
  degradedLookbackProblem,
  describeSilenceReadError,
  draftOf,
  heartbeatWindowProblem,
  reconnectGraceProblem,
  readSilenceSetting,
  shippedDraft,
  silenceDaysProblem,
  silenceFieldsProblem,
  type SilenceDraft,
} from "./eventTriggerSilenceModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;

interface SavedNotice { readonly changed: boolean; readonly warning: string | null }

function EditSilenceDialog({ setting, onClose, onSaved }: {
  readonly setting: EventTriggerSilenceSetting;
  readonly onClose: () => void;
  /** Called with the server's PUT answer after a save; the caller re-reads the setting. */
  readonly onSaved: (answer: SavedNotice) => void;
}) {
  const [draft, setDraft] = useState<SilenceDraft>(() => draftOf(setting));
  const saved = useRef<SavedNotice>({ changed: false, warning: null });
  const problem = silenceFieldsProblem(draft, setting);
  return (
    <EventTriggerWriteDialog title="Change the event trigger settings" submitLabel="Save" fieldsProblem={problem}
      onSubmit={async (reason) => {
        const answer = await putEventTriggerSilenceDays({ ...changedNumbers(draft, setting), reason });
        saved.current = {
          changed: answer?.changed !== false,
          warning: typeof answer?.warning === "string" && answer.warning ? answer.warning : null,
        };
        return answer;
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{`${SILENCE_CAPTION} ${HEARTBEAT_CAPTION} ${GRACE_CAPTION} ${LOOKBACK_CAPTION}`}</Typography>}>
      <TextField label="Days without a policy-install event" size="small" fullWidth value={draft.days}
        onChange={(e) => setDraft({ ...draft, days: e.target.value })}
        inputProps={{ inputMode: "numeric", min: setting.min, max: setting.max }}
        error={silenceDaysProblem(draft.days, setting) !== null}
        helperText={`${setting.min} to ${setting.max} days; shipped value ${setting.default}`} />
      <TextField label="Relay heartbeat window (minutes)" size="small" fullWidth value={draft.heartbeat}
        onChange={(e) => setDraft({ ...draft, heartbeat: e.target.value })}
        inputProps={{ inputMode: "numeric", min: setting.heartbeat_window_min, max: setting.heartbeat_window_max }}
        error={heartbeatWindowProblem(draft.heartbeat, setting) !== null}
        helperText={`${setting.heartbeat_window_min} to ${setting.heartbeat_window_max} minutes; shipped value ${setting.heartbeat_window_default}`} />
      <TextField label="Reconnect grace (minutes)" size="small" fullWidth value={draft.grace}
        onChange={(e) => setDraft({ ...draft, grace: e.target.value })}
        inputProps={{ inputMode: "numeric", min: setting.reconnect_grace_min, max: setting.reconnect_grace_max }}
        error={reconnectGraceProblem(draft.grace, setting) !== null}
        helperText={`${setting.reconnect_grace_min} to ${setting.reconnect_grace_max} minutes; shipped value ${setting.reconnect_grace_default}`} />
      <TextField label="Degraded lookback (days)" size="small" fullWidth value={draft.lookback}
        onChange={(e) => setDraft({ ...draft, lookback: e.target.value })}
        inputProps={{ inputMode: "numeric", min: setting.degraded_lookback_min, max: setting.degraded_lookback_max }}
        error={degradedLookbackProblem(draft.lookback, setting) !== null}
        helperText={`${setting.degraded_lookback_min} to ${setting.degraded_lookback_max} days; shipped value ${setting.degraded_lookback_default}`} />
      <M3Button emphasis="text" onClick={() => setDraft(shippedDraft(setting))}>Use the shipped values</M3Button>
    </EventTriggerWriteDialog>
  );
}

/**
 * "Event trigger settings" (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00 "configurable, not constant"): after how
 * many days without a policy-install event the unit rows show their informational notice, and the two windows that decide an
 * event source's liveness state in the Sources table (relay heartbeat window, reconnect grace), and how many days of stored counters
 * make a source degraded (the lookback; the status read never goes past the counters that are kept and the card says when it does not). The values, their shipped
 * defaults and their bounds are the server's; only a security_admin (`may_write` from the server) sees the edit control. A failed
 * read is UNKNOWN, never the shipped value presented as stored; a setting the server could not read while it fell back to the
 * shipped numbers says "default in use (setting unreadable)".
 */
export function EventTriggerSilenceCard({ now }: { readonly now?: Date }) {
  const [setting, setSetting] = useState<EventTriggerSilenceSetting | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState<SavedNotice | null>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let cancelled = false;
    getEventTriggerSilenceDays()
      .then((answer) => {
        if (cancelled) return;
        const read = readSilenceSetting(answer);
        if (read === null) { setProblem("The silent-source notice setting came back in a shape this page cannot show: UNKNOWN."); setSetting(null); }
        else { setSetting(read); setProblem(null); }
      })
      .catch((err: unknown) => { if (!cancelled) { setProblem(describeSilenceReadError(err)); setSetting(null); } });
    return () => { cancelled = true; };
  }, [attempt]);
  const reread = useCallback(() => setAttempt((n) => n + 1), []);

  return (
    <Card role="region" aria-label="Event trigger settings" data-testid="event-trigger-silence" sx={CARD_SX}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Event trigger settings</Typography>
          <Box sx={{ flex: 1 }} />
          {setting?.may_write === true
            ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setEditing(true); }}>Change the settings</M3Button> : null}
        </Stack>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="silence-caption">{SILENCE_CAPTION}</Typography>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="heartbeat-caption">{HEARTBEAT_CAPTION}</Typography>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="grace-caption">{GRACE_CAPTION}</Typography>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="lookback-caption">{LOOKBACK_CAPTION}</Typography>
        {problem ? <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="silence-problem">{problem}</Typography> : null}
        {!problem && !setting ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Reading the silent-source notice setting…</Typography> : null}
        {setting ? (
          <>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="silence-value">{`${setting.silence_days.toLocaleString("en-US")} days`}</Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-facts">
              {`Shipped value ${setting.default} days; allowed ${setting.min} to ${setting.max} days. `
                + (setting.source === "STORED" ? "A stored value applies." : "No value is stored: the shipped value applies.")}
            </Typography>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="heartbeat-value">
              {`Relay heartbeat window ${setting.heartbeat_window_minutes.toLocaleString("en-US")} min`}
            </Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="heartbeat-facts">
              {`Shipped value ${setting.heartbeat_window_default} min; allowed ${setting.heartbeat_window_min} to ${setting.heartbeat_window_max} min.`}
            </Typography>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="grace-value">
              {`Reconnect grace ${setting.reconnect_grace_minutes.toLocaleString("en-US")} min`}
            </Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="grace-facts">
              {`Shipped value ${setting.reconnect_grace_default} min; allowed ${setting.reconnect_grace_min} to ${setting.reconnect_grace_max} min.`}
            </Typography>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="lookback-value">
              {`Degraded lookback ${setting.degraded_lookback_days.toLocaleString("en-US")} ${setting.degraded_lookback_days === 1 ? "day" : "days"}`}
            </Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="lookback-facts">
              {`Shipped value ${setting.degraded_lookback_default} days; allowed ${setting.degraded_lookback_min} to ${setting.degraded_lookback_max} days.`}
            </Typography>
            {setting.degraded_lookback_limited_by_retention
              ? (
                <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="lookback-limited">
                  {`${LOOKBACK_LIMITED_LINE} The status read uses ${setting.degraded_lookback_effective_days} ${setting.degraded_lookback_effective_days === 1 ? "day" : "days"}.`}
                </Typography>
              ) : null}
            {setting.source === "DEFAULT_UNREADABLE"
              ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="silence-unreadable">{SILENCE_UNREADABLE_LINE}</Typography> : null}
            {setting.source === "STORED" && setting.updated_at
              ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Stored value updated <Timestamp at={setting.updated_at} now={now} /></Typography> : null}
            {!setting.may_write ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-read-only">{SILENCE_READ_ONLY}</Typography> : null}
          </>
        ) : null}
        {notice?.warning ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="silence-warning">{notice.warning}</Typography> : null}
        {notice && !notice.changed ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-unchanged">The settings already had these values; nothing was changed.</Typography> : null}
      </Stack>
      {editing && setting ? (
        <EditSilenceDialog setting={setting} onClose={() => setEditing(false)}
          onSaved={(answer) => { setEditing(false); setNotice(answer); reread(); }} />
      ) : null}
    </Card>
  );
}
