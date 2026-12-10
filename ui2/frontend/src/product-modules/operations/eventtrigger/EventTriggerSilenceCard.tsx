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
  SILENCE_CAPTION,
  SILENCE_READ_ONLY,
  describeSilenceReadError,
  readSilenceSetting,
  silenceDaysProblem,
  silenceFieldsProblem,
} from "./eventTriggerSilenceModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;

interface SavedNotice { readonly changed: boolean; readonly warning: string | null }

function EditSilenceDialog({ setting, onClose, onSaved }: {
  readonly setting: EventTriggerSilenceSetting;
  readonly onClose: () => void;
  /** Called with the server's PUT answer after a save; the caller re-reads the setting. */
  readonly onSaved: (answer: SavedNotice) => void;
}) {
  const [draft, setDraft] = useState(String(setting.silence_days));
  const saved = useRef<SavedNotice>({ changed: false, warning: null });
  const problem = silenceFieldsProblem(draft, setting);
  return (
    <EventTriggerWriteDialog title="Change the silent source notice" submitLabel="Save" fieldsProblem={problem}
      onSubmit={async (reason) => {
        const answer = await putEventTriggerSilenceDays({ silence_days: Number(draft.trim()), reason });
        saved.current = {
          changed: answer?.changed !== false,
          warning: typeof answer?.warning === "string" && answer.warning ? answer.warning : null,
        };
        return answer;
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{SILENCE_CAPTION}</Typography>}>
      <TextField label="Days without a policy-install event" size="small" fullWidth value={draft}
        onChange={(e) => setDraft(e.target.value)}
        inputProps={{ inputMode: "numeric", min: setting.min, max: setting.max }}
        error={silenceDaysProblem(draft, setting) !== null}
        helperText={`${setting.min} to ${setting.max} days; shipped value ${setting.default}`} />
      <M3Button emphasis="text" onClick={() => setDraft(String(setting.default))}>Use the shipped value</M3Button>
    </EventTriggerWriteDialog>
  );
}

/**
 * "Silent source notice" (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00 "configurable, not constant"): after how
 * many days without a policy-install event the unit rows above show their informational notice. The value, its shipped default
 * and its bounds are the server's; only a security_admin (`may_write` from the server) sees the edit control. A failed read is
 * UNKNOWN, never the shipped value presented as stored.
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
    <Card role="region" aria-label="Silent source notice" data-testid="event-trigger-silence" sx={CARD_SX}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Silent source notice</Typography>
          <Box sx={{ flex: 1 }} />
          {setting?.may_write === true
            ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setEditing(true); }}>Change the notice days</M3Button> : null}
        </Stack>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="silence-caption">{SILENCE_CAPTION}</Typography>
        {problem ? <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="silence-problem">{problem}</Typography> : null}
        {!problem && !setting ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>Reading the silent-source notice setting…</Typography> : null}
        {setting ? (
          <>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid="silence-value">{`${setting.silence_days.toLocaleString("en-US")} days`}</Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-facts">
              {`Shipped value ${setting.default} days; allowed ${setting.min} to ${setting.max} days. `
                + (setting.source === "DEFAULT" ? "No value is stored: the shipped value applies." : "A stored value applies.")}
            </Typography>
            {setting.source === "STORED" && setting.updated_at
              ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>Stored value updated <Timestamp at={setting.updated_at} now={now} /></Typography> : null}
            {!setting.may_write ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-read-only">{SILENCE_READ_ONLY}</Typography> : null}
          </>
        ) : null}
        {notice?.warning ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid="silence-warning">{notice.warning}</Typography> : null}
        {notice && !notice.changed ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="silence-unchanged">The notice already had this value; nothing was changed.</Typography> : null}
      </Stack>
      {editing && setting ? (
        <EditSilenceDialog setting={setting} onClose={() => setEditing(false)}
          onSaved={(answer) => { setEditing(false); setNotice(answer); reread(); }} />
      ) : null}
    </Card>
  );
}
