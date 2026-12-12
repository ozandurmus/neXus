import { useCallback, useEffect, useRef, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getEventTriggerCounterRetention,
  getEventTriggerEventRetention,
  putEventTriggerCounterRetention,
  putEventTriggerEventRetention,
  type EventTriggerRetentionAnswer,
  type EventTriggerRetentionSetting,
} from "../../../auth/eventTriggerRetentionApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";
import { EventTriggerWriteDialog } from "./EventTriggerWriteDialog";
import {
  COUNTER_RETENTION_WORDS,
  EVENT_RETENTION_WORDS,
  RETENTION_READ_ONLY,
  describeRetentionDays,
  describeRetentionReadError,
  readRetentionSetting,
  retentionDaysProblem,
  retentionFieldsProblem,
  withClosedSentence,
  type RetentionWords,
} from "./eventTriggerRetentionModel";

const CARD_SX = { p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` } as const;

interface SavedNotice { readonly changed: boolean; readonly warning: string | null }

interface RetentionApi {
  readonly get: () => Promise<EventTriggerRetentionAnswer>;
  readonly put: (body: { readonly days: number; readonly reason: string }) => Promise<EventTriggerRetentionAnswer>;
}

const EVENT_API: RetentionApi = { get: getEventTriggerEventRetention, put: putEventTriggerEventRetention };
const COUNTER_API: RetentionApi = { get: getEventTriggerCounterRetention, put: putEventTriggerCounterRetention };

function EditRetentionDialog({ words, api, setting, onClose, onSaved }: {
  readonly words: RetentionWords;
  readonly api: RetentionApi;
  readonly setting: EventTriggerRetentionSetting;
  readonly onClose: () => void;
  /** Called with the server's PUT answer after a save; the caller re-reads the setting. */
  readonly onSaved: (answer: SavedNotice) => void;
}) {
  const [draft, setDraft] = useState(String(setting.days));
  const saved = useRef<SavedNotice>({ changed: false, warning: null });
  const problem = retentionFieldsProblem(draft, setting);
  return (
    <EventTriggerWriteDialog title={words.dialogTitle} submitLabel="Save" fieldsProblem={problem}
      onSubmit={async (reason) => {
        try {
          const answer = await api.put({ days: Number(draft.trim()), reason });
          saved.current = {
            changed: answer?.changed !== false,
            warning: typeof answer?.warning === "string" && answer.warning ? answer.warning : null,
          };
          return answer;
        } catch (err) {
          throw withClosedSentence(err, words);
        }
      }}
      onDone={() => onSaved(saved.current)} onClose={onClose}
      footnote={<Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{words.caption}</Typography>}>
      <TextField label={words.fieldLabel} size="small" fullWidth value={draft}
        onChange={(e) => setDraft(e.target.value)}
        inputProps={{ inputMode: "numeric", min: setting.min, max: setting.max }}
        error={retentionDaysProblem(draft, setting) !== null}
        helperText={`${setting.min} to ${setting.max} days; shipped value ${setting.default}`} />
      <M3Button emphasis="text" onClick={() => setDraft(String(setting.default))}>Use the shipped value</M3Button>
    </EventTriggerWriteDialog>
  );
}

/**
 * One retention setting (PO decision record 2026-12-02 section 2.1; PO rule 2026-12-02 01:00): the effective days, whether the
 * shipped value applies, the allowed range and the last change. The value, its shipped default and its bounds are the server's;
 * only a security_admin (`may_write` from the server, never the aiview persona) sees the edit control. A failed read is UNKNOWN,
 * never the shipped value presented as stored. A lowered window answers a plain warning, shown verbatim; it is never a refusal.
 */
function RetentionCard({ words, api, now }: { readonly words: RetentionWords; readonly api: RetentionApi; readonly now?: Date }) {
  const [setting, setSetting] = useState<EventTriggerRetentionSetting | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [notice, setNotice] = useState<SavedNotice | null>(null);
  const [attempt, setAttempt] = useState(0);
  const p = words.idPrefix;

  useEffect(() => {
    let cancelled = false;
    api.get()
      .then((answer) => {
        if (cancelled) return;
        const read = readRetentionSetting(answer, words);
        if (read === null) { setProblem(words.malformed); setSetting(null); }
        else { setSetting(read); setProblem(null); }
      })
      .catch((err: unknown) => { if (!cancelled) { setProblem(describeRetentionReadError(err, words)); setSetting(null); } });
    return () => { cancelled = true; };
  }, [attempt, api, words]);
  const reread = useCallback(() => setAttempt((n) => n + 1), []);

  return (
    <Card role="region" aria-label={words.title} data-testid={words.testId} sx={CARD_SX}>
      <Stack spacing={1}>
        <Stack direction="row" spacing={1.25} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>{words.title}</Typography>
          <Box sx={{ flex: 1 }} />
          {setting?.may_write === true
            ? <M3Button emphasis="outlined" onClick={() => { setNotice(null); setEditing(true); }}>{words.changeButton}</M3Button> : null}
          {problem ? <M3Button emphasis="text" onClick={() => { setProblem(null); reread(); }}>Retry</M3Button> : null}
        </Stack>
        <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid={`${p}-caption`}>{words.caption}</Typography>
        {problem ? <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid={`${p}-problem`}>{problem}</Typography> : null}
        {!problem && !setting ? <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>{`Reading the ${words.title.toLowerCase()} setting…`}</Typography> : null}
        {setting ? (
          <>
            <Typography sx={{ ...TYPE.mono, color: m3.onSurface }} data-testid={`${p}-value`}>{describeRetentionDays(setting.days)}</Typography>
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid={`${p}-facts`}>
              {`Shipped value ${setting.default} days; allowed ${setting.min} to ${setting.max} days. `
                + (setting.source === "DEFAULT" ? "No value is stored: the shipped value applies." : "A stored value applies.")}
            </Typography>
            {setting.source === "STORED" && setting.updated_at
              ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid={`${p}-updated`}>Stored value updated <Timestamp at={setting.updated_at} now={now} /></Typography> : null}
            {!setting.may_write ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid={`${p}-read-only`}>{RETENTION_READ_ONLY}</Typography> : null}
          </>
        ) : null}
        {notice?.warning ? <Typography sx={{ ...TYPE.body, fontWeight: 600, color: m3.onSurface }} role="status" data-testid={`${p}-warning`}>{notice.warning}</Typography> : null}
        {notice && !notice.changed ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid={`${p}-unchanged`}>The setting already had this value; nothing was changed.</Typography> : null}
      </Stack>
      {editing && setting ? (
        <EditRetentionDialog words={words} api={api} setting={setting} onClose={() => setEditing(false)}
          onSaved={(answer) => { setEditing(false); setNotice(answer); reread(); }} />
      ) : null}
    </Card>
  );
}

export const EventTriggerEventRetentionCard = ({ now }: { readonly now?: Date }) =>
  <RetentionCard words={EVENT_RETENTION_WORDS} api={EVENT_API} now={now} />;

export const EventTriggerCounterRetentionCard = ({ now }: { readonly now?: Date }) =>
  <RetentionCard words={COUNTER_RETENTION_WORDS} api={COUNTER_API} now={now} />;

/** The two retention settings, one card each, mounted together on the Event trigger screen. */
export function EventTriggerRetentionCards({ now }: { readonly now?: Date }) {
  return (
    <Stack spacing={2} data-testid="event-trigger-retention">
      <EventTriggerEventRetentionCard now={now} />
      <EventTriggerCounterRetentionCard now={now} />
    </Stack>
  );
}
