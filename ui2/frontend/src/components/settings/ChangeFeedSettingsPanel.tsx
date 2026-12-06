import { useCallback, useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../auth/apiClient";
import { getChangeFeedSettings, saveChangeFeedSettings, type ChangeFeedSettings } from "../../auth/changeFeedSettingsApi";
import { M3Button } from "../../shell/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../shell/States";
import { Timestamp } from "../../shell/Timestamp";

function messageOf(err: unknown): string {
  const e = err as ApiError | undefined;
  const message = (e?.body as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && message ? message : `The change was not saved: the request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}

/** The whole number the text holds, or null for anything else (empty, a fraction, a sign, letters). */
function wholeHours(text: string): number | null {
  return /^[0-9]{1,6}$/.test(text.trim()) ? Number(text.trim()) : null;
}

/**
 * Administration > Notifications and logging > Change tracking (`GET/PUT /api/v2/changes/settings`): how many hours the newest
 * successful configuration read of a device may age before the Changes screen names it as possibly hiding changes. The
 * Changes screen follows the stored value through its own answer. The write is security_admin and audited; anyone else
 * reads the value as text. CLI: `nexus change-feed-settings` and `change-feed-settings-set stale_after_hours=N|default`.
 */
export function ChangeFeedSettingsPanel() {
  const [saved, setSaved] = useState<ChangeFeedSettings | null>(null);
  const [text, setText] = useState("");
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState(false);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setLoadError(null);
    getChangeFeedSettings().then((view) => { setSaved(view); setText(String(view.stale_after_hours)); }).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(messageOf(e));
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) return <RestrictedPanel area="Change tracking" role="Security Admin" />;
  if (loadError) {
    return <StatePanel variant="error" title="The change tracking setting could not be read" body={loadError}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!saved) return <Typography sx={{ p: 3 }} role="status">Loading change tracking setting…</Typography>;

  const hours = wholeHours(text);
  const inRange = hours !== null && hours >= saved.min_hours && hours <= saved.max_hours;
  const rangeWords = `Whole hours, ${saved.min_hours} to ${saved.max_hours}.`;

  const store = async (value: number) => {
    setBusy(true);
    setNotice(false);
    setProblem(null);
    try {
      const view = await saveChangeFeedSettings(value);
      setSaved(view);
      setText(String(view.stale_after_hours));
      setNotice(true);
    } catch (e) {
      setProblem(messageOf(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card variant="outlined" data-testid="change-feed-settings">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h2">Change tracking</Typography>
          <Typography variant="body2" color="text.secondary">
            A device whose newest successful configuration read is older than this is named on the Changes screen as possibly
            hiding changes. The daily configuration read runs at 00:00.
          </Typography>
          <Typography variant="body1" data-testid="change-feed-current">
            Now: {saved.stale_after_hours} hours ({saved.source === "SETTING" ? "set by an administrator" : "the default, not changed by anyone"}).
          </Typography>
          {saved.can_write ? (
            <TextField label="Stale after (hours)" size="small" type="number" value={text}
              onChange={(e) => { setNotice(false); setText(e.target.value); }}
              error={!inRange} helperText={inRange ? rangeWords : `${rangeWords} The value is not valid yet.`}
              inputProps={{ min: saved.min_hours, max: saved.max_hours, step: 1 }} sx={{ maxWidth: 240 }} />
          ) : (
            <Typography variant="body2" color="text.secondary" data-testid="change-feed-read-only">
              Only a Security Admin can change this value. {rangeWords}
            </Typography>
          )}
          {saved.updated_at ? (
            <Typography variant="caption" color="text.secondary">
              Last changed <Timestamp at={saved.updated_at} />
            </Typography>
          ) : null}
          {problem ? <Alert severity="error" data-testid="change-feed-problem">{problem}</Alert> : null}
          {notice ? <Alert severity="success" data-testid="change-feed-saved">Saved. The Changes screen uses it at its next read.</Alert> : null}
          {saved.can_write ? (
            <Stack direction="row" spacing={1}>
              <M3Button emphasis="filled" disabled={busy || !inRange || hours === saved.stale_after_hours}
                onClick={() => { if (hours !== null) void store(hours); }}>
                Save
              </M3Button>
              <M3Button emphasis="outlined" disabled={busy || saved.stale_after_hours === saved.default_hours}
                onClick={() => void store(saved.default_hours)}>
                Use the default {saved.default_hours} h
              </M3Button>
            </Stack>
          ) : null}
        </Stack>
      </CardContent>
    </Card>
  );
}
