import { useCallback, useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../../auth/apiClient";
import {
  getChangeFeedSettings, saveChangeFeedSettings, type ChangeFeedSettings, type ChangeFeedSettingsChange, type ChangeFeedSettingsKey,
} from "../../../auth/changeFeedSettingsApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";

function messageOf(err: unknown): string {
  const e = err as ApiError | undefined;
  const message = (e?.body as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && message ? message : `The change was not saved: the request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}

/** The whole number the text holds, or null for anything else (empty, a fraction, a sign, letters). */
function wholeNumber(text: string): number | null {
  return /^[0-9]{1,6}$/.test(text.trim()) ? Number(text.trim()) : null;
}

type Key = ChangeFeedSettingsKey;

interface Field {
  readonly key: Key;
  readonly label: string;
  readonly unit: "hours" | "days";
  /** The short unit in the "Use the default" button. */
  readonly short: "h" | "d";
  readonly min: number;
  readonly max: number;
  readonly fallback: number;
  readonly sentence: string;
}

function fieldsOf(view: ChangeFeedSettings): readonly Field[] {
  return [
    { key: "stale_after_hours", label: "Stale after (hours)", unit: "hours", short: "h", min: view.min_hours, max: view.max_hours, fallback: view.default_hours,
      sentence: "A device whose newest successful configuration read is older than this is named on the Changes screen as possibly hiding changes. The daily configuration read runs at 00:00." },
    { key: "default_range_hours", label: "Default range (hours)", unit: "hours", short: "h", min: view.range_min.default_range_hours, max: view.range_max.default_range_hours,
      fallback: view.range_defaults.default_range_hours,
      sentence: "The Changes screen opens on the last this-many hours. It may not be longer than the longest range." },
    { key: "max_range_days", label: "Longest range (days)", unit: "days", short: "d", min: view.range_min.max_range_days, max: view.range_max.max_range_days,
      fallback: view.range_defaults.max_range_days,
      sentence: `A request for a longer range is refused. The feed was built and measured for ${view.range_max.max_range_days} days, so this can be shortened, not lengthened.` },
    { key: "failure_lookback_days", label: "Failed-read look-back (days)", unit: "days", short: "d", min: view.range_min.failure_lookback_days, max: view.range_max.failure_lookback_days,
      fallback: view.range_defaults.failure_lookback_days,
      sentence: "A failed configuration read is looked for this far back; an older failure is not shown on the Changes screen." },
  ];
}

const valueOf = (view: ChangeFeedSettings, key: Key): number => view[key];

/**
 * Administration > Notifications and logging > Change tracking (`GET/PUT /api/v2/changes/settings`): how many hours the newest
 * successful configuration read of a device may age before the Changes screen names it as possibly hiding changes, the range
 * the Changes screen opens on, the longest range it serves and how far back failed configuration reads are looked for. The
 * Changes screen follows the stored values through its own answers. The write is security_admin and audited and sends only the
 * values that changed; anyone else reads the values as text. CLI: `nexus change-feed-settings` and
 * `change-feed-settings-set <key>=N|default ...`.
 */
export function ChangeFeedSettingsPanel() {
  const [saved, setSaved] = useState<ChangeFeedSettings | null>(null);
  const [texts, setTexts] = useState<Partial<Record<Key, string>>>({});
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [notice, setNotice] = useState(false);
  const [busy, setBusy] = useState(false);

  const adopt = (view: ChangeFeedSettings) => {
    setSaved(view);
    setTexts(Object.fromEntries(fieldsOf(view).map((f) => [f.key, String(valueOf(view, f.key))])));
  };

  const load = useCallback(() => {
    setLoadError(null);
    getChangeFeedSettings().then(adopt).catch((e) => {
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

  const fields = fieldsOf(saved);
  const parsed = (f: Field): number | null => {
    const n = wholeNumber(texts[f.key] ?? "");
    return n !== null && n >= f.min && n <= f.max ? n : null;
  };
  const rangeWords = (f: Field) => `Whole ${f.unit}, ${f.min} to ${f.max}.`;
  const allValid = fields.every((f) => parsed(f) !== null);
  // Only the keys whose number differs from the stored one are sent.
  const changed: ChangeFeedSettingsChange = Object.fromEntries(
    fields.flatMap((f) => { const n = parsed(f); return n !== null && n !== valueOf(saved, f.key) ? [[f.key, n] as const] : []; }));
  const anyChange = Object.keys(changed).length > 0;

  const store = async (change: ChangeFeedSettingsChange) => {
    setBusy(true);
    setNotice(false);
    setProblem(null);
    try {
      adopt(await saveChangeFeedSettings(change));
      setNotice(true);
    } catch (e) {
      setProblem(messageOf(e));
    } finally {
      setBusy(false);
    }
  };

  const sourceWords = (source: "DEFAULT" | "SETTING") => (source === "SETTING" ? "set by an administrator" : "the default, not changed by anyone");

  return (
    <Card variant="outlined" data-testid="change-feed-settings">
      <CardContent>
        <Stack spacing={2}>
          <Typography variant="h6" component="h2">Change tracking</Typography>
          <Typography variant="body1" data-testid="change-feed-current">
            Now: {saved.stale_after_hours} hours ({sourceWords(saved.source)}).
          </Typography>
          <Typography variant="body1" data-testid="change-feed-range-current">
            Now: default range {saved.default_range_hours} hours, longest range {saved.max_range_days} days, failed-read look-back{" "}
            {saved.failure_lookback_days} days ({sourceWords(saved.range_source)}).
          </Typography>
          {fields.map((f) => {
            const n = parsed(f);
            const same = valueOf(saved, f.key) === f.fallback;
            return (
              <Stack key={f.key} spacing={0.75} data-testid={`change-feed-field-${f.key}`}>
                <Typography variant="body2" color="text.secondary">{f.sentence}</Typography>
                {saved.can_write ? (
                  <Stack direction="row" spacing={1} alignItems="flex-start">
                    <TextField label={f.label} size="small" type="number" value={texts[f.key] ?? ""}
                      onChange={(e) => { setNotice(false); setTexts((t) => ({ ...t, [f.key]: e.target.value })); }}
                      error={n === null} helperText={n !== null ? rangeWords(f) : `${rangeWords(f)} The value is not valid yet.`}
                      inputProps={{ min: f.min, max: f.max, step: 1 }} sx={{ maxWidth: 260 }} />
                    <M3Button emphasis="outlined" disabled={busy || same}
                      onClick={() => void store({ [f.key]: f.fallback })}>
                      Use the default {f.fallback} {f.short}
                    </M3Button>
                  </Stack>
                ) : (
                  <Typography variant="body2" color="text.secondary" data-testid={`change-feed-read-only-${f.key}`}>
                    {f.label}: {valueOf(saved, f.key)}. {rangeWords(f)}
                  </Typography>
                )}
              </Stack>
            );
          })}
          {!saved.can_write ? (
            <Typography variant="body2" color="text.secondary" data-testid="change-feed-read-only">
              Only a Security Admin can change these values.
            </Typography>
          ) : null}
          {saved.updated_at ? (
            <Typography variant="caption" color="text.secondary">
              Last changed <Timestamp at={saved.updated_at} />
            </Typography>
          ) : null}
          {problem ? <Alert severity="error" data-testid="change-feed-problem">{problem}</Alert> : null}
          {notice ? <Alert severity="success" data-testid="change-feed-saved">Saved. The Changes screen uses it at its next read.</Alert> : null}
          {saved.can_write ? (
            <Stack direction="row" spacing={1}>
              <M3Button emphasis="filled" disabled={busy || !allValid || !anyChange} onClick={() => void store(changed)}>
                Save
              </M3Button>
            </Stack>
          ) : null}
        </Stack>
      </CardContent>
    </Card>
  );
}
