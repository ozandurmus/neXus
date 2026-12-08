import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import type { ApiError } from "../../../auth/apiClient";
import {
  getOverviewAttentionSettings,
  saveOverviewAttentionSettings,
  type AttentionSettingValues,
  type OverviewAttentionSettingsView,
} from "../../../auth/overviewAttentionSettingsApi";

export const OVERVIEW_ATTENTION_EXPLANATION =
  "The Home attention list names devices by three thresholds. Change them here; the list prints the number in force and picks the new value up on its next load.";

type Key = keyof AttentionSettingValues;

interface Field {
  readonly key: Key;
  readonly label: string;
  readonly help: (v: OverviewAttentionSettingsView) => string;
}

const days = (n: number) => `${n} ${n === 1 ? "day" : "days"}`;

const FIELDS: readonly Field[] = [
  { key: "backup_stale_days", label: "Backup too old after (days)",
    help: (v) => `A backup target whose newest backup is older than this is listed. ${v.min.backup_stale_days} to ${v.max.backup_stale_days} days, default ${days(v.defaults.backup_stale_days)}.` },
  { key: "license_soon_days", label: "License ends soon within (days)",
    help: (v) => `A license or subscription ending within this many days is listed as soon; the next band runs from one day more up to 60 days, the Lifecycle screen's own "within 60 days" window, which is not a setting. `
      + `${v.min.license_soon_days} to ${v.max.license_soon_days} days, default ${days(v.defaults.license_soon_days)}.` },
  { key: "change_window_days", label: "Change look-back (days)",
    help: (v) => `Changes without a known actor are looked for this many days back. ${v.min.change_window_days} to ${v.max.change_window_days} days, default ${days(v.defaults.change_window_days)}; `
      + `the Changes screen's own longest range limits it.` },
];

function problemsOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { problems?: string[]; message?: string; code?: string; error?: string };
  if (typeof body.message === "string") return { message: body.message, code: body.code ?? null };
  if (body.problems?.length) return { message: body.problems.join("; "), code: body.code ?? null };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code: body.code ?? body.error ?? null };
}

/** A whole number of days inside the server's range; anything else is explained next to the field and never sent. */
function parsed(text: string, min: number, max: number): number | null {
  if (!/^[0-9]{1,4}$/.test(text.trim())) return null;
  const n = Number(text.trim());
  return n >= min && n <= max ? n : null;
}

const textsOf = (v: OverviewAttentionSettingsView): Record<Key, string> => ({
  backup_stale_days: String(v.backup_stale_days), license_soon_days: String(v.license_soon_days), change_window_days: String(v.change_window_days),
});

/**
 * Administration › Home attention: the three thresholds of the Home attention list (`GET/PUT
 * /api/v2/overview/attention-settings`; CLI `overview-attention-settings` / `overview-attention-settings-set`). The edit
 * controls appear only when the server says this session may write (`can_write`); everyone else reads the values as text.
 */
export function OverviewAttentionSettingsPanel() {
  const [view, setView] = useState<OverviewAttentionSettingsView | null>(null);
  const [texts, setTexts] = useState<Record<Key, string> | null>(null);
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<{ message: string; code: string | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setLoadError(null);
    getOverviewAttentionSettings().then((s) => { setView(s); setTexts(textsOf(s)); }).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(problemsOf(e));
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) {
    return <RestrictedPanel area="Home attention thresholds" role="Security Admin"
      nextStep="A Security Admin changes these settings here or with the CLI (overview-attention-settings-set)." />;
  }
  if (loadError) {
    return <StatePanel variant="error" title="Home attention settings could not be read" body={loadError.message} code={loadError.code}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!view || !texts) return <Typography sx={{ p: 3 }} role="status">Loading Home attention settings…</Typography>;

  const values = FIELDS.map((f) => ({ f, n: parsed(texts[f.key], view.min[f.key], view.max[f.key]) }));
  const allValid = values.every((x) => x.n !== null);
  const changed = values.some((x) => x.n !== null && x.n !== view[x.f.key]);
  const atDefaults = FIELDS.every((f) => view[f.key] === view.defaults[f.key]);
  const persist = async (body: Partial<AttentionSettingValues>) => {
    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const next = await saveOverviewAttentionSettings(body);
      setView(next);
      setTexts(textsOf(next));
      setNotice(`Saved. The Home list names backups older than ${days(next.backup_stale_days)}, licenses ending within ${days(next.license_soon_days)} and changes of the last ${days(next.change_window_days)}; it picks the new values up on its next load.`);
    } catch (e) {
      setSaveError(problemsOf(e));
    } finally {
      setBusy(false);
    }
  };
  const save = () => {
    if (!allValid) return;
    const body: Partial<AttentionSettingValues> = {};
    for (const { f, n } of values) body[f.key] = n as number;
    void persist(body);
  };

  return (
    <Stack spacing={2} sx={{ maxWidth: 900 }}>
      <Card variant="outlined"><CardContent><Stack spacing={2}>
        <Box>
          <Typography variant="h6" component="h3">Home attention</Typography>
          <Typography variant="body2" color="text.secondary" data-testid="overview-attention-explanation">{OVERVIEW_ATTENTION_EXPLANATION}</Typography>
          <Typography variant="body2" color="text.secondary">
            The same values are read with the CLI command overview-attention-settings and changed with overview-attention-settings-set.
          </Typography>
        </Box>
        <Typography variant="body1" data-testid="overview-attention-current">
          In force: backups older than <strong>{days(view.backup_stale_days)}</strong>, licenses ending within <strong>{days(view.license_soon_days)}</strong>,
          changes of the last <strong>{days(view.change_window_days)}</strong>
          {atDefaults ? " (the defaults)" : ""}
        </Typography>
        <Typography variant="caption" color="text.secondary" data-testid="overview-attention-last-changed">
          {view.updated_at ? <>Last changed <Timestamp at={view.updated_at} /></> : "Never changed: the defaults apply."}
        </Typography>
        {view.can_write ? (
          <Stack spacing={1.5}>
            {values.map(({ f, n }) => (
              <TextField key={f.key} label={f.label} type="number" size="small" value={texts[f.key]}
                onChange={(e) => { setTexts({ ...texts, [f.key]: e.target.value }); setNotice(null); setSaveError(null); }}
                inputProps={{ min: view.min[f.key], max: view.max[f.key], step: 1 }}
                error={n === null}
                helperText={n === null ? `Enter a whole number of days from ${view.min[f.key]} to ${view.max[f.key]}. ${f.help(view)}` : f.help(view)}
                sx={{ maxWidth: 560 }} />
            ))}
            <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5}>
              <M3Button emphasis="filled" disabled={busy || !allValid || !changed} onClick={save}>{busy ? "Saving…" : "Save"}</M3Button>
              <M3Button emphasis="outlined" disabled={busy || atDefaults} onClick={() => void persist({ ...view.defaults })}>
                Reset to defaults
              </M3Button>
            </Stack>
          </Stack>
        ) : (
          <Stack spacing={0.5}>
            {FIELDS.map((f) => <Typography key={f.key} variant="body2" color="text.secondary">{f.help(view)}</Typography>)}
            <Typography role="status" variant="body2">
              Read-only: changing these settings needs the Security Admin role. This account can read the values but not change them.
            </Typography>
          </Stack>
        )}
      </Stack></CardContent></Card>
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {saveError && <StatePanel variant="error" announce="status" title="Not saved" body={saveError.message} code={saveError.code} />}
    </Stack>
  );
}
