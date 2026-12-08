import { useEffect, useState } from "react";
import { Alert, Stack, TextField, Typography } from "@mui/material";
import { M3Button } from "../../ui-kit/M3Widgets";
import {
  getReportSettings, reportSettingsError, setReportRetentionDays, type ReportSettings,
} from "../../modules/reporting/reportSettingsApi";

/**
 * "Keep generated files for N days" (REPORTS_R1_CONTRACT.md A3, amendment 2026-12-05). A Security Admin (the server's
 * `can_write`) gets the input with the server's bounds and a Save; everyone else gets the stored value as text. A change
 * reaches only files generated afterwards, and the control says so. When the settings cannot be read the control shows
 * nothing: the History sentence then uses the catalogue's own `retention_days`.
 */
export function ReportRetentionControl({ onDays, onSaved }: {
  readonly onDays: (days: number) => void; readonly onSaved: () => void;
}) {
  const [settings, setSettings] = useState<ReportSettings | null>(null);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [warning, setWarning] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);

  useEffect(() => {
    let cancelled = false;
    getReportSettings().then(
      s => { if (cancelled) return; setSettings(s); setText(String(s.retention_days)); onDays(s.retention_days); },
      () => undefined);
    return () => { cancelled = true; };
    // onDays only reports the value upwards; the settings are read once per mount.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  if (!settings) return null;
  const { min_days: min, max_days: max } = settings;
  const parsed = /^[0-9]{1,9}$/.test(text.trim()) ? Number(text.trim()) : null;
  const inRange = parsed !== null && parsed >= min && parsed <= max;
  const changed = parsed !== settings.retention_days;
  const bounds = `${min} to ${max} days, default ${settings.default_days}`;
  const stored = "Files already stored keep the expiry they were created with.";

  if (!settings.can_write) {
    return <Typography variant="caption" data-report-retention-readonly>
      Generated files are kept for {settings.retention_days} days ({bounds}). Changing this needs the Security Admin role.</Typography>;
  }

  const save = () => {
    if (!inRange || parsed === null) return;
    setBusy(true); setError(null); setWarning(null); setSaved(false);
    setReportRetentionDays(parsed).then(
      s => {
        setSettings(s); setText(String(s.retention_days)); onDays(s.retention_days);
        setWarning(s.warning ?? null); setSaved(true); setBusy(false); onSaved();
      },
      (e: unknown) => { setError(reportSettingsError(e)); setBusy(false); });
  };

  return (
    <Stack spacing={1} data-report-retention-control>
      <Stack direction="row" spacing={1} alignItems="flex-start" flexWrap="wrap" useFlexGap>
        <TextField label="Keep generated files for N days" size="small" type="number" value={text} sx={{ width: 240 }}
          disabled={busy} error={text !== "" && !inRange}
          helperText={text !== "" && !inRange ? `A whole number from ${min} to ${max}.` : bounds}
          inputProps={{ min, max, step: 1 }}
          onChange={e => { setText(e.target.value); setSaved(false); }} />
        <M3Button emphasis="filled" onClick={save} disabled={busy || !inRange || !changed}>Save</M3Button>
        <Typography variant="caption" sx={{ alignSelf: "center" }} data-report-retention-current>
          Currently {settings.retention_days} days. {stored}</Typography>
      </Stack>
      {error && <Alert severity="error" data-report-retention-error>{error}</Alert>}
      {warning && <Alert severity="warning" data-report-retention-warning>{warning}</Alert>}
      {saved && !warning && <Typography variant="caption" role="status" data-report-retention-saved>Saved.</Typography>}
    </Stack>
  );
}
