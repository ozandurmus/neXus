import { useEffect, useState } from "react";
import { Alert, Box, Button, FormControlLabel, Stack, Switch, TextField, Typography } from "@mui/material";

import { getCutoverSettings, putCutoverSettings, type CutoverSettings, type CutoverSettingsInput } from "../../auth/adminApi";
import { ROLE_LOCK_LABEL } from "../../shell/actionAccess";
import { formatStamp } from "../../shell/time";
import { m3 } from "../../theme/m3Theme";
import { cutoverFailureText } from "./cutoverErrors";

/** The sentence shown before a LOWER value is saved (PO 2026-12-02: warn, do not refuse). */
export const lowerRetentionWarning = (days: number) =>
  `Flow rows of assessments older than ${days} days are removed at the next hourly pass; verdicts and counts are kept; removed rows cannot be restored, and raising the value later does not bring them back.`;

/** The server's fixed refusal sentence when it sent one (it names the range, never the input); otherwise the common failure words. */
function failureText(failure: unknown): string {
  const body = (failure as { body?: { message?: unknown } } | null)?.body;
  return typeof body?.message === "string" && body.message.trim() ? body.message : cutoverFailureText(failure, "The retention setting could not be saved.");
}

/**
 * Retention card of the cutover screen (PO 2026-12-02 configurable-not-constant; ACI design 4.8, PO record 2026-11-14 Q7).
 * Shows how long the flow rows of an assessment are kept and whether the hourly pass removing them runs. A security_admin
 * (the server says so in {@code can_write}) can change both; every other role reads the values. Lowering the days asks for
 * a confirmation sentence first; raising needs none. Nothing here is decided in the browser: the range, the default and
 * the answer are the server's.
 */
export function CutoverRetentionCard() {
  const [settings, setSettings] = useState<CutoverSettings | null>(null);
  const [failure, setFailure] = useState("");
  const [days, setDays] = useState(""), [enabled, setEnabled] = useState(true);
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [saved, setSaved] = useState(false);
  const [confirming, setConfirming] = useState(false);

  const adopt = (next: CutoverSettings) => { setSettings(next); setDays(String(next.flow_retention_days)); setEnabled(next.retention_enabled); };
  useEffect(() => {
    let active = true;
    getCutoverSettings().then((next) => { if (active) adopt(next); })
      .catch((cause) => { if (active) setFailure(cutoverFailureText(cause, "The retention setting could not be read.")); });
    return () => { active = false; };
  }, []);

  if (failure) return <Box data-fact="retention-card" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, px: 2, py: 1.5, mb: 2 }}>
    <Typography variant="subtitle1" component="h2">Retention</Typography>
    <Typography variant="body2" data-fact="retention-unreadable" sx={{ color: m3.onSurfaceVar }}>Retention is UNKNOWN: {failure}</Typography>
  </Box>;
  if (settings === null) return <Box data-fact="retention-card" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, px: 2, py: 1.5, mb: 2 }}>
    <Typography variant="subtitle1" component="h2">Retention</Typography>
    <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>Reading the retention setting…</Typography>
  </Box>;

  const { min_flow_retention_days: min, max_flow_retention_days: max, default_flow_retention_days: fallback } = settings;
  const parsed = /^[0-9]{1,5}$/.test(days.trim()) ? Number(days.trim()) : null;
  const daysValid = parsed !== null && parsed >= min && parsed <= max;
  const daysChanged = daysValid && parsed !== settings.flow_retention_days;
  const enabledChanged = enabled !== settings.retention_enabled;
  const lowering = daysChanged && parsed < settings.flow_retention_days;

  const save = async () => {
    const input: CutoverSettingsInput = {};
    if (daysChanged) input.flow_retention_days = parsed;
    if (enabledChanged) input.retention_enabled = enabled;
    setBusy(true); setError(""); setSaved(false);
    try { adopt(await putCutoverSettings(input)); setSaved(true); setConfirming(false); }
    catch (cause) { setError(failureText(cause)); setConfirming(false); }
    finally { setBusy(false); }
  };
  const submit = () => { if (lowering) setConfirming(true); else void save(); };

  return <Box component="section" aria-label="Retention" data-fact="retention-card"
    sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, px: 2, py: 1.5, mb: 2 }}>
    <Typography variant="subtitle1" component="h2">Retention</Typography>
    <Typography variant="body2" data-fact="retention-live">
      Flow rows of an assessment are kept for <strong>{settings.flow_retention_days} days</strong> after it is created
      (default {fallback} days, allowed {min} to {max}). The assessment, its verdict and its counts are kept.
    </Typography>
    <Typography variant="body2" data-fact="retention-switch" sx={{ color: m3.onSurfaceVar }}>
      {!settings.deployment_enabled
        ? "The hourly removal is switched off for this deployment, whatever is stored here."
        : settings.retention_enabled ? "The hourly removal of expired flow rows is on." : "The hourly removal of expired flow rows is switched off; no flow row is removed until it is switched on again."}
      {settings.source === "DEFAULT" ? " No value is stored: the default applies." : ""}
      {settings.updated_at ? ` Last changed ${formatStamp(settings.updated_at)}.` : ""}
    </Typography>
    {settings.can_write ? <Box component="form" aria-label="Change retention" onSubmit={(e) => { e.preventDefault(); submit(); }} sx={{ mt: 1.5 }}>
      <Stack direction="row" gap={2} alignItems="center" flexWrap="wrap">
        <TextField label="Flow retention (days)" type="number" size="small" value={days} disabled={busy}
          error={days !== "" && !daysValid} inputProps={{ min, max, step: 1 }}
          helperText={days !== "" && !daysValid ? `A whole number from ${min} to ${max}.` : `${min} to ${max}; default ${fallback}`}
          onChange={(e) => { setDays(e.target.value); setSaved(false); setConfirming(false); }} />
        <FormControlLabel label="Remove expired flow rows every hour" control={<Switch checked={enabled} disabled={busy}
          onChange={(e) => { setEnabled(e.target.checked); setSaved(false); }} />} />
        <Button type="submit" variant="contained" disabled={busy || confirming || !daysValid || (!daysChanged && !enabledChanged)}>Save retention</Button>
      </Stack>
      {confirming && <Alert severity="warning" data-fact="retention-confirm" sx={{ mt: 1.5 }}
        action={<Stack direction="row" gap={1}>
          <Button color="inherit" size="small" disabled={busy} onClick={() => void save()}>Lower to {parsed} days</Button>
          <Button color="inherit" size="small" disabled={busy} onClick={() => setConfirming(false)}>Cancel</Button>
        </Stack>}>{lowerRetentionWarning(parsed ?? settings.flow_retention_days)}</Alert>}
      {error && <Alert severity="error" data-fact="retention-error" sx={{ mt: 1.5 }}>{error}</Alert>}
      {saved && <Typography variant="body2" role="status" data-fact="retention-saved" sx={{ mt: 1 }}>Retention saved.</Typography>}
    </Box> : <Typography variant="caption" display="block" data-fact="retention-role-lock" sx={{ color: m3.onSurfaceVar, mt: 0.5 }}>{ROLE_LOCK_LABEL}</Typography>}
  </Box>;
}
