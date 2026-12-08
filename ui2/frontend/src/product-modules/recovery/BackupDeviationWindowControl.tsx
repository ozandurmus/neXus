import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { getBackupDeviationSettings, putBackupDeviationWindowDays, type BackupDeviationSettings } from "../../modules/backup/deviationSettingsApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { m3 } from "../../theme/m3Theme";

/** The one sentence under the control: what the window does. */
export const WINDOW_SENTENCE =
  "A device is compared when it has two configuration reads inside this window; a longer window shows older major changes and counts more devices as compared.";

/** The days the input holds, or `null` when it is not a whole number in range. */
export function parseWindowDays(text: string, min: number, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]{1,4}$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return value >= min && value <= max ? value : null;
}

function failureLines(err: unknown): string[] {
  const failure = err as { status?: number; body?: { message?: unknown; error?: unknown; code?: unknown } } | undefined;
  if (failure?.status === 0) return ["The request did not complete. Check the connection and try again."];
  const message = failure?.body?.message;
  if (typeof message === "string" && message !== "") return [message];
  const code = failure?.body?.code ?? failure?.body?.error;
  return [typeof code === "string" && code !== "" ? code : "The window could not be saved."];
}

/**
 * The Backups "major configuration changes" window of the deviations card (`GET`/`PUT
 * /api/v2/backups/deviations/settings`): the days in force, and for a security_admin a days input with Save and "Use the
 * default 7 days". Everyone else reads the same text without the controls. `onChanged` runs after a write so the card's
 * figure and the list are read again with the new window.
 */
export function BackupDeviationWindowControl({ onChanged }: { readonly onChanged?: () => void }) {
  const [settings, setSettings] = useState<BackupDeviationSettings | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<readonly string[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getBackupDeviationSettings()
      .then((s) => { if (!cancelled) { setSettings(s); setDraft(String(s.window_days)); setReadError(null); } })
      .catch((err: unknown) => { if (!cancelled) setReadError(failureLines(err).join(" ")); });
    return () => { cancelled = true; };
  }, []);

  const write = useCallback(async (days: number) => {
    setBusy(true);
    setErrors([]);
    setNotice(null);
    try {
      const next = await putBackupDeviationWindowDays(days);
      setSettings(next);
      setDraft(String(next.window_days));
      setNotice(next.changed === false ? "No change: this value is already stored." : "Saved.");
      onChanged?.();
    } catch (err: unknown) {
      setErrors(failureLines(err));
    } finally {
      setBusy(false);
    }
  }, [onChanged]);

  if (settings === null) {
    return readError === null ? null : (
      <Typography variant="body2" data-testid="deviation-window-read-error" sx={{ color: m3.onSurfaceVar }}>
        Window setting unavailable: {readError}
      </Typography>
    );
  }

  const parsed = parseWindowDays(draft, settings.min_days, settings.max_days);
  const rangeWords = `a whole number of days from ${settings.min_days} to ${settings.max_days}`;
  return (
    <Stack gap={0.5} data-testid="deviation-window" sx={{ px: 0.5 }}>
      <Typography variant="body2" data-testid="deviation-window-current" sx={{ fontWeight: 600 }}>
        Window: last {settings.window_days} {settings.window_days === 1 ? "day" : "days"}
        {settings.window_source === "DEFAULT" ? " (default)" : " (set by a security_admin)"}
      </Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{WINDOW_SENTENCE}</Typography>
      {settings.can_set ? (
        <Stack direction="row" gap={1} alignItems="flex-start" flexWrap="wrap">
          <TextField
            size="small" type="number" label="Window" value={draft} sx={{ width: 120 }}
            onChange={(e) => setDraft(e.target.value)}
            error={draft !== "" && parsed === null}
            helperText={draft !== "" && parsed === null ? `Use ${rangeWords}.` : undefined}
            inputProps={{ min: settings.min_days, max: settings.max_days, step: 1, "aria-label": "Window in days", "data-testid": "deviation-window-input" }}
          />
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "deviation-window-save")}>
            <M3Button emphasis="filled" disabled={busy || parsed === null} onClick={() => { if (parsed !== null) void write(parsed); }}>
              Save
            </M3Button>
          </Box>
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "deviation-window-default")}>
            <M3Button emphasis="outlined" disabled={busy || settings.window_days === settings.default_days}
              onClick={() => { void write(settings.default_days); }}>
              Use the default {settings.default_days} days
            </M3Button>
          </Box>
        </Stack>
      ) : (
        <Typography variant="body2" data-testid="deviation-window-readonly" sx={{ color: m3.onSurfaceVar }}>
          Only a security_admin can change this value.
        </Typography>
      )}
      {notice !== null ? <Typography variant="body2" role="status" data-testid="deviation-window-notice">{notice}</Typography> : null}
      {errors.length > 0 ? (
        <Box role="alert" data-testid="deviation-window-error" sx={{ color: m3.error }}>
          {errors.map((line, i) => <Typography key={i} variant="body2">{line}</Typography>)}
        </Box>
      ) : null}
    </Stack>
  );
}
