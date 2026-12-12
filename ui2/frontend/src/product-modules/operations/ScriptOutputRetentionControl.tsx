import { useCallback, useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  getScriptSettings,
  isAllowedRetentionDays,
  setScriptOutputRetentionDays,
  type ScriptSettings,
} from "../../modules/operations/scriptSettingsApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { Timestamp } from "../../ui-kit/Timestamp";
import { m3 } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { describeApiError } from "./ScriptFormHelpers";

/** The one warning under the control: warn, do not refuse (PO 2026-11-18). */
export const OUTPUT_RETENTION_WARNING =
  "Shortening removes outputs older than the new limit at the next hourly pass; runs keep their record, exit code and times.";

/** The stored Script Execution settings; `null` while loading or when they could not be read (never shown as a value). */
export function useScriptSettings(): {
  readonly settings: ScriptSettings | null;
  readonly loadError: string | null;
  readonly replace: (next: ScriptSettings) => void;
} {
  const [settings, setSettings] = useState<ScriptSettings | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  useEffect(() => {
    let cancelled = false;
    getScriptSettings()
      .then((res) => {
        if (cancelled) return;
        if (res && typeof res.output_retention_days === "number") {
          setSettings(res);
          setLoadError(null);
        } else {
          setLoadError("The server answer carried no output retention.");
        }
      })
      .catch((err: unknown) => {
        if (!cancelled) setLoadError(describeApiError(err));
      });
    return () => {
      cancelled = true;
    };
  }, []);
  const replace = useCallback((next: ScriptSettings) => {
    setSettings(next);
    setLoadError(null);
  }, []);
  return { settings, loadError, replace };
}

/**
 * The stored output retention in days, read once and only while `enabled` (the Jobs screen asks only for a run whose
 * output expired). `null` while loading, when not enabled, and when the read failed: the expired sentence then names no
 * number.
 */
export function useOutputRetentionDays(enabled: boolean): number | null {
  const [days, setDays] = useState<number | null>(null);
  useEffect(() => {
    if (!enabled) return undefined;
    let cancelled = false;
    getScriptSettings()
      .then((res) => {
        if (!cancelled && res && typeof res.output_retention_days === "number") setDays(res.output_retention_days);
      })
      .catch(() => {
        // The sentence stays number-free; nothing is invented.
      });
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return days;
}

/**
 * "Output retention": how many days a run's captured output is kept (default 30, 1 to 365). A security_admin edits it
 * (`canEdit`); everyone else reads it. The server decides the range again and audits the change.
 */
export function ScriptOutputRetentionControl({
  settings,
  loadError,
  canEdit,
  onSaved,
}: {
  readonly settings: ScriptSettings | null;
  readonly loadError: string | null;
  readonly canEdit: boolean;
  readonly onSaved: (next: ScriptSettings) => void;
}) {
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const stored = settings?.output_retention_days;

  useEffect(() => {
    if (typeof stored === "number") setDraft(String(stored));
  }, [stored]);

  const min = settings?.min_output_retention_days ?? 1;
  const max = settings?.max_output_retention_days ?? 365;
  const parsed = draft.trim() === "" ? Number.NaN : Number(draft);
  const valid = isAllowedRetentionDays(parsed, min, max);
  const unchanged = valid && parsed === stored;

  const save = async () => {
    if (!valid || busy) return;
    setBusy(true);
    setNote(null);
    setError(null);
    try {
      const next = await setScriptOutputRetentionDays(parsed);
      onSaved(next);
      setNote(next.changed === false ? "Already set to that value; nothing changed." : `Saved: outputs are kept ${next.output_retention_days} days.`);
    } catch (err) {
      setError(describeApiError(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Box
      data-testid="script-output-retention"
      sx={{
        p: 1.5,
        borderRadius: `${RADIUS.pill}px`,
        bgcolor: m3.scLow,
        border: `1px solid ${m3.outlineVar}`,
      }}
    >
      <Stack spacing={1}>
        <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Output retention</Typography>
        {settings === null ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-output-retention-unknown">
            {loadError ? `Output retention could not be read: ${loadError}` : "Reading output retention…"}
          </Typography>
        ) : (
          <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="script-output-retention-current">
            Run output is kept <strong>{settings.output_retention_days}</strong>{" "}
            {settings.output_retention_days === 1 ? "day" : "days"} (default {settings.default_output_retention_days}, allowed{" "}
            {min} to {max}).
            {!settings.stored ? " The stored value could not be read; the default is shown." : ""}
            {settings.updated_at ? (
              <>
                {" "}
                Last changed <Timestamp at={settings.updated_at} />.
              </>
            ) : null}
          </Typography>
        )}
        {canEdit && settings !== null ? (
          <Stack direction="row" spacing={1.5} alignItems="flex-start" useFlexGap flexWrap="wrap">
            <TextField
              size="small"
              type="number"
              label="Days to keep output"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              error={draft.trim() !== "" && !valid}
              helperText={draft.trim() !== "" && !valid ? `Enter a whole number from ${min} to ${max}.` : `${min} to ${max} days`}
              inputProps={{ min, max, step: 1, "aria-label": "Output retention days" }}
              sx={{ width: 200 }}
            />
            <M3Button emphasis="filled" disabled={busy || !valid || unchanged} onClick={() => void save()}>
              {busy ? "Saving…" : "Save"}
            </M3Button>
          </Stack>
        ) : null}
        {canEdit && settings !== null ? (
          <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="script-output-retention-warning">
            {OUTPUT_RETENTION_WARNING}
          </Typography>
        ) : null}
        {note ? (
          <Alert severity="success" data-testid="script-output-retention-note">
            {note}
          </Alert>
        ) : null}
        {error ? (
          <Alert severity="error" data-testid="script-output-retention-error">
            {error}
          </Alert>
        ) : null}
      </Stack>
    </Box>
  );
}
