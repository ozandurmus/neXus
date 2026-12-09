import { useEffect, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  isAllowedSeconds,
  runTiming,
  setScriptSettings,
  type ScriptSettings,
  type ScriptSettingsPatch,
} from "../../modules/operations/scriptSettingsApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { Timestamp } from "../../ui-kit/Timestamp";
import { m3 } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { describeApiError } from "./ScriptFormHelpers";

/** What the catch-up window means, in words (SCRIPT_EXECUTION_CONTRACT.md section 3.4). */
export const CATCH_UP_CAPTION =
  "A scheduled run that was missed is still started if the miss is younger than this; older misses are dropped, never replayed.";
/** What the default timeout means, in words (contract section 2). */
export const DEFAULT_TIMEOUT_CAPTION = "Timeout a new script starts with.";
/** The one warning under the controls: warn, do not refuse (PO 2026-11-18). */
export const RUN_TIMING_WARNING =
  "A shorter catch-up window drops a run missed during an outage sooner. The timeout applies to scripts created afterwards; existing scripts keep their own.";

/**
 * "Run timing": the scheduler catch-up window (shipped 3600 s, 60 to 3600: it can only be shortened) and the timeout a
 * new script starts with (shipped 300 s, 30 to 3600). A security_admin edits them (`canEdit`); everyone else reads them.
 * The server decides the ranges again and audits the change. UNKNOWN when the read failed or the server does not report
 * them; never a guessed value.
 */
export function ScriptRunTimingControl({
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
  const [catchUpDraft, setCatchUpDraft] = useState("");
  const [timeoutDraft, setTimeoutDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const timing = settings === null ? null : runTiming(settings);
  const storedCatchUp = timing?.catchUp;
  const storedTimeout = timing?.timeout;

  useEffect(() => {
    if (typeof storedCatchUp === "number") setCatchUpDraft(String(storedCatchUp));
  }, [storedCatchUp]);
  useEffect(() => {
    if (typeof storedTimeout === "number") setTimeoutDraft(String(storedTimeout));
  }, [storedTimeout]);

  const catchUpMin = timing?.catchUpMin ?? 60;
  const catchUpMax = timing?.catchUpMax ?? 3600;
  const timeoutMin = timing?.timeoutMin ?? 30;
  const timeoutMax = timing?.timeoutMax ?? 3600;
  const catchUp = catchUpDraft.trim() === "" ? Number.NaN : Number(catchUpDraft);
  const timeout = timeoutDraft.trim() === "" ? Number.NaN : Number(timeoutDraft);
  const catchUpValid = isAllowedSeconds(catchUp, catchUpMin, catchUpMax);
  const timeoutValid = isAllowedSeconds(timeout, timeoutMin, timeoutMax);
  const catchUpChanged = catchUpValid && catchUp !== storedCatchUp;
  const timeoutChanged = timeoutValid && timeout !== storedTimeout;
  const canSave = catchUpValid && timeoutValid && (catchUpChanged || timeoutChanged);
  const atShipped =
    timing !== null && catchUpDraft === String(timing.catchUpDefault) && timeoutDraft === String(timing.timeoutDefault);

  const save = async () => {
    if (!canSave || busy) return;
    const patch: { -readonly [K in keyof ScriptSettingsPatch]: ScriptSettingsPatch[K] } = {};
    if (catchUpChanged) patch.catch_up_window_seconds = catchUp;
    if (timeoutChanged) patch.default_timeout_seconds = timeout;
    setBusy(true);
    setNote(null);
    setError(null);
    try {
      const next = await setScriptSettings(patch);
      onSaved(next);
      const saved = runTiming(next);
      setNote(
        next.changed === false
          ? "Already set to those values; nothing changed."
          : saved
            ? `Saved: the catch-up window is ${saved.catchUp} s and a new script starts with a ${saved.timeout} s timeout.`
            : "Saved.",
      );
    } catch (err) {
      setError(describeApiError(err));
    } finally {
      setBusy(false);
    }
  };

  const useShipped = () => {
    if (!timing) return;
    setCatchUpDraft(String(timing.catchUpDefault));
    setTimeoutDraft(String(timing.timeoutDefault));
    setNote(null);
    setError(null);
  };

  return (
    <Box
      data-testid="script-run-timing"
      sx={{
        p: 1.5,
        borderRadius: `${RADIUS.pill}px`,
        bgcolor: m3.scLow,
        border: `1px solid ${m3.outlineVar}`,
      }}
    >
      <Stack spacing={1}>
        <Typography sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>Run timing</Typography>
        {settings === null ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-run-timing-unknown">
            {loadError ? `Run timing could not be read: ${loadError}` : "Reading run timing…"}
          </Typography>
        ) : timing === null ? (
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }} data-testid="script-run-timing-unknown">
            Run timing is UNKNOWN: this server did not report the catch-up window or the default timeout.
          </Typography>
        ) : (
          <Typography sx={{ ...TYPE.body, color: m3.onSurface }} data-testid="script-run-timing-current">
            A missed scheduled run is still started when the miss is younger than <strong>{timing.catchUp}</strong> seconds
            (shipped {timing.catchUpDefault}, allowed {timing.catchUpMin} to {timing.catchUpMax}). A new script starts with a{" "}
            <strong>{timing.timeout}</strong> second timeout (shipped {timing.timeoutDefault}, allowed {timing.timeoutMin} to{" "}
            {timing.timeoutMax}).
            {!settings.stored ? " The stored values could not be read; the shipped values are shown." : ""}
            {settings.updated_at ? (
              <>
                {" "}
                Last changed <Timestamp at={settings.updated_at} />.
              </>
            ) : null}
          </Typography>
        )}
        {canEdit && timing !== null ? (
          <Stack direction="row" spacing={1.5} alignItems="flex-start" useFlexGap flexWrap="wrap">
            <TextField
              size="small"
              type="number"
              label="Catch-up window (seconds)"
              value={catchUpDraft}
              onChange={(e) => setCatchUpDraft(e.target.value)}
              error={catchUpDraft.trim() !== "" && !catchUpValid}
              helperText={
                catchUpDraft.trim() !== "" && !catchUpValid
                  ? `Enter a whole number from ${catchUpMin} to ${catchUpMax}.`
                  : CATCH_UP_CAPTION
              }
              inputProps={{ min: catchUpMin, max: catchUpMax, step: 1, "aria-label": "Catch-up window seconds" }}
              sx={{ width: 300 }}
            />
            <TextField
              size="small"
              type="number"
              label="Default timeout (seconds)"
              value={timeoutDraft}
              onChange={(e) => setTimeoutDraft(e.target.value)}
              error={timeoutDraft.trim() !== "" && !timeoutValid}
              helperText={
                timeoutDraft.trim() !== "" && !timeoutValid
                  ? `Enter a whole number from ${timeoutMin} to ${timeoutMax}.`
                  : DEFAULT_TIMEOUT_CAPTION
              }
              inputProps={{ min: timeoutMin, max: timeoutMax, step: 1, "aria-label": "Default timeout seconds" }}
              sx={{ width: 240 }}
            />
            <M3Button emphasis="filled" disabled={busy || !canSave} onClick={() => void save()}>
              {busy ? "Saving…" : "Save run timing"}
            </M3Button>
            <M3Button emphasis="outlined" disabled={busy || atShipped} onClick={useShipped}>
              Use the shipped values
            </M3Button>
          </Stack>
        ) : null}
        {canEdit && timing !== null ? (
          <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="script-run-timing-warning">
            {RUN_TIMING_WARNING}
          </Typography>
        ) : null}
        {note ? (
          <Alert severity="success" data-testid="script-run-timing-note">
            {note}
          </Alert>
        ) : null}
        {error ? (
          <Alert severity="error" data-testid="script-run-timing-error">
            {error}
          </Alert>
        ) : null}
      </Stack>
    </Box>
  );
}
