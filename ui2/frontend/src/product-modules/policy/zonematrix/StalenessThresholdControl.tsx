import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { M3Button } from "../../../ui-kit/M3Widgets";
import { Unknown } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { zoneErrorLines } from "./zoneMatrixApi";
import {
  getZoneMatrixSettings,
  putZoneMatrixResolvedWindowDays,
  putZoneMatrixStalenessHours,
  type ZoneMatrixSettings,
} from "./zoneMatrixSettingsApi";

/** The one sentence under the control: what the threshold does. */
export const STALENESS_THRESHOLD_SENTENCE =
  "A snapshot older than this is STALE; findings of a stale policy stay listed with their age.";

/** The one sentence under the resolved-by-version window: what the number of days does (Amendment 2026-12-09). */
export const RESOLVED_WINDOW_SENTENCE =
  "A finding resolved by a matrix version change stays listed on the Violations and Versions tabs, in the stored summary and in the evidence report for this many days.";

/** The hours the input holds, or `null` when it is not a whole number in range. */
export function parseHours(text: string, min: number, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]{1,6}$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return value >= min && value <= max ? value : null;
}

/**
 * The zone matrix settings of the Coverage tab (`GET`/`PUT /api/v2/zone-matrix/settings`): the staleness threshold (hours in
 * force and their label, and for a security_admin an hours input with Save and "Use the interim 24 h") and, beside it, the
 * days a finding resolved by a version change stays listed (Amendment 2026-12-09: days in force, "default" or "set by an
 * operator", a days input with Save and "Use the default 7 days"). Everyone else reads the same text without the controls.
 * `onChanged` runs after a write so the summary (the note, the headline and the resolved lists) is read again.
 */
export function StalenessThresholdControl({ onChanged }: { readonly onChanged: () => void }) {
  const [settings, setSettings] = useState<ZoneMatrixSettings | null>(null);
  const [readError, setReadError] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const [windowDraft, setWindowDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<readonly string[]>([]);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    getZoneMatrixSettings()
      .then((s) => {
        if (!cancelled) {
          setSettings(s);
          setDraft(String(s.staleness_hours ?? s.interim_hours));
          setWindowDraft(String(s.resolved_window_days ?? s.resolved_window_days_default));
          setReadError(null);
        }
      })
      .catch((err: unknown) => { if (!cancelled) setReadError(zoneErrorLines(err).join(" ")); });
    return () => { cancelled = true; };
  }, []);

  const write = useCallback(async (hours: number | null) => {
    setBusy(true);
    setErrors([]);
    setNotice(null);
    try {
      const next = await putZoneMatrixStalenessHours(hours);
      setSettings(next);
      setDraft(String(next.staleness_hours ?? next.interim_hours));
      setWindowDraft(String(next.resolved_window_days ?? next.resolved_window_days_default));
      setNotice(next.changed === false ? "No change: this value is already stored." : "Saved.");
      onChanged();
    } catch (err: unknown) {
      setErrors(zoneErrorLines(err));
    } finally {
      setBusy(false);
    }
  }, [onChanged]);

  const writeWindow = useCallback(async (days: number | null) => {
    setBusy(true);
    setErrors([]);
    setNotice(null);
    try {
      const next = await putZoneMatrixResolvedWindowDays(days);
      setSettings(next);
      setDraft(String(next.staleness_hours ?? next.interim_hours));
      setWindowDraft(String(next.resolved_window_days ?? next.resolved_window_days_default));
      setNotice(next.changed === false ? "No change: this value is already stored." : "Saved.");
      onChanged();
    } catch (err: unknown) {
      setErrors(zoneErrorLines(err));
    } finally {
      setBusy(false);
    }
  }, [onChanged]);

  if (settings === null) {
    return readError === null ? null : (
      <Box data-testid="staleness-setting-read-error" sx={{ color: m3.onSurfaceVar }}>
        <Typography variant="body2">Staleness threshold setting: <Unknown reason={readError} /></Typography>
      </Box>
    );
  }

  const hoursInForce = settings.staleness_hours ?? settings.interim_hours;
  const parsed = parseHours(draft, settings.min_hours, settings.max_hours);
  const rangeWords = `a whole number of hours from ${settings.min_hours} to ${settings.max_hours}`;
  const windowInForce = settings.resolved_window_days_in_force;
  const windowParsed = parseHours(windowDraft, settings.resolved_window_days_min, settings.resolved_window_days_max);
  const windowRangeWords = `a whole number of days from ${settings.resolved_window_days_min} to ${settings.resolved_window_days_max}`;
  return (
    <Stack gap={2}>
    <Stack gap={0.75} data-testid="staleness-setting">
      <Typography variant="body2" data-testid="staleness-setting-current" sx={{ fontWeight: 600 }}>
        Staleness threshold: {hoursInForce} h{settings.interim ? " (INTERIM)" : ""}
      </Typography>
      <Typography variant="body2" data-testid="staleness-setting-label" sx={{ color: m3.onSurfaceVar }}>
        {settings.label}.
      </Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{STALENESS_THRESHOLD_SENTENCE}</Typography>
      {settings.can_set ? (
        <Stack direction="row" gap={1} alignItems="flex-start" flexWrap="wrap">
          <TextField
            size="small" type="number" label="Hours" value={draft} sx={{ width: 120 }}
            onChange={(e) => setDraft(e.target.value)}
            error={draft !== "" && parsed === null}
            helperText={draft !== "" && parsed === null ? `Use ${rangeWords}.` : undefined}
            inputProps={{ min: settings.min_hours, max: settings.max_hours, step: 1, "data-testid": "staleness-hours-input" }}
          />
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "staleness-save")}>
            <M3Button emphasis="filled" disabled={busy || parsed === null} onClick={() => { if (parsed !== null) void write(parsed); }}>
              Save
            </M3Button>
          </Box>
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "staleness-clear")}>
            <M3Button emphasis="outlined" disabled={busy || settings.staleness_hours === null} onClick={() => { void write(null); }}>
              Use the interim {settings.interim_hours} h
            </M3Button>
          </Box>
        </Stack>
      ) : (
        <Typography variant="body2" data-testid="staleness-setting-readonly" sx={{ color: m3.onSurfaceVar }}>
          Only a security_admin can change this value.
        </Typography>
      )}
    </Stack>
    <Stack gap={0.75} data-testid="resolved-window-setting">
      <Typography variant="body2" data-testid="resolved-window-current" sx={{ fontWeight: 600 }}>
        Resolved findings stay listed for: {windowInForce} {windowInForce === 1 ? "day" : "days"} ({settings.resolved_window_days_source})
      </Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{RESOLVED_WINDOW_SENTENCE}</Typography>
      {settings.can_set ? (
        <Stack direction="row" gap={1} alignItems="flex-start" flexWrap="wrap">
          <TextField
            size="small" type="number" label="Resolved findings stay listed for (days)" value={windowDraft} sx={{ width: 260 }}
            onChange={(e) => setWindowDraft(e.target.value)}
            error={windowDraft !== "" && windowParsed === null}
            helperText={windowDraft !== "" && windowParsed === null ? `Use ${windowRangeWords}.` : undefined}
            inputProps={{ min: settings.resolved_window_days_min, max: settings.resolved_window_days_max, step: 1, "data-testid": "resolved-window-input" }}
          />
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "resolved-window-save")}>
            <M3Button emphasis="filled" disabled={busy || windowParsed === null} onClick={() => { if (windowParsed !== null) void writeWindow(windowParsed); }}>
              Save
            </M3Button>
          </Box>
          <Box sx={{ pt: 0.25 }} ref={(node: HTMLDivElement | null) => node?.querySelector("button")?.setAttribute("data-testid", "resolved-window-clear")}>
            <M3Button emphasis="outlined" disabled={busy || settings.resolved_window_days === null} onClick={() => { void writeWindow(null); }}>
              Use the default {settings.resolved_window_days_default} days
            </M3Button>
          </Box>
        </Stack>
      ) : (
        <Typography variant="body2" data-testid="resolved-window-readonly" sx={{ color: m3.onSurfaceVar }}>
          Only a security_admin can change this value.
        </Typography>
      )}
    </Stack>
    {notice !== null ? <Typography variant="body2" role="status" data-testid="staleness-setting-notice">{notice}</Typography> : null}
    {errors.length > 0 ? (
      <Box role="alert" data-testid="staleness-setting-error" sx={{ color: m3.error }}>
        {errors.map((line, i) => <Typography key={i} variant="body2">{line}</Typography>)}
      </Box>
    ) : null}
    </Stack>
  );
}
