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
  getPolicyScheduleSettings,
  horizonDaysWords,
  savePolicyScheduleSettings,
  type PolicyScheduleSettingsChange,
  type PolicyScheduleSettingsView,
} from "../../../auth/policyScheduleSettingsApi";

export const POLICY_SCHEDULE_EXPLANATION =
  "A rule or time object whose schedule ends within this many days is shown as expiring. Rules whose schedule has already ended are expired regardless.";
export const POLICY_UNUSED_EXPLANATION =
  "A rule with no hit for this many days is shown as unused in Policy hygiene, Policy Insights, the rule table presets and the fleet summary. A request that names its own number keeps it.";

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

/**
 * Administration › Product › Policy schedules: the two settings of the policy screens, how many days ahead a schedule end
 * counts as "expiring" and after how many days without a hit a rule counts as "unused" (`GET/PUT
 * /api/v2/policy/schedule-settings`; CLI `policy-schedule-settings` / `policy-schedule-settings-set`). The edit controls
 * appear only when the server says this session may write (`can_write`); everyone else reads the values as text.
 */
export function PolicyScheduleSettingsPanel() {
  const [view, setView] = useState<PolicyScheduleSettingsView | null>(null);
  const [text, setText] = useState(""), [unusedText, setUnusedText] = useState("");
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<{ message: string; code: string | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setLoadError(null);
    getPolicyScheduleSettings().then((s) => { setView(s); setText(String(s.expiring_horizon_days)); setUnusedText(String(s.unused_days)); }).catch((e) => {
      if (isRestricted(e)) { setRestricted(true); return; }
      setLoadError(problemsOf(e));
    });
  }, []);
  useEffect(() => { load(); }, [load]);

  if (restricted) {
    return <RestrictedPanel area="Policy schedules" role="Security Admin"
      nextStep="A Security Admin changes this setting here or with the CLI (policy-schedule-settings-set)." />;
  }
  if (loadError) {
    return <StatePanel variant="error" title="Policy schedule settings could not be read" body={loadError.message} code={loadError.code}
      action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />;
  }
  if (!view) return <Typography sx={{ p: 3 }} role="status">Loading policy schedule settings…</Typography>;

  const days = parsed(text, view.min_days, view.max_days);
  const unusedDays = parsed(unusedText, view.unused_min_days, view.unused_max_days);
  const horizonChanged = days !== null && days !== view.expiring_horizon_days;
  const unusedChanged = unusedDays !== null && unusedDays !== view.unused_days;
  const canSave = days !== null && unusedDays !== null && (horizonChanged || unusedChanged);
  const persist = async (change: PolicyScheduleSettingsChange) => {
    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const next = await savePolicyScheduleSettings(change);
      setView(next);
      setText(String(next.expiring_horizon_days));
      setUnusedText(String(next.unused_days));
      const saved = [
        ...(change.expiring_horizon_days !== undefined ? [`Schedules ending within ${horizonDaysWords(next.expiring_horizon_days)} are shown as expiring.`] : []),
        ...(change.unused_days !== undefined ? [`Rules with no hit for ${horizonDaysWords(next.unused_days)} are shown as unused.`] : []),
      ];
      setNotice(`Saved. ${saved.join(" ")} Screens pick the new value up within a minute.`);
    } catch (e) {
      setSaveError(problemsOf(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Stack spacing={2} sx={{ maxWidth: 900 }}>
      <Card variant="outlined"><CardContent><Stack spacing={2}>
        <Box>
          <Typography variant="h6" component="h3">Policy schedules</Typography>
          <Typography variant="body2" color="text.secondary" data-testid="policy-schedule-explanation">{POLICY_SCHEDULE_EXPLANATION}</Typography>
          <Typography variant="body2" color="text.secondary">
            The same value is read with the CLI command policy-schedule-settings and changed with policy-schedule-settings-set.
          </Typography>
        </Box>
        <Typography variant="body1" data-testid="policy-schedule-current">
          Expiring horizon: <strong>{horizonDaysWords(view.expiring_horizon_days)}</strong>
          {view.expiring_horizon_days === view.default_days ? " (the default)" : ` (the default is ${horizonDaysWords(view.default_days)})`}
        </Typography>
        <Box>
          <Typography variant="body2" color="text.secondary" data-testid="policy-unused-explanation">{POLICY_UNUSED_EXPLANATION}</Typography>
        </Box>
        <Typography variant="body1" data-testid="policy-unused-current">
          Unused threshold: <strong>{horizonDaysWords(view.unused_days)}</strong>
          {view.unused_days === view.unused_default_days ? " (the default)" : ` (the default is ${horizonDaysWords(view.unused_default_days)})`}
        </Typography>
        <Typography variant="caption" color="text.secondary" data-testid="policy-schedule-last-changed">
          {view.updated_at ? <>Last changed <Timestamp at={view.updated_at} /></> : "Never changed: the default applies."}
        </Typography>
        {view.can_write ? (
          <Stack spacing={1.5}>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="Expiring horizon (days)" type="number" size="small" value={text}
              onChange={(e) => { setText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: view.min_days, max: view.max_days, step: 1 }}
              error={days === null}
              helperText={days === null ? `Enter a whole number of days from ${view.min_days} to ${view.max_days}.` : `${view.min_days} to ${view.max_days}`}
              sx={{ width: { sm: 240 } }} />
            <M3Button emphasis="outlined" disabled={busy || view.expiring_horizon_days === view.default_days}
              onClick={() => void persist({ expiring_horizon_days: view.default_days })}>
              Use the default {horizonDaysWords(view.default_days)}
            </M3Button>
          </Stack>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="Unused threshold (days)" type="number" size="small" value={unusedText}
              onChange={(e) => { setUnusedText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: view.unused_min_days, max: view.unused_max_days, step: 1 }}
              error={unusedDays === null}
              helperText={unusedDays === null ? `Enter a whole number of days from ${view.unused_min_days} to ${view.unused_max_days}.` : `${view.unused_min_days} to ${view.unused_max_days}`}
              sx={{ width: { sm: 240 } }} />
            <M3Button emphasis="outlined" disabled={busy || view.unused_days === view.unused_default_days}
              onClick={() => void persist({ unused_days: view.unused_default_days })}>
              Use the default {horizonDaysWords(view.unused_default_days)}
            </M3Button>
          </Stack>
          <Box>
            <M3Button emphasis="filled" disabled={busy || !canSave}
              onClick={() => {
                if (days === null || unusedDays === null) return;
                void persist({ ...(horizonChanged ? { expiring_horizon_days: days } : {}), ...(unusedChanged ? { unused_days: unusedDays } : {}) });
              }}>
              {busy ? "Saving…" : "Save"}
            </M3Button>
          </Box>
          </Stack>
        ) : (
          <Typography role="status" variant="body2">
            Read-only: changing this setting needs the Security Admin role. This account can read the value but not change it.
          </Typography>
        )}
      </Stack></CardContent></Card>
      {notice && <Typography role="status" variant="body2">{notice}</Typography>}
      {saveError && <StatePanel variant="error" announce="status" title="Not saved" body={saveError.message} code={saveError.code} />}
    </Stack>
  );
}
