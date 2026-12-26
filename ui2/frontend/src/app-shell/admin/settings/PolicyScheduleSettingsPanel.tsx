import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CardContent from "@mui/material/CardContent";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import type { ApiError } from "../../../auth/apiClient";
import {
  COLLECTION_SCHEDULE_WORDS,
  DEFAULT_HISTORY_OBJECT_CAP,
  DEFAULT_SNAPSHOT_OLD_DAYS,
  DEFAULT_SNAPSHOT_STALE_HOURS,
  HISTORY_OBJECT_CAP_RANGE,
  SNAPSHOT_OLD_DAYS_RANGE,
  SNAPSHOT_STALE_HOURS_RANGE,
  freshnessOrderHolds,
  getPolicyScheduleSettings,
  horizonDaysWords,
  savePolicyScheduleSettings,
  type PolicyScheduleSettingsChange,
  type PolicyScheduleSettingsView,
} from "../../../auth/policyScheduleSettingsApi";
import { ProtectedSitesSelect, ProtectedSitesSummary, sameSites } from "./ProtectedSitesSetting";

export const POLICY_SCHEDULE_EXPLANATION =
  "A rule or time object whose schedule ends within this many days is shown as expiring. Rules whose schedule has already ended are expired regardless.";
export const POLICY_UNUSED_EXPLANATION =
  "A rule with no hit for this many days is shown as unused in Policy hygiene, Policy Insights, the rule table presets and the fleet summary. A request that names its own number keeps it.";

export const POLICY_FRESHNESS_EXPLANATION =
  "A stored policy snapshot older than the stale threshold is shown as stale, and older than the old threshold as old, by the chips and lists of every Policy screen (header, container list, hygiene fleet count, lookup, insights, rule usage, duplicate sets). The old threshold must be longer than the stale one.";

export const POLICY_HISTORY_OBJECT_CAP_EXPLANATION =
  "For each change recorded in a policy's history, up to this many objects are stored with their definition as it was at the change (the objects the changed cells reference, and one level of group members). Objects beyond it are listed as not stored. A new value applies to changes captured after it; stored rows are never rewritten.";

/** The history object cap of an answer; an answer from a server that does not carry it shows the shipped default. */
function capOf(view: PolicyScheduleSettingsView) {
  return {
    value: view.history_object_cap ?? DEFAULT_HISTORY_OBJECT_CAP,
    fallback: view.history_object_cap_default ?? DEFAULT_HISTORY_OBJECT_CAP,
    min: view.history_object_cap_min ?? HISTORY_OBJECT_CAP_RANGE.min,
    max: view.history_object_cap_max ?? HISTORY_OBJECT_CAP_RANGE.max,
  };
}
const objectsWords = (n: number) => `${n} ${n === 1 ? "object" : "objects"}`;

export const POLICY_CLEANUP_EXPLANATION =
  "Policy Insights cleanup runs: how many days a disabled rule must be observed before the next stage is reviewed, and whether rules disabled for a long time are offered for deletion, and after how many days. A cleanup run never changes a device.";

/** The cleanup run settings of an answer; a server that does not carry them shows the shipped defaults. */
function cleanupOf(view: PolicyScheduleSettingsView) {
  return {
    wait: view.cleanup_wait_days ?? 7, waitMin: view.cleanup_wait_min_days ?? 1, waitMax: view.cleanup_wait_max_days ?? 90,
    enabled: view.disabled_cleanup_enabled ?? true,
    days: view.disabled_cleanup_days ?? 90, daysMin: view.disabled_cleanup_min_days ?? 1, daysMax: view.disabled_cleanup_max_days ?? 3650,
  };
}

/** "12 hours", "1 hour". */
const hoursWords = (hours: number) => `${hours} ${hours === 1 ? "hour" : "hours"}`;

/** The freshness numbers of an answer; an answer from a server that does not carry them shows the shipped defaults. */
function freshnessOf(view: PolicyScheduleSettingsView) {
  return {
    staleHours: view.snapshot_stale_hours ?? DEFAULT_SNAPSHOT_STALE_HOURS,
    staleDefault: view.snapshot_stale_default_hours ?? DEFAULT_SNAPSHOT_STALE_HOURS,
    staleMin: view.snapshot_stale_min_hours ?? SNAPSHOT_STALE_HOURS_RANGE.min,
    staleMax: view.snapshot_stale_max_hours ?? SNAPSHOT_STALE_HOURS_RANGE.max,
    oldDays: view.snapshot_old_days ?? DEFAULT_SNAPSHOT_OLD_DAYS,
    oldDefault: view.snapshot_old_default_days ?? DEFAULT_SNAPSHOT_OLD_DAYS,
    oldMin: view.snapshot_old_min_days ?? SNAPSHOT_OLD_DAYS_RANGE.min,
    oldMax: view.snapshot_old_max_days ?? SNAPSHOT_OLD_DAYS_RANGE.max,
  };
}

/**
 * What a stale threshold means against the 6-hour refresh: a healthy snapshot is at most 6 hours old just before the next
 * refresh, and every missed refresh adds 6 hours.
 */
export function refreshToleranceWords(staleHours: number): string {
  if (staleHours < REFRESH_EVERY_HOURS) return `${hoursWords(staleHours)} is shorter than the refresh interval, so a healthy snapshot shows as stale between refreshes.`;
  const missed = Math.floor(staleHours / REFRESH_EVERY_HOURS) - 1;
  return missed === 0
    ? `${hoursWords(staleHours)} leaves no room for a missed refresh: one missed refresh makes the snapshot stale.`
    : `${hoursWords(staleHours)} tolerates ${missed} missed ${missed === 1 ? "refresh" : "refreshes"} before a snapshot is called stale.`;
}
const REFRESH_EVERY_HOURS = 6;

function problemsOf(err: unknown): { readonly message: string; readonly code: string | null } {
  const e = err as ApiError | undefined;
  const body = (e?.body ?? {}) as { problems?: string[]; message?: string; code?: string; error?: string };
  if (typeof body.message === "string") return { message: body.message, code: body.code ?? null };
  if (body.problems?.length) return { message: body.problems.join("; "), code: body.code ?? null };
  return { message: `request failed${e?.status ? ` (status ${e.status})` : ""}`, code: body.code ?? body.error ?? null };
}

/** A whole number inside the server's range; anything else is explained next to the field and never sent. */
function parsed(text: string, min: number, max: number): number | null {
  if (!/^[0-9]{1,4}$/.test(text.trim())) return null;
  const n = Number(text.trim());
  return n >= min && n <= max ? n : null;
}

/**
 * Administration › Product › Policy schedules: the settings of the policy screens, how many days ahead a schedule end
 * counts as "expiring", after how many days without a hit a rule counts as "unused", and after how many hours / days a stored policy
 * snapshot counts as "stale" / "old", and (beside the unused threshold) which IPAM locations are protected sites (`GET/PUT
 * /api/v2/policy/schedule-settings`; CLI `policy-schedule-settings` / `policy-schedule-settings-set`). The edit controls
 * appear only when the server says this session may write (`can_write`); everyone else reads the values as text.
 */
export function PolicyScheduleSettingsPanel() {
  const [view, setView] = useState<PolicyScheduleSettingsView | null>(null);
  const [text, setText] = useState(""), [unusedText, setUnusedText] = useState("");
  const [staleText, setStaleText] = useState(""), [oldText, setOldText] = useState(""), [capText, setCapText] = useState("");
  const [waitText, setWaitText] = useState(""), [disabledDaysText, setDisabledDaysText] = useState("");
  const [disabledOn, setDisabledOn] = useState(true);
  const [sites, setSites] = useState<string[]>([]);
  const [restricted, setRestricted] = useState(false);
  const [loadError, setLoadError] = useState<{ message: string; code: string | null } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<{ message: string; code: string | null } | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(() => {
    setLoadError(null);
    getPolicyScheduleSettings().then((s) => { setView(s); setText(String(s.expiring_horizon_days)); setUnusedText(String(s.unused_days));
      const f = freshnessOf(s); setStaleText(String(f.staleHours)); setOldText(String(f.oldDays)); setCapText(String(capOf(s).value));
      const c = cleanupOf(s); setWaitText(String(c.wait)); setDisabledDaysText(String(c.days)); setDisabledOn(c.enabled);
      setSites(s.protected_sites ?? []);
    }).catch((e) => {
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
  const fresh = freshnessOf(view);
  const staleHours = parsed(staleText, fresh.staleMin, fresh.staleMax);
  const oldDays = parsed(oldText, fresh.oldMin, fresh.oldMax);
  const staleChanged = staleHours !== null && staleHours !== fresh.staleHours;
  const oldChanged = oldDays !== null && oldDays !== fresh.oldDays;
  // The cross rule in words, shown as soon as both numbers are valid; the service checks it again before anything is stored.
  const orderBroken = staleHours !== null && oldDays !== null && !freshnessOrderHolds(staleHours, oldDays);
  const orderMessage = orderBroken
    ? `Old after ${horizonDaysWords(oldDays)} is ${hoursWords(oldDays * 24)}, which is not longer than stale after ${hoursWords(staleHours)}. Choose a longer old threshold or a shorter stale one.` : null;
  const cap = capOf(view);
  const capValue = parsed(capText, cap.min, cap.max);
  const capChanged = capValue !== null && capValue !== cap.value;
  const cleanup = cleanupOf(view);
  const waitDays = parsed(waitText, cleanup.waitMin, cleanup.waitMax);
  const disabledDays = parsed(disabledDaysText, cleanup.daysMin, cleanup.daysMax);
  const waitChanged = waitDays !== null && waitDays !== cleanup.wait;
  const disabledDaysChanged = disabledDays !== null && disabledDays !== cleanup.days;
  const disabledOnChanged = disabledOn !== cleanup.enabled;
  const sitesChanged = view.protected_sites !== undefined && !sameSites(sites, view.protected_sites);
  const canSave = days !== null && unusedDays !== null && staleHours !== null && oldDays !== null && capValue !== null && !orderBroken
    && waitDays !== null && disabledDays !== null
    && (horizonChanged || unusedChanged || staleChanged || oldChanged || capChanged || waitChanged || disabledDaysChanged || disabledOnChanged || sitesChanged);
  const persist = async (change: PolicyScheduleSettingsChange) => {
    setBusy(true);
    setNotice(null);
    setSaveError(null);
    try {
      const next = await savePolicyScheduleSettings(change);
      setView(next);
      setText(String(next.expiring_horizon_days));
      setUnusedText(String(next.unused_days));
      const nextFresh = freshnessOf(next);
      setStaleText(String(nextFresh.staleHours));
      setOldText(String(nextFresh.oldDays));
      setCapText(String(capOf(next).value));
      const nextCleanup = cleanupOf(next);
      setWaitText(String(nextCleanup.wait));
      setDisabledDaysText(String(nextCleanup.days));
      setDisabledOn(nextCleanup.enabled);
      setSites(next.protected_sites ?? []);
      const saved = [
        ...(change.expiring_horizon_days !== undefined ? [`Schedules ending within ${horizonDaysWords(next.expiring_horizon_days)} are shown as expiring.`] : []),
        ...(change.unused_days !== undefined ? [`Rules with no hit for ${horizonDaysWords(next.unused_days)} are shown as unused.`] : []),
        ...(change.snapshot_stale_hours !== undefined || change.snapshot_old_days !== undefined
          ? [`Snapshots older than ${hoursWords(nextFresh.staleHours)} are shown as stale and older than ${horizonDaysWords(nextFresh.oldDays)} as old.`] : []),
        ...(change.history_object_cap !== undefined
          ? [`Policy history stores up to ${objectsWords(capOf(next).value)} per change, from the next capture on.`] : []),
        ...(change.cleanup_wait_days !== undefined ? [`Cleanup runs wait ${horizonDaysWords(nextCleanup.wait)} between stages.`] : []),
        ...(change.disabled_cleanup_enabled !== undefined || change.disabled_cleanup_days !== undefined
          ? [nextCleanup.enabled ? `Rules disabled for ${horizonDaysWords(nextCleanup.days)} are offered for cleanup.` : "Cleanup of long-disabled rules is off."] : []),
        ...(change.protected_sites !== undefined
          ? [change.protected_sites.length === 0 ? "No site is protected." : `Protected sites chosen: ${change.protected_sites.length}.`] : []),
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
        {view.protected_sites !== undefined && <ProtectedSitesSummary view={view} />}
        <Box>
          <Typography variant="body2" color="text.secondary" data-testid="policy-freshness-explanation">{POLICY_FRESHNESS_EXPLANATION}</Typography>
          <Typography variant="body2" color="text.secondary" data-testid="policy-freshness-schedule">
            {COLLECTION_SCHEDULE_WORDS} {refreshToleranceWords(staleHours ?? fresh.staleHours)}
          </Typography>
        </Box>
        <Typography variant="body1" data-testid="policy-freshness-current">
          Snapshot stale after: <strong>{hoursWords(fresh.staleHours)}</strong>
          {fresh.staleHours === fresh.staleDefault ? " (the default)" : ` (the default is ${hoursWords(fresh.staleDefault)})`}
          {" · "}old after: <strong>{horizonDaysWords(fresh.oldDays)}</strong>
          {fresh.oldDays === fresh.oldDefault ? " (the default)" : ` (the default is ${horizonDaysWords(fresh.oldDefault)})`}
        </Typography>
        <Box>
          <Typography variant="body2" color="text.secondary" data-testid="policy-history-cap-explanation">{POLICY_HISTORY_OBJECT_CAP_EXPLANATION}</Typography>
        </Box>
        <Typography variant="body1" data-testid="policy-history-cap-current">
          History objects stored per change: <strong>{objectsWords(cap.value)}</strong>
          {cap.value === cap.fallback ? " (the default)" : ` (the default is ${objectsWords(cap.fallback)})`}
        </Typography>
        <Box>
          <Typography variant="body2" color="text.secondary" data-testid="policy-cleanup-explanation">{POLICY_CLEANUP_EXPLANATION}</Typography>
        </Box>
        <Typography variant="body1" data-testid="policy-cleanup-current">
          Cleanup stage wait: <strong>{horizonDaysWords(cleanup.wait)}</strong>{" · "}long-disabled cleanup:{" "}
          <strong>{cleanup.enabled ? `on, after ${horizonDaysWords(cleanup.days)}` : "off"}</strong>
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
          {view.protected_sites !== undefined && (
            <ProtectedSitesSelect view={view} value={sites}
              onChange={(next) => { setSites(next); setNotice(null); setSaveError(null); }} />
          )}
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="Snapshot is stale after (hours)" type="number" size="small" value={staleText}
              onChange={(e) => { setStaleText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: fresh.staleMin, max: fresh.staleMax, step: 1 }}
              error={staleHours === null}
              helperText={staleHours === null ? `Enter a whole number of hours from ${fresh.staleMin} to ${fresh.staleMax}.` : `${fresh.staleMin} to ${fresh.staleMax}`}
              sx={{ width: { sm: 240 } }} />
            <M3Button emphasis="outlined" disabled={busy || fresh.staleHours === fresh.staleDefault}
              onClick={() => void persist({ snapshot_stale_hours: fresh.staleDefault })}>
              Use the default {hoursWords(fresh.staleDefault)}
            </M3Button>
          </Stack>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="Snapshot is old after (days)" type="number" size="small" value={oldText}
              onChange={(e) => { setOldText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: fresh.oldMin, max: fresh.oldMax, step: 1 }}
              error={oldDays === null || orderBroken}
              helperText={oldDays === null ? `Enter a whole number of days from ${fresh.oldMin} to ${fresh.oldMax}.` : orderMessage ?? `${fresh.oldMin} to ${fresh.oldMax}`}
              sx={{ width: { sm: 240 } }} />
            <M3Button emphasis="outlined" disabled={busy || fresh.oldDays === fresh.oldDefault}
              onClick={() => void persist({ snapshot_old_days: fresh.oldDefault })}>
              Use the default {horizonDaysWords(fresh.oldDefault)}
            </M3Button>
          </Stack>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="History objects stored per change" type="number" size="small" value={capText}
              onChange={(e) => { setCapText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: cap.min, max: cap.max, step: 1 }}
              error={capValue === null}
              helperText={capValue === null ? `Enter a whole number of objects from ${cap.min} to ${cap.max}.` : `${cap.min} to ${cap.max}`}
              sx={{ width: { sm: 240 } }} />
            <M3Button emphasis="outlined" disabled={busy || cap.value === cap.fallback}
              onClick={() => void persist({ history_object_cap: cap.fallback })}>
              Use the default {objectsWords(cap.fallback)}
            </M3Button>
          </Stack>
          <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5} alignItems={{ sm: "flex-start" }}>
            <TextField label="Cleanup stage wait (days)" type="number" size="small" value={waitText}
              onChange={(e) => { setWaitText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: cleanup.waitMin, max: cleanup.waitMax, step: 1 }}
              error={waitDays === null}
              helperText={waitDays === null ? `Enter a whole number of days from ${cleanup.waitMin} to ${cleanup.waitMax}.` : `Days between stages: ${cleanup.waitMin} to ${cleanup.waitMax}`}
              sx={{ width: { sm: 240 } }} />
            <TextField label="Long-disabled threshold (days)" type="number" size="small" value={disabledDaysText}
              onChange={(e) => { setDisabledDaysText(e.target.value); setNotice(null); setSaveError(null); }}
              inputProps={{ min: cleanup.daysMin, max: cleanup.daysMax, step: 1 }}
              error={disabledDays === null}
              helperText={disabledDays === null ? `Enter a whole number of days from ${cleanup.daysMin} to ${cleanup.daysMax}.` : `Days disabled: ${cleanup.daysMin} to ${cleanup.daysMax}`}
              sx={{ width: { sm: 240 } }} />
            <FormControlLabel label="Offer long-disabled rules for cleanup"
              control={<Checkbox checked={disabledOn} onChange={(e) => { setDisabledOn(e.target.checked); setNotice(null); setSaveError(null); }} />} />
          </Stack>
          <Box>
            <M3Button emphasis="filled" disabled={busy || !canSave}
              onClick={() => {
                if (days === null || unusedDays === null || staleHours === null || oldDays === null || capValue === null || waitDays === null || disabledDays === null) return;
                void persist({
                  ...(horizonChanged ? { expiring_horizon_days: days } : {}), ...(unusedChanged ? { unused_days: unusedDays } : {}),
                  ...(staleChanged ? { snapshot_stale_hours: staleHours } : {}), ...(oldChanged ? { snapshot_old_days: oldDays } : {}),
                  ...(capChanged ? { history_object_cap: capValue } : {}),
                  ...(waitChanged ? { cleanup_wait_days: waitDays } : {}), ...(disabledDaysChanged ? { disabled_cleanup_days: disabledDays } : {}),
                  ...(disabledOnChanged ? { disabled_cleanup_enabled: disabledOn } : {}),
                  ...(sitesChanged ? { protected_sites: sites } : {}),
                });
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
