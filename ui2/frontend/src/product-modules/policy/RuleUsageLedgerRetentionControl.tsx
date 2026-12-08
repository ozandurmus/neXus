import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Button, Stack, TextField, Typography } from "@mui/material";

import { getLedgerSettings, ledgerSettingsFailure, putLedgerSettings, type LedgerSettings, type LedgerSettingsChange } from "../../modules/policy/ledgerSettingsApi";
import { m3 } from "../../theme/m3Theme";
import { parseLimit } from "./RuleUsageLedgerLimitsControl";

/**
 * "Retention" of the Daily uploads panel (`GET`/`PUT /api/v2/policy/rule-usage-ledger-settings`): how long the ledger keeps observed
 * value sets (tuple-derived traffic metadata; the window can only be shortened) and the usage, coverage and registry rows of a removed
 * rule or member. A security_admin sees two number inputs inside the server's bounds, Save and "Use the defaults"; everyone else reads
 * the same figures as text. Save sends only the keys that changed. Every number printed here is the stored value, the default or a
 * bound the server sent. Lowering a window deletes older rows at the next hourly pass and cannot be undone: the answer's warning is
 * shown, and so is a plain sentence before the save. `onChanged` runs after a write so the panel reads its summary again.
 */
export function RuleUsageLedgerRetentionControl({ onChanged }: { readonly onChanged: () => void }) {
  const [settings, setSettings] = useState<LedgerSettings | null>(null), [readError, setReadError] = useState(false);
  const [valueSetDays, setValueSetDays] = useState(""), [removalDays, setRemovalDays] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [notice, setNotice] = useState(""), [warning, setWarning] = useState("");

  const show = useCallback((next: LedgerSettings) => {
    setSettings(next); setValueSetDays(String(next.value_set_retention_days)); setRemovalDays(String(next.removal_retention_days));
  }, []);
  useEffect(() => {
    let cancelled = false;
    getLedgerSettings().then(s => { if (!cancelled) { show(s); setReadError(false); } }).catch(() => { if (!cancelled) setReadError(true); });
    return () => { cancelled = true; };
  }, [show]);

  const write = useCallback(async (change: LedgerSettingsChange) => {
    setBusy(true); setError(""); setNotice(""); setWarning("");
    try {
      const next = await putLedgerSettings(change);
      show(next);
      setNotice(next.changed === false ? "No change: these windows are already stored." : "Saved. The next hourly pass uses these windows.");
      setWarning(next.retention_warning ?? "");
      onChanged();
    } catch (failure) {
      setError(ledgerSettingsFailure(failure, "The retention windows were not saved."));
    } finally { setBusy(false); }
  }, [onChanged, show]);

  if (settings === null) {
    return readError ? <Typography variant="caption" display="block" data-ledger-retention-unknown sx={{ color: m3.onSurfaceVar }}>Retention setting: UNKNOWN (it could not be read).</Typography> : null;
  }
  const { bounds, defaults } = settings;
  const valueSetWords = `a whole number of days from ${bounds.min_value_set_retention_days} to ${bounds.max_value_set_retention_days}`;
  const removalWords = `a whole number of days from ${bounds.min_removal_retention_days} to ${bounds.max_removal_retention_days}`;
  const parsedValueSet = parseLimit(valueSetDays, bounds.min_value_set_retention_days, bounds.max_value_set_retention_days);
  const parsedRemoval = parseLimit(removalDays, bounds.min_removal_retention_days, bounds.max_removal_retention_days);
  const change: LedgerSettingsChange = {
    ...(parsedValueSet !== null && parsedValueSet !== settings.value_set_retention_days ? { value_set_retention_days: parsedValueSet } : {}),
    ...(parsedRemoval !== null && parsedRemoval !== settings.removal_retention_days ? { removal_retention_days: parsedRemoval } : {}),
  };
  const lowers = (parsedValueSet !== null && parsedValueSet < settings.value_set_retention_days) || (parsedRemoval !== null && parsedRemoval < settings.removal_retention_days);
  const source = settings.retention_source === "DEFAULT" ? "DEFAULT (the stored windows equal the defaults)" : "SETTING (set by a security_admin)";
  const valueSetSentence = `Observed value sets are tuple-derived traffic metadata and are kept at most ${bounds.max_value_set_retention_days} days; a shorter window can only reduce them.`;
  const removalSentence = `Usage, coverage and registry rows of a removed rule or member are kept this many days after removal; below ${bounds.min_removal_retention_days} days the ${bounds.max_value_set_retention_days}-day evidence of a removed rule would not survive.`;
  return (
    <Box role="group" aria-label="Retention" data-ledger-retention sx={{ mt: 1.5 }}>
      <Typography variant="subtitle2" component="h4">Retention</Typography>
      <Typography variant="body2" data-ledger-retention-current>
        Observed value sets are kept {settings.value_set_retention_days} days; the usage, coverage and registry rows of a removed rule or member are kept {settings.removal_retention_days} days after removal · source {source}.
        {" "}Defaults: {defaults.value_set_retention_days} and {defaults.removal_retention_days} days. {valueSetSentence} {removalSentence}
      </Typography>
      {settings.can_set ? (
        <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="flex-start" sx={{ mt: 1 }}>
          <TextField size="small" type="number" label="Value sets: days kept" value={valueSetDays} onChange={e => setValueSetDays(e.target.value)} sx={{ width: 200 }}
            error={valueSetDays !== "" && parsedValueSet === null} helperText={valueSetDays !== "" && parsedValueSet === null ? `Use ${valueSetWords}.` : `${bounds.min_value_set_retention_days} to ${bounds.max_value_set_retention_days} days, default ${defaults.value_set_retention_days}`}
            inputProps={{ min: bounds.min_value_set_retention_days, max: bounds.max_value_set_retention_days, step: 1, "data-ledger-retention-valueset": "" }} />
          <TextField size="small" type="number" label="Removed rules and members: days kept after removal" value={removalDays} onChange={e => setRemovalDays(e.target.value)} sx={{ width: 320 }}
            error={removalDays !== "" && parsedRemoval === null} helperText={removalDays !== "" && parsedRemoval === null ? `Use ${removalWords}.` : `${bounds.min_removal_retention_days} to ${bounds.max_removal_retention_days} days, default ${defaults.removal_retention_days}`}
            inputProps={{ min: bounds.min_removal_retention_days, max: bounds.max_removal_retention_days, step: 1, "data-ledger-retention-removal": "" }} />
          <Button variant="contained" disabled={busy || parsedValueSet === null || parsedRemoval === null || Object.keys(change).length === 0}
            onClick={() => void write(change)}>Save retention</Button>
          <Button variant="outlined" disabled={busy || settings.retention_source === "DEFAULT"}
            onClick={() => void write({ value_set_retention_days: defaults.value_set_retention_days, removal_retention_days: defaults.removal_retention_days })}>Use the default windows</Button>
        </Stack>
      ) : (
        <Typography variant="caption" display="block" data-ledger-retention-readonly sx={{ color: m3.onSurfaceVar }}>Only a security_admin can change these windows.</Typography>
      )}
      {settings.can_set && lowers && <Typography variant="caption" display="block" role="note" data-ledger-retention-lowering sx={{ mt: 0.5 }}>
        A shorter window deletes the older rows at the next hourly pass; this cannot be undone.</Typography>}
      {notice && <Typography variant="body2" role="status" data-ledger-retention-notice>{notice}</Typography>}
      {warning && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-retention-warning>{warning}</Alert>}
      {error && <Alert severity="error" sx={{ mt: 0.5 }} role="alert" data-ledger-retention-error>{error}</Alert>}
    </Box>
  );
}
