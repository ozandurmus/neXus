import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Button, Stack, TextField, Typography } from "@mui/material";

import { getLedgerSettings, ledgerSettingsFailure, putLedgerSettings, type LedgerSettings, type LedgerSettingsChange } from "../../modules/policy/ledgerSettingsApi";
import { m3 } from "../../theme/m3Theme";
import { parseLimit } from "./RuleUsageLedgerLimitsControl";

/** The tolerance as a percent text with at most two decimals and no trailing zeros (basis points are hundredths of a percent). */
export function percentOfBasisPoints(bp: number): string {
  const text = (bp / 100).toFixed(2);
  return text.replace(/\.?0+$/, "");
}
/** A percent typed with at most two decimals, 0 to 100, as whole basis points; anything else is `null`. */
export function parsePercent(text: string, minBp: number, maxBp: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]{1,3}(\.[0-9]{1,2})?$/.test(trimmed)) return null;
  const bp = Math.round(Number(trimmed) * 100);
  return bp >= minBp && bp <= maxBp ? bp : null;
}

/**
 * "Evidence thresholds" of the Daily uploads panel (`GET`/`PUT /api/v2/policy/rule-usage-ledger-settings`): the share of unattributable
 * rows above which an upload makes its gateways DEGRADED (D9), the most ranges one rule, cell and day keeps in an observed value set,
 * and the covered days Observed narrower (I14) needs (L9). A security_admin sees three inputs inside the server's bounds, Save and "Use
 * the defaults"; everyone else reads the same figures as text. Save sends only the keys that changed. Every number printed here is the
 * stored value, the default or a bound the server sent; a server that does not send them is UNKNOWN, never a made-up default. A change
 * applies to the next evaluation: the coverage words are recomputed at the next upload of a day and the value-set cap applies to the next
 * upload; a day or value set already stored is never rewritten. `onChanged` runs after a write so the panel reads its summary again.
 */
export function RuleUsageLedgerEvidenceControl({ onChanged }: { readonly onChanged: () => void }) {
  const [settings, setSettings] = useState<LedgerSettings | null>(null), [readError, setReadError] = useState(false);
  const [tolerance, setTolerance] = useState(""), [maxEntries, setMaxEntries] = useState(""), [minDays, setMinDays] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [notice, setNotice] = useState(""), [warning, setWarning] = useState("");

  const show = useCallback((next: LedgerSettings) => {
    setSettings(next);
    setTolerance(next.unattributable_tolerance_bp === undefined ? "" : percentOfBasisPoints(next.unattributable_tolerance_bp));
    setMaxEntries(next.value_set_max_entries === undefined ? "" : String(next.value_set_max_entries));
    setMinDays(next.min_value_set_days === undefined ? "" : String(next.min_value_set_days));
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
      setNotice(next.changed === false ? "No change: these thresholds are already stored." : "Saved. The next evaluation uses these thresholds.");
      setWarning(next.evidence_warning ?? "");
      onChanged();
    } catch (failure) {
      setError(ledgerSettingsFailure(failure, "The evidence thresholds were not saved."));
    } finally { setBusy(false); }
  }, [onChanged, show]);

  const unknown = (text: string) => <Typography variant="caption" display="block" data-ledger-evidence-unknown sx={{ color: m3.onSurfaceVar }}>{text}</Typography>;
  if (settings === null) return readError ? unknown("Evidence thresholds: UNKNOWN (they could not be read).") : null;
  const { bounds, defaults } = settings;
  if (settings.unattributable_tolerance_bp === undefined || settings.value_set_max_entries === undefined || settings.min_value_set_days === undefined
    || defaults.unattributable_tolerance_bp === undefined || defaults.value_set_max_entries === undefined || defaults.min_value_set_days === undefined
    || bounds.min_unattributable_tolerance_bp === undefined || bounds.max_unattributable_tolerance_bp === undefined
    || bounds.min_value_set_max_entries === undefined || bounds.max_value_set_max_entries === undefined
    || bounds.min_min_value_set_days === undefined || bounds.max_min_value_set_days === undefined) {
    return unknown("Evidence thresholds: UNKNOWN (the server did not send them).");
  }
  const minBp = bounds.min_unattributable_tolerance_bp, maxBp = bounds.max_unattributable_tolerance_bp;
  const minEntries = bounds.min_value_set_max_entries, maxEntriesBound = bounds.max_value_set_max_entries;
  const minDaysBound = bounds.min_min_value_set_days, maxDaysBound = bounds.max_min_value_set_days;
  const toleranceText = percentOfBasisPoints(settings.unattributable_tolerance_bp);
  const defaultToleranceText = percentOfBasisPoints(defaults.unattributable_tolerance_bp);
  const parsedTolerance = parsePercent(tolerance, minBp, maxBp);
  const parsedEntries = parseLimit(maxEntries, minEntries, maxEntriesBound);
  const parsedDays = parseLimit(minDays, minDaysBound, maxDaysBound);
  const change: LedgerSettingsChange = {
    ...(parsedTolerance !== null && parsedTolerance !== settings.unattributable_tolerance_bp ? { unattributable_tolerance_bp: parsedTolerance } : {}),
    ...(parsedEntries !== null && parsedEntries !== settings.value_set_max_entries ? { value_set_max_entries: parsedEntries } : {}),
    ...(parsedDays !== null && parsedDays !== settings.min_value_set_days ? { min_value_set_days: parsedDays } : {}),
  };
  const source = settings.evidence_source === "DEFAULT" ? "DEFAULT (the stored thresholds equal the defaults)" : "SETTING (set by a security_admin)";
  const toleranceSentence = settings.unattributable_tolerance_bp === 0
    ? "Any unattributable row in an upload makes the day of its gateways read DEGRADED."
    : `A day with more than ${toleranceText} % unattributable rows in an upload reads DEGRADED for the gateways of that upload; exactly ${toleranceText} % is not above it.`;
  const entriesSentence = `A rule, cell and day with more than ${settings.value_set_max_entries} ranges is too diverse: Observed narrower (I14) has no proposal for that cell.`;
  const daysSentence = `Observed narrower (I14) needs ${settings.min_value_set_days} covered days of observed values before it proposes anything.`;
  const applySentence = "A change applies to the next evaluation: coverage words are recomputed when a day is next uploaded or recomputed, and the cap applies to the next upload; a day or value set already stored is not rewritten.";
  return (
    <Box role="group" aria-label="Evidence thresholds" data-ledger-evidence sx={{ mt: 1.5 }}>
      <Typography variant="subtitle2" component="h4">Evidence thresholds</Typography>
      <Typography variant="body2" data-ledger-evidence-current>
        Unattributable-row tolerance {toleranceText} % · value-set cap {settings.value_set_max_entries} ranges · Observed narrower minimum {settings.min_value_set_days} days · source {source}.
        {" "}Defaults: {defaultToleranceText} %, {defaults.value_set_max_entries} ranges and {defaults.min_value_set_days} days. {toleranceSentence} {entriesSentence} {daysSentence} {applySentence}
      </Typography>
      {settings.can_set ? (
        <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="flex-start" sx={{ mt: 1 }}>
          <TextField size="small" type="text" inputMode="decimal" label="Unattributable rows tolerated per upload (%)" value={tolerance} onChange={e => setTolerance(e.target.value)} sx={{ width: 300 }}
            error={parsedTolerance === null}
            helperText={parsedTolerance === null ? `Use a percent from ${percentOfBasisPoints(minBp)} to ${percentOfBasisPoints(maxBp)} with at most two decimals.` : `${percentOfBasisPoints(minBp)} to ${percentOfBasisPoints(maxBp)} %, default ${defaultToleranceText}`}
            inputProps={{ "data-ledger-evidence-tolerance": "" }} />
          <TextField size="small" type="number" label="Most ranges per rule, cell and day" value={maxEntries} onChange={e => setMaxEntries(e.target.value)} sx={{ width: 240 }}
            error={maxEntries === "" || parsedEntries === null} helperText={parsedEntries === null ? `Use a whole number from ${minEntries} to ${maxEntriesBound}.` : `${minEntries} to ${maxEntriesBound} ranges, default ${defaults.value_set_max_entries}`}
            inputProps={{ min: minEntries, max: maxEntriesBound, step: 1, "data-ledger-evidence-entries": "" }} />
          <TextField size="small" type="number" label="Observed narrower: covered days needed" value={minDays} onChange={e => setMinDays(e.target.value)} sx={{ width: 280 }}
            error={minDays === "" || parsedDays === null} helperText={parsedDays === null ? `Use a whole number of days from ${minDaysBound} to ${maxDaysBound}.` : `${minDaysBound} to ${maxDaysBound} days, default ${defaults.min_value_set_days}`}
            inputProps={{ min: minDaysBound, max: maxDaysBound, step: 1, "data-ledger-evidence-days": "" }} />
          <Button variant="contained" disabled={busy || parsedTolerance === null || parsedEntries === null || parsedDays === null || Object.keys(change).length === 0}
            onClick={() => void write(change)}>Save thresholds</Button>
          <Button variant="outlined" disabled={busy || settings.evidence_source === "DEFAULT"}
            onClick={() => void write({ unattributable_tolerance_bp: defaults.unattributable_tolerance_bp, value_set_max_entries: defaults.value_set_max_entries, min_value_set_days: defaults.min_value_set_days })}>Use the default thresholds</Button>
        </Stack>
      ) : (
        <Typography variant="caption" display="block" data-ledger-evidence-readonly sx={{ color: m3.onSurfaceVar }}>Only a security_admin can change these thresholds.</Typography>
      )}
      {settings.evidence_warning && !warning && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-evidence-standing-warning>{settings.evidence_warning}</Alert>}
      {notice && <Typography variant="body2" role="status" data-ledger-evidence-notice>{notice}</Typography>}
      {warning && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-evidence-warning>{warning}</Alert>}
      {error && <Alert severity="error" sx={{ mt: 0.5 }} role="alert" data-ledger-evidence-error>{error}</Alert>}
    </Box>
  );
}
