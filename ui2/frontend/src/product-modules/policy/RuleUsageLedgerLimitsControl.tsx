import { useCallback, useEffect, useState } from "react";
import { Alert, Box, Button, Stack, TextField, Typography } from "@mui/material";

import { getLedgerSettings, ledgerSettingsFailure, putLedgerSettings, type LedgerSettings } from "../../modules/policy/ledgerSettingsApi";
import { m3 } from "../../theme/m3Theme";

/** The whole number a field holds, or `null` when it is not a whole number inside the server's bounds. */
export function parseLimit(text: string, min: number, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]{1,12}$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return value >= min && value <= max ? value : null;
}
const number = (n: number) => n.toLocaleString("en-US");

/**
 * "Upload limits" of the Daily uploads panel (`GET`/`PUT /api/v2/policy/rule-usage-ledger-settings`): the rows and the decompressed
 * bytes one uploaded file may hold. A security_admin sees two number inputs inside the measured bounds, Save and "Use the defaults";
 * everyone else reads the same figures as text. The limits apply to the next upload; a stored day is never touched. `onChanged` runs
 * after a write with the stored limits, so the caption above the upload button (which prints the summary's limits) shows them at once.
 */
export function RuleUsageLedgerLimitsControl({ onChanged }: { readonly onChanged: (next: LedgerSettings) => void }) {
  const [settings, setSettings] = useState<LedgerSettings | null>(null), [readError, setReadError] = useState(false);
  const [rows, setRows] = useState(""), [bytes, setBytes] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [notice, setNotice] = useState("");

  const show = useCallback((next: LedgerSettings) => { setSettings(next); setRows(String(next.max_rows)); setBytes(String(next.max_bytes)); }, []);
  useEffect(() => {
    let cancelled = false;
    getLedgerSettings().then(s => { if (!cancelled) { show(s); setReadError(false); } }).catch(() => { if (!cancelled) setReadError(true); });
    return () => { cancelled = true; };
  }, [show]);

  const write = useCallback(async (limits: { max_rows: number; max_bytes: number }) => {
    setBusy(true); setError(""); setNotice("");
    try {
      const next = await putLedgerSettings(limits);
      show(next); setNotice(next.changed === false ? "No change: these limits are already stored." : "Saved. The next upload uses these limits.");
      onChanged(next);
    } catch (failure) {
      setError(ledgerSettingsFailure(failure, "The limits were not saved."));
    } finally { setBusy(false); }
  }, [onChanged, show]);

  if (settings === null) {
    return readError ? <Typography variant="caption" display="block" data-ledger-limits-unknown sx={{ color: m3.onSurfaceVar }}>Upload limits setting: UNKNOWN (it could not be read).</Typography> : null;
  }
  const { bounds, defaults } = settings;
  const parsedRows = parseLimit(rows, bounds.min_rows, bounds.max_rows), parsedBytes = parseLimit(bytes, bounds.min_bytes, bounds.max_bytes);
  const rowsWords = `a whole number of rows from ${number(bounds.min_rows)} to ${number(bounds.max_rows)}`;
  const bytesWords = `a whole number of bytes from ${number(bounds.min_bytes)} to ${number(bounds.max_bytes)}`;
  const source = settings.source === "DEFAULT" ? "DEFAULT (the stored limits equal the defaults)" : "SETTING (set by a security_admin)";
  const aboveDefault = settings.max_rows > defaults.max_rows;
  return (
    <Box role="group" aria-label="Upload limits" data-ledger-limits sx={{ mt: 1.5 }}>
      <Typography variant="subtitle2" component="h4">Upload limits</Typography>
      <Typography variant="body2" data-ledger-limits-current>
        {number(settings.max_rows)} rows and {number(settings.max_bytes)} bytes after decompression ({number(settings.max_compressed_bytes)} bytes compressed) for each file · source {source}.
        {" "}Defaults: {number(defaults.max_rows)} rows and {number(defaults.max_bytes)} bytes. A change applies to the next upload; days already stored are not touched.
        {typeof settings.max_aggregates === "number" && typeof settings.max_gateway_values === "number" && <span data-ledger-limits-fixed>
          {" "}Fixed per file, not settings: {number(settings.max_aggregates)} distinct rule/value combinations and {number(settings.max_gateway_values)} distinct gateway values.</span>}
      </Typography>
      {aboveDefault && settings.warning && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-limits-warning>{settings.warning}</Alert>}
      {settings.can_set ? (
        <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="flex-start" sx={{ mt: 1 }}>
          <TextField size="small" type="number" label="Rows per file" value={rows} onChange={e => setRows(e.target.value)} sx={{ width: 180 }}
            error={rows !== "" && parsedRows === null} helperText={rows !== "" && parsedRows === null ? `Use ${rowsWords}.` : undefined}
            inputProps={{ min: bounds.min_rows, max: bounds.max_rows, step: 1, "data-ledger-limit-rows": "" }} />
          <TextField size="small" type="number" label="Decompressed bytes per file" value={bytes} onChange={e => setBytes(e.target.value)} sx={{ width: 240 }}
            error={bytes !== "" && parsedBytes === null} helperText={bytes !== "" && parsedBytes === null ? `Use ${bytesWords}.` : undefined}
            inputProps={{ min: bounds.min_bytes, max: bounds.max_bytes, step: 1, "data-ledger-limit-bytes": "" }} />
          <Button variant="contained" disabled={busy || parsedRows === null || parsedBytes === null}
            onClick={() => { if (parsedRows !== null && parsedBytes !== null) void write({ max_rows: parsedRows, max_bytes: parsedBytes }); }}>Save limits</Button>
          <Button variant="outlined" disabled={busy || settings.source === "DEFAULT"}
            onClick={() => void write({ max_rows: defaults.max_rows, max_bytes: defaults.max_bytes })}>Use the defaults</Button>
        </Stack>
      ) : (
        <Typography variant="caption" display="block" data-ledger-limits-readonly sx={{ color: m3.onSurfaceVar }}>Only a security_admin can change these limits. The upper bounds are the largest sizes measured; a larger limit needs a new measurement.</Typography>
      )}
      {notice && <Typography variant="body2" role="status" data-ledger-limits-notice>{notice}</Typography>}
      {error && <Alert severity="error" sx={{ mt: 0.5 }} role="alert" data-ledger-limits-error>{error}</Alert>}
    </Box>
  );
}
