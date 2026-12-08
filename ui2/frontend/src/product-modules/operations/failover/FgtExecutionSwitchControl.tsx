import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import { getFgtExecutionSwitch, setFgtExecutionSwitch, type FgtExecutionSwitch } from "../../../auth/adminApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { relativeAge } from "../../../ui-kit/time";
import { m3 } from "../../../theme/m3Theme";
import { errorText } from "./failoverShared";

/** The reason recorded with a change (the server refuses fewer than 8 or more than 500 characters). */
export const SWITCH_REASON_MIN = 8, SWITCH_REASON_MAX = 500;

/** The switch state in words: an unreadable switch is "unknown", never "off". */
export function switchWord(state: FgtExecutionSwitch["state"] | undefined): string {
  return state === "ON" ? "On" : state === "OFF" ? "Off" : "Unknown";
}

/**
 * The FortiGate failover execution switch (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2): every reader sees whether
 * it is on and how old that setting is; a security_admin (the server's `canChange`) turns it on or off with a reason, which the
 * server records in the audit log. The server decides everything; `onChanged` reloads the units so their button follows.
 */
export function FgtExecutionSwitchControl({ onChanged }: { onChanged: () => void }) {
  const [value, setValue] = useState<FgtExecutionSwitch | null>(null);
  const [failed, setFailed] = useState(false);
  const [dialog, setDialog] = useState(false), [reason, setReason] = useState(""), [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const load = useCallback(async () => {
    try { setValue(await getFgtExecutionSwitch()); setFailed(false); }
    catch { setValue(null); setFailed(true); }
  }, []);
  useEffect(() => { void load(); }, [load]);
  const state = failed ? undefined : value?.state;
  const target = state === "ON" ? false : true;
  const trimmed = reason.trim();
  const valid = trimmed.length >= SWITCH_REASON_MIN && trimmed.length <= SWITCH_REASON_MAX;
  const change = async () => {
    if (busy || !valid) return;
    setBusy(true); setError(null);
    try {
      setValue(await setFgtExecutionSwitch(target, trimmed));
      setDialog(false); setReason(""); onChanged();
    } catch (e) { setError(errorText(e)); }
    finally { setBusy(false); }
  };
  return <Box data-fgt-execution-switch={state ?? "UNKNOWN"} sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
    <Typography variant="body2">FortiGate failover execution: <b>{switchWord(state)}</b>
      {value?.updatedAt && !failed ? <Box component="span" sx={{ color: m3.onSurfaceVar }}>{` · setting changed ${relativeAge(value.updatedAt, new Date())}`}</Box> : null}
      {failed ? <Box component="span" sx={{ color: m3.onSurfaceVar }}> · the setting could not be read</Box> : null}</Typography>
    {value?.canChange && !failed && state !== "UNKNOWN" && <M3Button emphasis="outlined" disabled={busy} onClick={() => { setError(null); setDialog(true); }}>
      {target ? "Turn on" : "Turn off"}</M3Button>}
    <Dialog open={dialog} onClose={() => { if (!busy) setDialog(false); }}>
      <DialogTitle>{target ? "Turn FortiGate failover execution on" : "Turn FortiGate failover execution off"}</DialogTitle>
      <DialogContent>
        <Typography sx={{ mb: 1.5 }}>{target
          ? "FortiGate pairs whose pre-checks are ready get the Fail over button. Each failover still needs its own request and confirmation."
          : "No new FortiGate failover can be requested or started. A run already past its switch is not stopped."}</Typography>
        <TextField label="Reason" required autoFocus fullWidth value={reason} onChange={e => setReason(e.target.value)}
          helperText={`Recorded in the audit log (${SWITCH_REASON_MIN} to ${SWITCH_REASON_MAX} characters).`}
          inputProps={{ maxLength: SWITCH_REASON_MAX }} />
        {error && <Typography role="alert" color="error" sx={{ mt: 1 }}>{error}</Typography>}
      </DialogContent>
      <DialogActions><M3Button emphasis="text" disabled={busy} onClick={() => setDialog(false)}>Cancel</M3Button>
        <M3Button emphasis="filled" disabled={busy || !valid} onClick={() => void change()}>{target ? "Turn on" : "Turn off"}</M3Button></DialogActions>
    </Dialog>
  </Box>;
}
