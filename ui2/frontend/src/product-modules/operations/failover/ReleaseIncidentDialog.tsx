import { useRef, useState } from "react";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { PRODUCT_NAME } from "../../../brand/product";
import { requestFailure } from "../../../ui-kit/presenters";
import { releaseFailoverIncident } from "../../../auth/adminApi";

export const RELEASE_REASON_MAX = 500;
const errorCode = (error: unknown) => requestFailure(error as Parameters<typeof requestFailure>[0]);

/**
 * The "Release failover incident" dialog (PO decision 2026-10-20 item 1), shared by the incident list and the run view.
 * `target` null = closed. The reason is mandatory; the actor is the server-side session, so the call sends the reason
 * and nothing else. A refusal keeps the dialog open with the server's words; success clears and calls `onReleased`.
 */
export function ReleaseIncidentDialog({ target, onClose, onReleased }: {
  target: { incidentRef: string; unitLabel?: string | null } | null; onClose: () => void; onReleased: () => void | Promise<void> }) {
  const [reason, setReason] = useState(""), [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const lock = useRef(false);
  // A fresh dialog starts empty: reset what a previous open left behind.
  const [openFor, setOpenFor] = useState<string | null>(null);
  if ((target?.incidentRef ?? null) !== openFor) { setOpenFor(target?.incidentRef ?? null); setReason(""); setError(null); }
  const release = async () => {
    if (!target || lock.current) return;
    lock.current = true; setBusy(true); setError(null);
    try {
      await releaseFailoverIncident(target.incidentRef, reason.trim());
      setReason(""); onClose(); await onReleased();
    } catch (e) { setError(errorCode(e)); }
    finally { lock.current = false; setBusy(false); }
  };
  return <Dialog open={target !== null} onClose={() => { if (!busy) onClose(); }}>
    <DialogTitle>Release failover incident</DialogTitle>
    <DialogContent><Stack spacing={2} sx={{ pt: 1 }}>
      <Typography>Unit: {target?.unitLabel} · Incident: {target?.incidentRef}</Typography>
      <Typography>Release only after the cluster state was verified out of band. {PRODUCT_NAME} sends nothing to a device;
        an unobserved write is recorded as outcome unknown, never as confirmed. Your account and the reason are recorded on the incident.</Typography>
      <TextField label="Reason" required multiline minRows={2} value={reason}
        inputProps={{ maxLength: RELEASE_REASON_MAX }} onChange={e => setReason(e.target.value)} />
      {error && <Typography role="alert" color="error">{error}</Typography>}
    </Stack></DialogContent>
    <DialogActions>
      <M3Button emphasis="text" disabled={busy} onClick={onClose}>Cancel</M3Button>
      <M3Button emphasis="filled" disabled={busy || !reason.trim()} onClick={() => void release()}>Release</M3Button>
    </DialogActions>
  </Dialog>;
}
