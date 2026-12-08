import { useState, type ReactNode } from "react";
import Button from "@mui/material/Button";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { m3 } from "../../../theme/m3Theme";
import { TYPE } from "../../../theme/tokens";
import { REASON_MAX, REASON_MIN, describeWriteFailure, reasonProblem, type WriteFailure } from "./eventTriggerModel";

/**
 * The one dialog every Event trigger settings write goes through: the fields of the change, a required reason (8-500
 * characters, live counter) and the Save button. Save is disabled, with the stated reason beside it, while the fields
 * or the reason are invalid and while the request is in flight. There is no optimistic update: on success the caller
 * closes the dialog and re-reads the status; on a refusal the server's own message and code are shown and the dialog
 * stays open with nothing changed.
 */
export function EventTriggerWriteDialog({ title, submitLabel, fieldsProblem = null, onSubmit, onDone, onClose, children, footnote }: {
  readonly title: string;
  readonly submitLabel: string;
  /** Why the fields above the reason cannot be sent yet; `null` when they are valid. */
  readonly fieldsProblem?: string | null;
  /** Sends the write with the (trimmed) reason; a rejection is shown as the server's message. */
  readonly onSubmit: (reason: string) => Promise<unknown>;
  /** Called after a successful write: the caller closes the dialog and re-reads the status. */
  readonly onDone: () => void;
  readonly onClose: () => void;
  readonly children?: ReactNode;
  readonly footnote?: ReactNode;
}) {
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<WriteFailure | null>(null);
  const problem = fieldsProblem ?? reasonProblem(reason);

  const submit = async () => {
    if (busy || problem) return;
    setBusy(true);
    setFailure(null);
    try {
      await onSubmit(reason.trim());
      onDone();
    } catch (e) {
      setFailure(describeWriteFailure(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Dialog open onClose={() => { if (!busy) onClose(); }} fullWidth maxWidth="xs" aria-label={title}>
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Stack spacing={2} sx={{ pt: 1 }}>
          {children}
          <TextField label="Reason" size="small" fullWidth multiline minRows={2} value={reason} disabled={busy}
            onChange={(e) => setReason(e.target.value)}
            helperText={<span data-testid="reason-counter">{`${reason.trim().length} / ${REASON_MAX} characters (at least ${REASON_MIN})`}</span>} />
          {footnote}
          {failure ? (
            <Stack role="alert" spacing={0.25} data-testid="write-failure">
              {failure.message ? <Typography variant="body2" color="error">{failure.message}</Typography> : null}
              {failure.code ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{failure.code}</Typography> : null}
            </Stack>
          ) : null}
          {problem && !busy ? (
            <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }} data-testid="save-blocked-reason">{`${submitLabel} is disabled: ${problem}`}</Typography>
          ) : null}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="contained" onClick={() => void submit()} disabled={busy || problem !== null}>
          {busy ? "Saving…" : submitLabel}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
