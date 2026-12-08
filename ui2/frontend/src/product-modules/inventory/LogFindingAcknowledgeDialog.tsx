import { useState } from "react";
import Button from "@mui/material/Button";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { acknowledgeLogFinding, type LogFinding } from "../../auth/adminApi";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { m3 } from "../../theme/m3Theme";
import { ACKNOWLEDGE_MAX_NOTE, findingTitle } from "./logFindingsModel";

/**
 * Acknowledges one log finding with an optional note (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3: "with a note";
 * the design does not make it mandatory). The note is plain text of at most 500 characters, counted as typed, sent trimmed and
 * not sent at all when empty; it is shown on the finding afterwards as text, never as HTML. The server decides the request
 * (role, length) again; a refusal shows its own reason and the dialog stays open.
 */
export function LogFindingAcknowledgeDialog({ finding, onClose, onAcknowledged }: {
  readonly finding: LogFinding;
  readonly onClose: () => void;
  /** The server recorded the acknowledgement: the caller reads the findings again. */
  readonly onAcknowledged: () => void;
}) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const confirm = () => {
    setBusy(true);
    setError(null);
    const trimmed = note.trim();
    acknowledgeLogFinding(finding.finding_id, trimmed === "" ? undefined : trimmed)
      .then(() => { onAcknowledged(); onClose(); }, (err) => { setError(describeApiError(err)); setBusy(false); });
  };

  return (
    <Dialog open onClose={() => !busy && onClose()} fullWidth maxWidth="sm" aria-labelledby="log-finding-ack-title">
      <DialogTitle id="log-finding-ack-title">Acknowledge this finding</DialogTitle>
      <DialogContent>
        <Stack spacing={1.25} data-testid="log-finding-ack-dialog" sx={{ pt: 0.5 }}>
          <Typography variant="body2">{findingTitle(finding)}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            An acknowledged finding reads open again when its score doubles. The note is optional; everyone who can read the findings sees it.
          </Typography>
          <TextField
            label="Note (optional)"
            size="small"
            multiline
            minRows={3}
            value={note}
            onChange={(e) => setNote(e.target.value.slice(0, ACKNOWLEDGE_MAX_NOTE))}
            disabled={busy}
            autoFocus
            helperText={<span data-testid="log-finding-ack-counter">{`${note.length}/${ACKNOWLEDGE_MAX_NOTE}`}</span>}
            inputProps={{ maxLength: ACKNOWLEDGE_MAX_NOTE, "aria-label": "Acknowledgement note" }}
          />
          {error && <Typography role="alert" variant="caption" sx={{ color: m3.error }}>{error}</Typography>}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>Cancel</Button>
        <Button variant="contained" onClick={confirm} disabled={busy}>Confirm acknowledgement</Button>
      </DialogActions>
    </Dialog>
  );
}
