import { useState } from "react";
import Box from "@mui/material/Box";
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
import { ACKNOWLEDGE_MAX_NOTE, findingCounts } from "./logFindingsModel";

/**
 * "Acknowledge all N" of one table row: the existing per-finding acknowledgement, sent one after another for exactly the
 * listed occurrences, after a confirmation that lists them. A refusal does not stop the others: the dialog then says how
 * many were recorded and which stay open and why, and offers the failed ones again. No new route.
 */
export function LogFindingAcknowledgeAllDialog({ what, findings, onClose }: {
  readonly what: string;
  /** The open occurrences as they were listed when the button was pressed. */
  readonly findings: readonly LogFinding[];
  /** Closes the dialog; `changed` is true when at least one acknowledgement was recorded. */
  readonly onClose: (changed: boolean) => void;
}) {
  const [targets, setTargets] = useState<readonly LogFinding[]>(findings);
  const [note, setNote] = useState("");
  const [sent, setSent] = useState<number | null>(null);
  const [done, setDone] = useState(0);
  const [failed, setFailed] = useState<readonly { readonly finding: LogFinding; readonly reason: string }[]>([]);
  const busy = sent !== null;

  const confirm = async () => {
    const list = failed.length > 0 ? failed.map((f) => f.finding) : targets;
    setTargets(list);
    setFailed([]);
    const trimmed = note.trim();
    const refused: { finding: LogFinding; reason: string }[] = [];
    let recorded = 0;
    for (const [i, finding] of list.entries()) {
      setSent(i + 1);
      try {
        await acknowledgeLogFinding(finding.finding_id, trimmed === "" ? undefined : trimmed);
        recorded += 1;
      } catch (err) {
        refused.push({ finding, reason: describeApiError(err) });
      }
    }
    setDone((n) => n + recorded);
    setSent(null);
    setFailed(refused);
    if (refused.length === 0) onClose(true);
  };

  return (
    <Dialog open onClose={() => !busy && onClose(done > 0)} fullWidth maxWidth="sm" aria-labelledby="log-finding-ack-all-title">
      <DialogTitle id="log-finding-ack-all-title">{`Acknowledge all ${findings.length} open occurrences`}</DialogTitle>
      <DialogContent>
        <Stack spacing={1.25} data-testid="log-finding-ack-all-dialog" sx={{ pt: 0.5 }}>
          <Typography variant="body2">{what}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            Each occurrence is acknowledged on its own, with the same note. An acknowledged finding reads open again when its score doubles.
          </Typography>
          <Box component="ul" data-testid="log-finding-ack-all-list" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: "auto" }}>
            {findings.map((f) => <Typography component="li" variant="caption" key={f.finding_id}>{findingCounts(f)}</Typography>)}
          </Box>
          <TextField label="Note (optional)" size="small" multiline minRows={2} value={note} disabled={busy}
            onChange={(e) => setNote(e.target.value.slice(0, ACKNOWLEDGE_MAX_NOTE))}
            helperText={`${note.length}/${ACKNOWLEDGE_MAX_NOTE}`}
            inputProps={{ maxLength: ACKNOWLEDGE_MAX_NOTE, "aria-label": "Acknowledgement note" }} />
          {busy && <Typography role="status" variant="body2">{`Acknowledging ${sent} of ${targets.length}…`}</Typography>}
          {!busy && failed.length > 0 && (
            <Box role="alert" data-testid="log-finding-ack-all-failed">
              <Typography variant="body2" sx={{ color: m3.error }}>
                {`Acknowledged ${done} of ${findings.length}. ${failed.length} failed and ${failed.length === 1 ? "stays" : "stay"} open:`}
              </Typography>
              {failed.map((f) => (
                <Typography key={f.finding.finding_id} variant="caption" sx={{ display: "block", color: m3.error }}>
                  {`${findingCounts(f.finding)}: ${f.reason}`}
                </Typography>
              ))}
            </Box>
          )}
        </Stack>
      </DialogContent>
      <DialogActions>
        <Button onClick={() => onClose(done > 0)} disabled={busy}>{failed.length > 0 ? "Close" : "Cancel"}</Button>
        <Button variant="contained" onClick={() => void confirm()} disabled={busy}>
          {failed.length > 0 ? `Retry the ${failed.length} failed` : `Acknowledge ${findings.length}`}
        </Button>
      </DialogActions>
    </Dialog>
  );
}
