import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Typography } from "@mui/material";

import { deleteRuleUsageLedgerValueSets } from "../../auth/adminApi";
import { getLedgerSettings } from "../../modules/policy/ledgerSettingsApi";
import { plural } from "../../ui-kit/plural";

/**
 * The observed value sets of the Daily uploads panel (amendment section 11, PO Q6: "delete on demand"). They are tuple-derived traffic
 * metadata, sealed at rest and kept at most the stored window. Everyone reads the count as text (`held` absent or null prints UNKNOWN, never
 * 0). Only a session that may manage, and only when at least one set is held, gets "Delete observed value sets"; its confirmation says what
 * goes, what stays and that it cannot be undone. A refusal prints the server's own reason word and keeps the dialog open. The count and the
 * window are numbers the server sent; no value set content is ever read here.
 */
export function RuleUsageLedgerValueSets({ policy, held, canManage, onChanged }: {
  readonly policy: string; readonly held: number | null | undefined; readonly canManage: boolean; readonly onChanged: () => void;
}) {
  const [days, setDays] = useState<number | null>(null);
  const [open, setOpen] = useState(false), [busy, setBusy] = useState(false), [error, setError] = useState(""), [notice, setNotice] = useState("");
  const mounted = useRef(true), inFlight = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; }; }, []);
  useEffect(() => {
    let active = true; setNotice(""); setError("");
    getLedgerSettings().then(s => { if (active) setDays(s.value_set_retention_days); }).catch(() => { if (active) setDays(null); });
    return () => { active = false; };
  }, [policy]);

  const known = typeof held === "number";
  const kept = days === null ? "the retention window is UNKNOWN" : `kept at most ${plural(days, "day", "days")}`;
  const confirm = async () => {
    if (inFlight.current) return;
    inFlight.current = true; setBusy(true); setError("");
    try {
      const answer = await deleteRuleUsageLedgerValueSets(policy);
      if (!mounted.current) return;
      setNotice(`Deleted ${plural(answer.valueSetsDeleted, "observed value set", "observed value sets")}.`);
      setOpen(false); onChanged();
    } catch (reason) {
      if (!mounted.current) return;
      const word = (reason as { body?: { error?: unknown } } | null)?.body?.error;
      setError(typeof word === "string" && /^[A-Z_]{3,40}$/.test(word) ? word : "The observed value sets could not be deleted.");
    } finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  };

  return <Box data-ledger-value-sets sx={{ mt: 1 }}>
    <Typography variant="body2" data-ledger-value-sets-held>
      Observed value sets held for this policy: <strong>{known ? held.toLocaleString("en-US") : "UNKNOWN"}</strong> ({kept}).
      {" "}They are tuple-derived traffic metadata.
    </Typography>
    {canManage && known && held > 0 && <Button size="small" color="error" variant="outlined" sx={{ mt: 0.5 }} disabled={busy}
      onClick={() => { setError(""); setNotice(""); setOpen(true); }}>Delete observed value sets</Button>}
    {notice && <Typography variant="body2" role="status" data-ledger-value-sets-notice>{notice}</Typography>}
    <Dialog open={open} onClose={() => { if (!busy) setOpen(false); }} aria-labelledby="ledger-value-sets-title">
      <DialogTitle id="ledger-value-sets-title">Delete the observed value sets?</DialogTitle>
      <DialogContent>
        <Typography data-ledger-value-sets-text>
          This deletes the observed value sets of this policy only{known ? ` (${plural(held, "set", "sets")} held)` : ""}. The daily usage counts, the coverage, the rule history and the uploads stay.
          It cannot be undone. Until new uploads are made, the "observed narrower" evidence for broad rules is gone.
        </Typography>
        {error && <Alert severity="error" sx={{ mt: 1 }} role="alert" data-ledger-value-sets-error>{error}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
        <Button color="error" variant="contained" disabled={busy} onClick={() => void confirm()}>Delete observed value sets</Button>
      </DialogActions>
    </Dialog>
  </Box>;
}
