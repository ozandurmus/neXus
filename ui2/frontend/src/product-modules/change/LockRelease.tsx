/** The configuration lock an ended Palo Alto job may have left on the manager, and its release (contract section 6.1). */
import { useState } from "react";
import Card from "@mui/material/Card";
import Checkbox from "@mui/material/Checkbox";
import CircularProgress from "@mui/material/CircularProgress";
import FormControlLabel from "@mui/material/FormControlLabel";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { decideRuleJob, type RuleRunView } from "../../modules/change/api";
import type { ApiError } from "../../auth/apiClient";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { cardSx } from "./RuleJobParts";
import { errorText } from "./ruleChangeModel";
import { useSecurityAdmin } from "./runWords";

export function LockRelease({ jobId, run, onRun }: { readonly jobId: string; readonly run: RuleRunView; readonly onRun: (run: RuleRunView) => void }) {
  const admin = useSecurityAdmin();
  const [reason, setReason] = useState("");
  const [hoursNeeded, setHoursNeeded] = useState(false);
  const [hours, setHours] = useState(false);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  // The server's runs say whether a session of this job is still on its way.
  const sent = (run.runs ?? []).some((r) => r.kind !== "RUN" && r.status === "ACTIVE");

  const release = async () => {
    setBusy(true);
    setFailure(null);
    try {
      onRun(await decideRuleJob(jobId, "RELEASE_LOCK", hours, reason.trim()));
    } catch (error) {
      if (((error as ApiError).body as { error?: string } | undefined)?.error === "BUSINESS_HOURS_CONFIRM_REQUIRED") setHoursNeeded(true);
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card sx={cardSx} data-testid="lock-release">
      <Typography sx={{ ...TYPE.body }}><strong>This job&apos;s lock may still stand on the manager</strong></Typography>
      {admin ? <>
        <Typography sx={{ ...TYPE.body }}>
          Releasing signs in with the account of this job, removes only this job&apos;s configuration lock and says in the session
          window what was found. It changes no rule and commits nothing.
        </Typography>
        <TextField size="small" fullWidth label="Reason for releasing the lock" value={reason} inputProps={{ maxLength: 500 }}
          onChange={(e) => setReason(e.target.value)} />
        {hoursNeeded ? <FormControlLabel control={<Checkbox size="small" checked={hours} onChange={(e) => setHours(e.target.checked)} />}
          label="It is business hours (08:00 to 20:00). This may run now." /> : null}
        <M3Button emphasis="outlined" disabled={busy || sent || reason.trim().length < 5} onClick={() => void release()}>Release this job&apos;s lock</M3Button>
      </> : <Typography sx={{ ...TYPE.body }}>Only a security administrator can release it.</Typography>}
      {busy ? <CircularProgress size={20} aria-label="Sending the release" /> : null}
      {sent ? <Typography role="status" sx={{ ...TYPE.body }}>A step of this job is queued or running; the session window below follows it.</Typography> : null}
      {failure ? <StatePanel variant="error" title="The release was not started" body={failure} /> : null}
    </Card>
  );
}
