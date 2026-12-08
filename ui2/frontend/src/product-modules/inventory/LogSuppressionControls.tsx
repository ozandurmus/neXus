import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import FormControlLabel from "@mui/material/FormControlLabel";
import Radio from "@mui/material/Radio";
import RadioGroup from "@mui/material/RadioGroup";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { createLogSuppression, getLogCohortPreview, revokeLogSuppression, type LogCohortPreview, type LogFinding } from "../../auth/adminApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { m3 } from "../../theme/m3Theme";
import {
  SUPPRESSION_MAX_DAYS, SUPPRESSION_MAX_REASON, cohortChoiceLabel, cohortOffered, suppressionConfirmText, suppressionInputError,
  suppressionNotOffered, suppressionRequest, suppressionRuleKey, type SuppressionScope,
} from "./logFindingsModel";

/**
 * The suppress and revoke actions of a log finding card (design section 7.3). Shown only to a session the server says may write
 * (`may_write` of the suppression list); everybody else, and aiview, sees the suppressed state as text. The server decides every
 * request again; a refusal shows its own reason. Two steps: the fields, then a confirmation that says what changes.
 */
export function SuppressControl({ finding, onDone }: { readonly finding: LogFinding; readonly onDone: () => void }) {
  const [step, setStep] = useState<"closed" | "form" | "confirm">("closed");
  const [days, setDays] = useState("14");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scope, setScope] = useState<SuppressionScope>("DEVICES");
  // The cohort of this finding's device (same vendor, same log source) as the server knows it today; null until read or when unknown.
  const [cohort, setCohort] = useState<LogCohortPreview | null>(null);
  const notOffered = suppressionNotOffered(finding);
  const formOpen = step !== "closed";
  useEffect(() => {
    if (!formOpen || notOffered) return;
    let live = true;
    getLogCohortPreview(finding.device_id, finding.source_key)
      .then((a) => { if (live) setCohort(a.cohort_preview ?? null); }, () => { if (live) setCohort(null); });
    return () => { live = false; };
  }, [formOpen, notOffered, finding.device_id, finding.source_key]);
  const cohortChosen = scope === "COHORT" && cohortOffered(cohort);
  if (notOffered) {
    return finding.review_state === "SUPPRESSED" ? null : (
      <Typography data-testid="suppress-not-offered" variant="caption" sx={{ display: "block", mt: 0.75, color: m3.onSurfaceVar }}>{notOffered}</Typography>
    );
  }
  const inputError = suppressionInputError(days, reason);
  const confirm = () => {
    setBusy(true);
    setError(null);
    createLogSuppression(suppressionRequest(finding, scope, cohort, Number(days), reason.trim()))
      .then(() => { setStep("closed"); onDone(); }, (err) => setError(describeApiError(err)))
      .finally(() => setBusy(false));
  };
  if (step === "closed") {
    return (
      <Box sx={{ mt: 1 }}>
        <M3Button emphasis="outlined" onClick={() => setStep("form")}>Suppress this rule on this device</M3Button>
      </Box>
    );
  }
  return (
    <Stack data-testid="suppress-form" spacing={1} sx={{ mt: 1, border: `1px solid ${m3.outlineVar}`, borderRadius: 1.5, p: 1.25 }}>
      {step === "form" ? (
        <>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>{`Suppress ${suppressionRuleKey(finding)} ${cohortChosen ? "for the cohort" : "on this device"}`}</Typography>
          <RadioGroup aria-label="Suppression scope" value={cohortChosen ? "COHORT" : "DEVICES"} onChange={(e) => setScope(e.target.value as SuppressionScope)}>
            <FormControlLabel value="DEVICES" control={<Radio size="small" />} label="These devices (this device only)" />
            <FormControlLabel value="COHORT" control={<Radio size="small" />} disabled={!cohortOffered(cohort)} label={cohortChoiceLabel(cohort)} />
          </RadioGroup>
          {!cohortOffered(cohort) && cohort?.note && (
            <Typography data-testid="suppress-cohort-note" variant="caption" sx={{ color: m3.onSurfaceVar }}>{cohort.note}</Typography>
          )}
          <TextField label={`Days (1 to ${SUPPRESSION_MAX_DAYS})`} size="small" value={days} onChange={(e) => setDays(e.target.value)} sx={{ maxWidth: 200 }}
            inputProps={{ inputMode: "numeric", "aria-label": "Suppression days" }} />
          <TextField label="Reason" size="small" required multiline minRows={2} value={reason} onChange={(e) => setReason(e.target.value)}
            helperText={`${reason.trim().length}/${SUPPRESSION_MAX_REASON}`} inputProps={{ "aria-label": "Suppression reason" }} />
          {inputError && reason.length + days.length > 0 && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{inputError}</Typography>}
          <Stack direction="row" spacing={1}>
            <M3Button emphasis="tonal" onClick={() => setStep("confirm")} disabled={inputError !== null}>Review</M3Button>
            <M3Button emphasis="text" onClick={() => setStep("closed")}>Cancel</M3Button>
          </Stack>
        </>
      ) : (
        <>
          <Typography data-testid="suppress-confirm-text" variant="body2">{suppressionConfirmText(finding, Number(days), cohortChosen ? "COHORT" : "DEVICES", cohort)}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{`Reason: ${reason.trim()}`}</Typography>
          <Stack direction="row" spacing={1}>
            <M3Button emphasis="filled" onClick={confirm} disabled={busy}>Confirm suppression</M3Button>
            <M3Button emphasis="text" onClick={() => setStep("form")} disabled={busy}>Back</M3Button>
          </Stack>
        </>
      )}
      {error && <Typography role="alert" variant="caption" sx={{ color: m3.error }}>{error}</Typography>}
    </Stack>
  );
}

export function RevokeControl({ suppressionId, onDone }: { readonly suppressionId: string; readonly onDone: () => void }) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const valid = reason.trim().length > 0 && reason.trim().length <= SUPPRESSION_MAX_REASON;
  const revoke = () => {
    setBusy(true);
    setError(null);
    revokeLogSuppression(suppressionId, reason.trim()).then(() => { setOpen(false); onDone(); }, (err) => setError(describeApiError(err)))
      .finally(() => setBusy(false));
  };
  if (!open) {
    return <Box sx={{ mt: 1 }}><M3Button emphasis="outlined" onClick={() => setOpen(true)}>Revoke suppression</M3Button></Box>;
  }
  return (
    <Stack data-testid="revoke-form" spacing={1} sx={{ mt: 1 }}>
      <Typography variant="body2">Revoke this suppression? Every finding it holds reads open again at once.</Typography>
      <TextField label="Reason" size="small" required value={reason} onChange={(e) => setReason(e.target.value)} inputProps={{ "aria-label": "Revoke reason" }} />
      <Stack direction="row" spacing={1}>
        <M3Button emphasis="filled" onClick={revoke} disabled={busy || !valid}>Confirm revoke</M3Button>
        <M3Button emphasis="text" onClick={() => setOpen(false)} disabled={busy}>Cancel</M3Button>
      </Stack>
      {error && <Typography role="alert" variant="caption" sx={{ color: m3.error }}>{error}</Typography>}
    </Stack>
  );
}
