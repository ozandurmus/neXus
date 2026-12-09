import { useState } from "react";
import Stack from "@mui/material/Stack";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { createLogSuppression } from "../auth/adminApi";
import { M3Button } from "../ui-kit/M3Widgets";
import { describeApiError } from "../ui-kit/apiErrorText";
import { m3 } from "../theme/m3Theme";
import {
  SUPPRESSION_MAX_DAYS, SUPPRESSION_MAX_REASON, fleetSuppressionConfirmText, fleetSuppressionPlan, fleetSuppressionRequest, suppressionInputError, type SuppressibleTemplate,
} from "./logSuppressionModel";

/**
 * Suppress a template on the devices that list it: a fleet finding's devices or the devices a rare-template detail lists (design section 7.3: "a list of devices"). Offered
 * only to a session the server says may write; the server decides the request again and a refusal shows its own reason. Two
 * steps like the device finding card: the fields, then a confirmation that says what changes and what is not covered.
 * At most 20 device ids are sent; a longer finding or a capped list is said, never silently partial.
 */
export function LogFleetSuppressControl({ template, onDone }: { readonly template: SuppressibleTemplate; readonly onDone: () => void }) {
  const [step, setStep] = useState<"closed" | "form" | "confirm">("closed");
  const [days, setDays] = useState("14");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const plan = fleetSuppressionPlan(template);
  if (plan.deviceIds.length === 0) return null;
  const inputError = suppressionInputError(days, reason);
  const confirm = () => {
    setBusy(true);
    setError(null);
    createLogSuppression(fleetSuppressionRequest(template, plan, Number(days), reason.trim()))
      .then(() => { setStep("closed"); setReason(""); onDone(); }, (err) => setError(describeApiError(err)))
      .finally(() => setBusy(false));
  };
  if (step === "closed") {
    return (
      <Stack spacing={0.5} alignItems="flex-start" data-testid="fleet-suppress">
        <M3Button emphasis="outlined" onClick={() => setStep("form")}>Suppress this template on the listed devices</M3Button>
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }} data-testid="fleet-suppress-note">
          Counts here stay as they are; the per-device findings leave the device chips.
        </Typography>
      </Stack>
    );
  }
  return (
    <Stack data-testid="fleet-suppress-form" spacing={1} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1.5, p: 1.25 }}>
      {step === "form" ? (
        <>
          <Typography variant="body2" sx={{ fontWeight: 600 }}>
            {`Suppress ${template.template_id} on the ${plan.deviceIds.length} listed device${plan.deviceIds.length === 1 ? "" : "s"}`}
          </Typography>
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
          <Typography data-testid="fleet-suppress-confirm-text" variant="body2">
            {fleetSuppressionConfirmText(template, plan, Number(days), Date.now())}
          </Typography>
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
