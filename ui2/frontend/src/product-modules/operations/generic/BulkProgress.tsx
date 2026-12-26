import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { countOf, refusedLogins, type BulkState } from "./bulkRun";
import { ACTION_LABELS } from "./model";

/** The progress of a bulk run: waiting, running, done, failed, each failure with its reason, and the stop. */
export function BulkProgress({ run, onStop, onClose }: {
  readonly run: BulkState;
  readonly onStop: () => void;
  readonly onClose: () => void;
}) {
  const failures = run.items.filter((i) => i.status === "failed");
  const notSent = countOf(run, "not_sent");
  const notRun = run.items.filter((i) => i.status === "not_sent" && i.reason);
  const refused = refusedLogins(run);
  return (
    <Stack spacing={0.75} data-testid="generic-bulk-progress" role="region" aria-label="Bulk run"
      sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, p: 1 }}>
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="body2" sx={{ fontWeight: 600 }}>
          {`${ACTION_LABELS[run.action]}: ${run.finished ? "ended" : run.stop ? "stopping" : "running"}`}
        </Typography>
        <Typography variant="body2" role="status" data-testid="generic-bulk-counts">
          {`waiting ${countOf(run, "waiting")} · running ${countOf(run, "running")} · done ${countOf(run, "done")} · failed ${failures.length}`}
          {notSent > 0 ? ` · not sent ${notSent}` : ""}
        </Typography>
        {!run.finished && <M3Button emphasis="outlined" disabled={run.stop !== null} onClick={onStop}>Stop</M3Button>}
        {run.finished && <M3Button emphasis="text" onClick={onClose}>Close</M3Button>}
      </Stack>
      {run.stop === "auth" && (
        <Typography variant="body2" role="alert" sx={{ color: m3.criticalInk, fontWeight: 600 }}>
          {`The account was refused by ${refused} devices. Nothing more was sent, so that it is not locked.`}
        </Typography>
      )}
      {run.heldAccounts > 0 && (
        <Typography variant="body2" role="alert" sx={{ color: m3.criticalInk, fontWeight: 600 }}>
          A login was refused: the other F5 units with that account were not sent, so that it is not locked. One unit can
          still be started by itself.
        </Typography>
      )}
      {run.stop === "user" && <Typography variant="body2">Stopped. Nothing new is sent; what is already queued goes on.</Typography>}
      {run.stop === "business_hours" && <Typography variant="body2">Business hours were not confirmed. Nothing more was sent.</Typography>}
      {run.refreshFailed && !run.finished && (
        <Typography variant="body2">The list could not be refreshed; trying again.</Typography>
      )}
      {failures.length > 0 && (
        <Box component="ul" aria-label="Failures" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: "auto" }}>
          {failures.map((f) => (
            <Typography key={f.deviceId} component="li" variant="caption" sx={{ display: "list-item" }}>{`${f.name}: ${f.reason}`}</Typography>
          ))}
        </Box>
      )}
      {notRun.length > 0 && (
        <Box component="ul" aria-label="Not run" sx={{ m: 0, pl: 2.5, maxHeight: 160, overflowY: "auto" }}>
          {notRun.map((n) => (
            <Typography key={n.deviceId} component="li" variant="caption" sx={{ display: "list-item" }}>{`${n.name}: ${n.reason}`}</Typography>
          ))}
        </Box>
      )}
      {!run.finished && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
          If you leave this page, what is already queued goes on and nothing more is sent.
        </Typography>
      )}
    </Stack>
  );
}
