import { useState } from "react";
import Box from "@mui/material/Box";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogContentText from "@mui/material/DialogContentText";
import DialogTitle from "@mui/material/DialogTitle";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { GenericDeviceRow } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { PLANE_OPERATIONS } from "../../../ui-kit/gateContext";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { BULK_GROUP_SIZE } from "./bulkRun";
import { ACTION_LABELS, eligibility, type BulkAction } from "./model";

const ACTIONS: readonly BulkAction[] = ["check", "confirm", "read"];

const devicesWord = (n: number) => `${n} device${n === 1 ? "" : "s"}`;

/** The bar of a selection: what can be done with it, how many can take each action and why the others cannot. */
export function SelectionBar({ devices, hidden, running, onClear, onStart }: {
  readonly devices: readonly GenericDeviceRow[];
  /** Selected devices the search and filters do not show. */
  readonly hidden: number;
  readonly running: boolean;
  readonly onClear: () => void;
  readonly onStart: (action: BulkAction) => void;
}) {
  const [asking, setAsking] = useState<BulkAction | null>(null);
  const asked = asking ? eligibility(asking, devices) : null;
  const leftOut = asked ? devices.length - asked.can.length : 0;
  return (
    <Stack spacing={0.75} data-testid="generic-selection-bar" role="region" aria-label="Selected devices"
      sx={{ border: `1px solid ${m3.primary}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow, p: 1 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="body2" sx={{ fontWeight: 600 }} data-testid="generic-selected-count">
          {`${devices.length} selected`}{hidden > 0 ? ` (${hidden} not shown by the search and filters)` : ""}
        </Typography>
        {ACTIONS.map((action) => (
          <M3Button key={action} emphasis="outlined" plane={PLANE_OPERATIONS}
            disabled={running || eligibility(action, devices).can.length === 0} onClick={() => setAsking(action)}>
            {ACTION_LABELS[action]}
          </M3Button>
        ))}
        <M3Button emphasis="text" onClick={onClear}>Clear selection</M3Button>
      </Stack>
      <Box>
        {ACTIONS.map((action) => {
          const { can, cannot } = eligibility(action, devices);
          return (
            <Typography key={action} variant="caption" component="div" data-testid={`generic-eligible-${action}`}>
              {`${ACTION_LABELS[action]}: ${can.length} of ${devices.length} can`}
              {cannot.length > 0 ? `; cannot: ${cannot.map(([why, n]) => `${why} (${n})`).join(", ")}` : ""}
            </Typography>
          );
        })}
        {running && <Typography variant="caption" component="div">A run is going on; the next one can start when it has ended.</Typography>}
      </Box>
      <Dialog open={asking !== null} onClose={() => setAsking(null)} maxWidth="xs" fullWidth aria-labelledby="generic-bulk-title">
        {asking && asked && (
          <>
            <DialogTitle id="generic-bulk-title">{`${ACTION_LABELS[asking]}: ${devicesWord(asked.can.length)}`}</DialogTitle>
            <DialogContent>
              <DialogContentText>
                {`The requests go out in groups of ${BULK_GROUP_SIZE}; the next group starts when the jobs of the one before have ended.`}
                {leftOut > 0 ? ` ${leftOut} of the selected cannot take this action and ${leftOut === 1 ? "is" : "are"} left out.` : ""}
              </DialogContentText>
            </DialogContent>
            <DialogActions>
              <M3Button emphasis="text" onClick={() => setAsking(null)}>Cancel</M3Button>
              <M3Button emphasis="filled" plane={PLANE_OPERATIONS} disabled={asked.can.length === 0}
                onClick={() => { setAsking(null); onStart(asking); }}>
                Start
              </M3Button>
            </DialogActions>
          </>
        )}
      </Dialog>
    </Stack>
  );
}
