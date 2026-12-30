import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Typography from "@mui/material/Typography";

import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { cleanupStageRules, planHasAction, type CleanupAction, type CleanupStageHandover } from "./cleanupHandover";
import { cardSx } from "./RuleJobParts";
import { plural } from "./ruleChangeModel";

/** The most left-out rules one card lists; the rest is counted. */
const LEFT_SHOWN = 100;
const TO = { DISABLE: "to disable", DELETE: "to delete" } as const;

/** What the form took from an approved cleanup stage: how many of its rules, and which are not filled in and why. */
export function CleanupStageCard({ read, action, onFill }: {
  readonly read: CleanupStageHandover; readonly action: CleanupAction; readonly onFill: (action: CleanupAction) => void;
}) {
  const { uids, left, total } = cleanupStageRules(read.items, action);
  const other: CleanupAction = action === "DELETE" ? "DISABLE" : "DELETE";
  return (
    <Card sx={cardSx} data-testid="cleanup-stage">
      <Typography component="h3" sx={{ ...TYPE.section }}>
        From cleanup run stage {read.stage}: {uids.length} of {plural(total, "rule")} {action === "DELETE" ? TO.DELETE : TO.DISABLE}
      </Typography>
      <Typography sx={{ ...TYPE.body }}>The stage's approval is not the job's approval: this job needs its own check and approval.</Typography>
      {read.planState !== "APPROVED" ? (
        <Typography sx={{ ...TYPE.body }}>Warning: the saved plan of this stage now reads {read.planState.toLowerCase()}, not approved.</Typography>
      ) : null}
      {read.runState.startsWith("CLOSED") || read.runState === "CANCELLED"
        ? <Typography sx={{ ...TYPE.body }}>Warning: this cleanup run is closed.</Typography> : null}
      {left.length > 0 ? (
        <Box>
          <Typography sx={{ ...TYPE.body }}>Not filled in: {plural(left.length, "rule")}</Typography>
          {left.slice(0, LEFT_SHOWN).map((r) => (
            <Typography key={`${r.number}-${r.ruleName}-${r.reason}`} data-testid="cleanup-left" sx={{ ...TYPE.label }}>
              #{r.number} {r.ruleName || "(no name)"}: {r.reason}
            </Typography>
          ))}
          {left.length > LEFT_SHOWN ? <Typography sx={{ ...TYPE.label }}>+{left.length - LEFT_SHOWN} more</Typography> : null}
        </Box>
      ) : null}
      {planHasAction(read.items, other) ? (
        <Box><M3Button emphasis="text" onClick={() => onFill(other)}>Fill in the rules approved {TO[other]} instead</M3Button></Box>
      ) : null}
    </Card>
  );
}
