import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import { Ts } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import type { EvaluationNotApplicable } from "./zoneMatrixApi";
import { mono } from "./zoneMatrixUi";

/** Rows shown before "+N more" (ZM-24 screen: a capped list says how many it left out). */
export const ENDED_SCHEDULE_ROW_CAP = 25;

/**
 * Contract 7.1 / ZM-24: the rules left out of the matrix evaluation because their schedule had ended (whatever the schedule kind), each with
 * its end date (the server's `detail`). The names arrive already pseudonymised for a masked caller; nothing here re-masks.
 * The stamp is the evidence time already on the result, never the browser clock.
 */
export function EndedScheduleRules({ notApplicable, stamp }: {
  readonly notApplicable: EvaluationNotApplicable;
  /** The evaluation stamp already on the result (snapshot collected_at); null when the result carries none. */
  readonly stamp: string | null;
}) {
  const rows = notApplicable.ended_schedules ?? [];
  const counted = notApplicable.schedule_ended;
  if (counted <= 0 && rows.length === 0) return null;

  const shown = rows.slice(0, ENDED_SCHEDULE_ROW_CAP);
  const more = rows.length - shown.length;
  const gap = counted > rows.length;

  return (
    <Box component="details" data-testid="ended-schedule-rules"
      sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
      <Typography component="summary" variant="body2" sx={{ fontWeight: 600, cursor: "pointer" }}>
        Rules left out: schedule ended ({counted})
      </Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="ended-schedule-meaning">
        These rules were not evaluated against the matrix because their schedule had ended at the evaluation time;
        with an unknown time zone a schedule counts as ended only 26 h after its end.
      </Typography>
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="ended-schedule-stamp">
        {stamp ? <>as of <Ts at={stamp} relative={false} /></> : "evaluation time not recorded"}
      </Typography>
      {gap ? (
        <Typography variant="body2" data-testid="ended-schedule-gap">{rows.length} listed of {counted}</Typography>
      ) : null}
      {shown.length > 0 ? (
        <Box component="ul" sx={{ m: 0, pl: 2.5, display: "flex", flexDirection: "column", gap: 0.25 }}>
          {shown.map((row) => (
            <Typography key={row.rule_id} component="li" variant="body2" data-testid="ended-schedule-row">
              <Box component="span" sx={mono}>#{row.rule_number}</Box>{" "}
              {row.rule_name && row.rule_name.trim() ? `${row.rule_name} · ` : ""}{row.detail}
            </Typography>
          ))}
        </Box>
      ) : null}
      {more > 0 ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} data-testid="ended-schedule-more">+{more} more</Typography>
      ) : null}
    </Box>
  );
}
