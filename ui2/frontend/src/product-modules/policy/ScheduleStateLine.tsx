import { Box, Tooltip, Typography } from "@mui/material";
import type { PolicyInventoryObject } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { scheduleStateWords, type ScheduleStateTone } from "./scheduleStateWords";

const ink: Record<ScheduleStateTone, string> = { good: m3.goodInk, warn: m3.warningInk, bad: m3.error, neutral: m3.neutralInk };
/** The state line under a schedule object's label; an object without a schedule or without a state shows nothing (nothing is invented). */
export function ScheduleStateLine({ object }: { object: Pick<PolicyInventoryObject, "schedule" | "scheduleState"> }) {
  if (!object.schedule || !object.scheduleState) return null;
  const words = scheduleStateWords(object.scheduleState, object.schedule);
  return <Box data-schedule-state={object.scheduleState.status} sx={{ mt: 0.25 }}>
    <Tooltip describeChild title={words.tooltip}>
      <Typography component="span" variant="body2" sx={{ fontWeight: 600, color: ink[words.tone] }}>{words.label}</Typography>
    </Tooltip>
    <Typography component="span" variant="caption" sx={{ color: m3.onSurfaceVar }}> · {words.asOf}</Typography>
    {words.zoneNote && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{words.zoneNote}</Typography>}
  </Box>;
}
