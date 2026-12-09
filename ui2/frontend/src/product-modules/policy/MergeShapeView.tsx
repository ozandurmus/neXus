import { Box, Typography } from "@mui/material";
import type { MergeShape } from "../../auth/adminApi";
import { carriedRows, mergeShapeRefusal } from "./policyProposalModel";
import { m3 } from "../../theme/m3Theme";

/**
 * S12 (design section 8): the steps of one I5 merge for a person to apply, and the carried text in full. Read only; the
 * server owns the sentences (one shared builder), this view prints them. A pair that is not evaluable says why and shows no
 * step; a missing shape reads UNKNOWN, never as a proposed merge.
 */
export function MergeShapeView({ shape }: { shape: MergeShape | null | undefined }) {
  const refusal = mergeShapeRefusal(shape);
  if (refusal || !shape) {
    return <Typography variant="caption" data-merge-shape="NOT_EVALUABLE" sx={{ color: m3.onSurfaceVar }}>{refusal}</Typography>;
  }
  const steps = shape.mergeSteps ?? [];
  const notes = [shape.carriedNote, shape.descriptionNote, shape.profileNote].filter((n): n is string => !!n);
  return <Box data-merge-shape="PROPOSED" sx={{ fontSize: 12, display: "grid", gap: 0.5 }}>
    <Box component="ol" aria-label="Merge steps" sx={{ m: 0, pl: 2.5 }}>
      {steps.map((step, i) => <li key={i} data-merge-step={i + 1}>{step}</li>)}
    </Box>
    <Box aria-label="Carried text" sx={{ display: "grid", gap: 0.25 }}>
      {carriedRows(shape).map(row => <Box key={row.key} data-carried={row.key} sx={{ wordBreak: "break-word" }}>
        <b>{row.label}:</b> {row.value === "" ? "(empty)" : row.value}
      </Box>)}
    </Box>
    {notes.map((note, i) => <Typography key={i} variant="caption" data-merge-shape-note sx={{ color: m3.onSurfaceVar }}>{note}</Typography>)}
  </Box>;
}
