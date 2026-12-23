import Box from "@mui/material/Box";
import Chip from "@mui/material/Chip";
import Typography from "@mui/material/Typography";
import { m3 } from "../theme/m3Theme";
import { labelsOf } from "./labelModel";
import type { ApprovedLabelsRead } from "./LabelFilter";

/** The approved labels of one target; nothing when it has none or they are not read. */
export function LabelChips({ read, kind, id }: { readonly read: ApprovedLabelsRead; readonly kind: "DEVICE" | "POLICY"; readonly id: string }) {
  if (!read.labels) return null;
  const carried = labelsOf((kind === "DEVICE" ? read.labels.devices : read.labels.policies)[id], read.labels.groups);
  if (carried.length === 0) return null;
  return (
    <Box component="span" data-testid="label-chips" sx={{ display: "inline-flex", flexWrap: "wrap", gap: 0.5 }}>
      {carried.map((label) => (
        <Chip key={label.id} size="small" variant="outlined" label={label.name} title={`${label.group}: ${label.name} (operator label)`}
          sx={{ height: 20, fontSize: 11, borderRadius: "6px", borderColor: m3.outlineVar }} />
      ))}
    </Box>
  );
}

/** A device's labels on its detail, said in words when there are none or they are unknown. The screen passes its own read. */
export function DeviceLabelLine({ read, deviceId }: { readonly read: ApprovedLabelsRead; readonly deviceId: string }) {
  if (!read.labels && !read.unreadable) return null;
  const carried = read.labels ? labelsOf(read.labels.devices[deviceId], read.labels.groups) : [];
  return (
    <Box data-testid="device-labels" sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap" }}>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>Labels</Typography>
      {read.unreadable
        ? <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>UNKNOWN: they could not be read</Typography>
        : carried.length === 0
          ? <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>not labelled</Typography>
          : <LabelChips read={read} kind="DEVICE" id={deviceId} />}
      <Typography component="a" variant="caption" href="/m/inventory/labels" sx={{ color: m3.primary }}>Labels page</Typography>
    </Box>
  );
}
