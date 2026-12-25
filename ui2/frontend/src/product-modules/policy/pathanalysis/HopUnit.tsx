import Box from "@mui/material/Box";
import { VendorBadge } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";

/** A switch is named as the device list names it; every other unit keeps its node id. */
export function unitName(hop: { readonly node_id: string; readonly hostname?: string | null }): string {
  return hop.hostname ?? hop.node_id;
}

/** A switch hop routes only, so it carries the word "Switch" instead of a firewall vendor badge. */
export function UnitBadge({ hop }: { readonly hop: { readonly node_kind: string; readonly vendor: string } }) {
  if (hop.node_kind !== "ROUTER") return <VendorBadge vendor={hop.vendor} />;
  return (
    <Box component="span" data-vendor="switch"
      sx={{ display: "inline-flex", alignItems: "center", height: 23, px: 0.9, borderRadius: `${RADIUS.pill}px`,
            border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, fontSize: TYPE.label.fontSize, fontWeight: 700,
            color: m3.onSurface, flex: "none", whiteSpace: "nowrap" }}>
      Switch
    </Box>
  );
}
