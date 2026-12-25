import Box from "@mui/material/Box";
import { VendorBadge } from "../../../ui-kit/States";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";

/** A switch or fabric is named as the device list names it; every other unit keeps its node id. */
export function unitName(hop: { readonly node_id: string; readonly hostname?: string | null }): string {
  return hop.hostname ?? hop.node_id;
}

/** A switch or fabric hop routes only, so it carries the word "Switch" or "Fabric" instead of a firewall vendor badge. */
export function UnitBadge({ hop }: { readonly hop: { readonly node_kind: string; readonly vendor: string } }) {
  const routingOnly = hop.node_kind === "ROUTER" ? "Switch" : hop.node_kind === "FABRIC_VRF" ? "Fabric" : null;
  if (routingOnly === null) return <VendorBadge vendor={hop.vendor} />;
  return (
    <Box component="span" data-vendor={routingOnly.toLowerCase()}
      sx={{ display: "inline-flex", alignItems: "center", height: 23, px: 0.9, borderRadius: `${RADIUS.pill}px`,
            border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, fontSize: TYPE.label.fontSize, fontWeight: 700,
            color: m3.onSurface, flex: "none", whiteSpace: "nowrap" }}>
      {routingOnly}
    </Box>
  );
}
