import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import { vendorLabel } from "../../../ui-kit/presenters";
import { MONO, m3 } from "../../../theme/m3Theme";
import { Age, Table } from "./MapSidePanel";
import { DEVICE_TYPE_WORD, SAME_ADDRESS_WORDS, junctionId, type MapModel, type PathOverlay } from "./mapModel";

export const LIST_ROWS = 500;

/**
 * The drawing's data as tables, every row a button: the way to read and to choose without a pointer. Search matches and
 * the units of a traced path come first.
 */
export function MapList({ model, visible, selected, matches, overlay, onSelect }: {
  readonly model: MapModel;
  readonly visible: ReadonlySet<string>;
  readonly selected: string | null;
  readonly matches: readonly string[];
  readonly overlay: PathOverlay | null;
  readonly onSelect: (id: string) => void;
}) {
  const matched = new Set(matches);
  const rank = (id: string) => {
    const hop = overlay?.order.get(id)?.[0];
    if (hop !== undefined) return hop;
    return matched.has(id) || overlay?.leavesTo === id ? 10_000 : 20_000;
  };
  const sorted = <T,>(items: readonly T[], id: (item: T) => string) => [...items].sort((a, b) => rank(id(a)) - rank(id(b)));
  const name = (id: string, text: string) => (
    <Box component="button" type="button" onClick={() => onSelect(id)} aria-pressed={selected === id}
      sx={{ font: "inherit", border: 0, p: 0, background: "transparent", color: m3.primary, cursor: "pointer", textAlign: "left", fontWeight: selected === id ? 700 : 400 }}>
      {text}
    </Box>
  );
  const mark = (id: string) => {
    const hops = overlay?.order.get(id);
    return [
      hops ? `hop ${hops.join(", ")}` : null,
      overlay?.blocked.has(id) ? "BLOCKED" : null,
      overlay?.leavesAfter === id ? "leaves the known network" : null,
      overlay?.leavesTo === id ? "path leaves here" : null,
      matched.has(id) ? "match" : null,
    ].filter(Boolean).join(" · ");
  };
  const more = (n: number) => n > LIST_ROWS
    ? <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>+{n - LIST_ROWS} more; narrow with the search or the filters</Typography> : null;

  const units = sorted(model.units.filter((u) => visible.has(u.id)), (u) => u.id);
  const points = sorted(model.points.filter((p) => visible.has(p.id)), (p) => p.id);
  const networks = sorted([...model.networks.values()].filter((n) => visible.has(junctionId(n.segment_id))), (n) => junctionId(n.segment_id));
  return (
    <Box data-testid="network-map-list" sx={{ minWidth: 0, maxHeight: "70vh", overflow: "auto", display: "flex", flexDirection: "column", gap: 2 }}>
      <Box>
        <Typography component="h3" variant="subtitle2">Units ({units.length})</Typography>
        <Table label="Units on the map" head={["Name", "Type", "Vendor", "Shared networks", "Own networks", "Places it routes to", "Data read", "Marked"]}
          rows={units.slice(0, LIST_ROWS).map((u) => [
            name(u.id, u.name), DEVICE_TYPE_WORD[u.type], vendorLabel(u.vendor), u.sharedCount, u.aloneCount, u.exitCount,
            <Age key="a" at={u.collectedAt} />, mark(u.id),
          ])} />
        {more(units.length)}
      </Box>
      <Box>
        <Typography component="h3" variant="subtitle2">Places where paths leave the known network ({points.length}{points.some((p) => p.merged) ? "; an address several units use is one row" : ""})</Typography>
        <Table label="Places where paths leave the known network" head={["Address", "Network", "Units", "Routes", "Firewalls", "Marked"]}
          rows={points.slice(0, LIST_ROWS).map((p) => [
            <Box key="n" component="span" sx={{ fontFamily: MONO }}>{name(p.id, p.address)}</Box>,
            p.merged ? `${p.rows.length} networks: ${SAME_ADDRESS_WORDS}` : p.rows[0].network ?? "UNKNOWN",
            p.nodeIds.length, p.routeCount, p.firewallCount, mark(p.id),
          ])} />
        {more(points.length)}
      </Box>
      <Box>
        <Typography component="h3" variant="subtitle2">Networks three or more units are on ({networks.length})</Typography>
        <Table label="Shared networks" head={["Network", "Units"]}
          rows={networks.slice(0, LIST_ROWS).map((n) => [name(junctionId(n.segment_id), n.network ?? "network UNKNOWN"), n.node_ids.length])} />
        {more(networks.length)}
      </Box>
    </Box>
  );
}
