import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import type { TopologyMiddle } from "../../../auth/adminApi";
import { vendorLabel } from "../../../ui-kit/presenters";
import { MONO, m3 } from "../../../theme/m3Theme";
import { Age, Table } from "./MapSidePanel";
import { middleAge } from "./MiddlePanel";
import { kindWord, type SwitchModel } from "./switchModel";
import { DEVICE_TYPE_WORD, SAME_ADDRESS_WORDS, junctionId, type MapModel, type PathOverlay } from "./mapModel";

export const LIST_ROWS = 500;

/** The switches, load balancers, routers and fabrics as the list reads them. */
export interface MiddleList {
  readonly model: SwitchModel;
  readonly middle: TopologyMiddle;
  /** The device ids the filters leave. */
  readonly visible: ReadonlySet<string>;
  readonly matches: ReadonlySet<string>;
  /** `dev:` ids a traced path lights. */
  readonly onPath: ReadonlySet<string>;
}

/**
 * The drawing's data as tables, every row a button: the way to read and to choose without a pointer. Search matches and
 * the units of a traced path come first.
 */
export function MapList({ model, visible, selected, matches, overlay, onSelect, between }: {
  readonly model: MapModel;
  readonly visible: ReadonlySet<string>;
  readonly selected: string | null;
  readonly matches: readonly string[];
  readonly overlay: PathOverlay | null;
  readonly onSelect: (id: string) => void;
  /** Absent when the map answer says nothing of what stands between the firewalls. */
  readonly between?: MiddleList | null;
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
  const middleMark = (id: string) => [between!.onPath.has(`dev:${id}`) ? "on the traced path" : null, between!.matches.has(id) ? "match" : null]
    .filter(Boolean).join(" · ");
  const devices = between ? [...between.model.devices.values()].filter((d) => between.visible.has(d.id))
    .sort((a, b) => Number(!middleMark(a.id)) - Number(!middleMark(b.id))) : [];
  return (
    <Box data-testid="network-map-list" sx={{ minWidth: 0, maxHeight: "70vh", overflow: "auto", display: "flex", flexDirection: "column", gap: 2 }}>
      {between ? (
        <Box>
          <Typography component="h3" variant="subtitle2">Devices between the firewalls ({devices.length})</Typography>
          <Table label="Devices between the firewalls" head={["Type", "Name", "Own addresses", "Gateways", "Firewalls", "Evidence", "Age", "Marked"]}
            rows={devices.slice(0, LIST_ROWS).map((d) => {
              const gateways = [...between.model.gateways.values()].filter((g) => g.device_id === d.id).map((g) => g.address);
              return [
                kindWord(d), name(d.id, d.name), (between.model.stands.get(d.id) ?? []).slice(0, 5).map((s) => s.address).join(", ")
                  + ((between.model.stands.get(d.id)?.length ?? 0) > 5 ? ` +${between.model.stands.get(d.id)!.length - 5} more` : "") || "none read",
                gateways.length ? `${gateways.slice(0, 5).join(", ")}${gateways.length > 5 ? ` +${gateways.length - 5} more` : ""}` : "none known",
                between.model.connected.get(d.id)?.length ?? 0,
                d.evidence === "DEVICE_READ" ? "read from the device" : d.evidence === "NONE" ? "none" : "path records",
                middleAge(d, between.middle), middleMark(d.id),
              ];
            })} />
          {more(devices.length)}
        </Box>
      ) : null}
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
