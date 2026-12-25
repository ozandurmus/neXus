import Box from "@mui/material/Box";
import Typography from "@mui/material/Typography";

import { vendorLabel } from "../../../ui-kit/presenters";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS } from "../../../theme/tokens";
import { LIST_ROWS } from "./MapList";
import { Age, Table } from "./MapSidePanel";
import { DEVICE_TYPE_WORD, type MapModel } from "./mapModel";

/**
 * The units with no drawn line, below the map: closed until the reader opens it or a search or filter finds one of them.
 * Every row is a button, so the keyboard reaches each unit.
 */
export function MapClosedGroup({ model, ids, total, hidden, matches, selected, open, onToggle, onSelect }: {
  readonly model: MapModel;
  /** The group's units the filters leave. */
  readonly ids: readonly string[];
  readonly total: number;
  /** unit id -> its exits that are not drawn. */
  readonly hidden: ReadonlyMap<string, readonly string[]>;
  readonly matches: readonly string[];
  readonly selected: string | null;
  readonly open: boolean;
  readonly onToggle: (open: boolean) => void;
  readonly onSelect: (id: string) => void;
}) {
  if (total === 0) return null;
  const matched = new Set(matches);
  const found = (id: string) => matched.has(id) || (hidden.get(id) ?? []).some((point) => matched.has(point));
  const units = ids.map((id) => model.unitById.get(id)!).sort((a, b) => Number(found(b.id)) - Number(found(a.id)));
  const word = `${ids.length} unit${ids.length === 1 ? "" : "s"} with no known connection${ids.length < total ? ` (of ${total}; the filters hide the others)` : ""}`;
  return (
    <Box data-testid="map-closed-group" sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest, p: 1.5 }}>
      <Box component="button" type="button" aria-expanded={open} onClick={() => onToggle(!open)}
        sx={{ font: "inherit", fontWeight: 600, fontSize: 14, border: 0, p: 0, background: "transparent", color: m3.onSurface, cursor: "pointer" }}>
        {open ? "▾" : "▸"} {word}
      </Box>
      {open ? (
        <Box sx={{ mt: 1, maxHeight: "50vh", overflow: "auto" }}>
          <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            No line is drawn for them: no network shared with another unit, no exit shared with one and no default-route exit. This does not prove they are unconnected.
          </Typography>
          <Table label="Units with no known connection" head={["Name", "Type", "Vendor", "Own networks", "Exits", "Data read", "Marked"]}
            rows={units.slice(0, LIST_ROWS).map((u) => [
              <Box key="n" component="button" type="button" onClick={() => onSelect(u.id)} aria-pressed={selected === u.id}
                sx={{ font: "inherit", border: 0, p: 0, background: "transparent", color: m3.primary, cursor: "pointer", textAlign: "left", fontWeight: selected === u.id ? 700 : 400 }}>
                {u.name}
              </Box>,
              DEVICE_TYPE_WORD[u.type], vendorLabel(u.vendor), u.aloneCount, u.exitCount, <Age key="a" at={u.collectedAt} />,
              found(u.id) ? "match" : "",
            ])} />
          {units.length > LIST_ROWS ? (
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>+{units.length - LIST_ROWS} more units; narrow with the search or the filters</Typography>
          ) : null}
        </Box>
      ) : null}
    </Box>
  );
}
