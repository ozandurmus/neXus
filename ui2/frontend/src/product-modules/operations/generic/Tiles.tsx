import Box from "@mui/material/Box";
import ButtonBase from "@mui/material/ButtonBase";
import Typography from "@mui/material/Typography";

import type { GenericDeviceRow } from "../../../auth/adminApi";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";
import { TILES, type TileId } from "./model";

/** The counted tiles; each one is a filter, and counts the rows its filter shows under the current search and kind. */
export function Tiles({ devices, selected, onSelect }: {
  readonly devices: readonly GenericDeviceRow[];
  readonly selected: TileId;
  readonly onSelect: (tile: TileId) => void;
}) {
  return (
    <Box role="group" aria-label="Generic device filters by state"
      sx={{ display: "grid", gap: 1, gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))" }}>
      {TILES.map((tile) => {
        const on = tile.id === selected;
        return (
          <ButtonBase key={tile.id} aria-pressed={on} data-testid={`generic-tile-${tile.id}`}
            onClick={() => onSelect(on ? "all" : tile.id)}
            sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 1, px: 1.5, py: 1, textAlign: "left",
              bgcolor: on ? m3.primaryContainer : m3.scLowest, border: `1px solid ${on ? m3.primary : m3.outlineVar}`,
              borderRadius: `${RADIUS.card}px`, "&.Mui-focusVisible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
            <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{tile.label}</Typography>
            <Typography component="span" data-tile-count sx={{ fontWeight: 600, fontVariantNumeric: "tabular-nums", color: m3.onSurface }}>
              {devices.filter(tile.matches).length}
            </Typography>
          </ButtonBase>
        );
      })}
    </Box>
  );
}
