import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Link from "@mui/material/Link";
import Typography from "@mui/material/Typography";
import { MONO, m3 } from "../theme/m3Theme";
import { DISPLAY_TZ_LABEL, formatUtc } from "../ui-kit/time";
import { NexusWordmark } from "../brand/NexusWordmark";
import { MaskChip } from "./RailFooter";
import { useLocationSearch } from "../ui-kit/urlParams";

/** The wall display's own slim bar (FABLE_SHELL_REDESIGN_2026_12_05.md): the wall has no rail, so it carries the wordmark. */
export const WALL_BAR_PX = 44;

/** The as-of clock the wall display shows (review §6): GMT+3, ticking every 30 s. */
function AsOfClock() {
  const [now, setNow] = useState(() => new Date());
  useEffect(() => { const t = setInterval(() => setNow(new Date()), 30_000); return () => clearInterval(t); }, []);
  return <Typography sx={{ fontFamily: MONO, fontSize: 15, color: m3.onSurface }}>as of {formatUtc(now.toISOString(), false)} {DISPLAY_TZ_LABEL}</Typography>;
}

export function WallBar() {
  const search = useLocationSearch();
  const exit = (() => {
    const p = new URLSearchParams(search);
    p.delete("wall");
    return `?${p.toString()}`;
  })();
  return (
    <Box sx={{ height: WALL_BAR_PX, flex: "none", display: "flex", alignItems: "center", gap: 2, px: 3 }}>
      <NexusWordmark height={20} />
      <Box sx={{ ml: "auto", display: "flex", alignItems: "center", gap: 2 }}>
        <MaskChip />
        <AsOfClock />
        <Link href={exit} sx={{ fontSize: 12, color: m3.onSurfaceVar }}>Exit wall display</Link>
      </Box>
    </Box>
  );
}
