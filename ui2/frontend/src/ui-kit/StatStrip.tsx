import Box from "@mui/material/Box";
import Link from "@mui/material/Link";
import Typography from "@mui/material/Typography";

import { m3 } from "../theme/m3Theme";
import { RADIUS, ROLE_COLORS, STAT_FIGURE, STAT_STRIP_HEIGHT, TYPE, UNKNOWN_HATCH } from "../theme/tokens";
import { statusWord } from "./presenters";

/**
 * The single-line stat strip (UI design language v2 section 12, PO decision UD-3): on a secondary tab whose page header
 * already states the top-level figures, one 40 px row replaces the KPI card grid so the first data row sits high on the
 * page. Each cell is a muted 12/16 label that states its window, then its 15/20 semibold figure in neutral ink -- a
 * count never takes a colour, not even Failed. A figure that is null or unreadable is the hatched `UNKNOWN` word (or
 * `Not evaluated` when the evaluation has not run), never 0 and never a dash. What a card said in its detail and
 * sentence lines is the cell's `title` (hover). At most five cells; at a narrow width the cells wrap onto a second
 * line, the strip never scrolls sideways.
 */
export interface StatCell {
  /** What is counted and over which window: `Finished (24 h)`. */
  readonly label: string;
  readonly value?: number | string | null;
  /** Small words after the figure (`devices`); shown only with a figure. */
  readonly unit?: string;
  /** The breakdown, the denominator sentence and the reason a figure is UNKNOWN, on hover. */
  readonly title?: string;
  /** Why the figure is UNKNOWN or not evaluated, on hover of the word. */
  readonly reason?: string;
  /** `unknown` forces the UNKNOWN word; `not_evaluated` the Not evaluated word; a missing value is UNKNOWN too. */
  readonly state?: "ok" | "unknown" | "not_evaluated";
  /** A plain word after the figure (`Review`); text only, never a coloured fill. */
  readonly flag?: string;
  /** The one link of the cell: with `href` a real link, with only `onLinkClick` a text button. */
  readonly href?: string;
  readonly linkLabel?: string;
  readonly onLinkClick?: () => void;
}

export const STAT_STRIP_MAX_CELLS = 5;

export function StatStrip({ ariaLabel, cells }: { readonly ariaLabel: string; readonly cells: readonly StatCell[] }) {
  // More than five cells is a programming error: render the first five rather than a strip that no longer fits.
  const shown = cells.slice(0, STAT_STRIP_MAX_CELLS);
  return (
    <Box role="group" aria-label={ariaLabel} data-stat-strip
      sx={{ display: "flex", flexWrap: "wrap", minWidth: 0, boxSizing: "border-box", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`,
            bgcolor: m3.scLowest, overflow: "hidden" }}>
      {shown.map((cell, index) => <StatCellView key={cell.label} cell={cell} last={index === shown.length - 1} />)}
    </Box>
  );
}

function StatCellView({ cell, last }: { readonly cell: StatCell; readonly last: boolean }) {
  const { label, value, unit, title, reason, state, flag, href, linkLabel, onLinkClick } = cell;
  const word = state === "not_evaluated" ? statusWord("NOT_EVALUATED") : (state === "unknown" || value === null || value === undefined) ? "UNKNOWN" : null;
  const linkSx = { ...TYPE.label, fontWeight: 500, color: m3.primary, whiteSpace: "nowrap" } as const;
  return (
    <Box data-stat={label} title={title}
      sx={{ display: "flex", alignItems: "center", flexWrap: "nowrap", columnGap: 1, px: 1.5, minWidth: 0, flex: "1 1 auto", boxSizing: "border-box",
            height: `${STAT_STRIP_HEIGHT - 2}px`, borderRight: last ? "none" : `1px solid ${m3.outlineVar}` }}>
      <Typography component="span" sx={{ ...TYPE.label, fontWeight: 400, color: m3.onSurfaceVar, m: 0, whiteSpace: "nowrap" }}>{label}</Typography>
      {word
        ? <Typography component="span" data-stat-word title={reason} sx={{ ...TYPE.label, fontWeight: 600, color: ROLE_COLORS.unknown.fg, letterSpacing: "0.02em", px: 0.75,
            borderRadius: `${RADIUS.pill}px`, bgcolor: ROLE_COLORS.unknown.bg, backgroundImage: UNKNOWN_HATCH }}>{word}</Typography>
        : <Typography component="span" data-stat-figure sx={{ ...STAT_FIGURE, color: m3.onSurface, m: 0 }}>{value}</Typography>}
      {!word && unit ? <Typography component="span" sx={{ ...TYPE.label, fontWeight: 400, color: m3.onSurfaceVar, whiteSpace: "nowrap" }}>{unit}</Typography> : null}
      {flag && !word ? <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurface, whiteSpace: "nowrap" }}>{flag}</Typography> : null}
      {href
        ? <Link href={href} underline="hover" onClick={onLinkClick ? (e) => { e.preventDefault(); onLinkClick(); } : undefined} sx={linkSx}>{linkLabel ?? "All →"}</Link>
        : onLinkClick
          ? <Link component="button" type="button" underline="hover" onClick={onLinkClick} sx={linkSx}>{linkLabel ?? "All →"}</Link>
          : null}
    </Box>
  );
}
