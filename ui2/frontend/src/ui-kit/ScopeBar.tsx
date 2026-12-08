import type { ReactNode } from "react";
import { Box } from "@mui/material";
import { m3 } from "../theme/m3Theme";

/** Height of the one-row scope bar a screen puts above its content (PO 2026-12-03, Option B). */
export const SCOPE_BAR_PX = 48;

/**
 * A lightweight slot primitive: what the screen is scoped to (left), the facts about that scope (middle) and the
 * screen's actions (right). One row, {@link SCOPE_BAR_PX} px; the facts wrap below only when the viewport is too
 * narrow. It owns layout only, never data or wording.
 */
export function ScopeBar({ label, scope, facts, actions }: { readonly label: string; readonly scope: ReactNode; readonly facts?: ReactNode; readonly actions?: ReactNode }) {
  return <Box component="section" aria-label={label} data-testid="scope-bar"
    sx={{ minHeight: SCOPE_BAR_PX, display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 2, rowGap: 0.5, px: 1.5, py: 0.5, boxSizing: "border-box",
      bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, borderRadius: 3 }}>
    <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, minWidth: 0, flex: "0 1 auto" }}>{scope}</Box>
    <Box sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", gap: 1, minWidth: 0, flex: "1 1 auto" }}>{facts}</Box>
    {actions ? <Box sx={{ display: "flex", alignItems: "center", gap: 0.5, flex: "0 0 auto", ml: "auto" }}>{actions}</Box> : null}
  </Box>;
}
