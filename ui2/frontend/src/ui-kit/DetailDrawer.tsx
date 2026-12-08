import { useCallback, useId, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Drawer from "@mui/material/Drawer";
import Typography from "@mui/material/Typography";
import { m3 } from "../theme/m3Theme";
import { urlParam, useLocationSearch, writeUrlParams } from "./locationStore";

/** The three drawer widths of UI Design Language v2, in px: a summary, triage and evidence, and a full diff or timeline. */
export const DRAWER_WIDTHS = { summary: 480, triage: 720, full: 960 } as const;
export type DrawerWidth = keyof typeof DRAWER_WIDTHS;

/**
 * The right drawer of the product. It is modal: focus moves into it, stays inside while it is open, Esc closes it, and
 * focus returns to the control that opened it. The width is one of the three named sizes (never a number) and gives
 * way to the full window on a narrow screen. `title` names the dialog; `actions` sit beside the Close button.
 */
export function DetailDrawer({ open, onClose, title, width = "triage", actions, children }: {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly title: string;
  readonly width?: DrawerWidth;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
}) {
  const titleId = useId();
  return <Drawer anchor="right" open={open} onClose={onClose}
    PaperProps={{ role: "dialog", "aria-modal": true, "aria-labelledby": titleId, "data-drawer-width": DRAWER_WIDTHS[width],
      sx: { width: { xs: "100%", md: DRAWER_WIDTHS[width] }, maxWidth: "100vw", bgcolor: m3.scLowest } } as object}>
    <Box sx={{ display: "flex", alignItems: "baseline", flexWrap: "wrap", gap: 1, p: 2.5, pb: 1.5, borderBottom: `1px solid ${m3.outlineVar}`, position: "sticky", top: 0, bgcolor: m3.scLowest, zIndex: 1 }}>
      <Typography id={titleId} variant="h6" component="h2" sx={{ flex: 1, minWidth: 0, overflowWrap: "anywhere" }}>{title}</Typography>
      {actions}
      <Button size="small" onClick={onClose}>Close</Button>
    </Box>
    <Box sx={{ p: 2.5 }}>{children}</Box>
  </Drawer>;
}

/**
 * The open item of a drawer kept in the address (`?name=<id>`), so the open drawer is a link that can be shared and
 * Back closes it. `open(id)` adds a history entry, `close()` replaces it, as the other addressable panels do.
 * The id is whatever the screen already has for the item; a value that names no item simply opens nothing.
 */
export function useDrawerItem(name: string): { readonly id: string | null; readonly open: (id: string) => void; readonly close: () => void } {
  useLocationSearch();
  const id = urlParam(name);
  const open = useCallback((next: string) => writeUrlParams({ [name]: next }, "push"), [name]);
  const close = useCallback(() => writeUrlParams({ [name]: null }, "replace"), [name]);
  return { id: id || null, open, close };
}
