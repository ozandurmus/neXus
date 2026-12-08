import Box from "@mui/material/Box";

import { m3 } from "../theme/m3Theme";
import { RADIUS } from "../theme/tokens";
import type { SubContextItem } from "./navModel";

/**
 * Secondary section switcher for consolidated flat-rail destinations whose underlying screens are merged in Step 8
 * (Changes and install, Diagnostics and support, Forensic tools, Collection and intake).
 * Rendered outside `<main>` using `<nav>` links (never `role="tablist"`) so screen-level tab coverage and E2E
 * tab traversal stay strictly scoped to `<main>`.
 */
export function SubContextBar({
  items,
  activeLeaf,
}: {
  readonly items: readonly SubContextItem[];
  readonly activeLeaf: string;
}) {
  if (items.length <= 1) return null;

  return (
    <Box
      component="nav"
      aria-label="Section view"
      data-testid="sub-context-bar"
      sx={{
        display: "flex",
        alignItems: "center",
        flexWrap: "wrap",
        gap: 1,
        px: { xs: 2, md: 3 },
        py: 0.75,
        bgcolor: m3.scLow,
        borderBottom: `1px solid ${m3.outlineVar}`,
      }}
    >
      {items.map((item) => {
        const active = item.leafId === activeLeaf;
        return (
          <Box
            key={item.id}
            component="a"
            href={item.href}
            aria-label={item.label}
            aria-current={active ? "page" : undefined}
            sx={{
              display: "inline-flex",
              alignItems: "center",
              minHeight: 32,
              px: 1.5,
              py: 0.5,
              borderRadius: `${RADIUS.pill}px`,
              border: `1px solid ${active ? m3.primary : m3.outline}`,
              bgcolor: active ? m3.primaryContainer : m3.scLowest,
              color: active ? m3.onPrimaryContainer : m3.onSurfaceVar,
              fontSize: 13,
              lineHeight: "18px",
              fontWeight: active ? 600 : 500,
              textDecoration: "none",
              "&:hover": { bgcolor: active ? m3.primaryContainer : m3.sc },
              "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
            }}
          >
            {item.label}
          </Box>
        );
      })}
    </Box>
  );
}
