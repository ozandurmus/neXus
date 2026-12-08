import { useState, type MouseEvent } from "react";
import Box from "@mui/material/Box";
import IconButton from "@mui/material/IconButton";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";

import type { ActiveBusinessModuleId } from "../contracts/modules";
import { m3 } from "../theme/m3Theme";
import { RADIUS } from "../theme/tokens";
import { Icon } from "../ui-kit/Icon";
import { writeLastUsedModule } from "./lastModule";
import type { SwitcherModuleItem } from "./navModel";
import { handleInAppLinkClick } from "./urlParams";

/**
 * Top-of-rail module switcher (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.2, UI_DESIGN_LANGUAGE_V2.md section 3.1):
 * - Lists strictly the session's server-computed `entitled_modules` (unentitled modules hidden; reserved `change` omitted).
 * - Renders inside the 232 px rail header (and as a 56 px icon button when folded, plus inside the < 1100 px drawer).
 * - Persists the chosen module in `nx.module.last` and navigates in-app without reloading session, CSRF, or masking state.
 */
export function ModuleSwitcher({
  modules,
  selectedModuleId,
  activeModuleId,
  compact = false,
  onSwitched,
}: {
  readonly modules: readonly SwitcherModuleItem[];
  readonly selectedModuleId: ActiveBusinessModuleId | null;
  readonly activeModuleId: ActiveBusinessModuleId | null;
  readonly compact?: boolean;
  readonly onSwitched?: (moduleId: ActiveBusinessModuleId) => void;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);

  if (modules.length === 0) return null;

  const selected = modules.find((m) => m.id === selectedModuleId) ?? modules[0];
  const buttonLabel = `Switch module: ${selected.label}`;

  const choose = (event: MouseEvent<HTMLElement>, mod: SwitcherModuleItem) => {
    writeLastUsedModule(mod.id);
    onSwitched?.(mod.id);
    if (handleInAppLinkClick(event)) {
      setAnchor(null);
    } else {
      setAnchor(null);
    }
  };

  return (
    <>
      {compact ? (
        <Tooltip title={buttonLabel} placement="right">
          <IconButton
            data-testid="module-switcher"
            aria-label={buttonLabel}
            aria-haspopup="menu"
            aria-expanded={Boolean(anchor)}
            onClick={(e: MouseEvent<HTMLElement>) => setAnchor(e.currentTarget)}
            sx={{
              width: 40,
              height: 36,
              borderRadius: `${RADIUS.pill}px`,
              border: `1px solid ${m3.outlineVar}`,
              bgcolor: activeModuleId ? m3.primaryContainer : m3.scLowest,
              color: activeModuleId ? m3.onPrimaryContainer : m3.onSurfaceVar,
              "&:hover": { bgcolor: activeModuleId ? m3.primaryContainer : m3.sc },
              "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
            }}
          >
            <Icon name={selected.icon} size={18} />
          </IconButton>
        </Tooltip>
      ) : (
        <Box
          component="button"
          type="button"
          data-testid="module-switcher"
          aria-label={buttonLabel}
          aria-haspopup="menu"
          aria-expanded={Boolean(anchor)}
          onClick={(e: MouseEvent<HTMLElement>) => setAnchor(e.currentTarget)}
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 1.25,
            width: "100%",
            minHeight: 44,
            px: 1.25,
            py: 0.75,
            borderRadius: `${RADIUS.pill}px`,
            border: `1px solid ${m3.outline}`,
            bgcolor: m3.scLow,
            color: m3.onSurface,
            cursor: "pointer",
            font: "inherit",
            textAlign: "left",
            "&:hover": { bgcolor: m3.sc },
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: -2 },
          }}
        >
          <Box
            component="span"
            sx={{
              width: 26,
              height: 26,
              borderRadius: `${RADIUS.pill}px`,
              bgcolor: activeModuleId === selected.id ? m3.primaryContainer : m3.sc,
              color: activeModuleId === selected.id ? m3.onPrimaryContainer : m3.onSurfaceVar,
              display: "grid",
              placeItems: "center",
              flexShrink: 0,
            }}
          >
            <Icon name={selected.icon} size={16} />
          </Box>
          <Box sx={{ minWidth: 0, flex: 1 }}>
            <Typography
              component="span"
              sx={{
                display: "block",
                fontSize: 11,
                lineHeight: "14px",
                fontWeight: 600,
                letterSpacing: "0.04em",
                textTransform: "uppercase",
                color: m3.onSurfaceVar,
              }}
            >
              Module
            </Typography>
            <Typography
              component="span"
              sx={{
                display: "block",
                fontSize: 13,
                lineHeight: "18px",
                fontWeight: 600,
                color: m3.onSurface,
                whiteSpace: "normal",
                overflowWrap: "anywhere",
              }}
            >
              {selected.label}
            </Typography>
          </Box>
          <Box component="span" sx={{ display: "inline-flex", color: m3.onSurfaceVar, flexShrink: 0 }}>
            <Icon name="chevron-down" size={16} />
          </Box>
        </Box>
      )}

      <Menu
        anchorEl={anchor}
        open={Boolean(anchor)}
        onClose={() => setAnchor(null)}
        anchorOrigin={compact ? { vertical: "top", horizontal: "right" } : { vertical: "bottom", horizontal: "left" }}
        transformOrigin={compact ? { vertical: "top", horizontal: "left" } : { vertical: "top", horizontal: "left" }}
        MenuListProps={{ "aria-label": "Overwatch modules" }}
        slotProps={{
          paper: {
            sx: {
              minWidth: 216,
              mt: compact ? 0 : 0.5,
              borderRadius: `${RADIUS.card}px`,
              border: `1px solid ${m3.outlineVar}`,
              boxShadow: m3.e2,
              bgcolor: m3.scLowest,
            },
          },
        }}
      >
        {modules.map((mod) => {
          const isCurrent = mod.id === selected.id;
          return (
            <MenuItem
              key={mod.id}
              component="a"
              href={mod.defaultHref}
              selected={isCurrent}
              data-module-option={mod.id}
              data-testid={`module-switcher-option-${mod.id}`}
              onClick={(e: MouseEvent<HTMLElement>) => choose(e, mod)}
              sx={{
                minHeight: 44,
                gap: 1.25,
                fontSize: 13,
                fontWeight: isCurrent ? 600 : 500,
                color: isCurrent ? m3.onPrimaryContainer : m3.onSurface,
                "&.Mui-selected": { bgcolor: m3.primaryContainer },
                "&.Mui-selected:hover": { bgcolor: m3.primaryContainer },
              }}
            >
              <Icon name={mod.icon} size={18} />
              <Box component="span" sx={{ flex: 1 }}>
                {mod.label}
              </Box>
              {isCurrent && <Icon name="check-circle" size={16} />}
            </MenuItem>
          );
        })}
      </Menu>
    </>
  );
}
