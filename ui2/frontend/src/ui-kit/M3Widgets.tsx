import { useGate } from "./gateContext";
import { DISABLED_STYLE } from "./disabledStyle";
import { useState } from "react";
import type { ReactNode } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import IconButton from "@mui/material/IconButton";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import Divider from "@mui/material/Divider";
import Switch from "@mui/material/Switch";
import Tab from "@mui/material/Tab";
import Tabs from "@mui/material/Tabs";
import Typography from "@mui/material/Typography";

import { m3 } from "../theme/m3Theme";
import type { Tone } from "./tone";
import { StatusPill } from "./StatusPill";
import { PanelErrorBoundary } from "./PanelErrorBoundary";
import { Icon, type IconName } from "./Icon";

/**
 * The canvas's four button emphases (`M3Components`' "Actions" card): filled
 * for the one primary action per screen, tonal for a secondary action,
 * outlined for a neutral alternative, text for an action inside a card.
 */
export function M3Button({
  emphasis,
  deviceJob = false,
  plane,
  lockedReason,
  icon,
  children,
  onClick,
  href,
  disabled,
}: {
  readonly deviceJob?: boolean;
  /** The product plane this action belongs to; a session without it sees the button locked with a role reason. */
  readonly plane?: string | readonly string[];
  /** A fixed reason the action cannot run for anyone (shown in the label instead of a window or role note). */
  readonly lockedReason?: string;
  readonly emphasis: "filled" | "tonal" | "outlined" | "text";
  readonly icon?: IconName;
  readonly children: ReactNode;
  readonly onClick?: () => void;
  readonly href?: string;
  readonly disabled?: boolean;
}) {
  const gate = useGate(plane, { deviceJob, lockedReason });
  const isDisabled = Boolean(disabled) || gate.locked;
  const byEmphasis = {
    filled: { bgcolor: m3.primary, color: m3.onPrimary, "&:hover": { bgcolor: m3.primary } },
    tonal: { bgcolor: m3.secondaryContainer, color: m3.onSecondaryContainer, "&:hover": { bgcolor: m3.secondaryContainer } },
    outlined: { bgcolor: "transparent", color: m3.onSurface, border: `1px solid ${m3.outline}` },
    text: { bgcolor: "transparent", color: m3.primary, px: 1.5 },
  } as const;
  return (
    <Button
      href={gate.locked ? undefined : href}
      onClick={onClick}
      disabled={isDisabled}
      startIcon={icon ? <Icon name={icon} size={20} /> : undefined}
      sx={{
        height: 40,
        px: 3,
        borderRadius: "20px",
        fontSize: 14,
        fontWeight: 500,
        letterSpacing: "0.1px",
        textTransform: "none",
        whiteSpace: "nowrap",
        ...byEmphasis[emphasis],
        // The one disabled style, whatever the emphasis: the filled fill and the tonal tint kept their colour while
        // MUI greyed the text, which left dark text on a dark blue fill (review 2026-10-17).
        ...DISABLED_STYLE,
      }}
    >
      {children}{gate.suffix && ` · ${gate.suffix}`}
    </Button>
  );
}

/**
 * The component and drawer states the `M3Components` frame specifies,
 * shared here so the six screens draw from one definition apiece instead of
 * repeating the same markup. Every one of these is presentational: none of
 * them submits anywhere, because no frozen contract in this movement
 * authorizes a write path for what the canvas depicts (enrollment,
 * exclusion, collection toggles). Where the canvas implies an action this
 * build cannot perform, the control is shown disabled and says why, per the
 * canvas's own "a capability that exists but cannot run here is shown and
 * explained, never a bare greyed control" rule.
 */

/** The older name of the status pill: a word with a tone. One implementation (`StatusPill`), two names. */
export function StatusChip({
  tone,
  label,
  dense = false,
  title,
}: {
  readonly tone: Tone;
  readonly label: string;
  readonly dense?: boolean;
  readonly title?: string;
}) {
  return <StatusPill tone={tone} word={label} dense={dense} title={title} />;
}

export interface M3TabDef {
  readonly label: string;
  /** This tab's own panel. Rendered only while this tab is selected. */
  readonly panel: ReactNode;
  /** A small mark after the label (a lock on a restricted tab). Decorative: the tab's name stays its label. */
  readonly adornment?: ReactNode;
}

/**
 * The canvas's `m3-tab` strip: an underline indicator in primary colour,
 * wired to a real ARIA tablist. Only the selected tab's panel is ever
 * mounted -- a caller cannot satisfy the per-tab tests by rendering every
 * panel at once and hiding the rest with CSS. Arrow-key navigation moves
 * both focus and the selection (`selectionFollowsFocus`), matching the
 * ARIA Authoring Practices tab pattern.
 */
export function M3Tabs({
  tabs,
  ariaLabel,
  initial = 0,
  value: controlledValue,
  onChange: onControlledChange,
  keepMounted = false,
  compact = false,
}: {
  readonly tabs: readonly M3TabDef[];
  readonly ariaLabel: string;
  readonly initial?: number;
  readonly value?: number;
  readonly onChange?: (next: number) => void;
  /**
   * Keep a panel mounted (hidden) after it has been shown, so what the viewer typed or computed in one tab survives a trip
   * to another (the Trace modes: a lookup result stays when the viewer checks a path). A panel nobody opened is never
   * mounted, so a tab's read is still made only when asked for. Default: the active panel alone, remounted per switch.
   */
  readonly keepMounted?: boolean;
  /** Narrower tabs (less padding, no minimum width) for a strip with many tabs, so the last one is not pushed behind the scroll arrow (N4). */
  readonly compact?: boolean;
}) {
  const [internalValue, setInternalValue] = useState(initial);
  const value = controlledValue !== undefined ? controlledValue : internalValue;
  const slug = ariaLabel.replace(/[^a-z0-9]+/gi, "-").toLowerCase();
  const panelId = `${slug}-panel`;
  const tabId = (index: number) => `${slug}-tab-${index}`;
  const safeValue = value >= 0 && value < tabs.length ? value : 0;
  const [shown, setShown] = useState<ReadonlySet<number>>(() => new Set([safeValue]));
  if (keepMounted && !shown.has(safeValue)) setShown(new Set(shown).add(safeValue));
  return (
    <>
      <Tabs
        value={safeValue}
        onChange={(_event, next: number) => {
          if (controlledValue === undefined) {
            setInternalValue(next);
          }
          onControlledChange?.(next);
        }}
        aria-label={ariaLabel}
        variant="scrollable"
        scrollButtons="auto"
        allowScrollButtonsMobile
        selectionFollowsFocus
        sx={{
          minHeight: 48,
          borderBottom: `1px solid ${m3.outlineVar}`,
          "& .MuiTabs-indicator": { backgroundColor: m3.primary, height: 3 },
        }}
      >
        {tabs.map((t, index) => (
          <Tab
            key={t.label}
            id={tabId(index)}
            aria-controls={panelId}
            label={t.label}
            {...(t.adornment ? { icon: <Box component="span" aria-hidden sx={{ display: "inline-flex" }}>{t.adornment}</Box>, iconPosition: "end" as const } : {})}
            sx={{
              minHeight: 48,
              ...(compact ? { minWidth: 0, px: 1.5 } : {}),
              textTransform: "none",
              fontSize: compact ? 13.5 : 14,
              fontWeight: 500,
              letterSpacing: "0.1px",
              color: m3.onSurfaceVar,
              "&.Mui-selected": { color: m3.primary },
            }}
          />
        ))}
      </Tabs>
      {keepMounted
        ? tabs.map((t, index) => (shown.has(index) || index === safeValue) ? (
          <Box
            key={t.label}
            role="tabpanel"
            id={index === safeValue ? panelId : `${panelId}-${index}`}
            aria-labelledby={tabId(index)}
            hidden={index !== safeValue}
            sx={{ display: index === safeValue ? "flex" : "none", flexDirection: "column", gap: 2, flex: 1, minHeight: 0, minWidth: 0 }}
          >
            <PanelErrorBoundary label={t.label} resetKey={t.label}>{t.panel}</PanelErrorBoundary>
          </Box>
        ) : null)
        : (
          <Box
            key={value}
            role="tabpanel"
            id={panelId}
            aria-labelledby={tabId(value)}
            sx={{ display: "flex", flexDirection: "column", gap: 2, flex: 1, minHeight: 0, minWidth: 0 }}
          >
            <PanelErrorBoundary label={tabs[value]?.label} resetKey={value}>{tabs[value]?.panel}</PanelErrorBoundary>
          </Box>
        )}
    </>
  );
}

/**
 * A `m3-switch` row. Every use in this build is `disabled`: none of the
 * scopes it depicts (inventory/configuration collection, class 1 backup)
 * has a write path in this movement, so the control shows the current
 * (always off, in an empty database) state rather than inviting a toggle
 * that would go nowhere.
 */
export function ToggleRow({
  label,
  checked,
  helperText,
}: {
  readonly label: string;
  readonly checked: boolean;
  readonly helperText?: string;
}) {
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
      <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <Typography variant="body2">{label}</Typography>
        <Switch
          size="small"
          checked={checked}
          disabled
          onChange={() => {}}
          sx={{
            "& .MuiSwitch-track": { bgcolor: m3.scHighest },
            "&.Mui-disabled .MuiSwitch-track": { opacity: 1, bgcolor: m3.scHighest },
          }}
        />
      </Box>
      {helperText ? <Typography variant="body2">{helperText}</Typography> : null}
    </Box>
  );
}

export interface CapabilityMenuItem {
  readonly label: string;
  /** Shown, disabled, with this trailing note -- the canvas's "console only" pattern. */
  readonly disabledReason?: string;
  readonly selected?: boolean;
  /** Renders a divider above this item, matching the canvas's grouping. */
  readonly dividerBefore?: boolean;
  /** Fired when the item is clicked (and it has no `disabledReason`). Omit for a display-only entry. */
  readonly onSelect?: () => void;
  /** A destructive action (e.g. Delete): rendered in the error colour. */
  readonly destructive?: boolean;
}

/**
 * The canvas's device overflow menu. Opening it never contacts a device;
 * every entry is either a read-evidence action, an explained no-op, or (with
 * `onSelect`) a real action the caller wires up itself -- e.g. Delete moved
 * off the row and into this menu (review "Device registry shows a filled
 * Delete button on every row" finding).
 */
export function CapabilityMenu({
  ariaLabel,
  items,
}: {
  readonly ariaLabel: string;
  readonly items: readonly CapabilityMenuItem[];
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  // The Menu is built on the first open: a table row carries one of these, and a closed Menu is several styled layers a
  // 50-row page does not need until somebody asks for one.
  const [built, setBuilt] = useState(false);
  return (
    <>
      <IconButton aria-label={ariaLabel} onClick={(e) => { setBuilt(true); setAnchor(e.currentTarget); }} sx={{ color: m3.onSurfaceVar }}>
        <Icon name="more" size={20} />
      </IconButton>
      {built && <Menu anchorEl={anchor} open={Boolean(anchor)} onClose={() => setAnchor(null)}>
        {items.flatMap((item) => {
          const entry = (
            <MenuItem
              key={item.label}
              disabled={Boolean(item.disabledReason)}
              selected={item.selected}
              onClick={() => {
                setAnchor(null);
                item.onSelect?.();
              }}
              sx={{ fontSize: 14, letterSpacing: "0.1px", gap: 1.5, minWidth: 240, color: item.destructive ? m3.criticalInk : undefined }}
            >
              <Box sx={{ flex: 1 }}>{item.label}</Box>
              {item.disabledReason ? (
                <Typography variant="body2" sx={{ fontSize: 11 }}>{item.disabledReason}</Typography>
              ) : null}
            </MenuItem>
          );
          return item.dividerBefore ? [<Divider key={`${item.label}-divider`} sx={{ my: 1 }} />, entry] : [entry];
        })}
      </Menu>}
    </>
  );
}
