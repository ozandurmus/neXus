import { useEffect, useState, type MouseEvent } from "react";
import Box from "@mui/material/Box";
import Drawer from "@mui/material/Drawer";
import IconButton from "@mui/material/IconButton";
import Menu from "@mui/material/Menu";
import Popover from "@mui/material/Popover";
import MenuItem from "@mui/material/MenuItem";
import Tooltip from "@mui/material/Tooltip";
import useMediaQuery from "@mui/material/useMediaQuery";
import { m3 } from "../theme/m3Theme";
import { Icon } from "../ui-kit/Icon";
import type { ScreenId } from "../ui-kit/types";
import { NexusMark } from "../brand/NexusMark";
import { NexusWordmark } from "../brand/NexusWordmark";
import { useSession } from "../auth/SessionContext";
import { GlobalSearch } from "./GlobalSearch";
import { RailFooter } from "./RailFooter";
import { useListSearchState } from "../ui-kit/listSearch";
import { readPreference, writePreference } from "../ui-kit/preference";
import { handleInAppLinkClick, useLocationSearch } from "../ui-kit/urlParams";
import { engineeringGranted } from "../ui-kit/actionAccess";
import {
  NAV_LEAVES, activeLeafId, defaultOpenGroup, leafLocked, visibleEntries,
  type NavEntry, type NavGroup, type NavLeaf, type NavSessionGrants,
} from "./navModel";

/**
 * The left navigation (NAVIGATION_REDESIGN_2026_11_12.md, PO approved 2026-11-12). One model, `navModel.ts`, three
 * renderings:
 *
 * - **Expanded sidebar**, {@link SIDEBAR_PX} px, from {@link DRAWER_BELOW_PX} px up: icon and label per top-level
 *   entry; the groups are an accordion: one open at a time, the one that holds the open page on arrival and after
 *   every navigation (PO 2026-11-14); opening a group closes the others, and nothing is remembered across visits.
 * - **Folded**, {@link FOLDED_PX} px: the same entries as icons, each named for the tooltip and the screen reader. A
 *   link icon navigates; a group icon opens a small menu of its children. The viewer folds and unfolds with
 *   `Collapse menu` / `Expand menu` (PO 2026-10-20, remembered as `nx.rail.collapsed`); between {@link DRAWER_BELOW_PX}
 *   and {@link EXPANDED_BY_DEFAULT_PX} px the sidebar starts folded unless the viewer chose otherwise.
 * - **Narrow**, below {@link DRAWER_BELOW_PX} px: the folded icons plus `Open navigation`, whose drawer renders the
 *   expanded list itself.
 *
 * The logo is shown once, at the top of whichever rendering is in view (brand area 2026-11-13): the wordmark on the
 * expanded sidebar and in the drawer, the X mark alone where only icons fit. There is no top bar any more
 * (FABLE_SHELL_REDESIGN_2026_12_05.md): the rail has three fixed zones, a header with the logo and the search under it, the
 * scrolling menu, and a pinned footer (health, notifications, account) rendered once per layout.
 *
 * Exactly one entry is the current page (`aria-current="page"`): the page itself, not its group. Folding changes
 * density only, never the entry set (D-NAV2). What is listed follows the session's plane list (the server decides
 * every request); Administration's pages are listed for every session and locked where it may not use them.
 */
export const DRAWER_BELOW_PX = 1100;
export const EXPANDED_BY_DEFAULT_PX = 1366;
export const SIDEBAR_PX = 248;
export const FOLDED_PX = 56;

/** The fixed header that holds the logo (and the fold button). */
const RAIL_HEADER_PX = 56;

const COLLAPSED_KEY = "nx.rail.collapsed";

const LOCK_TITLE = "Restricted for this account";

function LockMark() {
  return (
    <Box component="span" data-nav-lock title={LOCK_TITLE} sx={{ ml: "auto", display: "inline-flex", color: "inherit", opacity: 0.8 }}>
      <Icon name="lock" size={14} />
    </Box>
  );
}

const ROW = { display: "flex", alignItems: "center", boxSizing: "border-box", width: "100%", textDecoration: "none", border: 0, cursor: "pointer",
  font: "inherit", textAlign: "left", whiteSpace: "nowrap", letterSpacing: "0.1px",
  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: -2 } } as const;

/** A row's label: it wraps to a second line rather than being cut (N5), and never squeezes the icon (a long label used to shrink the shield). */
const LABEL = { minWidth: 0, whiteSpace: "normal", overflowWrap: "anywhere", lineHeight: 1.25 } as const;

/** The labelled list: the expanded sidebar's body and the drawer's body are this one component. */
function NavList({ entries, activeId, session, openGroup, onToggle }: {
  readonly entries: readonly NavEntry[];
  readonly activeId: string;
  readonly session: NavSessionGrants | null;
  readonly openGroup: string | null;
  readonly onToggle: (group: NavGroup, open: boolean) => void;
}) {
  const top = (on: boolean, strong: boolean) => ({ ...ROW, minHeight: 36, py: "2px", gap: "10px", pl: 1.5, pr: 1.25, borderRadius: "18px", fontSize: 14,
    fontWeight: strong ? 600 : 500, bgcolor: on ? m3.secondaryContainer : "transparent",
    color: on ? m3.onSecondaryContainer : strong ? m3.onSurface : m3.onSurfaceVar,
    "&:hover": { bgcolor: on ? m3.secondaryContainer : m3.sc } });
  const child = (on: boolean) => ({ ...ROW, minHeight: 32, py: "2px", gap: 1, pl: "42px", pr: 1.5, borderRadius: "16px", fontSize: 13.5, fontWeight: 500,
    bgcolor: on ? m3.secondaryContainer : "transparent", color: on ? m3.onSecondaryContainer : m3.onSurfaceVar,
    "&:hover": { bgcolor: on ? m3.secondaryContainer : m3.sc } });
  return (
    <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0, display: "flex", flexDirection: "column", gap: "2px" }}>
      {entries.map((entry) => {
        // Administration sits apart, after a hairline: it is about the product itself, not about the estate.
        const divider = entry.id === "administration"
          ? <Box component="li" key="divider" role="presentation" sx={{ height: "1px", bgcolor: m3.outlineVar, mx: 1.5, my: 1 }} /> : null;
        if (entry.kind === "link") {
          const on = entry.id === activeId;
          return (
            <Box component="li" key={entry.id}>
              <Box component="a" href={entry.href} aria-label={entry.label} aria-current={on ? "page" : undefined} sx={top(on, false)}>
                <Icon name={entry.icon} size={20} />
                <Box component="span" title={entry.label} sx={LABEL}>{entry.label}</Box>
              </Box>
            </Box>
          );
        }
        const holdsActive = entry.children.some((c) => c.id === activeId);
        const open = entry.id === openGroup;
        const listId = `nav-group-${entry.id}`;
        return [divider, (
          <Box component="li" key={entry.id}>
            <Box component="button" type="button" aria-label={entry.label} aria-expanded={open} aria-controls={listId} data-holds-current={holdsActive ? "true" : undefined}
              onClick={() => onToggle(entry, !open)} sx={{ ...top(false, holdsActive), bgcolor: "transparent" }}>
              <Icon name={entry.icon} size={20} />
              <Box component="span" title={entry.label} sx={LABEL}>{entry.label}</Box>
              <Box component="span" sx={{ ml: "auto", display: "inline-flex", flex: "none" }}><Icon name={open ? "chevron-down" : "chevron-right"} size={16} /></Box>
            </Box>
            {open && (
              <Box component="ul" id={listId} aria-label={entry.label} sx={{ listStyle: "none", m: 0, p: 0, pt: "2px", display: "flex", flexDirection: "column", gap: "2px" }}>
                {entry.children.map((leaf) => {
                  const on = leaf.id === activeId;
                  const locked = leafLocked(leaf, session);
                  return (
                    <Box component="li" key={leaf.id}>
                      <Box component="a" href={leaf.href} aria-label={leaf.label} aria-current={on ? "page" : undefined} data-locked={locked ? "true" : undefined} sx={child(on)}>
                        <Box component="span" sx={LABEL}>{leaf.label}</Box>
                        {locked && <LockMark />}
                      </Box>
                    </Box>
                  );
                })}
              </Box>
            )}
          </Box>
        )];
      })}
    </Box>
  );
}

export function NavigationRail({ active }: { readonly active: ScreenId }) {
  // jsdom and server rendering have no matchMedia: the wide, expanded sidebar is the default there.
  const wide = useMediaQuery(`(min-width:${DRAWER_BELOW_PX}px)`, { defaultMatches: true, noSsr: true });
  const roomy = useMediaQuery(`(min-width:${EXPANDED_BY_DEFAULT_PX}px)`, { defaultMatches: true, noSsr: true });
  const [drawerOpen, setDrawerOpen] = useState(false);
  // The viewer's own fold choice, or none yet: without one the sidebar is folded where the screen is tight.
  const [foldChoice, setFoldChoice] = useState<boolean | null>(() => {
    const stored = readPreference(COLLAPSED_KEY);
    return stored === null ? null : stored === "1";
  });
  const collapsed = foldChoice ?? !roomy;
  const setCollapsed = (next: boolean) => { setFoldChoice(next); writePreference(COLLAPSED_KEY, next ? "1" : "0"); };
  const [searchAnchor, setSearchAnchor] = useState<HTMLElement | null>(null);
  const { term: searchTerm } = useListSearchState();
  const [menu, setMenu] = useState<{ readonly anchor: HTMLElement; readonly groupId: string } | null>(null);

  const session = useSession();
  const search = useLocationSearch();
  // An engineering page is not there for a session without the grant (the screen opens the default page instead), so the
  // default page is the lit entry; the rail never lights an entry it does not list.
  const addressed = activeLeafId(active, search);
  const activeId = NAV_LEAVES.find((leaf) => leaf.id === addressed)?.engineeringOnly && !engineeringGranted(session?.permissions)
    ? "admin-registry" : addressed;
  // The accordion: one open group, reset to the open page's group on every navigation.
  const [openGroup, setOpenGroup] = useState<string | null>(() => defaultOpenGroup(activeId));
  useEffect(() => { setOpenGroup(defaultOpenGroup(activeId)); }, [activeId]);
  const onToggle = (group: NavGroup, open: boolean) => setOpenGroup(open ? group.id : null);
  const entries = visibleEntries(session?.permissions, activeId);
  // Icons without words: the narrow layout, or the wide one folded.
  const iconsOnly = !wide || collapsed;
  const menuGroup = menu ? entries.find((e): e is NavGroup => e.kind === "group" && e.id === menu.groupId) ?? null : null;

  const iconItem = (entry: NavEntry) => {
    const on = entry.kind === "link" ? entry.id === activeId : entry.children.some((c) => c.id === activeId);
    const sx = { width: 40, height: 32, borderRadius: "16px", display: "grid", placeItems: "center", border: 0, p: 0, cursor: "pointer", textDecoration: "none",
      bgcolor: on ? m3.secondaryContainer : "transparent", color: on ? m3.onSecondaryContainer : m3.onSurfaceVar,
      "&:hover": { bgcolor: on ? m3.secondaryContainer : m3.sc }, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } } as const;
    if (entry.kind === "link") {
      return (
        <Tooltip key={entry.id} title={entry.label} placement="right">
          <Box component="a" href={entry.href} aria-label={entry.label} aria-current={on ? "page" : undefined} sx={sx}>
            <Icon name={entry.icon} size={20} />
          </Box>
        </Tooltip>
      );
    }
    const isOpen = menu?.groupId === entry.id;
    return (
      <Tooltip key={entry.id} title={`${entry.label}: ${entry.children.map((c) => c.label).join(" · ")}`} placement="right">
        {/* The current page is a child inside the menu; the icon only says that the group holds it. */}
        <Box component="button" type="button" aria-label={entry.label} aria-haspopup="menu" aria-expanded={isOpen}
          aria-current={on ? "true" : undefined} data-holds-current={on ? "true" : undefined}
          onClick={(event: MouseEvent<HTMLElement>) => setMenu({ anchor: event.currentTarget, groupId: entry.id })} sx={sx}>
          <Icon name={entry.icon} size={20} />
        </Box>
      </Tooltip>
    );
  };

  const iconItems: React.ReactNode[] = [];
  for (const entry of entries) {
    if (entry.id === "administration") {
      iconItems.push(<Box key="divider" role="presentation" sx={{ width: 32, height: "1px", bgcolor: m3.outlineVar, my: 0.5 }} />);
    }
    iconItems.push(iconItem(entry));
  }

  const frame = { flex: "none", bgcolor: m3.surface, position: "sticky", top: 0, alignSelf: "flex-start", height: "100vh", boxSizing: "border-box",
    overflow: "visible", display: "flex", flexDirection: "column", borderRight: `1px solid ${m3.outlineVar}` } as const;
  const menuScroll = { flex: 1, minHeight: 0, overflowY: "auto", overflowX: "hidden" } as const;

  return (
    <>
      <Box component="aside" data-shell-rail sx={{ ...frame, width: iconsOnly ? FOLDED_PX : SIDEBAR_PX }}>
        {iconsOnly ? (
          <>
            {/* The logo where there is no room for the word: the X alone. */}
            <Box data-brand-slot sx={{ height: RAIL_HEADER_PX, flex: "none", display: "grid", placeItems: "center" }}><NexusMark size={28} /></Box>
            <Box sx={{ flex: "none", display: "flex", flexDirection: "column", alignItems: "center", gap: 0.5, pb: 0.75 }}>
              {wide && (
                <Tooltip title="Expand menu: show the labels" placement="right">
                  <IconButton aria-label="Expand menu" aria-pressed onClick={() => setCollapsed(false)}
                    sx={{ width: 32, height: 32, borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, color: m3.onSurfaceVar }}>
                    <Icon name="chevron-right" size={18} />
                  </IconButton>
                </Tooltip>
              )}
              {!wide && (
                <Tooltip title="Open navigation: every screen with its name" placement="right">
                  <IconButton aria-label="Open navigation" onClick={() => setDrawerOpen(true)}
                    sx={{ width: 40, height: 40, borderRadius: "10px", bgcolor: m3.scLow, border: `1px solid ${m3.outlineVar}`, color: m3.primary }}>
                    <Icon name="menu" size={20} />
                  </IconButton>
                </Tooltip>
              )}
              <Tooltip title="Search" placement="right">
                <IconButton aria-label="Search" aria-haspopup="dialog" aria-expanded={Boolean(searchAnchor)}
                  onClick={(e: MouseEvent<HTMLElement>) => setSearchAnchor(e.currentTarget)}
                  sx={{ position: "relative", width: 40, height: 32, borderRadius: "16px", color: m3.onSurfaceVar, "&:hover": { bgcolor: m3.sc } }}>
                  <Icon name="search" size={20} />
                  {searchTerm.trim() && <Box component="span" aria-hidden data-search-active
                    sx={{ position: "absolute", top: 4, right: 8, width: 7, height: 7, borderRadius: "50%", bgcolor: m3.primary }} />}
                </IconButton>
              </Tooltip>
            </Box>
            <Box component="nav" aria-label="Primary" data-nav-layout={wide ? "folded" : "narrow"} onClick={(e) => { handleInAppLinkClick(e); }}
              sx={{ ...menuScroll, display: "flex", flexDirection: "column", alignItems: "center", gap: 0.75, pb: 1 }}>
              {iconItems}
            </Box>
          </>
        ) : (
          <>
            {/* The one logo of the shell: the wordmark, its left edge on the entries' icons. */}
            <Box data-brand-slot sx={{ display: "flex", alignItems: "center", flex: "none", height: RAIL_HEADER_PX, pl: 2.5, pr: 1.5 }}>
              <NexusWordmark height={22} />
              <Tooltip title="Collapse menu: icons only" placement="right">
                <IconButton aria-label="Collapse menu" aria-pressed={false} onClick={() => setCollapsed(true)}
                  sx={{ ml: "auto", width: 32, height: 32, borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, color: m3.onSurfaceVar }}>
                  <Icon name="chevron-left" size={18} />
                </IconButton>
              </Tooltip>
            </Box>
            <Box data-search-slot sx={{ flex: "none", px: 1, pb: 1 }}><GlobalSearch /></Box>
            <Box component="nav" aria-label="Primary" data-nav-layout="expanded" onClick={(e) => { handleInAppLinkClick(e); }}
              sx={{ ...menuScroll, px: 1, pb: 1 }}>
              <NavList entries={entries} activeId={activeId} session={session} openGroup={openGroup} onToggle={onToggle} />
            </Box>
          </>
        )}
        <RailFooter compact={iconsOnly} />
      </Box>

      <Popover open={Boolean(searchAnchor)} anchorEl={searchAnchor} onClose={() => setSearchAnchor(null)}
        anchorOrigin={{ vertical: "top", horizontal: "right" }} transformOrigin={{ vertical: "top", horizontal: "left" }}
        slotProps={{ paper: { sx: { width: 320, p: 1, overflow: "visible", bgcolor: m3.scLowest } } }}>
        <GlobalSearch autoFocus />
      </Popover>

      <Menu anchorEl={menu?.anchor ?? null} open={Boolean(menu && menuGroup)} onClose={() => setMenu(null)}
        anchorOrigin={{ vertical: "top", horizontal: "right" }} transformOrigin={{ vertical: "top", horizontal: "left" }}
        MenuListProps={{ "aria-label": menuGroup?.label ?? "Navigation", dense: true }}>
        {(menuGroup?.children ?? []).map((leaf: NavLeaf) => {
          const on = leaf.id === activeId;
          return (
            <MenuItem key={leaf.id} component="a" href={leaf.href} selected={on} aria-current={on ? "page" : undefined}
              onClick={(e: MouseEvent<HTMLElement>) => { if (handleInAppLinkClick(e)) setMenu(null); }}
              data-locked={leafLocked(leaf, session) ? "true" : undefined} sx={{ gap: 1.5, fontSize: 14 }}>
              {leaf.label}
              {leafLocked(leaf, session) && <LockMark />}
            </MenuItem>
          );
        })}
      </Menu>

      {!wide && (
        <Drawer open={drawerOpen} onClose={() => setDrawerOpen(false)} PaperProps={{ sx: { width: 300, bgcolor: m3.scLow, p: 1.5 } }}>
          <Box component="nav" aria-label="Primary navigation drawer"
            onClick={(e) => { if (handleInAppLinkClick(e)) setDrawerOpen(false); }}
            sx={{ display: "flex", flexDirection: "column", minHeight: "100%" }}>
            <Box data-brand-slot sx={{ display: "flex", alignItems: "center", flex: "none", height: 52, pl: 1.5, pr: 0.5, mb: 0.5 }}>
              <NexusWordmark height={22} />
              <IconButton aria-label="Close navigation" onClick={() => setDrawerOpen(false)} sx={{ ml: "auto" }}>
                <Icon name="close" size={20} />
              </IconButton>
            </Box>
            <NavList entries={entries} activeId={activeId} session={session} openGroup={openGroup} onToggle={onToggle} />
          </Box>
        </Drawer>
      )}
    </>
  );
}
