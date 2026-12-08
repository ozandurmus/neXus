import { useEffect, useState, type MouseEvent, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Drawer from "@mui/material/Drawer";
import IconButton from "@mui/material/IconButton";
import ListSubheader from "@mui/material/ListSubheader";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import Popover from "@mui/material/Popover";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";
import useMediaQuery from "@mui/material/useMediaQuery";

import { useSession } from "../auth/SessionContext";
import { NexusMark } from "../brand/NexusMark";
import { NexusWordmark } from "../brand/NexusWordmark";
import {
  PRODUCT_MODULE_SHORT_NAMES,
  isActiveBusinessModuleId,
  type ActiveBusinessModuleId,
} from "../contracts/modules";
import type { ScreenId } from "../contracts/screens";
import { m3 } from "../theme/m3Theme";
import { RADIUS } from "../theme/tokens";
import { Icon } from "../ui-kit/Icon";
import { useListSearchState } from "../ui-kit/listSearch";
import { readPreference, writePreference } from "../ui-kit/preference";
import { GlobalSearch } from "./GlobalSearch";
import { readLastUsedModule } from "./lastModule";
import { ModuleSwitcher } from "./ModuleSwitcher";
import {
  SHELL_HOME_ITEM,
  SHELL_REPORTS_ITEM,
  activeRailItemId,
  isAdminRailItemId,
  leafLocked,
  reportsShown,
  resolveRouteOwner,
  selectedBusinessModule,
  visibleAdminSections,
  visibleModuleRailItems,
  visibleSwitcherModules,
  type AdminRailSection,
  type FlatRailItem,
  type NavSessionGrants,
} from "./navModel";
import { RailFooter } from "./RailFooter";
import { handleInAppLinkClick, useLocationPathname, useLocationSearch } from "./urlParams";

/**
 * Modular left navigation rail (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.2, UI_DESIGN_LANGUAGE_V2.md section 3):
 *
 * - Expanded rail: 232 px (`SIDEBAR_PX = 232`), expanded by default at >= 1366 px (`EXPANDED_BY_DEFAULT_PX = 1366`).
 *   Header holds wordmark + Collapse menu, GlobalSearch, and ModuleSwitcher (entitled_modules only).
 *   Body holds Home, the active module's flat 3-6 item rail (zero nested accordions), Reports (when permitted),
 *   a 1 px hairline, and Administration split into Fleet setup and Platform and access.
 * - Folded rail: 56 px (`FOLDED_PX = 56`), default between 1100 and 1365 px (remembered via `nx.rail.collapsed`),
 *   showing X mark, Expand menu, Search popover button, ModuleSwitcher flyout button, labelled-on-hover flat rail
 *   icons, and Administration two-section flyout menu.
 * - Narrow drawer: < 1100 px (`DRAWER_BELOW_PX = 1100`), 56 px strip + Open navigation 300 px overlay Drawer.
 */
export const DRAWER_BELOW_PX = 1100;
export const EXPANDED_BY_DEFAULT_PX = 1366;
export const SIDEBAR_PX = 232;
export const FOLDED_PX = 56;

const RAIL_HEADER_PX = 56;
const COLLAPSED_KEY = "nx.rail.collapsed";
const LOCK_TITLE = "Restricted for this account";

function LockMark() {
  return (
    <Box
      component="span"
      data-nav-lock
      title={LOCK_TITLE}
      sx={{ ml: "auto", display: "inline-flex", color: "inherit", opacity: 0.8 }}
    >
      <Icon name="lock" size={14} />
    </Box>
  );
}

const ROW = {
  display: "flex",
  alignItems: "center",
  boxSizing: "border-box",
  width: "100%",
  textDecoration: "none",
  border: 0,
  cursor: "pointer",
  font: "inherit",
  textAlign: "left",
  whiteSpace: "nowrap",
  letterSpacing: "0.1px",
  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: -2 },
} as const;

/** 13 px / 18 px non-truncating 2-line label (UI_DESIGN_LANGUAGE_V2.md section 3.2 & N5). */
const LABEL = {
  minWidth: 0,
  whiteSpace: "normal",
  overflowWrap: "anywhere",
  lineHeight: "18px",
} as const;

const SECTION_CAPTION = {
  px: 1.5,
  pt: 1,
  pb: 0.5,
  fontSize: 11,
  lineHeight: "16px",
  fontWeight: 600,
  letterSpacing: "0.04em",
  textTransform: "uppercase",
  color: m3.onSurfaceVar,
} as const;

function NavList({
  activeRailId,
  activeModule,
  moduleItems,
  showReports,
  adminSections,
  adminOpen,
  onToggleAdmin,
  session,
}: {
  readonly activeRailId: string;
  readonly activeModule: ActiveBusinessModuleId | null;
  readonly moduleItems: readonly FlatRailItem[];
  readonly showReports: boolean;
  readonly adminSections: readonly AdminRailSection[];
  readonly adminOpen: boolean;
  readonly onToggleAdmin: (open: boolean) => void;
  readonly session: NavSessionGrants | null;
}) {
  const linkSx = (on: boolean, strong = false) => ({
    ...ROW,
    minHeight: 36,
    py: "4px",
    gap: "10px",
    pl: 1.5,
    pr: 1.25,
    borderRadius: `${RADIUS.pill}px`,
    fontSize: 13,
    fontWeight: on || strong ? 600 : 500,
    bgcolor: on ? m3.primaryContainer : "transparent",
    color: on ? m3.onPrimaryContainer : strong ? m3.onSurface : m3.onSurfaceVar,
    "&:hover": { bgcolor: on ? m3.primaryContainer : m3.sc },
  });

  const adminChildSx = (on: boolean) => ({
    ...ROW,
    minHeight: 34,
    py: "3px",
    gap: 1,
    pl: 2.5,
    pr: 1.25,
    borderRadius: `${RADIUS.pill}px`,
    fontSize: 13,
    fontWeight: on ? 600 : 500,
    bgcolor: on ? m3.primaryContainer : "transparent",
    color: on ? m3.onPrimaryContainer : m3.onSurfaceVar,
    "&:hover": { bgcolor: on ? m3.primaryContainer : m3.sc },
  });

  const holdsAdmin = isAdminRailItemId(activeRailId);
  const homeOn = activeRailId === SHELL_HOME_ITEM.id;
  const reportsOn = activeRailId === SHELL_REPORTS_ITEM.id;

  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: "2px" }}>
      <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0, display: "flex", flexDirection: "column", gap: "2px" }}>
        <Box component="li">
          <Box
            component="a"
            href={SHELL_HOME_ITEM.href}
            aria-label={SHELL_HOME_ITEM.label}
            aria-current={homeOn ? "page" : undefined}
            sx={linkSx(homeOn)}
          >
            <Icon name={SHELL_HOME_ITEM.icon} size={20} />
            <Box component="span" title={SHELL_HOME_ITEM.label} sx={LABEL}>
              {SHELL_HOME_ITEM.label}
            </Box>
          </Box>
        </Box>
      </Box>

      {activeModule && moduleItems.length > 0 && (
        <Box data-module-rail={activeModule}>
          <Typography component="div" sx={SECTION_CAPTION}>
            {PRODUCT_MODULE_SHORT_NAMES[activeModule]}
          </Typography>
          <Box
            component="ul"
            aria-label={`${PRODUCT_MODULE_SHORT_NAMES[activeModule]} navigation`}
            sx={{ listStyle: "none", m: 0, p: 0, display: "flex", flexDirection: "column", gap: "2px" }}
          >
            {moduleItems.map((item) => {
              const on = item.id === activeRailId;
              return (
                <Box component="li" key={item.id}>
                  <Box
                    component="a"
                    href={item.href}
                    aria-label={item.label}
                    aria-current={on ? "page" : undefined}
                    sx={linkSx(on)}
                  >
                    <Icon name={item.icon} size={20} />
                    <Box component="span" title={item.label} sx={LABEL}>
                      {item.label}
                    </Box>
                  </Box>
                </Box>
              );
            })}
          </Box>
        </Box>
      )}

      {showReports && (
        <Box component="ul" sx={{ listStyle: "none", m: 0, p: 0, mt: 0.5, display: "flex", flexDirection: "column", gap: "2px" }}>
          <Box component="li">
            <Box
              component="a"
              href={SHELL_REPORTS_ITEM.href}
              aria-label={SHELL_REPORTS_ITEM.label}
              aria-current={reportsOn ? "page" : undefined}
              sx={linkSx(reportsOn)}
            >
              <Icon name={SHELL_REPORTS_ITEM.icon} size={20} />
              <Box component="span" title={SHELL_REPORTS_ITEM.label} sx={LABEL}>
                {SHELL_REPORTS_ITEM.label}
              </Box>
            </Box>
          </Box>
        </Box>
      )}

      <Box role="presentation" sx={{ height: "1px", bgcolor: m3.outlineVar, mx: 1.5, my: 1 }} />

      <Box>
        <Box
          component="button"
          type="button"
          aria-label="Administration"
          aria-expanded={adminOpen}
          aria-controls="nav-group-administration"
          data-holds-current={holdsAdmin ? "true" : undefined}
          onClick={() => onToggleAdmin(!adminOpen)}
          sx={{ ...linkSx(false, holdsAdmin), bgcolor: "transparent" }}
        >
          <Icon name="admin" size={20} />
          <Box component="span" title="Administration" sx={LABEL}>
            Administration
          </Box>
          <Box component="span" sx={{ ml: "auto", display: "inline-flex", flex: "none" }}>
            <Icon name={adminOpen ? "chevron-down" : "chevron-right"} size={16} />
          </Box>
        </Box>

        {adminOpen && (
          <Box
            id="nav-group-administration"
            role="group"
            aria-label="Administration"
            sx={{ pt: 0.5, display: "flex", flexDirection: "column", gap: 0.75 }}
          >
            {adminSections.map((section) => (
              <Box key={section.id} data-admin-section={section.id}>
                <Typography component="div" sx={{ ...SECTION_CAPTION, pl: 2.5, pt: 0.5, pb: 0.25 }}>
                  {section.label}
                </Typography>
                <Box
                  component="ul"
                  aria-label={section.label}
                  sx={{ listStyle: "none", m: 0, p: 0, display: "flex", flexDirection: "column", gap: "2px" }}
                >
                  {section.items.map((item) => {
                    const on = item.id === activeRailId;
                    const locked = leafLocked(item, session);
                    return (
                      <Box component="li" key={item.id}>
                        <Box
                          component="a"
                          href={item.href}
                          aria-label={item.label}
                          aria-current={on ? "page" : undefined}
                          data-locked={locked ? "true" : undefined}
                          sx={adminChildSx(on)}
                        >
                          <Box component="span" sx={LABEL}>
                            {item.label}
                          </Box>
                          {locked && <LockMark />}
                        </Box>
                      </Box>
                    );
                  })}
                </Box>
              </Box>
            ))}
          </Box>
        )}
      </Box>
    </Box>
  );
}

export function NavigationRail({ active }: { readonly active: ScreenId }) {
  const wide = useMediaQuery(`(min-width:${DRAWER_BELOW_PX}px)`, { defaultMatches: true, noSsr: true });
  const roomy = useMediaQuery(`(min-width:${EXPANDED_BY_DEFAULT_PX}px)`, { defaultMatches: true, noSsr: true });
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [foldChoice, setFoldChoice] = useState<boolean | null>(() => {
    const stored = readPreference(COLLAPSED_KEY);
    return stored === null ? null : stored === "1";
  });
  const collapsed = foldChoice ?? !roomy;
  const setCollapsed = (next: boolean) => {
    setFoldChoice(next);
    writePreference(COLLAPSED_KEY, next ? "1" : "0");
  };
  const [searchAnchor, setSearchAnchor] = useState<HTMLElement | null>(null);
  const [adminMenuAnchor, setAdminMenuAnchor] = useState<HTMLElement | null>(null);
  const { term: searchTerm } = useListSearchState();

  const session = useSession();
  const search = useLocationSearch();
  const pathname = useLocationPathname();
  const routeOwner = resolveRouteOwner(active, search, pathname);
  const activeRailId = activeRailItemId(active, search, session, pathname);

  const [lastUsed, setLastUsed] = useState<ActiveBusinessModuleId | null>(() => readLastUsedModule());
  useEffect(() => {
    setLastUsed(readLastUsedModule());
  }, [active, pathname, search]);

  const switcherModules = visibleSwitcherModules(session);
  const activeBusinessOwner =
    isActiveBusinessModuleId(routeOwner) && switcherModules.some((m) => m.id === routeOwner)
      ? routeOwner
      : null;
  const currentModule = selectedBusinessModule(routeOwner, session, lastUsed);
  const moduleItems = currentModule ? visibleModuleRailItems(currentModule, session, activeRailId) : [];
  const showReports = reportsShown(session);
  const adminSections = visibleAdminSections(session);

  const [adminOpen, setAdminOpen] = useState<boolean>(() => isAdminRailItemId(activeRailId));
  useEffect(() => {
    setAdminOpen(isAdminRailItemId(activeRailId));
  }, [activeRailId]);

  const iconsOnly = !wide || collapsed;
  const holdsAdmin = isAdminRailItemId(activeRailId);

  const iconLink = (item: FlatRailItem) => {
    const on = item.id === activeRailId;
    return (
      <Tooltip key={item.id} title={item.label} placement="right">
        <Box
          component="a"
          href={item.href}
          aria-label={item.label}
          aria-current={on ? "page" : undefined}
          sx={{
            width: 40,
            height: 36,
            borderRadius: `${RADIUS.pill}px`,
            display: "grid",
            placeItems: "center",
            border: 0,
            p: 0,
            cursor: "pointer",
            textDecoration: "none",
            bgcolor: on ? m3.primaryContainer : "transparent",
            color: on ? m3.onPrimaryContainer : m3.onSurfaceVar,
            "&:hover": { bgcolor: on ? m3.primaryContainer : m3.sc },
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}
        >
          <Icon name={item.icon} size={20} />
        </Box>
      </Tooltip>
    );
  };

  const iconItems: ReactNode[] = [iconLink(SHELL_HOME_ITEM)];
  for (const item of moduleItems) {
    iconItems.push(iconLink(item));
  }
  if (showReports) {
    iconItems.push(iconLink(SHELL_REPORTS_ITEM));
  }
  iconItems.push(
    <Box key="admin-divider" role="presentation" sx={{ width: 32, height: "1px", bgcolor: m3.outlineVar, my: 0.5 }} />,
  );
  iconItems.push(
    <Tooltip key="administration" title="Administration: Fleet setup · Platform and access" placement="right">
      <Box
        component="button"
        type="button"
        aria-label="Administration"
        aria-haspopup="menu"
        aria-expanded={Boolean(adminMenuAnchor)}
        aria-current={holdsAdmin ? "true" : undefined}
        data-holds-current={holdsAdmin ? "true" : undefined}
        onClick={(event: MouseEvent<HTMLElement>) => setAdminMenuAnchor(event.currentTarget)}
        sx={{
          width: 40,
          height: 36,
          borderRadius: `${RADIUS.pill}px`,
          display: "grid",
          placeItems: "center",
          border: 0,
          p: 0,
          cursor: "pointer",
          bgcolor: holdsAdmin ? m3.primaryContainer : "transparent",
          color: holdsAdmin ? m3.onPrimaryContainer : m3.onSurfaceVar,
          "&:hover": { bgcolor: holdsAdmin ? m3.primaryContainer : m3.sc },
          "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
        }}
      >
        <Icon name="admin" size={20} />
      </Box>
    </Tooltip>,
  );

  const frame = {
    flex: "none",
    bgcolor: m3.scLowest,
    position: "sticky",
    top: 0,
    alignSelf: "flex-start",
    height: "100vh",
    boxSizing: "border-box",
    overflow: "visible",
    display: "flex",
    flexDirection: "column",
    borderRight: `1px solid ${m3.outlineVar}`,
  } as const;
  const menuScroll = { flex: 1, minHeight: 0, overflowY: "auto", overflowX: "hidden" } as const;

  return (
    <>
      <Box component="aside" data-shell-rail sx={{ ...frame, width: iconsOnly ? FOLDED_PX : SIDEBAR_PX }}>
        {iconsOnly ? (
          <>
            <Box data-brand-slot sx={{ height: RAIL_HEADER_PX, flex: "none", display: "grid", placeItems: "center" }}>
              <NexusMark size={28} />
            </Box>
            <Box sx={{ flex: "none", display: "flex", flexDirection: "column", alignItems: "center", gap: 0.5, pb: 0.75 }}>
              {wide && (
                <Tooltip title="Expand menu: show the labels" placement="right">
                  <IconButton
                    aria-label="Expand menu"
                    aria-pressed
                    onClick={() => setCollapsed(false)}
                    sx={{
                      width: 32,
                      height: 32,
                      borderRadius: `${RADIUS.pill}px`,
                      border: `1px solid ${m3.outlineVar}`,
                      color: m3.onSurfaceVar,
                    }}
                  >
                    <Icon name="chevron-right" size={18} />
                  </IconButton>
                </Tooltip>
              )}
              {!wide && (
                <Tooltip title="Open navigation: every screen with its name" placement="right">
                  <IconButton
                    aria-label="Open navigation"
                    onClick={() => setDrawerOpen(true)}
                    sx={{
                      width: 40,
                      height: 40,
                      borderRadius: `${RADIUS.pill}px`,
                      bgcolor: m3.scLow,
                      border: `1px solid ${m3.outlineVar}`,
                      color: m3.primary,
                    }}
                  >
                    <Icon name="menu" size={20} />
                  </IconButton>
                </Tooltip>
              )}
              <Tooltip title="Search" placement="right">
                <IconButton
                  aria-label="Search"
                  aria-haspopup="dialog"
                  aria-expanded={Boolean(searchAnchor)}
                  onClick={(e: MouseEvent<HTMLElement>) => setSearchAnchor(e.currentTarget)}
                  sx={{
                    position: "relative",
                    width: 40,
                    height: 36,
                    borderRadius: `${RADIUS.pill}px`,
                    color: m3.onSurfaceVar,
                    "&:hover": { bgcolor: m3.sc },
                  }}
                >
                  <Icon name="search" size={20} />
                  {searchTerm.trim() && (
                    <Box
                      component="span"
                      aria-hidden
                      data-search-active
                      sx={{
                        position: "absolute",
                        top: 5,
                        right: 8,
                        width: 7,
                        height: 7,
                        borderRadius: "50%",
                        bgcolor: m3.primary,
                      }}
                    />
                  )}
                </IconButton>
              </Tooltip>
              <ModuleSwitcher
                modules={switcherModules}
                selectedModuleId={currentModule}
                activeModuleId={activeBusinessOwner}
                compact
                onSwitched={setLastUsed}
              />
            </Box>
            <Box
              component="nav"
              aria-label="Primary"
              data-nav-layout={wide ? "folded" : "narrow"}
              onClick={(e) => {
                handleInAppLinkClick(e);
              }}
              sx={{ ...menuScroll, display: "flex", flexDirection: "column", alignItems: "center", gap: 0.5, pb: 1 }}
            >
              {iconItems}
            </Box>
          </>
        ) : (
          <>
            <Box data-brand-slot sx={{ display: "flex", alignItems: "center", flex: "none", height: RAIL_HEADER_PX, pl: 2, pr: 1.25 }}>
              <NexusWordmark height={22} />
              <Tooltip title="Collapse menu: icons only" placement="right">
                <IconButton
                  aria-label="Collapse menu"
                  aria-pressed={false}
                  onClick={() => setCollapsed(true)}
                  sx={{
                    ml: "auto",
                    width: 32,
                    height: 32,
                    borderRadius: `${RADIUS.pill}px`,
                    border: `1px solid ${m3.outlineVar}`,
                    color: m3.onSurfaceVar,
                  }}
                >
                  <Icon name="chevron-left" size={18} />
                </IconButton>
              </Tooltip>
            </Box>
            <Box data-search-slot sx={{ flex: "none", px: 1, pb: 0.75 }}>
              <GlobalSearch />
            </Box>
            <Box data-switcher-slot sx={{ flex: "none", px: 1, pb: 1 }}>
              <ModuleSwitcher
                modules={switcherModules}
                selectedModuleId={currentModule}
                activeModuleId={activeBusinessOwner}
                onSwitched={setLastUsed}
              />
            </Box>
            <Box
              component="nav"
              aria-label="Primary"
              data-nav-layout="expanded"
              onClick={(e) => {
                handleInAppLinkClick(e);
              }}
              sx={{ ...menuScroll, px: 1, pb: 1 }}
            >
              <NavList
                activeRailId={activeRailId}
                activeModule={currentModule}
                moduleItems={moduleItems}
                showReports={showReports}
                adminSections={adminSections}
                adminOpen={adminOpen}
                onToggleAdmin={setAdminOpen}
                session={session}
              />
            </Box>
          </>
        )}
        <RailFooter compact={iconsOnly} />
      </Box>

      <Popover
        open={Boolean(searchAnchor)}
        anchorEl={searchAnchor}
        onClose={() => setSearchAnchor(null)}
        anchorOrigin={{ vertical: "top", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
        slotProps={{ paper: { sx: { width: 320, p: 1, overflow: "visible", bgcolor: m3.scLowest } } }}
      >
        <GlobalSearch autoFocus />
      </Popover>

      <Menu
        anchorEl={adminMenuAnchor}
        open={Boolean(adminMenuAnchor)}
        onClose={() => setAdminMenuAnchor(null)}
        anchorOrigin={{ vertical: "top", horizontal: "right" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
        MenuListProps={{ "aria-label": "Administration", dense: true }}
      >
        {adminSections.flatMap((section) => [
          <ListSubheader
            key={`hdr-${section.id}`}
            disableSticky
            sx={{
              fontSize: 11,
              lineHeight: "24px",
              fontWeight: 600,
              letterSpacing: "0.04em",
              textTransform: "uppercase",
              color: m3.onSurfaceVar,
              bgcolor: "transparent",
            }}
          >
            {section.label}
          </ListSubheader>,
          ...section.items.map((item) => {
            const on = item.id === activeRailId;
            const locked = leafLocked(item, session);
            return (
              <MenuItem
                key={item.id}
                component="a"
                href={item.href}
                selected={on}
                aria-current={on ? "page" : undefined}
                onClick={(e: MouseEvent<HTMLElement>) => {
                  if (handleInAppLinkClick(e)) setAdminMenuAnchor(null);
                }}
                data-locked={locked ? "true" : undefined}
                sx={{ gap: 1.5, fontSize: 13 }}
              >
                {item.label}
                {locked && <LockMark />}
              </MenuItem>
            );
          }),
        ])}
      </Menu>

      {!wide && (
        <Drawer
          open={drawerOpen}
          onClose={() => setDrawerOpen(false)}
          PaperProps={{ sx: { width: 300, bgcolor: m3.scLowest, p: 1.5 } }}
        >
          <Box
            component="nav"
            aria-label="Primary navigation drawer"
            sx={{ display: "flex", flexDirection: "column", minHeight: "100%" }}
          >
            <Box data-brand-slot sx={{ display: "flex", alignItems: "center", flex: "none", height: 52, pl: 1, pr: 0.5, mb: 0.5 }}>
              <NexusWordmark height={22} />
              <IconButton aria-label="Close navigation" onClick={() => setDrawerOpen(false)} sx={{ ml: "auto" }}>
                <Icon name="close" size={20} />
              </IconButton>
            </Box>
            <Box sx={{ pb: 1 }}>
              <ModuleSwitcher
                modules={switcherModules}
                selectedModuleId={currentModule}
                activeModuleId={activeBusinessOwner}
                onSwitched={(mod) => {
                  setLastUsed(mod);
                  setDrawerOpen(false);
                }}
              />
            </Box>
            <Box
              onClick={(e) => {
                if (handleInAppLinkClick(e)) setDrawerOpen(false);
              }}
              sx={{ flex: 1 }}
            >
              <NavList
                activeRailId={activeRailId}
                activeModule={currentModule}
                moduleItems={moduleItems}
                showReports={showReports}
                adminSections={adminSections}
                adminOpen={adminOpen}
                onToggleAdmin={setAdminOpen}
                session={session}
              />
            </Box>
          </Box>
        </Drawer>
      )}
    </>
  );
}
