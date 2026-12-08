import { useEffect, useState, type MouseEvent } from "react";
import Box from "@mui/material/Box";
import IconButton from "@mui/material/IconButton";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import Typography from "@mui/material/Typography";
import Tooltip from "@mui/material/Tooltip";
import { m3 } from "../theme/m3Theme";
import { useDisplayMode } from "../ui-kit/displayMode";
import { DISPLAY_TZ_LABEL } from "../ui-kit/time";
import { Icon } from "../ui-kit/Icon";
import { M3Button, StatusChip } from "../ui-kit/M3Widgets";
import { useSession } from "../auth/SessionContext";
import { PRODUCT_NAME } from "../brand/product";
import { useFetchOnMount } from "../ui-kit/useFetchOnMount";
import { listNotifications, getProjectPlan, responsesAreMasked } from "../auth/adminApi";
import { primaryRoleLabel, roleTokenLabel } from "./roleLabel";
import { PlatformHealthIndicator } from "./PlatformHealthIndicator";
import { useLocationSearch } from "../ui-kit/urlParams";
import { useEngineeringSurfaces } from "../ui-kit/actionAccess";

/**
 * The rail footer (FABLE_SHELL_REDESIGN_2026_12_05.md): everything the top app bar used to carry, pinned under the menu.
 * Mask chip, platform health, notification count (only when unread) and the account row. Session-only parts render only
 * with a session, as before. This component computes no visibility decision from a role token's value
 * (NoRoleConditionalRenderingInFrontendTest, AG-J3): the role ordering is display only.
 */
/**
 * The minimal notification badge NXS-LOCAL-0165 adds (WORKER.md
 * "Configuration collection": "no functional notification surface exists;
 * add ... a shell badge, and say so") -- an unread count next to the bell
 * glyph, from {@code GET /notifications}. Not a full notification center
 * (no dropdown, no per-item read/dismiss action); those are a later
 * movement's own build.
 */
function NotificationBadge() {
  const { data } = useFetchOnMount(
    () => listNotifications().then((result) => result.notifications ?? []),
    () => "",
  );
  const unread = (data ?? []).filter((n) => n.read_at === null).length;
  if (unread === 0) {
    return null;
  }
  return <StatusChip tone="warn" label={String(unread)} dense />;
}

function relativeTimeFromNow(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const diffMs = Date.now() - then;
  const minutes = Math.round(diffMs / 60000);
  if (minutes < 1) return "just now";
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  return `${days}d ago`;
}

/**
 * Shows exactly what HOST-A's build script actually baked into the running image
 * (project/deploy_info.json's commit + built_at, generated fresh per deploy) instead of a
 * hand-maintained build id -- there is nothing here to remember to update by hand. Falls
 * back to the project plan's own current_product_build only until the first deploy using
 * that step has run.
 */
function BuildBadge() {
  const { data } = useFetchOnMount(
    () => getProjectPlan().then((plan) => ({
      commit: plan.deployed_commit ?? null,
      builtAt: plan.deployed_at ?? null,
      fallback: plan.current_product_build ?? "NXS-LOCAL-0313",
    })),
    () => "",
  );
  if (!data) {
    return null;
  }
  const label = data.commit
    ? `Build ${data.commit.slice(0, 7)}${data.builtAt ? ` · deployed ${relativeTimeFromNow(data.builtAt)}` : ""}`
    : `Build ${data.fallback}`;
  const tooltip = data.commit
    ? `Deployed commit ${data.commit}${data.builtAt ? ` at ${data.builtAt}` : ""}`
    : `${PRODUCT_NAME} Active Build: ${data.fallback}`;
  return (
    <Tooltip title={tooltip}>
      <Box sx={{ display: "inline-flex" }}>
        <StatusChip tone="neutral" label={label} dense />
      </Box>
    </Tooltip>
  );
}

/**
 * The account menu (UI review 2026-11-05, B7): who is signed in and with which roles, the zone every time is shown in, and
 * the running build. The build stamp and the time-zone note used to sit in the bar on every screen, where they read as part of
 * the page; they are facts about the session and the deployment, so they live here, one click away. The build is read only when
 * the menu is opened.
 */
function AccountMenu({ initials, displayName, roles, onSignOut, compact }: {
  readonly initials: string; readonly displayName: string; readonly roles: readonly string[]; readonly onSignOut: () => void; readonly compact: boolean;
}) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const { mode, setMode } = useDisplayMode();
  // The build stamp comes from the Delivery plan read, an engineering surface the server refuses to every customer role (PO 2026-12-07).
  const engineering = useEngineeringSurfaces();
  const search = useLocationSearch();
  const wallHref = (() => {
    const p = new URLSearchParams(search);
    p.set("screen", "overview");
    p.set("wall", "1");
    return `?${p.toString()}`;
  })();
  const avatar = (
    <Box component="span" aria-hidden sx={{ width: 34, height: 34, borderRadius: "50%", bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer,
      fontWeight: 600, fontSize: 13, flexShrink: 0, display: "grid", placeItems: "center" }}>{initials}</Box>
  );
  return (
    <>
      <Tooltip title="Account: roles, time zone, build">
        {compact ? (
          <IconButton aria-label="Account menu" aria-haspopup="menu" aria-expanded={Boolean(anchor)} onClick={(e: MouseEvent<HTMLElement>) => setAnchor(e.currentTarget)}
            sx={{ width: 40, height: 40, p: 0 }}>{avatar}</IconButton>
        ) : (
          <Box component="button" type="button" aria-label="Account menu" aria-haspopup="menu" aria-expanded={Boolean(anchor)}
            onClick={(e: MouseEvent<HTMLElement>) => setAnchor(e.currentTarget)}
            sx={{ display: "flex", alignItems: "center", gap: 1.25, width: "100%", height: 48, px: 1, border: 0, borderRadius: "8px", bgcolor: "transparent",
                  cursor: "pointer", font: "inherit", textAlign: "left", color: m3.onSurface, "&:hover": { bgcolor: m3.sc },
                  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: -2 } }}>
            {avatar}
            <Box sx={{ display: "flex", flexDirection: "column", minWidth: 0, lineHeight: 1.2 }}>
              <Typography component="span" noWrap sx={{ fontSize: 14, fontWeight: 500, color: m3.onSurface }}>{displayName}</Typography>
              <Typography component="span" noWrap sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{primaryRoleLabel(roles)}</Typography>
            </Box>
          </Box>
        )}
      </Tooltip>
      <Menu anchorEl={anchor} open={Boolean(anchor)} onClose={() => setAnchor(null)} MenuListProps={{ "aria-label": "Account", dense: true }}
        anchorOrigin={{ vertical: "top", horizontal: "left" }} transformOrigin={{ vertical: "bottom", horizontal: "left" }}>
        <Box sx={{ px: 2, py: 1, minWidth: 260, display: "flex", flexDirection: "column", gap: 0.75, color: m3.onSurface }}>
          <Typography sx={{ fontWeight: 600 }}>{displayName}</Typography>
          <Typography variant="body2">{roles.length > 0 ? roles.map(roleTokenLabel).join(" · ") : "No Role"}</Typography>
          <Tooltip title="Every time on every screen is Turkey time (Europe/Istanbul). Hover a time for the UTC value; exports carry UTC.">
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar, width: "fit-content" }}>Times in {DISPLAY_TZ_LABEL}</Typography>
          </Tooltip>
          {anchor && engineering && <Box sx={{ display: "inline-flex" }}><BuildBadge /></Box>}
        </Box>
        <Box sx={{ borderTop: `1px solid ${m3.outlineVar}`, mt: 0.5, pt: 0.5, display: "flex", flexDirection: "column" }}>
          <MenuItem aria-label={mode === "dark" ? "Switch to light mode" : "Switch to dark mode"} onClick={() => { setAnchor(null); setMode(mode === "dark" ? "light" : "dark"); }}
            sx={{ gap: 1.5, fontSize: 14 }}>
            <Icon name={mode === "dark" ? "sun" : "moon"} size={18} />{mode === "dark" ? "Switch to light mode" : "Switch to dark mode"}
          </MenuItem>
          <MenuItem component="a" href={wallHref} aria-label="Open the wall display" onClick={() => setAnchor(null)} sx={{ gap: 1.5, fontSize: 14 }}>
            <Icon name="external" size={18} />Open the wall display
          </MenuItem>
        </Box>
        <Box sx={{ borderTop: `1px solid ${m3.outlineVar}`, mt: 0.5, pt: 0.5, px: 1 }}>
          <M3Button emphasis="text" onClick={() => { setAnchor(null); onSignOut(); }}>Sign out</M3Button>
        </Box>
      </Menu>
    </>
  );
}

/** "aiview · names masked" on every screen, once any response came back masked (server header). */
export function MaskChip({ compact = false }: { readonly compact?: boolean }) {
  const [masked, setMasked] = useState(responsesAreMasked());
  useEffect(() => {
    const on = () => setMasked(responsesAreMasked());
    window.addEventListener("nx-masked", on);
    return () => window.removeEventListener("nx-masked", on);
  }, []);
  if (!masked) return null;
  if (compact) {
    return (
      <Tooltip title="aiview · names masked">
        <Box component="span" role="status" aria-label="aiview · names masked" sx={{ display: "inline-flex" }}><StatusChip tone="mem" label="masked" dense /></Box>
      </Tooltip>
    );
  }
  return <StatusChip tone="mem" label="aiview · names masked" dense />;
}


export function RailFooter({ compact }: { readonly compact: boolean }) {
  const session = useSession();
  const { mode, setMode } = useDisplayMode();

  let displayedRoles: string[] = [];
  if (session) {
    const roleOrder = ["security_admin", "compliance_admin", "policy_engineer", "backup_admin", "onboarding_admin", "operator", "viewer"];
    displayedRoles = [...session.roleTokens].sort((a, b) => {
      const indexA = roleOrder.findIndex(r => a.endsWith(r));
      const indexB = roleOrder.findIndex(r => b.endsWith(r));
      return (indexA === -1 ? 99 : indexA) - (indexB === -1 ? 99 : indexB);
    });
  }
  const userInitials = session?.displayName ? session.displayName.slice(0, 2).toUpperCase() : "OP";

  return (
    <Box data-rail-footer sx={{ flex: "none", borderTop: `1px solid ${m3.outlineVar}`, display: "flex", flexDirection: "column", alignItems: compact ? "center" : "stretch",
      gap: compact ? 0.5 : 0.25, py: 0.5, px: compact ? 0 : 1, color: m3.onSurfaceVar }}>
      <Box sx={{ minHeight: 28, display: "flex", alignItems: "center", px: compact ? 0 : 0.5, "&:empty": { display: "none" } }}><MaskChip compact={compact} /></Box>
      <Box sx={{ minHeight: 32, display: "flex", flexDirection: compact ? "column" : "row", alignItems: "center", gap: 0.5, px: compact ? 0 : 0.5 }}>
        {session ? <PlatformHealthIndicator session={session} compact={compact} /> : null}
        {session ? <Box sx={{ ml: compact ? 0 : "auto", display: "inline-flex" }}><NotificationBadge /></Box> : null}
        {!session ? (
          <Tooltip title={mode === "dark" ? "Light mode" : "Dark mode"}>
            <IconButton aria-label={mode === "dark" ? "Switch to light mode" : "Switch to dark mode"} size="small"
              onClick={() => setMode(mode === "dark" ? "light" : "dark")} sx={{ color: m3.onSurfaceVar }}>
              <Icon name={mode === "dark" ? "sun" : "moon"} size={18} />
            </IconButton>
          </Tooltip>
        ) : null}
      </Box>
      {session ? (
        <AccountMenu initials={userInitials} displayName={session.displayName} roles={displayedRoles} onSignOut={session.onSignOut} compact={compact} />
      ) : null}
    </Box>
  );
}
