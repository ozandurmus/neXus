import { Suspense, lazy, useEffect, useRef, type ComponentType } from "react";
import Box from "@mui/material/Box";
import CircularProgress from "@mui/material/CircularProgress";

import { CrossModuleReturnBar } from "./app-shell/CrossModuleReturnBar";
import { NavigationRail } from "./app-shell/NavigationRail";
import { SubContextBar } from "./app-shell/SubContextBar";
import { WallBar } from "./app-shell/WallBar";
import { reloadOnceForStaleChunk } from "./app-shell/chunkReload";
import { resolveSignInEntry, writeLastUsedModule } from "./app-shell/lastModule";
import { rewriteToCanonicalUrl } from "./app-shell/legacyRoutes";
import {
  activeLeafId,
  activeRailItemId,
  subContextItemsFor,
} from "./app-shell/navModel";
import {
  URL_CHANGE_EVENT,
  handleInAppLinkClick,
  navigateTo,
  useLocationPathname,
  useLocationSearch,
} from "./app-shell/urlParams";
import { useSession } from "./auth/SessionContext";
import { PRODUCT_NAME } from "./brand/product";
import {
  PRODUCT_MODULE_DISPLAY_NAMES,
  isActiveBusinessModuleId,
  isBusinessModuleId,
  parseEntitledModules,
  type ProductModuleId,
} from "./contracts/modules";
import type { ScreenId } from "./contracts/screens";
import { PreviewBanner } from "./preview/PreviewBanner";
import { registerClusterFailoverPanel } from "./shared-domain/moduleSlots";
import { PanelErrorBoundary } from "./ui-kit/PanelErrorBoundary";
import { ScreenHeader, ScreenRoot } from "./ui-kit/ScreenLayout";
import { RestrictedPanel } from "./ui-kit/States";
import { DisplayModeProvider, isWall } from "./ui-kit/displayMode";

const OverviewScreen = lazyNamed(() => import("./app-shell/Home/OverviewScreen"), "OverviewScreen");
const InventoryScreen = lazyNamed(() => import("./product-modules/inventory/manifest"), "InventoryScreen");
const PolicyScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "PolicyScreen");
const PolicyPreview = lazyNamed(() => import("./product-modules/policy/manifest"), "PolicyPreview");
const TraceScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "TraceScreen");
const ChangesScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "ChangesScreen");
const DiagnosticsScreen = lazyNamed(() => import("./product-modules/operations/manifest"), "DiagnosticsScreen");
const RuleUsageScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "RuleUsageScreen");
const ZoneMatrixScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "ZoneMatrixScreen");
const CutoverScreen = lazyNamed(() => import("./product-modules/policy/manifest"), "CutoverScreen");
const ConfigurationScreen = lazyNamed(() => import("./product-modules/inventory/manifest"), "ConfigurationScreen");
const ComplianceScreen = lazyNamed(() => import("./product-modules/inventory/manifest"), "ComplianceScreen");
const BackupScreen = lazyNamed(() => import("./product-modules/recovery/manifest"), "BackupScreen");
const OperationsScreen = lazyNamed(() => import("./product-modules/operations/manifest"), "OperationsScreen");
const PacketAnalysisScreen = lazyNamed(() => import("./product-modules/operations/manifest"), "PacketAnalysisScreen");
const PacketAnalysisPreview = lazyNamed(() => import("./preview/PacketAnalysisPreview"), "PacketAnalysisPreview");
const SanitizerScreen = lazyNamed(() => import("./product-modules/operations/manifest"), "SanitizerScreen");
const SanitizerPreview = lazyNamed(() => import("./preview/SanitizerPreview"), "SanitizerPreview");
const SupportBundlesScreen = lazyNamed(() => import("./product-modules/operations/manifest"), "SupportBundlesScreen");
const SupportBundlesPreview = lazyNamed(() => import("./preview/SupportBundlesPreview"), "SupportBundlesPreview");
const ReportsScreen = lazyNamed(() => import("./app-shell/reports/ReportsScreen"), "ReportsScreen");
const AdministrationScreen = lazyNamed(() => import("./app-shell/admin/AdministrationScreen"), "AdministrationScreen");
const DeviceWorkspaceScreen = lazyNamed(() => import("./product-modules/inventory/manifest"), "DeviceWorkspaceScreen");
const LazyCpFailoverPanel = lazyNamed(() => import("./product-modules/operations/manifest"), "CpFailoverPanel");
registerClusterFailoverPanel(LazyCpFailoverPanel);
const OverviewPreview = lazyNamed(() => import("./preview/OverviewPreview"), "OverviewPreview");
const ReportsPreview = lazyNamed(() => import("./preview/ReportsPreview"), "ReportsPreview");
const InventoryPreview = lazyNamed(() => import("./preview/InventoryPreview"), "InventoryPreview");
const ConfigurationPreview = lazyNamed(() => import("./preview/ConfigurationPreview"), "ConfigurationPreview");
const CompliancePreview = lazyNamed(() => import("./preview/CompliancePreview"), "CompliancePreview");
const BackupPreview = lazyNamed(() => import("./preview/BackupPreview"), "BackupPreview");
const OperationsPreview = lazyNamed(() => import("./preview/OperationsPreview"), "OperationsPreview");
const AdministrationPreview = lazyNamed(() => import("./preview/AdministrationPreview"), "AdministrationPreview");
const PathAnalysisPreview = lazyNamed(() => import("./preview/PathAnalysisPreview"), "PathAnalysisPreview");

/**
 * Route-level code splitting: each screen and preview is its own chunk, fetched when first routed to.
 */
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function lazyNamed<M extends Record<string, any>, K extends keyof M>(load: () => Promise<M>, name: K) {
  return lazy(async () => {
    try {
      return { default: (await load())[name] as ComponentType<any> };
    } catch (error) {
      if (reloadOnceForStaleChunk(error)) return new Promise<never>(() => undefined);
      throw error;
    }
  });
}

function ScreenFallback() {
  return (
    <Box sx={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center", p: 4 }}>
      <CircularProgress aria-label="Loading screen" />
    </Box>
  );
}

export type { ScreenId } from "./contracts/screens";

const PRODUCT_SCREENS: Record<ScreenId, ComponentType> = {
  overview: OverviewScreen,
  reports: ReportsScreen,
  inventory: InventoryScreen,
  configuration: ConfigurationScreen,
  policy: PolicyScreen,
  trace: TraceScreen,
  changes: ChangesScreen,
  compliance: ComplianceScreen,
  backups: BackupScreen,
  operations: OperationsScreen,
  administration: AdministrationScreen,
  diagnostics: DiagnosticsScreen,
  rule_usage: RuleUsageScreen,
  zone_matrix: ZoneMatrixScreen,
  cutover: CutoverScreen,
  packet_analysis: PacketAnalysisScreen,
  sanitizer: SanitizerScreen,
  support_bundles: SupportBundlesScreen,
};

const PREVIEW_SCREENS: Record<ScreenId, ComponentType> = {
  overview: OverviewPreview,
  reports: ReportsPreview,
  inventory: InventoryPreview,
  configuration: ConfigurationPreview,
  policy: PolicyPreview,
  trace: PathAnalysisPreview,
  changes: OperationsPreview,
  compliance: CompliancePreview,
  backups: BackupPreview,
  operations: OperationsPreview,
  administration: AdministrationPreview,
  diagnostics: OperationsPreview,
  rule_usage: PolicyPreview,
  zone_matrix: PolicyPreview,
  cutover: PolicyPreview,
  packet_analysis: PacketAnalysisPreview,
  sanitizer: SanitizerPreview,
  support_bundles: SupportBundlesPreview,
};

/** Resolves any legacy query string (or canonical path) to its active `ScreenId` and preview state, rewriting `window.location` in place. */
export function screenFromSearch(
  search: string,
  pathname = "/",
): { readonly screen: ScreenId; readonly preview: boolean } {
  const hash = typeof window !== "undefined" ? window.location.hash : "";
  const resolved = rewriteToCanonicalUrl(pathname, search, hash);
  if (resolved.rewritten && typeof window !== "undefined") {
    window.history.replaceState(null, "", resolved.href);
  }
  return { screen: resolved.screen, preview: resolved.preview };
}

export function App({
  search: searchProp,
  pathname: pathnameProp,
}: {
  readonly search?: string;
  readonly pathname?: string;
}) {
  if (typeof document !== "undefined" && document.title !== PRODUCT_NAME) {
    document.title = PRODUCT_NAME;
  }
  const session = useSession();
  const liveSearch = useLocationSearch();
  const livePathname = useLocationPathname();
  const initialRef = useRef({
    search: liveSearch,
    pathname: livePathname,
    searchProp,
    pathnameProp,
    navigated: false,
    entryEvaluated: false,
    entryRedirectHref: null as string | null,
  });
  if (initialRef.current.searchProp !== searchProp || initialRef.current.pathnameProp !== pathnameProp) {
    initialRef.current = {
      search: liveSearch,
      pathname: livePathname,
      searchProp,
      pathnameProp,
      navigated: false,
      entryEvaluated: false,
      entryRedirectHref: null,
    };
  }
  if (liveSearch !== initialRef.current.search || livePathname !== initialRef.current.pathname) {
    initialRef.current.navigated = true;
  }
  useEffect(() => {
    const onNavigate = () => {
      initialRef.current.navigated = true;
    };
    window.addEventListener("popstate", onNavigate);
    window.addEventListener(URL_CHANGE_EVENT, onNavigate);
    return () => {
      window.removeEventListener("popstate", onNavigate);
      window.removeEventListener(URL_CHANGE_EVENT, onNavigate);
    };
  }, []);

  const rawSearch = !initialRef.current.navigated && searchProp !== undefined ? searchProp : liveSearch;
  const rawPathname = !initialRef.current.navigated
    ? pathnameProp ?? (searchProp !== undefined ? "/" : livePathname)
    : livePathname;

  // Sign-in entry rule (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.1):
  // evaluated once on initial bare-root arrival so Home never flashes before redirecting to an entitled last-used module,
  // and explicit subsequent navigation to Home (`/home` or `?screen=overview`) stays on Home.
  if (!initialRef.current.entryEvaluated && !initialRef.current.navigated) {
    initialRef.current.entryEvaluated = true;
    const landing = resolveSignInEntry(rawPathname, rawSearch, session?.entitledModules);
    initialRef.current.entryRedirectHref = landing.redirectHref;
  }
  const pendingEntryHref = !initialRef.current.navigated ? initialRef.current.entryRedirectHref : null;
  useEffect(() => {
    if (pendingEntryHref) {
      initialRef.current.entryRedirectHref = null;
      navigateTo(pendingEntryHref, "replace");
    }
  }, [pendingEntryHref]);

  const effectivePathname = pendingEntryHref ? pendingEntryHref.split("?")[0] || "/" : rawPathname;
  const effectiveSearch = pendingEntryHref
    ? pendingEntryHref.includes("?")
      ? `?${pendingEntryHref.split("?")[1]}`
      : ""
    : rawSearch;
  const currentHash = typeof window !== "undefined" ? window.location.hash : "";

  const resolved = rewriteToCanonicalUrl(effectivePathname, effectiveSearch, currentHash);
  if (resolved.rewritten && !pendingEntryHref && typeof window !== "undefined") {
    const currentHref = `${window.location.pathname}${window.location.search}${window.location.hash}`;
    if (currentHref !== resolved.href) {
      window.history.replaceState(null, "", resolved.href);
      if (!initialRef.current.navigated) {
        initialRef.current.pathname = resolved.pathname;
        initialRef.current.search = resolved.search;
      }
    }
  }

  const pathname = resolved.pathname;
  const search = resolved.search;
  const screen = resolved.screen;
  const preview = resolved.preview;
  const deviceId = resolved.deviceWorkspaceId ?? "";
  const isDeviceWorkspace = deviceId !== "";
  const routeOwner = resolved.owner;

  const hasExplicitEntitlements = session !== null && session.entitledModules !== undefined;
  // Reserved `change` (`/m/change/*`) is always refused fail-closed until Step 10 freezes and mounts it;
  // active business modules are refused when absent from the session's server-computed `entitled_modules`.
  const entitledModules = hasExplicitEntitlements ? parseEntitledModules(session.entitledModules) : null;
  const moduleAccessDenied =
    !preview &&
    (routeOwner === "change"
      || (entitledModules !== null
        && isActiveBusinessModuleId(routeOwner)
        && !entitledModules.includes(routeOwner)));

  // Persist last-used business module whenever viewing an entitled business module (never when denied or in preview).
  useEffect(() => {
    if (!preview && !moduleAccessDenied && isActiveBusinessModuleId(routeOwner)) {
      if (entitledModules === null || entitledModules.includes(routeOwner)) {
        writeLastUsedModule(routeOwner);
      }
    }
  }, [preview, moduleAccessDenied, routeOwner, entitledModules]);

  const Product = PRODUCT_SCREENS[screen];
  const Preview = PREVIEW_SCREENS[screen];

  return (
    <DisplayModeProvider search={search}>
      <AppViewport
        pathname={pathname}
        search={search}
        screen={screen}
        preview={preview}
        isDeviceWorkspace={isDeviceWorkspace}
        deviceId={deviceId}
        routeOwner={routeOwner}
        moduleAccessDenied={moduleAccessDenied}
        Product={Product}
        Preview={Preview}
      />
    </DisplayModeProvider>
  );
}

function AppViewport({
  pathname,
  search,
  screen,
  preview,
  isDeviceWorkspace,
  deviceId,
  routeOwner,
  moduleAccessDenied,
  Product,
  Preview,
}: {
  readonly pathname: string;
  readonly search: string;
  readonly screen: ScreenId;
  readonly preview: boolean;
  readonly isDeviceWorkspace: boolean;
  readonly deviceId: string;
  readonly routeOwner: ProductModuleId;
  readonly moduleAccessDenied: boolean;
  readonly Product: ComponentType;
  readonly Preview: ComponentType;
}) {
  const session = useSession();
  const wallMode = isWall(search);
  const railId = activeRailItemId(screen, search, session, pathname);
  const leafId = activeLeafId(screen, search, pathname);
  const subContextItems =
    !wallMode && !isDeviceWorkspace && !preview && !moduleAccessDenied
      ? subContextItemsFor(railId, session)
      : [];
  const activeFromOwner: Exclude<ProductModuleId, "change"> = routeOwner === "change" ? "shell" : routeOwner;

  return (
    <Box
      sx={{ display: "flex", minHeight: "100vh" }}
      onClick={(e) => {
        handleInAppLinkClick(e);
      }}
    >
      {!isDeviceWorkspace && wallMode ? null : <NavigationRail active={screen} />}
      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column" }}>
        {wallMode ? <WallBar /> : null}
        {!isDeviceWorkspace && preview && <PreviewBanner />}
        {!wallMode && !preview && (
          <CrossModuleReturnBar search={search} currentOwner={activeFromOwner} session={session} />
        )}
        {subContextItems.length > 1 && (
          <SubContextBar items={subContextItems} activeLeaf={leafId} />
        )}
        <Box
          component="main"
          onClick={(e) => {
            handleInAppLinkClick(e, { fromModule: activeFromOwner });
          }}
          sx={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
        >
          {moduleAccessDenied && isBusinessModuleId(routeOwner) ? (
            <ScreenRoot>
              <ScreenHeader
                title={PRODUCT_MODULE_DISPLAY_NAMES[routeOwner]}
                subtitle="This account is not entitled to this module."
              />
              <RestrictedPanel
                area={PRODUCT_MODULE_DISPLAY_NAMES[routeOwner]}
                nextStep="Use the module switcher or return to Home to open an entitled module."
              />
            </ScreenRoot>
          ) : isDeviceWorkspace ? (
            <PanelErrorBoundary label="device workspace" resetKey={deviceId}>
              <Suspense fallback={<ScreenFallback />}>
                <DeviceWorkspaceScreen deviceId={deviceId} />
              </Suspense>
            </PanelErrorBoundary>
          ) : (
            <PanelErrorBoundary label={`screen ${screen}`} resetKey={`${screen}:${preview ? "preview" : "product"}`}>
              <Suspense fallback={<ScreenFallback />}>{preview ? <Preview /> : <Product />}</Suspense>
            </PanelErrorBoundary>
          )}
        </Box>
      </Box>
    </Box>
  );
}
