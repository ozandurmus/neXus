import { Suspense, lazy, useEffect, useRef, type ComponentType } from "react";
import Box from "@mui/material/Box";
import CircularProgress from "@mui/material/CircularProgress";

import { CrossModuleReturnBar } from "./app-shell/CrossModuleReturnBar";
import { NavigationRail } from "./app-shell/NavigationRail";
import { SubContextBar } from "./app-shell/SubContextBar";
import { WallBar } from "./app-shell/WallBar";
import { reloadOnceForStaleChunk } from "./app-shell/chunkReload";
import { resolveSignInEntry, writeLastUsedModule } from "./app-shell/lastModule";
import { rewriteLegacyRoute } from "./app-shell/legacyRoutes";
import {
  activeLeafId,
  activeRailItemId,
  resolveRouteOwner,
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
  parseEntitledModules,
} from "./contracts/modules";
import { isScreenId, type ScreenId } from "./contracts/screens";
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

export function screenFromSearch(search: string): { readonly screen: ScreenId; readonly preview: boolean } {
  const rewritten = rewriteLegacyRoute(search);
  if (rewritten !== null) {
    search = rewritten;
    if (typeof window !== "undefined") window.history.replaceState(null, "", `?${rewritten}`);
  }
  const params = new URLSearchParams(search);
  const preview = params.get("preview");
  if (isScreenId(preview)) return { screen: preview, preview: true };
  const screen = params.get("screen");
  if ((screen === "configuration" || screen === "devices") && typeof window !== "undefined") {
    params.set("screen", "inventory");
    if (screen === "configuration" && (params.get("device_id") || params.get("cluster_ref"))) {
      params.set("tab", "configuration");
    }
    window.history.replaceState(null, "", `?${params.toString()}`);
    return { screen: "inventory", preview: false };
  }
  if (
    screen === "administration" &&
    params.get("tab") === "collection" &&
    params.get("section") === "event-trigger" &&
    typeof window !== "undefined"
  ) {
    params.set("screen", "operations");
    params.set("tab", "event-trigger");
    params.delete("section");
    window.history.replaceState(null, "", `?${params.toString()}`);
    return { screen: "operations", preview: false };
  }
  if (isScreenId(screen)) return { screen, preview: false };
  if (!screen && params.get("job")) return { screen: "operations", preview: false };
  return { screen: "overview", preview: false };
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
  const pathname = !initialRef.current.navigated && pathnameProp !== undefined ? pathnameProp : livePathname;

  // Sign-in entry rule (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 3.1):
  // evaluated once on initial bare-root arrival so Home never flashes before redirecting to an entitled last-used module,
  // and explicit subsequent navigation to Home (`?screen=overview`) stays on Home.
  if (!initialRef.current.entryEvaluated && !initialRef.current.navigated) {
    initialRef.current.entryEvaluated = true;
    const landing = resolveSignInEntry(pathname, rawSearch, session?.entitledModules);
    initialRef.current.entryRedirectHref = landing.redirectHref;
  }
  const pendingEntryHref = !initialRef.current.navigated ? initialRef.current.entryRedirectHref : null;
  useEffect(() => {
    if (pendingEntryHref) {
      initialRef.current.entryRedirectHref = null;
      navigateTo(pendingEntryHref, "replace");
    }
  }, [pendingEntryHref]);

  const search = pendingEntryHref ?? rawSearch;

  const deviceId = pathname.startsWith("/devices/") ? pathname.substring("/devices/".length) : "";
  const isDeviceWorkspace = deviceId !== "";

  const { screen: searchScreen, preview } = isDeviceWorkspace
    ? { screen: "inventory" as ScreenId, preview: false }
    : screenFromSearch(search);
  const screen: ScreenId = isDeviceWorkspace
    ? "inventory"
    : pathname === "/compliance" || pathname === "/compliance/"
      ? "compliance"
      : pathname === "/backups" || pathname === "/backups/"
        ? "backups"
        : pathname === "/home" || pathname === "/home/"
          ? "overview"
          : searchScreen;

  const routeOwner = resolveRouteOwner(screen, search);
  const hasExplicitEntitlements = session !== null && session.entitledModules !== undefined;
  const entitledModules = hasExplicitEntitlements ? parseEntitledModules(session.entitledModules) : null;
  const moduleAccessDenied =
    !preview &&
    entitledModules !== null &&
    isActiveBusinessModuleId(routeOwner) &&
    !entitledModules.includes(routeOwner);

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
  readonly search: string;
  readonly screen: ScreenId;
  readonly preview: boolean;
  readonly isDeviceWorkspace: boolean;
  readonly deviceId: string;
  readonly routeOwner: ReturnType<typeof resolveRouteOwner>;
  readonly moduleAccessDenied: boolean;
  readonly Product: ComponentType;
  readonly Preview: ComponentType;
}) {
  const session = useSession();
  const wallMode = isWall(search);
  const railId = activeRailItemId(screen, search, session);
  const leafId = activeLeafId(screen, search);
  const subContextItems =
    !wallMode && !isDeviceWorkspace && !preview && !moduleAccessDenied
      ? subContextItemsFor(railId, session)
      : [];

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
          <CrossModuleReturnBar search={search} currentOwner={routeOwner} session={session} />
        )}
        {subContextItems.length > 1 && (
          <SubContextBar items={subContextItems} activeLeaf={leafId} />
        )}
        <Box
          component="main"
          onClick={(e) => {
            handleInAppLinkClick(e, { fromModule: routeOwner });
          }}
          sx={{ flex: 1, minHeight: 0, display: "flex", flexDirection: "column" }}
        >
          {moduleAccessDenied && isActiveBusinessModuleId(routeOwner) ? (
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
