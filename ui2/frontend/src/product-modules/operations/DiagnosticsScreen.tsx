import { DiagnosticPanel } from "./DiagnosticPanel";
import { ModuleTabsPage } from "./ModuleTabsPage";
import { SupportBundlesScreen } from "./SupportBundlesScreen";
import { ToolFrame } from "./ToolFrame";

const DIAGNOSTICS_CONTRACT = "Run an approved read-only diagnostic on one device and keep its result. Single-device and on demand; estate health is under Device health.";

/**
 * The Diagnostics tool as it was on its own route; inside Diagnostics and support it is the first tab, embedded.
 * The panel and its device command gate are unchanged (UI review 2026-11-05, C4; Argon R-21).
 */
export function DiagnosticsToolScreen({ embedded = false }: { readonly embedded?: boolean } = {}) {
  return (
    <ToolFrame embedded={embedded} title="Diagnostics" subtitle={DIAGNOSTICS_CONTRACT}>
      <DiagnosticPanel />
    </ToolFrame>
  );
}

/**
 * Operations > Diagnostics and support (`/m/operations/diagnostics`, module structure step 8d): the single-device
 * diagnostic reads and the support bundles as two tabs of one page. `?tab=diagnostics` (default, address without `tab`)
 * and `?tab=support-bundles`. `?screen=diagnostics` and `?screen=support_bundles` land here (see `legacyRoutes`).
 */
export function DiagnosticsScreen() {
  return (
    <ModuleTabsPage
      title="Diagnostics and support"
      subtitle="Single-device diagnostic reads and vendor support bundles, on demand."
      ariaLabel="Diagnostics and support sections"
      screenType="tool"
      tabs={[
        { slug: "diagnostics", label: "Diagnostics", panel: <DiagnosticsToolScreen embedded /> },
        { slug: "support-bundles", label: "Support bundles", panel: <SupportBundlesScreen embedded /> },
      ]}
    />
  );
}
