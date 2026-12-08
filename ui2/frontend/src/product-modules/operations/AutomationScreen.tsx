import { ModuleTabsPage } from "./ModuleTabsPage";
import { ScriptExecutionPanel } from "./ScriptExecutionPanel";
import { StaticRoutePreviewPanel } from "./StaticRoutePreviewPanel";

/**
 * Operations > Automation and routes (`/m/operations/automation`, module structure step 8d): the read-only static-route
 * preview and script execution as two tabs of one page. `?tab=routes` (default) and `?tab=scripts`; the older
 * `?tab=script-execution` opens the scripts tab. Opaque ids a link carries (`script_id`) are left in the address.
 */
export function AutomationScreen() {
  return (
    <ModuleTabsPage
      title="Automation and routes"
      subtitle="Preview a static route change, and run, schedule and review scripts on named targets."
      ariaLabel="Automation and routes sections"
      tabs={[
        { slug: "routes", label: "Static routes", panel: <StaticRoutePreviewPanel /> },
        { slug: "scripts", label: "Script execution", aliases: ["script-execution"], panel: <ScriptExecutionPanel /> },
      ]}
    />
  );
}
