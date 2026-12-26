import { LogFleetFindingsPanel } from "../../shared-domain/LogFleetFindingsPanel";
import { LogRareEventsPanel } from "../../shared-domain/LogRareEventsPanel";
import { VIEW_PARAMS } from "./generic/model";
import { GenericDevicesTab } from "./GenericDevicesTab";
import { ModuleTabsPage } from "./ModuleTabsPage";
import { ManagerReadsNotice } from "../../shared-domain/ManagerReads";
import { SystemHealthPanel } from "./SystemHealthPanel";

/**
 * Operations > Device health (`/m/operations/health`, module structure step 8d): who in the fleet is struggling, and what
 * the fleet's logs are saying about it. Four tabs of one page: the stored health facts per gateway, the same new log
 * template counted on several devices of one vendor, the log templates that are rare in the fleet, and the Generic Devices
 * (switches, ACI, NetScaler, F5) with their connection state.
 *
 * The two log tabs are the Administration panels of the same name, read-only, shown here for every role that holds the
 * server's `SYSTEM_LOG_READ` (operator, operation_admin, security_admin and the aiview persona): the page does not decide
 * who may read, the server answers 403 and each panel then says so in the shared Restricted state. Nothing on these tabs
 * acknowledges, suppresses or collects; acknowledging a device finding stays on Device > Logs, behind the server's own
 * grants (`LOG_FINDING_ACKNOWLEDGE`: operation_admin and security_admin; suppress and unsuppress: security_admin only).
 * The Administration copies stay where they were (`?screen=administration&tab=platform&section=log-rare-events`).
 */
export function DeviceHealthScreen() {
  return (
    <ModuleTabsPage
      title="Device health"
      subtitle="Stored health facts per gateway, the fleet's new and rare log templates, and the reachability of generic devices."
      ariaLabel="Device health sections"
      notice={<ManagerReadsNotice />}
      clearOnSwitch={["generic_device", ...VIEW_PARAMS]}
      tabs={[
        { slug: "metrics", label: "Health metrics", aliases: ["health"], panel: <SystemHealthPanel /> },
        { slug: "log-fleet-findings", label: "Fleet log findings", panel: <LogFleetFindingsPanel /> },
        { slug: "log-rare-events", label: "Rare log events", panel: <LogRareEventsPanel /> },
        { slug: "generic-devices", label: "Generic Devices", panel: <GenericDevicesTab /> },
      ]}
    />
  );
}
