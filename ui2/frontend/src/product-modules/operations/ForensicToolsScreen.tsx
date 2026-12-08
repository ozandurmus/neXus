import { useSession } from "../../auth/SessionContext";
import { useLocationSearch } from "../../app-shell/urlParams";
import { planeGranted } from "../../ui-kit/gateContext";
import { ModuleTabsPage } from "./ModuleTabsPage";
import { PacketAnalysisScreen } from "./PacketAnalysisScreen";
import { SanitizerScreen } from "./SanitizerScreen";

/**
 * Operations > Forensic tools (`/m/operations/forensics`, module structure step 8d): the offline capture and file tools
 * as two tabs of one page, kept apart from the device-contacting Diagnostics and support. `?tab=packet-analysis` (default)
 * and `?tab=sanitizer` (with `?view=sanitize|revert`).
 *
 * Each tab follows the session's plane for its tool (PacketAnalysis, Sanitizer), as its navigation entry did (an absent
 * plane list means the planes are not restricted). A deep link that names the tab still opens it, so a session without the plane reads the
 * server's refusal instead of a page that silently shows another tool. The server decides every request.
 */
export function ForensicToolsScreen() {
  const session = useSession();
  const search = useLocationSearch();
  const sanitizerRequested = new URLSearchParams(search).get("tab") === "sanitizer";
  const showSanitizer = planeGranted(session?.permissions, "Sanitizer") || sanitizerRequested;
  const showPackets = planeGranted(session?.permissions, "PacketAnalysis") || !showSanitizer;
  return (
    <ModuleTabsPage
      title="Forensic tools"
      subtitle="Analyse uploaded packet captures and sanitize files offline."
      ariaLabel="Forensic tools sections"
      screenType="tool"
      tabs={[
        { slug: "packet-analysis", label: "Packet analysis", hidden: !showPackets, panel: <PacketAnalysisScreen embedded /> },
        { slug: "sanitizer", label: "Data sanitizer", hidden: !showSanitizer, panel: <SanitizerScreen embedded /> },
      ]}
      clearOnSwitch={["view"]}
    />
  );
}
