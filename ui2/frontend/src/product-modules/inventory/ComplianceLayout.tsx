import { useCallback, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import { m3 } from "../../theme/m3Theme";
import { readPreference, writePreference } from "../../ui-kit/preference";
import { urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";

/**
 * Two layouts of the one Compliance screen (PO 2026-12-07: the new workspace is an alternative beside the current
 * screen). `Classic` is the screen as it was; `workspace` is the three-view workspace (Controls, Firewalls, Evidence gaps).
 * The choice is a per-viewer convenience: `?view=workspace` addresses it, the preference remembers it, Classic is the
 * default. Classic's own `?view=firewalls|families` values keep meaning Classic.
 */
export type ComplianceLayout = "classic" | "workspace";
export const COMPLIANCE_LAYOUT_PREFERENCE = "compliance.layout";

/** The address wins (`view=workspace` is the workspace, any other `view` is Classic); with none, the stored choice; else Classic. */
export function complianceLayoutFromAddress(): ComplianceLayout {
  const view = urlParam("view");
  if (view !== null) return view === "workspace" ? "workspace" : "classic";
  return readPreference(COMPLIANCE_LAYOUT_PREFERENCE) === "workspace" ? "workspace" : "classic";
}

export function useComplianceLayout(): readonly [ComplianceLayout, (next: ComplianceLayout) => void] {
  const [layout, setLayout] = useState<ComplianceLayout>(complianceLayoutFromAddress);
  useUrlParamSync("view", useCallback(() => setLayout(complianceLayoutFromAddress()), []));
  const choose = useCallback((next: ComplianceLayout) => {
    setLayout(next);
    writePreference(COMPLIANCE_LAYOUT_PREFERENCE, next);
    // Leaving the workspace drops its own parameters; entering it drops Classic's view value, which is replaced.
    writeUrlParams(next === "workspace" ? { view: "workspace" } : { view: null, section: null });
  }, []);
  return [layout, choose];
}

/** The `Classic | New view` switch in the screen header. */
export function ComplianceLayoutToggle({ layout, onChange }: { readonly layout: ComplianceLayout; readonly onChange: (next: ComplianceLayout) => void }): ReactNode {
  const options: readonly { readonly id: ComplianceLayout; readonly label: string }[] = [{ id: "classic", label: "Classic" }, { id: "workspace", label: "New view" }];
  return (
    <Stack direction="row" role="group" aria-label="Compliance layout" spacing={0.5} data-testid="compliance-layout-toggle"
      sx={{ p: 0.5, bgcolor: m3.scLow, borderRadius: "10px", border: `1px solid ${m3.outlineVar}` }}>
      {options.map(({ id, label }) => (
        <Box key={id} component="button" type="button" aria-pressed={layout === id} onClick={() => onChange(id)}
          sx={{ border: 0, cursor: "pointer", px: 1.5, py: 0.5, borderRadius: "8px", fontSize: 13, fontWeight: layout === id ? 600 : 500,
            bgcolor: layout === id ? m3.primaryContainer : "transparent", color: layout === id ? m3.onPrimaryContainer : m3.onSurface }}>{label}</Box>
      ))}
    </Stack>
  );
}
