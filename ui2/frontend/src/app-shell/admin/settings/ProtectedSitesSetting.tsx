import Box from "@mui/material/Box";
import Checkbox from "@mui/material/Checkbox";
import ListItemText from "@mui/material/ListItemText";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { PolicyScheduleSettingsView, ProtectedSiteOption } from "../../../auth/policyScheduleSettingsApi";

export const PROTECTED_SITES_EXPLANATION =
  "A rule that names a network of a protected site (active, not Test, smaller than /16) is not proposed for disabling only because no use of it is recorded.";

const networksWords = (n: number) => `${n} ${n === 1 ? "network" : "networks"}`;
const sitesWords = (n: number) => `${n} ${n === 1 ? "site" : "sites"}`;

/** One location of the list: what each number counts, or that the list no longer holds the chosen name. */
export function protectedSiteWords(option: ProtectedSiteOption): string {
  return option.in_list
    ? `${option.networks} active ${option.networks === 1 ? "network" : "networks"}, ${option.protecting_networks} can protect`
    : "not in the network list";
}

/** The stored choice in words. Unreadable and masked are said as such, never shown as "none". */
function currentWords(view: PolicyScheduleSettingsView): string {
  if (view.protected_sites_readable === false) return "UNKNOWN: the stored choice could not be read.";
  const count = view.protected_sites_count ?? view.protected_sites?.length ?? 0;
  if (count === 0) return "none chosen, so no rule is protected.";
  const networks = view.protected_site_networks;
  const counted = networks === null || networks === undefined
    ? "how many networks they hold is UNKNOWN" : `${networksWords(networks)} can protect`;
  const missing = view.protected_sites_not_in_list ?? 0;
  const gone = missing > 0 ? `; ${missing} not in the network list` : "";
  const names = view.protected_sites_masked ? `${sitesWords(count)} chosen (names are hidden in AIView)` : (view.protected_sites ?? []).join(", ");
  return `${names}; ${counted}${gone}.`;
}

/** The explanation and the stored choice of the protected sites (shown to everyone who may read the settings). */
export function ProtectedSitesSummary({ view }: { readonly view: PolicyScheduleSettingsView }) {
  return (
    <Box>
      <Typography variant="body2" color="text.secondary" data-testid="policy-protected-explanation">{PROTECTED_SITES_EXPLANATION}</Typography>
      <Typography variant="body1" data-testid="policy-protected-current">
        Protected sites: <strong>{currentWords(view)}</strong>
      </Typography>
      {view.ipam_locations_readable === false && (
        <Typography variant="body2" role="status">The network list could not be read: its locations and network counts are UNKNOWN.</Typography>
      )}
      {view.ipam_locations_readable && view.protected_site_location_count === 0 && (
        <Typography variant="body2" color="text.secondary">The network list holds no location yet.</Typography>
      )}
    </Box>
  );
}

/** The multi-select of the locations; a chosen name the list no longer holds stays listed, so it can be seen and removed. */
export function ProtectedSitesSelect({ view, value, onChange }: {
  readonly view: PolicyScheduleSettingsView;
  readonly value: readonly string[];
  readonly onChange: (next: string[]) => void;
}) {
  const known = view.protected_site_options ?? [];
  const listed = new Set(known.map((option) => option.name));
  // A list that could not be read gives no options; the chosen names still show, with nothing claimed about them.
  const extra = [...new Set([...(view.protected_sites ?? []), ...value])].filter((name) => !listed.has(name));
  const options = [...known.map((option) => ({ name: option.name, words: protectedSiteWords(option) })),
    ...extra.map((name) => ({ name, words: view.ipam_locations_readable === false ? "network count UNKNOWN" : "not in the network list" }))];
  return (
    <TextField select label="Protected sites" size="small" value={[...value]} disabled={view.protected_sites_readable === false}
      SelectProps={{ multiple: true, renderValue: (selected) => (selected as string[]).join(", ") }}
      onChange={(e) => {
        const next = e.target.value as unknown;
        onChange(typeof next === "string" ? next.split(",") : [...(next as string[])]);
      }}
      helperText={options.length === 0 ? "No location to choose from." : `${sitesWords(value.length)} selected`}
      sx={{ width: { sm: 492 } }}>
      {options.map((option) => (
        <MenuItem key={option.name} value={option.name}>
          <Checkbox size="small" checked={value.includes(option.name)} />
          <ListItemText primary={option.name} secondary={option.words} />
        </MenuItem>
      ))}
    </TextField>
  );
}

/** The same names, whatever their order. */
export const sameSites = (a: readonly string[], b: readonly string[]) => a.length === b.length && a.every((name) => b.includes(name));
