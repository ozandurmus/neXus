/** The protected sites of rule change jobs: IPAM locations and extra networks whose rules are warned about. */
import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Checkbox from "@mui/material/Checkbox";
import FormControlLabel from "@mui/material/FormControlLabel";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import type { ApiError } from "../../auth/apiClient";
import { getProtectedSites, saveProtectedSites, type ProtectedSiteSettings } from "../../modules/platform-shared/api";
import { MONO } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { cardSx } from "./RuleJobParts";
import { errorText } from "./ruleChangeModel";

const PROBLEMS: Readonly<Record<string, string>> = {
  NETWORK_NOT_READABLE: "is not an IPv4 network. Write one network on each line, for example 192.0.2.0/24.",
  TOO_MANY_NETWORKS: "At most 2000 extra networks can be saved.",
  TOO_MANY_LOCATIONS: "At most 200 locations can be saved.",
  LOCATION_TOO_LONG: "A location name is too long.",
  REASON_REQUIRED: "Give a reason.",
  REASON_TOO_LONG: "The reason is too long.",
};

function saveError(error: unknown): string {
  const body = (error as Partial<ApiError> | null)?.body as { error?: string; reason_code?: string; line?: number } | undefined;
  if (body?.error === "CHANGED_MEANWHILE") return "Someone else saved these settings. Reload the page.";
  const problem = body?.reason_code ? PROBLEMS[body.reason_code] : undefined;
  if (problem) return `Nothing was saved. ${body?.line ? `Line ${body.line} ` : ""}${problem}`;
  return errorText(error);
}

const lines = (text: string) => text.split("\n");
const fold = (name: string) => name.trim().toLowerCase();

function Editor({ loaded, admin, onSaved }: {
  readonly loaded: ProtectedSiteSettings; readonly admin: boolean; readonly onSaved: (saved: ProtectedSiteSettings) => void;
}) {
  const [locations, setLocations] = useState<readonly string[]>(loaded.locations);
  const [networks, setNetworks] = useState(loaded.extra_networks.join("\n"));
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const known = loaded.available_locations;
  // A saved location the IPAM no longer holds is listed too, so that it can be seen and removed.
  const gone = loaded.locations.filter((name) => !known.some((k) => fold(k.name) === fold(name)));
  const choices = [...known.map((k) => ({ name: k.name, note: `${k.networks} ${k.networks === 1 ? "network" : "networks"}` })),
    ...gone.map((name) => ({ name, note: "no active IPAM network now" }))];
  const chosen = (name: string) => locations.some((l) => fold(l) === fold(name));
  const toggle = (name: string, on: boolean) =>
    setLocations(on ? [...locations, name] : locations.filter((l) => fold(l) !== fold(name)));

  const save = () => {
    setBusy(true);
    setFailure(null);
    saveProtectedSites(locations, lines(networks), loaded.revision, reason.trim()).then(
      onSaved,
      (error) => setFailure(saveError(error)),
    ).finally(() => setBusy(false));
  };

  return (
    <>
      <Typography sx={{ ...TYPE.label }}>
        {loaded.changed_at ? `Last change: ${loaded.changed_by ?? "UNKNOWN"}, ${formatStamp(loaded.changed_at)} (${loaded.reason ?? ""})`
          : "Nothing has been saved yet: no network is protected."}
      </Typography>
      <Typography sx={{ ...TYPE.label }}>IPAM locations</Typography>
      {choices.length === 0 ? <Typography sx={{ ...TYPE.body }}>The IPAM list holds no location.</Typography> : (
        <Box role="group" aria-label="IPAM locations" sx={{ display: "flex", flexDirection: "column", maxHeight: 240, overflowY: "auto" }}>
          {choices.map((c) => (
            <FormControlLabel key={c.name} disabled={!admin} label={`${c.name} (${c.note})`}
              control={<Checkbox size="small" checked={chosen(c.name)} onChange={(e) => toggle(c.name, e.target.checked)} />} />
          ))}
        </Box>
      )}
      <TextField size="small" multiline minRows={3} maxRows={12} label="Extra protected networks, one per line" value={networks}
        disabled={!admin} inputProps={{ style: { fontFamily: MONO } }} onChange={(e) => setNetworks(e.target.value)} />
      {failure ? <StatePanel variant="error" title="The protected sites were not saved" body={failure} /> : null}
      {admin ? (
        <Box sx={{ display: "flex", gap: 1.5, alignItems: "center", flexWrap: "wrap" }}>
          <TextField size="small" label="Reason for the protected sites change" value={reason} inputProps={{ maxLength: 500 }}
            sx={{ minWidth: 320 }} onChange={(e) => setReason(e.target.value)} />
          <M3Button emphasis="outlined" disabled={busy || !reason.trim()} onClick={save}>Save protected sites</M3Button>
        </Box>
      ) : <Typography sx={{ ...TYPE.label }}>Only a security administrator changes these.</Typography>}
    </>
  );
}

export function ProtectedSitesCard({ admin }: { readonly admin: boolean }) {
  const [loaded, setLoaded] = useState<ProtectedSiteSettings | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const load = useCallback(() => {
    setFailure(null);
    getProtectedSites().then(setLoaded, setFailure);
  }, []);
  useEffect(load, [load]);

  return (
    <Card sx={cardSx} data-testid="protected-sites">
      <Typography component="h3" sx={{ ...TYPE.section }}>Protected sites</Typography>
      <Typography sx={{ ...TYPE.body }}>
        A rule change job warns about rules whose source or destination lies inside these networks, for example of a standby data centre.
      </Typography>
      {failure ? <StatePanel variant="error" title="The protected sites could not be read" body={errorText(failure)}
        action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />
        : !loaded?.available_locations ? null
        : <Editor key={loaded.revision} loaded={loaded} admin={admin} onSaved={setLoaded} />}
    </Card>
  );
}
