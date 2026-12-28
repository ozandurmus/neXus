/** The extra protected networks of rule change jobs; the protected sites are chosen in the policy schedule settings. */
import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Link from "@mui/material/Link";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import type { ApiError } from "../../auth/apiClient";
import { shellAdminHref } from "../../contracts/links";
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
const SCHEDULES_HREF = shellAdminHref({ tab: "platform", section: "policy-schedules" });

/** The chosen sites, never "none" for a choice that could not be read. */
function chosenWords(loaded: ProtectedSiteSettings): string {
  if (!loaded.locations_readable || !loaded.locations) return "UNKNOWN: the stored choice could not be read.";
  return loaded.locations.length ? loaded.locations.join(", ") : "none chosen.";
}

function Editor({ loaded, admin, onSaved }: {
  readonly loaded: ProtectedSiteSettings; readonly admin: boolean; readonly onSaved: (saved: ProtectedSiteSettings) => void;
}) {
  const [networks, setNetworks] = useState(loaded.extra_networks.join("\n"));
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);

  const save = () => {
    setBusy(true);
    setFailure(null);
    saveProtectedSites(lines(networks), loaded.revision, reason.trim()).then(
      onSaved,
      (error) => setFailure(saveError(error)),
    ).finally(() => setBusy(false));
  };

  return (
    <>
      <Typography sx={{ ...TYPE.body }} data-testid="protected-locations">Protected sites: {chosenWords(loaded)}</Typography>
      <Link href={SCHEDULES_HREF} variant="body2" onClick={(event) => { event.preventDefault(); navigateTo(SCHEDULES_HREF); }}>
        Choose the protected sites in the policy schedule settings
      </Link>
      <Typography sx={{ ...TYPE.label }}>
        {loaded.changed_at ? `Last change: ${loaded.changed_by ?? "UNKNOWN"}, ${formatStamp(loaded.changed_at)} (${loaded.reason ?? ""})`
          : "No extra network has been saved yet."}
      </Typography>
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
        : !loaded?.extra_networks ? null
        : <Editor key={loaded.revision} loaded={loaded} admin={admin} onSaved={setLoaded} />}
    </Card>
  );
}
