import { useCallback, useEffect, useState } from "react";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import { M3Button } from "../../ui-kit/M3Widgets";
import { m3 } from "../../theme/m3Theme";
import { vendorLabel } from "../../ui-kit/presenters";
import { failoverVendorLabel } from "./failover/failoverRowModel";
import { formatStamp } from "../../ui-kit/time";
import { incidentReasonWords } from "../../ui-kit/failoverStopWords";
import { ReleaseIncidentDialog } from "./failover/ReleaseIncidentDialog";
import { listFailoverIncidents, type FailoverIncident, type FailoverIncidents } from "../../auth/adminApi";

/** A known failover vendor keeps its failover display name; any other id is shown as it came, never as Check Point. */
const incidentVendorLabel = (vendor: string) => ["cisco_asa", "fortinet", "palo_alto", "check_point"].includes(vendor.trim()) ? failoverVendorLabel(vendor.trim()) : vendorLabel(vendor);

/**
 * Open failover incidents and estate-wide unresolved sends (PO decision 2026-10-20 item 1). Every reader sees
 * them; only a security_admin session is offered "Release incident", with a mandatory reason. The actor is the
 * server-side session, so the dialog sends the reason and nothing else.
 */
export type SharedIncidents = { data: FailoverIncidents | null; reload: () => void;
  /** The read failed (as opposed to not answered yet): `data` is null and nothing may be read as "no incident". */ failed?: boolean };
/**
 * `shared`: the screen's one read of the incidents, handed to every panel so a page makes one read, not one per panel. Without
 * it (another screen mounting the failover panel on its own) the panel reads for itself.
 */
export function FailoverIncidentsPanel({ clusterId, onReleased, shared }: { clusterId?: string; onReleased?: () => void; shared?: SharedIncidents }) {
  const [own, setData] = useState<FailoverIncidents | null>(null);
  const data = shared ? shared.data : own;
  const [target, setTarget] = useState<FailoverIncident | null>(null);
  const refresh = useCallback(async () => {
    try {
      const value = await listFailoverIncidents();
      setData({ canRelease: value?.canRelease === true, roleNote: value?.roleNote ?? null,
        incidents: Array.isArray(value?.incidents) ? value.incidents : [] });
    } catch { setData(null); }
  }, []);
  useEffect(() => { if (!shared) void refresh(); }, [refresh, shared]);
  // A unit is blocked by its own incidents and by any send that fences the whole estate.
  const shown = (data?.incidents ?? []).filter(i => !clusterId || i.clusterId === clusterId || i.blocksEstate);
  const unreadable = Boolean(shared?.failed) && data === null;
  if (unreadable) return <Typography role="status" data-incidents-failed variant="body2" sx={{ px: 1.5, py: 1, borderRadius: 1, bgcolor: m3.warningContainer, color: m3.onWarningContainer }}>
    Open incidents could not be read, so no cluster is shown as ready to fail over. <M3Button emphasis="text" onClick={() => shared?.reload()}>Retry</M3Button></Typography>;
  if (shown.length === 0) return null;
  return <Stack spacing={1} aria-label="Failover incidents">
    {shown.map(incident => <Card key={incident.incidentRef} sx={{ p: 2, bgcolor: m3.scLow }} role="group"
      aria-label={`Failover incident ${incident.incidentRef}`}>
      <Typography variant="subtitle2" color="error">
        Failover incident · {incident.maskedName ?? incident.cluster_member_ref}{incident.vendor?.trim() ? ` · ${incidentVendorLabel(incident.vendor)}` : ""}
      </Typography>
      <Typography variant="body2">
        {incident.incidentActive ? "Incident open: no failover on this unit or its members until it is released."
          : "Unresolved send: the outcome of a device write was never observed."}
        {incident.blocksEstate ? ` Blocks every failover in the estate (${incident.unresolvedSends} unresolved send${incident.unresolvedSends === 1 ? "" : "s"}).` : ""}
      </Typography>
      <Typography variant="caption" data-incident-reason-line>Reason: <span title={incident.reason}>{incidentReasonWords(incident.reason)}</span>
        {!incidentReasonWords(incident.reason).includes(incident.reason) && <span> · {incident.reason}</span>} · Opened: {formatStamp(incident.openedAt)} · Incident: {incident.incidentRef}</Typography>
      {data?.canRelease
        ? <Stack direction="row" sx={{ mt: 1 }}><M3Button emphasis="outlined"
            onClick={() => setTarget(incident)}>Release incident</M3Button></Stack>
        : <Typography variant="body2" sx={{ mt: 1 }}>{data?.roleNote ?? "Only a security_admin can release a failover incident."}</Typography>}
    </Card>)}
    <ReleaseIncidentDialog target={target ? { incidentRef: target.incidentRef, unitLabel: target.maskedName ?? target.cluster_member_ref } : null}
      onClose={() => setTarget(null)} onReleased={async () => { if (shared) shared.reload(); else await refresh(); onReleased?.(); }} />
  </Stack>;
}
