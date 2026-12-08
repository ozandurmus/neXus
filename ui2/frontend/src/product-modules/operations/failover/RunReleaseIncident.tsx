import { useCallback, useEffect, useRef, useState } from "react";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { listFailoverIncidents, type CpFailoverRunDetail, type CpFailoverUnit, type FailoverIncidents } from "../../../auth/adminApi";
import type { SharedIncidents } from "../FailoverIncidentsPanel";
import { ReleaseIncidentDialog } from "./ReleaseIncidentDialog";

/**
 * Contract section 4.3 (docs/design/CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md): after RETURN_VERIFIED (the resume is DONE) or after
 * RESUME_MEMBER_NOT_DOWN, the run view offers "Release incident". A run stopped in any other way keeps its incident open by design.
 */
export const releasableOutcome = (run: CpFailoverRunDetail) => {
  const resume = run.resume;
  if (!resume || run.kind === "READINESS") return false;
  return resume.state === "DONE" || (resume.state === "STOPPED" && (resume.message ?? resume.outcome) === "RESUME_MEMBER_NOT_DOWN");
};

/** The vendors whose stopped run is released from the run view on the run's own open incident, not on a Check Point resume. */
export const runIncidentVendor = (vendor: string | undefined) => vendor === "fortinet" || vendor === "palo_alto";

/**
 * Whether the run view may offer "Release incident" for this run (before the incidents read and the role are consulted).
 * Check Point: the contract section 4.3 rule above, unchanged (an absent vendor is Check Point, as everywhere else on this
 * screen). FortiGate and Palo Alto (FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md, FAILOVER_EXECUTION_PAN_CONTRACT.md):
 * a STOPPED run that may have sent something and still carries an incident. Cisco ASA never starts a run; any other vendor is
 * not offered anything. A masked session is never offered it.
 */
export const releaseOffered = (run: CpFailoverRunDetail, unit: Pick<CpFailoverUnit, "masked"> & { vendor?: string }): boolean => {
  if (unit.masked === true) return false;
  const vendor = unit.vendor ?? "check_point";
  if (vendor === "check_point") return releasableOutcome(run);
  if (!runIncidentVendor(vendor)) return false;
  return run.state === "STOPPED" && run.kind !== "READINESS" && run.mutationPossible !== false && Boolean(run.incidentRef);
};

/**
 * "Release incident" on a stopped run. Drawn only for a security_admin session (`canRelease` on the incidents read) while the
 * run's incident (its reference is the run id) is still open, never for a masked session. `shared`: a screen's own read of the
 * incidents, when it hands one down; otherwise this reads once. After a release the run and the incidents are read again.
 */
export function RunReleaseIncident({ run, unit, onChanged, shared }: { run: CpFailoverRunDetail; unit: CpFailoverUnit; onChanged?: () => void; shared?: SharedIncidents }) {
  const eligible = releaseOffered(run, unit);
  const [own, setOwn] = useState<FailoverIncidents | null>(null);
  const [open, setOpen] = useState(false);
  const read = useCallback(async () => {
    try { setOwn(await listFailoverIncidents()); } catch { setOwn(null); }
  }, []);
  // run.incidentRef is cleared by a release: read again when it changes so a release made elsewhere never leaves a stale button.
  useEffect(() => { if (eligible && !shared) void read(); }, [eligible, shared, read, run.incidentRef]);
  const data: FailoverIncidents | null = shared ? shared.data : own;
  const incidentOpen = Array.isArray(data?.incidents) && data.incidents.some(i => i.incidentRef === run.runId);
  // A screen's shared read can be older than the run: when the run says the incident is open and the read does not (or the
  // reverse), read again once per run.incidentRef value. Depends on `shared.reload`, never on the `shared` object itself.
  const reload = shared?.reload;
  const sharedLoaded = Boolean(shared && shared.data);
  const disagrees = Boolean(run.incidentRef) !== incidentOpen;
  const reconciledFor = useRef<string | null>(null);
  useEffect(() => {
    if (!eligible || !reload || !sharedLoaded) { reconciledFor.current = null; return; }
    if (!disagrees) return;
    const key = String(run.incidentRef ?? "");
    if (reconciledFor.current === key) return;
    reconciledFor.current = key;
    reload();
  }, [eligible, reload, sharedLoaded, disagrees, run.incidentRef]);
  if (!eligible || !incidentOpen) return null;
  if (data?.canRelease !== true) {
    // Check Point keeps its silence for a reader who cannot release; FortiGate and Palo Alto say why there is no button.
    return runIncidentVendor(unit.vendor) && data
      ? <Typography variant="body2" data-run-release-role-note>{data.roleNote ?? "Only a security_admin can release a failover incident."}</Typography> : null;
  }
  return <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }} data-run-release-incident>
    <M3Button emphasis="outlined" onClick={() => setOpen(true)}>Release incident</M3Button>
    {runIncidentVendor(unit.vendor) && <Typography variant="caption" data-run-release-words>
      Release clears the quarantine on this unit. It sends nothing to a device; nothing is resent.</Typography>}
    <ReleaseIncidentDialog target={open ? { incidentRef: run.runId, unitLabel: unit.maskedName ?? unit.virtual_system ?? unit.cluster_member_ref } : null}
      onClose={() => setOpen(false)} onReleased={async () => { if (shared) shared.reload(); else await read(); onChanged?.(); }} />
  </Stack>;
}
