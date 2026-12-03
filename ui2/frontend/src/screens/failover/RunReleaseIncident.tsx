import { useCallback, useEffect, useRef, useState } from "react";
import Stack from "@mui/material/Stack";
import { M3Button } from "../../shell/M3Widgets";
import { listFailoverIncidents, type CpFailoverRunDetail, type CpFailoverUnit, type FailoverIncidents } from "../../auth/adminApi";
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

/**
 * "Release incident" on a Check Point run. Drawn only for a security_admin session (`canRelease` on the incidents read) while the
 * run's incident (its reference is the run id) is still open, never for a masked session. `shared`: a screen's own read of the
 * incidents, when it hands one down; otherwise this reads once. After a release the run and the incidents are read again.
 */
export function RunReleaseIncident({ run, unit, onChanged, shared }: { run: CpFailoverRunDetail; unit: CpFailoverUnit; onChanged?: () => void; shared?: SharedIncidents }) {
  const eligible = (unit.vendor ?? "check_point") === "check_point" && unit.masked !== true && releasableOutcome(run);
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
  if (!eligible || data?.canRelease !== true || !incidentOpen) return null;
  return <Stack direction="row" data-run-release-incident>
    <M3Button emphasis="outlined" onClick={() => setOpen(true)}>Release incident</M3Button>
    <ReleaseIncidentDialog target={open ? { incidentRef: run.runId, unitLabel: unit.maskedName ?? unit.virtual_system ?? unit.cluster_member_ref } : null}
      onClose={() => setOpen(false)} onReleased={async () => { if (shared) shared.reload(); else await read(); onChanged?.(); }} />
  </Stack>;
}
