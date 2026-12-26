import { useCallback, useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Checkbox from "@mui/material/Checkbox";
import Dialog from "@mui/material/Dialog";
import DialogActions from "@mui/material/DialogActions";
import DialogContent from "@mui/material/DialogContent";
import DialogTitle from "@mui/material/DialogTitle";
import FormControlLabel from "@mui/material/FormControlLabel";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import {
  getManagerReads, pauseManagerReads, resumeManagerReads, type ManagerReadsState, type ManagerReadsTarget, type PausedManager,
} from "../auth/adminApi";
import { PLANE_COLLECT, ROLE_REFUSAL, useRoleAllows } from "../ui-kit/gateContext";
import { plural } from "../ui-kit/plural";
import { actorLabel } from "../ui-kit/presenters";
import { formatStamp } from "../ui-kit/time";
import { m3 } from "../theme/m3Theme";

/**
 * Reads of a manager: paused or running (V458). One control and one quiet notice, shared by the manager's device page, the
 * Devices list, Health and the policy list. A state that cannot be read is said to be UNKNOWN, never shown as running.
 * The buttons are shown to the Admin and Operations planes; the service decides (security_admin, operation_admin).
 */

const CHANGED = "manager-reads-changed";
/** Paused managers named in one notice before "+N more". */
const MAX_LISTED = 5;
const REASON_MIN = 5;
const REASON_MAX = 500;

export type ManagerReadsLoad =
  | { readonly state: "loading" }
  | { readonly state: "ok"; readonly value: ManagerReadsState }
  | { readonly state: "restricted" }
  | { readonly state: "failed" };

export function useManagerReads(enabled = true): ManagerReadsLoad {
  const [load, setLoad] = useState<ManagerReadsLoad>({ state: "loading" });
  const [tick, setTick] = useState(0);
  useEffect(() => {
    const changed = () => setTick((n) => n + 1);
    window.addEventListener(CHANGED, changed);
    return () => window.removeEventListener(CHANGED, changed);
  }, []);
  useEffect(() => {
    if (!enabled) return;
    let cancelled = false;
    Promise.resolve()
      .then(() => getManagerReads())
      .then((value) => {
        if (!cancelled) setLoad(Array.isArray(value?.paused) ? { state: "ok", value } : { state: "failed" });
      })
      .catch((e: unknown) => {
        if (!cancelled) setLoad({ state: (e as { status?: number } | null)?.status === 403 ? "restricted" : "failed" });
      });
    return () => { cancelled = true; };
  }, [enabled, tick]);
  return load;
}

const nameOf = (m: PausedManager) => m.hostname?.trim() || m.device_id.slice(0, 8);
const sinceWords = (m: PausedManager) => `Reads paused since ${formatStamp(m.paused_at)} by ${actorLabel(m.paused_by).label}`;

function refusalWords(e: unknown): string {
  const error = e as { status?: number; body?: { message?: string; error?: string; code?: string } } | null;
  if (error?.status === 403) return ROLE_REFUSAL;
  return error?.body?.message ?? error?.body?.error ?? error?.body?.code ?? "The request failed.";
}

const QUIET = { border: `1px solid ${m3.outlineVar}`, borderRadius: "10px", bgcolor: m3.scLow, px: 1.5, py: 1 } as const;

function Unreadable() {
  return (
    <Box sx={QUIET} data-testid="manager-reads-unknown">
      <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar }}>Whether manager reads are paused is UNKNOWN: the state could not be read.</Typography>
    </Box>
  );
}

function PausedLines({ manager, named }: { readonly manager: PausedManager; readonly named?: boolean }) {
  return (
    <Box data-testid="manager-reads-paused">
      <Typography sx={{ fontSize: 13, fontWeight: 600, color: m3.onSurface }}>
        {named ? `${nameOf(manager)}: ` : ""}{sinceWords(manager)}
      </Typography>
      {manager.reason && <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>Reason: {manager.reason}</Typography>}
      {manager.reminder && (
        <Typography data-testid="manager-reads-reminder" sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>
          Reminder: paused for more than 24 hours. Nothing is read from this manager until someone resumes it.
        </Typography>
      )}
    </Box>
  );
}

function PauseDialog({ title, target, onClose }: { readonly title: string; readonly target: ManagerReadsTarget; readonly onClose: () => void }) {
  const [reason, setReason] = useState("");
  const [cancelRunning, setCancelRunning] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const length = reason.trim().length;
  const usable = length >= REASON_MIN && length <= REASON_MAX;
  const submit = () => {
    setBusy(true);
    setError(null);
    pauseManagerReads(target, reason.trim(), cancelRunning)
      .then(() => { window.dispatchEvent(new Event(CHANGED)); onClose(); })
      .catch((e: unknown) => { setBusy(false); setError(refusalWords(e)); });
  };
  return (
    <Dialog open onClose={() => !busy && onClose()} fullWidth maxWidth="xs">
      <DialogTitle>{title}</DialogTitle>
      <DialogContent>
        <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar, mb: 1 }}>
          Every read of the manager stops until it is resumed: policy, discovery, inventory, configuration, health, backup and
          logs. Reads of the gateways themselves continue, and no schedule or backup switch is changed.
        </Typography>
        <TextField label="Reason" value={reason} onChange={(e) => setReason(e.target.value)} fullWidth multiline minRows={2} margin="dense"
          autoFocus helperText={`${REASON_MIN} to ${REASON_MAX} characters`} error={length > REASON_MAX} />
        <FormControlLabel label="Cancel running jobs on the manager too"
          control={<Checkbox checked={cancelRunning} onChange={(e) => setCancelRunning(e.target.checked)} />} />
        {error && <Typography role="alert" sx={{ fontSize: 13, color: m3.error }}>{error}</Typography>}
      </DialogContent>
      <DialogActions>
        <Button onClick={onClose} disabled={busy}>Close</Button>
        <Button variant="contained" onClick={submit} disabled={busy || !usable}>Pause reads</Button>
      </DialogActions>
    </Dialog>
  );
}

function useResume(target: ManagerReadsTarget) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const resume = useCallback((after?: () => void) => {
    setBusy(true);
    setError(null);
    resumeManagerReads(target)
      .then(() => { window.dispatchEvent(new Event(CHANGED)); setBusy(false); after?.(); })
      .catch((e: unknown) => { setBusy(false); setError(refusalWords(e)); });
  }, [target]);
  return { busy, error, resume };
}

/** The manager's device page: the notice when paused, and the one switch. */
export function ManagerReadsDeviceControl({ deviceId }: { readonly deviceId: string }) {
  const load = useManagerReads();
  const canChange = useRoleAllows(PLANE_COLLECT);
  const [pausing, setPausing] = useState(false);
  const { busy, error, resume } = useResume({ device_id: deviceId });
  if (load.state === "loading" || load.state === "restricted") return null;
  if (load.state === "failed") return <Unreadable />;
  const paused = load.value.paused.find((m) => m.device_id === deviceId);
  if (!paused && !canChange) return null;
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 0.5 }} data-testid="manager-reads-control">
      <Box sx={{ ...(paused ? QUIET : {}), display: "flex", justifyContent: paused ? "space-between" : "flex-end", alignItems: "center", gap: 1.5, flexWrap: "wrap" }}>
        {paused && <PausedLines manager={paused} />}
        {canChange && (paused
          ? <Button variant="outlined" size="small" disabled={busy} onClick={() => resume()}>Resume reads</Button>
          : <Button variant="outlined" size="small" onClick={() => setPausing(true)}>Pause reads of this manager</Button>)}
      </Box>
      {error && <Typography role="alert" sx={{ fontSize: 13, color: m3.error }}>{error}</Typography>}
      {pausing && <PauseDialog title="Pause reads of this manager" target={{ device_id: deviceId }} onClose={() => setPausing(false)} />}
    </Box>
  );
}

/** The paused managers in words; a list longer than {@link MAX_LISTED} says how many more. */
function PausedList({ paused }: { readonly paused: readonly PausedManager[] }) {
  return (
    <>
      {paused.slice(0, MAX_LISTED).map((m) => <PausedLines key={m.device_id} manager={m} named />)}
      {paused.length > MAX_LISTED && (
        <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>+{plural(paused.length - MAX_LISTED, "more paused manager", "more paused managers")}</Typography>
      )}
    </>
  );
}

const ALL: ManagerReadsTarget = { all: true };

/**
 * The Devices list: the paused managers, named; with `actions` (the list is showing managers) "Pause all managers" and
 * "Resume all managers". `present` is false for a list without any management server: nothing is asked then.
 */
export function ManagerReadsFleetControl({ present, actions }: { readonly present: boolean; readonly actions: boolean }) {
  const load = useManagerReads(present);
  const roleAllowed = useRoleAllows(PLANE_COLLECT);
  const canChange = actions && roleAllowed;
  const [dialog, setDialog] = useState<"pause" | "resume" | null>(null);
  const { busy, error, resume } = useResume(ALL);
  if (load.state === "loading" || load.state === "restricted") return null;
  if (load.state === "failed") return <Unreadable />;
  const { paused, managers_total: total } = load.value;
  if (total === 0 || (paused.length === 0 && !canChange)) return null;
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 0.5 }} data-testid="manager-reads-fleet">
      <Box sx={{ ...(paused.length > 0 ? QUIET : {}), display: "flex", justifyContent: paused.length > 0 ? "space-between" : "flex-end", alignItems: "flex-start", gap: 1.5, flexWrap: "wrap" }}>
        {paused.length > 0 && (
          <Box>
            <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar }}>
              Reads paused on {paused.length} of {plural(total, "manager", "managers")}. Their last read gets older until resumed; that is the pause, not a fault.
            </Typography>
            <PausedList paused={paused} />
          </Box>
        )}
        {canChange && (
          <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap" }}>
            {paused.length < total && <Button variant="outlined" size="small" onClick={() => setDialog("pause")}>Pause all managers</Button>}
            {paused.length > 0 && <Button variant="outlined" size="small" onClick={() => setDialog("resume")}>Resume all managers</Button>}
          </Box>
        )}
      </Box>
      {dialog === "pause" && <PauseDialog title="Pause all managers" target={ALL} onClose={() => setDialog(null)} />}
      {dialog === "resume" && (
        <Dialog open onClose={() => !busy && setDialog(null)} fullWidth maxWidth="xs">
          <DialogTitle>Resume all managers</DialogTitle>
          <DialogContent>
            <Typography sx={{ fontSize: 13 }}>Reads of {plural(paused.length, "paused manager", "paused managers")} start again as their schedules say.</Typography>
            {error && <Typography role="alert" sx={{ fontSize: 13, color: m3.error }}>{error}</Typography>}
          </DialogContent>
          <DialogActions>
            <Button onClick={() => setDialog(null)} disabled={busy}>Close</Button>
            <Button variant="contained" disabled={busy} onClick={() => resume(() => setDialog(null))}>Resume reads</Button>
          </DialogActions>
        </Dialog>
      )}
    </Box>
  );
}

/** Health and the policy list: the paused managers, read-only. Nothing is shown when every manager is running. */
export function ManagerReadsNotice() {
  const load = useManagerReads();
  if (load.state === "failed") return <Unreadable />;
  if (load.state !== "ok" || load.value.paused.length === 0) return null;
  return (
    <Box sx={QUIET} data-testid="manager-reads-notice">
      <PausedList paused={load.value.paused} />
    </Box>
  );
}
