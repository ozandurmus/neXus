import { useCallback, useEffect, useState } from "react";
import { PRODUCT_NAME } from "../../brand/product";
import Collapse from "@mui/material/Collapse";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import LinearProgress from "@mui/material/LinearProgress";
import Stack from "@mui/material/Stack";
import Skeleton from "@mui/material/Skeleton";
import Tooltip from "@mui/material/Tooltip";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { Stamp } from "../../ui-kit/PresentedText";
import { artefactClassLabel, vendorLabel } from "../../ui-kit/presenters";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { getSystemPods, getSystemStorage, type PodStatusView, type PodsView, type StorageView } from "../../auth/adminApi";
import { SecurityScanCard } from "./SecurityScanCard";
import { failedLatestRuns, platformHealth, podRoles, type PodRole } from "../PlatformHealthIndicator";
import { useEngineeringSurfaces } from "../actionAccess";

export function formatBytes(value: number | null | undefined): string {
  if (value === null || value === undefined) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let v = value;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v >= 100 || i === 0 ? Math.round(v).toLocaleString("en-US") : v.toFixed(1)} ${units[i]}`;
}

function age(startedAt: string | null): string {
  if (!startedAt) return "—";
  const s = Math.max(0, (Date.now() - new Date(startedAt).getTime()) / 1000);
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h`;
  return `${Math.floor(s / 86400)} d`;
}

function Usage({ used, limit, format }: { readonly used: number | null; readonly limit: number | null; readonly format: (n: number) => string }) {
  if (used === null) return <Typography variant="body2" color="text.secondary">—</Typography>;
  const pct = limit ? Math.min(100, Math.round((100 * used) / limit)) : null;
  return (
    <Box sx={{ minWidth: 150 }}>
      <Typography variant="body2" sx={{ fontFamily: "monospace", fontSize: 12 }}>
        {format(used)}{limit ? ` / ${format(limit)}` : ""}{pct !== null ? ` · ${pct}%` : ""}
      </Typography>
      {pct !== null && <LinearProgress variant="determinate" value={pct} color={pct >= 85 ? "error" : pct >= 65 ? "warning" : "primary"} sx={{ height: 4, borderRadius: 2 }} />}
    </Box>
  );
}

/** Administration › Platform status: the product's own pods (a read-only top) and how much space its evidence takes. */
/** What the pod is, in the words of the health rule (2026-11-14): only a service pod or a CronJob's latest run can turn the light. */
function roleLabel(role: PodRole | undefined): string {
  if (!role || role.kind === "service") return "Service";
  if (role.kind === "one-off") return "One-off job";
  return `${role.run.cronJob}, ${role.latest ? "latest run" : "older run"}`;
}

/** The state chip: red only where the pod counts against the top-bar light; a finished pod that does not count is grey. */
function stateTone(p: PodStatusView, role: PodRole | undefined, failedLatest: ReadonlySet<string>): "ok" | "neutral" | "bad" {
  if (p.state === "Running") return "ok";
  if (role?.kind === "cron-run") return failedLatest.has(role.run.job) ? "bad" : "neutral";
  if (role?.kind === "one-off" || p.phase === "Succeeded" || p.phase === "Failed") return "neutral";
  return "bad";
}

export function SystemStatusPanel() {
  // Engineering surfaces (PO 2026-12-07): the CI scan card, the scheduled and one-off pods and the failed-run notes are for
  // the aiview persona alone. The server also sends a customer role only the long-running service pods.
  const engineering = useEngineeringSurfaces();
  const [observedAt, setObservedAt] = useState<string | null>(null);
  const [pods, setPods] = useState<PodsView | null>(null);
  const [storage, setStorage] = useState<StorageView | null>(null);
  const [error, setError] = useState<string | null>(null);
  // Storage first; the pod table is engineering detail, so it sits behind a disclosure (UI review 2026-10-18, F-20).
  const [podsOpen, setPodsOpen] = useState(false);

  const load = useCallback(() => {
    Promise.all([getSystemPods(), getSystemStorage()])
      .then(([p, s]) => { setPods(p); setStorage(s); setError(null); setObservedAt(new Date().toISOString()); })
      .catch((e) => setError(e instanceof Error ? e.message : `System status could not be read (status ${(e as { status?: number }).status ?? "?"})`));
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 15000);
    return () => clearInterval(t);
  }, [load]);

  if (error) return <Alert severity="error">{error}</Alert>;
  if (!pods || !storage) return <Stack spacing={2} data-testid="system-status-loading" aria-busy="true">
    <Skeleton variant="rounded" height={120} /><Skeleton variant="rounded" height={220} /><Skeleton variant="rounded" height={64} />
  </Stack>;

  const roles = podRoles(pods.pods);
  const failedRuns = engineering ? failedLatestRuns(pods.pods, roles) : [];
  const failedLatest = new Set(failedRuns.map((run) => run.job));
  const health = platformHealth({ pods });
  const oneOff = pods.pods.filter((p) => roles.get(p.name)?.kind === "one-off").length;
  const backupStored = storage.backups.reduce((s, r) => s + r.stored_bytes, 0);
  const backupCount = storage.backups.reduce((s, r) => s + r.artefacts, 0);
  const vol = storage.artefact_volume;

  const disk = pods.disk;
  const fullVolumes = (disk?.volumes ?? []).filter((v) => v.level === "warning" || v.level === "critical");

  return (
    <Stack spacing={2}>
      {disk && fullVolumes.length > 0 && (
        <Alert severity={disk.level === "critical" ? "error" : "warning"} data-disk-headroom={disk.level} data-status-alert="operational">
          {`Disk ${disk.level === "critical" ? "critical" : "warning"}: ${fullVolumes.map((v) => `${v.name} ${v.used_percent}% used (${v.level})`).join(", ")}. Thresholds: warning ${disk.thresholds.warning_percent}%, critical ${disk.thresholds.critical_percent}%.`}
        </Alert>
      )}
      {engineering && <SecurityScanCard />}
      <Card sx={{ p: 2, boxShadow: "none", borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}` }}>
        <Typography variant="overline" sx={{ color: m3.onSurfaceVar }}>Storage</Typography>
        <Typography variant="h6" sx={{ fontWeight: 600, mt: -0.5, mb: 1.5 }}>What the evidence takes</Typography>
        {(vol.quota_exceeded || vol.near_limit) && vol.quota_bytes !== undefined && (
          <Alert severity={vol.quota_exceeded ? "error" : "warning"} data-status-alert="operational" sx={{ mb: 1.5 }} title={vol.warning ?? undefined}>
            {vol.quota_exceeded
              ? `The artefact store is full: ${formatBytes(vol.used_bytes)} of its ${formatBytes(vol.quota_bytes)} quota. New backups and collections are refused until retention frees space or the quota is raised. Nothing is deleted automatically.`
              : `The artefact store is at ${vol.usage_percent ?? "?"}% of its quota (${formatBytes(vol.used_bytes)} of ${formatBytes(vol.quota_bytes)}). New writes are refused at 100%; nothing is deleted automatically.`}
          </Alert>
        )}
        <Box sx={{ display: "grid", gap: 1.5, gridTemplateColumns: "repeat(auto-fill, minmax(210px, 1fr))", mb: 2 }}>
          {[
            ["Backups (encrypted)", formatBytes(backupStored), `${backupCount.toLocaleString("en-US")} archives`],
            ["Configuration evidence", formatBytes(storage.configuration.stored_bytes), `${storage.configuration.artefacts.toLocaleString("en-US")} reads · ${formatBytes(storage.configuration.text_in_database_bytes)} text in the database`],
            ["Database", formatBytes(storage.database_bytes), "PostgreSQL, all tables"],
            ["Artefact volume free", formatBytes(vol.usable_bytes), vol.total_bytes ? `of ${formatBytes(vol.total_bytes)}${typeof vol.used_percent === "number" ? ` · ${vol.used_percent}% used` : ""}` : "", vol.note ?? ""],
            ...(vol.quota_bytes !== undefined
              ? [["Artefact store quota", `${vol.usage_percent ?? 0}%`, `${formatBytes(vol.used_bytes)} of ${formatBytes(vol.quota_bytes)} · writes refused when full`]]
              : []),
          ].map(([label, value, note, info]) => (
            <Box key={label} sx={{ p: 1.5, borderRadius: "12px", border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLow }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar, letterSpacing: "0.06em" }}>{label.toUpperCase()}
                {info ? <Tooltip title={info}><span aria-label={`About ${label}`} role="img" data-testid="storage-info" style={{ marginLeft: 6, cursor: "help" }}>ⓘ</span></Tooltip> : null}
              </Typography>
              <Typography variant="h5" sx={{ fontWeight: 600 }}>{value}</Typography>
              <Typography variant="caption" color="text.secondary">{note}</Typography>
            </Box>
          ))}
        </Box>
        <Table size="small">
          <TableHead>
            <TableRow>{["VENDOR", "KIND", "ARCHIVES", "DEVICES", "STORED", "ORIGINAL", "OLDEST", "NEWEST"].map((h) => <TableCell key={h} sx={{ fontSize: 11, letterSpacing: "0.06em" }}>{h}</TableCell>)}</TableRow>
          </TableHead>
          <TableBody>
            {storage.backups.map((b) => (
              <TableRow key={`${b.vendor}-${b.class}`}>
                <TableCell title={b.vendor}>{vendorLabel(b.vendor)}</TableCell>
                <TableCell title={b.class}>{artefactClassLabel(b.class)}</TableCell>
                <TableCell>{b.artefacts.toLocaleString("en-US")}</TableCell>
                <TableCell>{b.devices.toLocaleString("en-US")}</TableCell>
                <TableCell sx={{ fontFamily: "monospace" }}>{formatBytes(b.stored_bytes)}</TableCell>
                <TableCell sx={{ fontFamily: "monospace" }}>{formatBytes(b.original_bytes)}</TableCell>
                <TableCell><Stamp at={b.oldest} age={false} /></TableCell>
                <TableCell><Stamp at={b.newest} age={false} /></TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {storage.top_devices.length > 0 && (
          <>
            <Typography variant="subtitle2" sx={{ mt: 2, mb: 0.5 }}>Largest backup footprint</Typography>
            <Table size="small">
              <TableBody>
                {storage.top_devices.map((d) => (
                  <TableRow key={d.device_id}>
                    <TableCell sx={{ fontWeight: 600, fontSize: 12.5 }}>{d.hostname ?? d.device_id}</TableCell>
                    <TableCell>{d.artefacts.toLocaleString("en-US")} archives</TableCell>
                    <TableCell sx={{ fontFamily: "monospace" }}>{formatBytes(d.stored_bytes)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </>
        )}
      </Card>
      <Card sx={{ p: 2, boxShadow: "none", borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}` }}>
        <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", mb: 1 }}>
          <Box>
            <Typography variant="overline" sx={{ color: m3.onSurfaceVar }}>Service view · observed {observedAt ? formatStamp(observedAt) : "UNKNOWN"} · refreshes every 15 s</Typography>
            <Typography variant="h6" sx={{ fontWeight: 600, mt: -0.5 }}>Service pods ({pods.available ? pods.pods.length.toLocaleString("en-US") : "UNKNOWN"})</Typography>
          </Box>
          <Box sx={{ display: "flex", gap: 1 }}>
            <M3Button emphasis="text" onClick={load}>Refresh</M3Button>
            {pods.available && <M3Button emphasis="outlined" onClick={() => setPodsOpen((open) => !open)}>
              {podsOpen ? "Hide service pods" : `Show service pods (${pods.pods.length})`}</M3Button>}
          </Box>
        </Box>
        {/* The top bar's light, with its reason, so the page explains it (the same rule, PlatformHealthIndicator.tsx). */}
        {pods.available && health && (
          <Box data-testid="platform-health-summary" sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap", mb: 1 }}>
            <StatusChip tone={health.state === "ok" ? "ok" : "bad"} label={`${PRODUCT_NAME} ${health.state === "ok" ? "OK" : health.state}`} dense />
            <Typography variant="body2">{health.reason}</Typography>
            {engineering && oneOff > 0 && <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
              {oneOff} one-off job {oneOff === 1 ? "pod is" : "pods are"} listed below; one-off jobs and scheduled runs do not change the status.
            </Typography>}
            {engineering && failedRuns.length > 0 && <Typography variant="body2" data-testid="failed-scheduled-runs" sx={{ color: m3.onSurfaceVar }}>
              {`The latest scheduled run of ${failedRuns[0].cronJob} failed (${failedRuns[0].job})${failedRuns.length > 1 ? ` and ${failedRuns.length - 1} other${failedRuns.length > 2 ? "s" : ""}` : ""}; this does not change the status.`}
            </Typography>}
          </Box>
        )}
        {!pods.available && <Alert severity="warning" data-status-alert="operational">{pods.reason}</Alert>}
        {(pods.quarantined_by_role ?? pods.modules ?? []).filter((row, index, rows) => row.quarantined_permits > 0
          && rows.findIndex((other) => other.owner === row.owner) === index).map((row) => (
          <Alert key={row.owner} severity="warning" data-status-alert="operational" sx={{ mb: 1 }}>
            {row.owner}: {row.quarantined_permits} quarantined permits or task leases. Collection and deployment drain may be blocked.
          </Alert>
        ))}
        {pods.metrics_note && <Alert severity="info" sx={{ mb: 1 }}>{pods.metrics_note}</Alert>}
        {pods.available && (
          <Collapse in={podsOpen} unmountOnExit>
          <Table size="small">
            <TableHead>
              <TableRow>
                {["POD", "WHAT", "STATE", "READY", "RESTARTS", "AGE", "CPU", "MEMORY", "IMAGE"].map((h) => <TableCell key={h} sx={{ fontSize: 11, letterSpacing: "0.06em" }}>{h}</TableCell>)}
              </TableRow>
            </TableHead>
            <TableBody>
              {pods.pods.map((p) => (
                <TableRow key={p.name} hover>
                  <TableCell sx={{ fontWeight: 600, fontSize: 12.5 }}>{p.name}</TableCell>
                  <TableCell sx={{ fontSize: 12.5 }}>{roleLabel(roles.get(p.name))}</TableCell>
                  <TableCell><StatusChip tone={stateTone(p, roles.get(p.name), failedLatest)} label={p.state} dense /></TableCell>
                  <TableCell>{p.ready}</TableCell>
                  <TableCell>{p.restarts > 0 ? <StatusChip tone="warn" label={String(p.restarts)} dense /> : "0"}</TableCell>
                  <TableCell>{age(p.started_at)}</TableCell>
                  <TableCell><Usage used={p.cpu_millicores} limit={p.cpu_limit_millicores} format={(n) => (n > 0 && n < 1 ? "<1m" : n === 0 ? "<1m" : `${n}m`)} /></TableCell>
                  <TableCell><Usage used={p.memory_bytes} limit={p.memory_limit_bytes} format={formatBytes} /></TableCell>
                  <TableCell sx={{ fontFamily: "monospace", fontSize: 11, color: m3.onSurfaceVar }}>{p.image_digest ?? "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          </Collapse>
        )}
      </Card>

    </Stack>
  );
}
