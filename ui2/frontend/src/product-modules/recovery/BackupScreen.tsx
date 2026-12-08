import { useGate } from "../../app-shell/JobWindow";
import { PRODUCT_NAME } from "../../brand/product";
import { BackupAttempts, LatestAttemptCell, isFailedAttempt, latestAttemptTime, useLatestBackupAttempts, type LatestAttempt } from "../../shared-domain/BackupAttempts";
import { DeviationChip, ValidationChip, deviationState, isArchiveManifestComplete } from "../../shared-domain/backupWords";
import { BackupStoreQuotaCard } from "./BackupStoreQuotaCard";
import { BackupDeviationCard, MajorDeviationDrawer, MajorDeviationList, majorDeviceIds } from "./BackupDeviationCard";
import { bytesTitle, formatBytes } from "../../ui-kit/bytes";
import { URL_CHANGE_EVENT, urlParam } from "../../app-shell/urlParams";
import { useLocationPathname, useLocationSearch } from "../../ui-kit/locationStore";
import { RecoveryJobsPanel } from "./RecoveryJobsPanel";
import { RECOVERY_ENTRIES, recoveryEntryOf } from "./recoveryEntry";
import { relativeAge } from "../../ui-kit/time";
import { memo, useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import Chip from "@mui/material/Chip";
import Dialog from "@mui/material/Dialog";
import DialogTitle from "@mui/material/DialogTitle";
import DialogContent from "@mui/material/DialogContent";
import DialogActions from "@mui/material/DialogActions";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import IconButton from "@mui/material/IconButton";
import Menu from "@mui/material/Menu";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";
import Alert from "@mui/material/Alert";
import CircularProgress from "@mui/material/CircularProgress";

import Switch from "@mui/material/Switch";
import {
  getBackupDeviations,
  getBackupPolicy,
  getBackupStoreQuotas,
  type BackupStoreQuotas,
  updateBackupPolicy,
  setBackupBaseline,
  collectDeviceBackup,
  compareBackups,
  requestBackupDownloadTicket,
  listBackupEntries,
  listDeviceBackups,
  requestOrphanBackupDelete,
  relistBackupContents,
  listTargetSummaries,
  listFleetBackups,
  requestFleetBackup,
  setBackupTarget,
  targetSummaryAsDevice,
  type DeviceSummary,
  type BackupArchiveListing,
  type BackupArtefact,
  type BackupCompareResult,
  type BackupDeviations,
  type BackupPolicy,
} from "../../auth/adminApi";
import { ScreenHeader, MetricGrid, MetricCard, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { backupFleetCounts, isBackupFleetRow, retentionNote, type BackupFleetCounts } from "./backupCounts";
import { largeBackupFlag, largeBackupTitle, vendorMedianSizes, type LargeBackupFlag } from "./backupSize";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { PLANE_OPERATIONS, ROLE_REFUSAL, useRoleAllows } from "../../app-shell/actionAccess";
import { Icon } from "../../ui-kit/Icon";
import { plural } from "../../ui-kit/plural";
import { VendorBadge } from "../../ui-kit/States";
import { Stamp } from "../../ui-kit/PresentedText";
import { statusWord, vendorLabel } from "../../ui-kit/presenters";
import { TableFooterBar } from "../../ui-kit/DataTable";
import { SortHeaderCell, sortRows, useTableSort, type SortColumn, type TableSort } from "../../ui-kit/tableSort";


import { MONO, m3 } from "../../theme/m3Theme";

export { formatBytes };

export interface BackupDeviceItem {
  readonly deviceId: string;
  readonly name: string;
  readonly ip: string;
  readonly vendor: string;
  readonly role: string;
  readonly lastBackupTime: string;
  readonly backupType: "standard" | "snapshot";
  readonly validationLevel: string;
  readonly deviationState: string;
  readonly sizeBytes: number;
  readonly artefactId: string;
}

/**
 * Folds the artefact rows down to one row per device, keeping the newest artefact.
 *
 * Every displayed field comes from the store. Where the store says nothing -- a device
 * whose vendor or address this view was never given, a deviation never evaluated -- the
 * row says UNKNOWN rather than filling the gap in. A validation level is shown exactly
 * as recorded, never normalised upward: the whole point of the V1-V4 ladder is that
 * "verified" on its own is not a claim anyone may make.
 */
export function toFleetRows(artefacts: readonly BackupArtefact[], nameByDeviceId: ReadonlyMap<string, string> = new Map()): BackupDeviceItem[] {
  const newestByDevice = new Map<string, BackupArtefact>();
  for (const artefact of artefacts) {
    const seen = newestByDevice.get(artefact.device_id);
    if (!seen || artefact.collected_at > seen.collected_at) {
      newestByDevice.set(artefact.device_id, artefact);
    }
  }

  return [...newestByDevice.values()]
    .sort((a, b) => b.collected_at.localeCompare(a.collected_at))
    .map((artefact) => ({
      deviceId: artefact.device_id,
      name: nameByDeviceId.get(artefact.device_id) ?? artefact.device_id,
      ip: "",
      // Product Owner, 2026-09-22: every row read "Check Point" -- the vendor was a constant here.
      // It comes from the artefact manifest now; "unknown" when the API did not carry it.
      vendor: artefact.vendor ?? "unknown",
      role: "",
      lastBackupTime: artefact.collected_at,
      backupType: "standard" as const,
      validationLevel: artefact.validation_level || "UNKNOWN",
      deviationState: deviationState(artefact.deviation_state),
      sizeBytes: artefact.size_bytes,
      artefactId: artefact.artefact_id,
    }));
}

/**
 * A device with an active major configuration deviation (GET /api/v2/backups/deviations) shows the existing
 * `MAJOR DEVIATION` word in the fleet table instead of its archive's byte state; every other row is unchanged.
 */
export function withMajorDeviations(rows: readonly BackupDeviceItem[], deviations: BackupDeviations | null): BackupDeviceItem[] {
  const major = majorDeviceIds(deviations);
  return major.size === 0 ? [...rows] : rows.map((row) => (major.has(row.deviceId) ? { ...row, deviationState: "MAJOR DEVIATION" } : row));
}

/**
 * The one-line headline under the title (UI review 2026-10-18 §4.3): `123 of 130 targets with a stored backup · 02:00
 * daily · 7 without archive · retention 7 d`, from the store counts and the policy the screen already reads; a part
 * not read is UNKNOWN, never 0.
 */
export function backupsHeadline(counts: Pick<BackupFleetCounts, "targets" | "targetsWithArchive" | "targetsWithoutArchive"> | null,
  policy: { readonly schedule_enabled: boolean; readonly backup_retention_days: number } | null): string {
  const targets = counts ? `${counts.targetsWithArchive} of ${counts.targets} targets with a stored backup` : "targets with a stored backup UNKNOWN";
  const schedule = policy ? (policy.schedule_enabled ? "02:00 daily" : "not scheduled") : "schedule UNKNOWN";
  const without = counts ? `${counts.targetsWithoutArchive} without archive` : "without archive UNKNOWN";
  const retention = policy ? `retention ${policy.backup_retention_days} d` : "retention UNKNOWN";
  return `${targets} · ${schedule} · ${without} · ${retention}`;
}

/** A daily schedule is overdue once its last run is older than a day plus the start window and a margin (UI review 2026-11-05, R-03). */
export const SCHEDULE_STALE_HOURS = 26;

/**
 * "Stale · 47 h ago" when the scheduled fleet backup is on and its last run is older than {@link SCHEDULE_STALE_HOURS};
 * null when it is off, never ran (the card says "never") or the stamp is unreadable: no badge is claimed without a stamp.
 */
export function scheduledBackupStaleWords(policy: Pick<BackupPolicy, "schedule_enabled" | "last_scheduled_run_at"> | null, now: Date = new Date()): string | null {
  if (!policy?.schedule_enabled || !policy.last_scheduled_run_at) return null;
  const at = new Date(policy.last_scheduled_run_at).getTime();
  if (Number.isNaN(at) || now.getTime() - at <= SCHEDULE_STALE_HOURS * 3600_000) return null;
  return `Stale · ${relativeAge(policy.last_scheduled_run_at, now)}`;
}

export function BackupScreen() {
  const roleAllowed = useRoleAllows(PLANE_OPERATIONS);
  const [loading, setLoading] = useState(false);
  const [triggeringId, setTriggeringId] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  // Modals state
  const [selectedDeviceDiff, setSelectedDeviceDiff] = useState<BackupDeviceItem | null>(null);
  const [selectedDeviceExport, setSelectedDeviceExport] = useState<BackupDeviceItem | null>(null);
  const [exportReason, setExportReason] = useState("");
  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);
  // V41 archive contents and compare.
  const [contentsFor, setContentsFor] = useState<BackupDeviceItem | null>(null);
  const [contents, setContents] = useState<BackupArchiveListing | null>(null);
  const [contentsFilter, setContentsFilter] = useState("");
  const [contentsError, setContentsError] = useState<string | null>(null);
  const [compareHistory, setCompareHistory] = useState<BackupArtefact[]>([]);
  const [compareOtherId, setCompareOtherId] = useState<string>("");
  const [compareResult, setCompareResult] = useState<BackupCompareResult | null>(null);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [compareBusy, setCompareBusy] = useState(false);
  const [policyOpen, setPolicyOpen] = useState(false);

  // V44: the policy dialog edits the real, audited row; fields are seeded from the last read.
  const [scheduleEnabled, setScheduleEnabled] = useState(false);
  const [dailyCron, setDailyCron] = useState("0 2 * * *");
  const [retentionDays, setRetentionDays] = useState(14);
  const [snapshotDepth, setSnapshotDepth] = useState(4);
  const [policyBusy, setPolicyBusy] = useState(false);
  const [policyError, setPolicyError] = useState<string | null>(null);
  // V44: per-device baseline artefact ids and the History dialog.
  const [baselines, setBaselines] = useState<Record<string, string>>({});
  const [historyFor, setHistoryFor] = useState<BackupDeviceItem | null>(null);
  // V70: removing the backups of a device no longer in neXus
  const [orphanFor, setOrphanFor] = useState<BackupDeviceItem | null>(null);
  const [orphanReason, setOrphanReason] = useState("");
  const [orphanBusy, setOrphanBusy] = useState(false);
  const [orphanError, setOrphanError] = useState<string | null>(null);
  const [history, setHistory] = useState<BackupArtefact[] | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [baselineBusy, setBaselineBusy] = useState<string | null>(null);

  // The fleet list is read from the artefact store. It used to be a hardcoded array,
  // which meant the screen showed three devices with passing validation badges whether
  // or not a single backup existed. An operator reading "V2" for a device that has no
  // backup is the most dangerous error this screen can make, so an empty store now
  // renders as empty and a failed read renders as a failed read.
  const [devices, setDevices] = useState<BackupDeviceItem[]>([]);
  // The device list behind the target counts; null when it could not be read (the card then says UNKNOWN).
  const [fleetDevices, setFleetDevices] = useState<DeviceSummary[] | null>(null);
  const [listError, setListError] = useState<string | null>(null);
  const [listLoaded, setListLoaded] = useState(false);

  const [policy, setPolicy] = useState<BackupPolicy | null>(null);
  const [storeQuotas, setStoreQuotas] = useState<BackupStoreQuotas | null>(null);
  const [deviations, setDeviations] = useState<BackupDeviations | null>(null);
  const fleetRows = useMemo(() => withMajorDeviations(devices, deviations), [devices, deviations]);
  const staleWords = scheduledBackupStaleWords(policy);
  const [deviationsOpen, setDeviationsOpen] = useState(false);
  const [fleetOpen, setFleetOpen] = useState(false);
  const [fleetReason, setFleetReason] = useState("");
  const [fleetBusy, setFleetBusy] = useState(false);
  const [fleetError, setFleetError] = useState<string | null>(null);
  const [targetsVersion, setTargetsVersion] = useState(0);

  const handleFleetBackup = async () => {
    setFleetBusy(true);
    setFleetError(null);
    try {
      const outcome = await requestFleetBackup(fleetReason.trim());
      setSuccessMessage(
        `Fleet backup: ${outcome.admitted} of ${outcome.targets} backup target${outcome.targets === 1 ? "" : "s"} admitted` +
          (outcome.refused > 0 ? ` (${outcome.refused} refused -- see Operations > Jobs).` : "."),
      );
      setFleetOpen(false);
      setFleetReason("");
      void loadFleet();
      setTargetsVersion((v) => v + 1);
    } catch (error) {
      setFleetError(error instanceof Error ? error.message : "Fleet backup could not be requested.");
    } finally {
      setFleetBusy(false);
    }
  };

  const loadFleet = useCallback(async () => {
    try {
      const [response, deviceList] = await Promise.all([
        listFleetBackups(),
        listTargetSummaries().then((r) => (r.targets ?? []).map(targetSummaryAsDevice)).catch(() => null),
      ]);
      const names = new Map((deviceList ?? []).map((d) => [d.device_id, d.hostname ?? d.device_id] as const));
      setFleetDevices(deviceList);
      setDevices(toFleetRows(response.backups ?? [], names));
      setBaselines(response.baselines ?? {});
      setListError(null);
    } catch (error) {
      setDevices([]);
      setListError(error instanceof Error ? error.message : "The backup store could not be read.");
    } finally {
      setListLoaded(true);
    }

    // Policy and deviation counts are read separately and are allowed to be absent.
    // A card with nothing behind it says so; it does not fall back to a figure.
    try {
      const loaded = await getBackupPolicy();
      setPolicy(loaded);
      setScheduleEnabled(Boolean(loaded.schedule_enabled));
      setDailyCron(loaded.daily_backup_cron ?? "0 2 * * *");
      setRetentionDays(loaded.backup_retention_days ?? 14);
      setSnapshotDepth(loaded.snapshot_retention_depth ?? 4);
    } catch {
      setPolicy(null);
    }
    try {
      const quotas = await getBackupStoreQuotas();
      setStoreQuotas(Array.isArray(quotas?.stores) ? quotas : null);
    } catch {
      setStoreQuotas(null);
    }
    try {
      setDeviations(await getBackupDeviations());
    } catch {
      setDeviations(null);
    }
  }, []);

  useEffect(() => {
    void loadFleet();
  }, [loadFleet]);

  const handleBackupNow = async (device: BackupDeviceItem, type: "standard" | "snapshot" | "mds_export") => {
    if (type === "mds_export" && !window.confirm(
      "MDS export runs mds_backup for the whole Multi-Domain Server (every domain).\n\n"
      + "While it runs, the MDS database is locked: no SmartConsole changes can be saved or published in any domain "
      + "until it completes (Check Point). It normally runs at night.\n\nStart it now?")) {
      return;
    }
    setTriggeringId(device.deviceId);
    setLoading(true);
    const label = type === "snapshot" ? "Snapshot" : type === "mds_export" ? "MDS export" : "Backup";
    try {
      // Through the API client: the CSRF token and the mapped /devices/{id}/backup/collect route.
      // The raw fetch to the /api/v2/backups/{id}/run alias went out without a token to a route
      // outside the action map, so every click was refused 403 (Product Owner, 2026-09-22).
      await collectDeviceBackup(device.deviceId, `Operator manual trigger for ${type} via console`, type === "standard" ? "backup" : type);
      setSuccessMessage(`${label} requested for ${device.name}. Validation level will appear once the run is recorded.`);
      await loadFleet();
      setTargetsVersion((v) => v + 1);
    } catch (error) {
      setListError(`${label} request for ${device.name} was refused: ${refusalText(error)}`);
    } finally {
      setLoading(false);
      setTriggeringId(null);
    }
  };

  // PO decision record 2026-09-22: the archive is downloaded here, role-gated by the service + reason,
  // audited by the service before the first byte. The dialog used to print a CLI command it
  // never ran and then report "audit record emitted" without touching the service.
  const handleDownload = async (device: BackupDeviceItem) => {
    setExportBusy(true);
    setExportError(null);
    try {
      // Browser-native download: the page never holds the archive (a 5.8 GB MDS backup broke the in-page buffer).
      const { href } = await requestBackupDownloadTicket(device.artefactId, exportReason.trim());
      const anchor = document.createElement("a");
      anchor.href = href;
      anchor.rel = "noopener";
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      setSelectedDeviceExport(null);
      setExportReason("");
      setSuccessMessage(`Download started (${formatBytes(device.sizeBytes)}). Follow its progress in your browser's downloads panel; the retrieval is on the audit log.`);
      setTimeout(() => setSuccessMessage(null), 12000);
    } catch (error) {
      const status = (error as { status?: number }).status;
      const body = (error as { body?: { code?: string; reason?: string } }).body;
      setExportError(
        status === 403
          ? "Refused by the service: your session is not allowed to download a backup."
          : body?.reason
            ? `Download refused: ${body.reason}`
            : `Download refused${status ? ` (HTTP ${status}${body?.code ? `, ${body.code}` : ""})` : ""}.`,
      );
    } finally {
      setExportBusy(false);
    }
  };

  const [relistBusy, setRelistBusy] = useState(false);
  const relistNow = async (device: BackupDeviceItem) => {
    setRelistBusy(true);
    setContentsError(null);
    try {
      await relistBackupContents(device.artefactId);
      setContents(await listBackupEntries(device.artefactId));
    } catch (error) {
      const status = (error as { status?: number }).status;
      setContentsError(status === 403 ? "Refused by the service: your session may not list archive contents." : `Listing refused${status ? ` (HTTP ${status})` : ""}.`);
    } finally {
      setRelistBusy(false);
    }
  };

  const openContents = async (device: BackupDeviceItem) => {
    setContentsFor(device);
    setContents(null);
    setContentsError(null);
    setContentsFilter("");
    try {
      setContents(await listBackupEntries(device.artefactId));
    } catch (error) {
      setContentsError(error instanceof Error ? error.message : "The listing could not be read.");
    }
  };

  // The Diff dialog used to print five "Identical" domains from a constant, whatever the store held.
  // Compare now joins two listings of the same device on the service (names, sizes, digests).
  const openCompare = async (device: BackupDeviceItem) => {
    setSelectedDeviceDiff(device);
    setCompareResult(null);
    setCompareError(null);
    setCompareHistory([]);
    setCompareOtherId("");
    try {
      const history = (await listDeviceBackups(device.deviceId)).backups
        .filter((a) => a.artefact_id !== device.artefactId)
        .sort((a, b) => b.collected_at.localeCompare(a.collected_at));
      setCompareHistory(history);
      const baseline = baselines[device.deviceId];
      if (baseline && history.some((a) => a.artefact_id === baseline)) {
        setCompareOtherId(baseline);
      } else if (history.length > 0) {
        setCompareOtherId(history[0].artefact_id);
      }
    } catch (error) {
      setCompareError(error instanceof Error ? error.message : "The device's backup history could not be read.");
    }
  };

  const runCompare = async (device: BackupDeviceItem, otherId: string) => {
    setCompareBusy(true);
    setCompareError(null);
    setCompareResult(null);
    try {
      // left = older (the one chosen), right = the current row's artefact: "what changed since".
      setCompareResult(await compareBackups(otherId, device.artefactId));
    } catch (error) {
      const body = (error as { body?: { error?: string; reason?: string } }).body;
      setCompareError(
        body?.error === "NOT_LISTED"
          ? `One side has no content listing${body.reason ? ` (${body.reason})` : ""}; nothing to compare.`
          : body?.reason ?? (error instanceof Error ? error.message : "The compare was refused."),
      );
    } finally {
      setCompareBusy(false);
    }
  };

  // V44: the policy is a real, audited row now; the dialog used to close and report a
  // change it never made, then (honestly) refuse. Save writes it and re-reads it.
  const handleSavePolicy = async () => {
    setPolicyBusy(true);
    setPolicyError(null);
    try {
      const saved = await updateBackupPolicy({
        schedule_enabled: scheduleEnabled,
        daily_backup_cron: dailyCron.trim(),
        backup_retention_days: retentionDays,
        snapshot_retention_depth: snapshotDepth,
      });
      setPolicy(saved);
      setPolicyOpen(false);
      setSuccessMessage(saved.schedule_enabled
        ? `Policy saved: fleet backup daily at 02:00 GMT+3, ${saved.backup_retention_days}-day retention.`
        : `Policy saved: schedule off, ${saved.backup_retention_days}-day retention.`);
      setTimeout(() => setSuccessMessage(null), 8000);
    } catch (error) {
      const body = (error as { body?: { reason?: string } }).body;
      const status = (error as { status?: number }).status;
      setPolicyError(body?.reason ?? (status === 403 ? "Refused by the service: your session may not change the backup policy." : "The policy could not be saved."));
    } finally {
      setPolicyBusy(false);
    }
  };

  const openHistory = async (device: BackupDeviceItem) => {
    setHistoryFor(device);
    setHistory(null);
    setHistoryError(null);
    try {
      const response = await listDeviceBackups(device.deviceId);
      setHistory([...response.backups].sort((a, b) => b.collected_at.localeCompare(a.collected_at)));
      if (response.baseline_artefact_id) {
        setBaselines((prev) => ({ ...prev, [device.deviceId]: response.baseline_artefact_id as string }));
      }
    } catch (error) {
      setHistoryError(error instanceof Error ? error.message : "The device's backup history could not be read.");
    }
  };

  const handleSetBaseline = async (device: BackupDeviceItem, artefactId: string | null) => {
    setBaselineBusy(artefactId ?? "clear");
    setHistoryError(null);
    try {
      const result = await setBackupBaseline(device.deviceId, artefactId);
      setBaselines((prev) => {
        const next = { ...prev };
        if (result.baseline_artefact_id) next[device.deviceId] = result.baseline_artefact_id;
        else delete next[device.deviceId];
        return next;
      });
    } catch (error) {
      const status = (error as { status?: number }).status;
      setHistoryError(status === 403 ? "Refused by the service: your session may not set a baseline." : `Baseline change refused${status ? ` (HTTP ${status})` : ""}.`);
    } finally {
      setBaselineBusy(null);
    }
  };

  /** A row for one artefact of a device, so the per-artefact dialogs (Contents, Download) work from History too. */
  const asItem = (device: BackupDeviceItem, artefact: BackupArtefact): BackupDeviceItem => ({
    ...device,
    artefactId: artefact.artefact_id,
    sizeBytes: artefact.size_bytes,
    lastBackupTime: artefact.collected_at,
    validationLevel: artefact.validation_level || "UNKNOWN",
  });

  // The same target and archive definitions as the fleet table's chips and the Overview (backupCounts.ts).
  const storeCounts = listLoaded && !listError && fleetDevices
    ? backupFleetCounts(fleetDevices, new Set(devices.map((d) => d.deviceId))) : null;

  const entry = recoveryEntryOf(useLocationPathname(), useLocationSearch());
  const entryInfo = RECOVERY_ENTRIES[entry];
  const refreshDeviations = () => { getBackupDeviations().then(setDeviations).catch(() => setDeviations(null)); };

  const targetsCard = (
    <MetricCard title="Targets with a stored backup" value={storeCounts ? storeCounts.targetsWithArchive : null}
      unit={storeCounts ? `of ${storeCounts.targets} targets` : undefined}
      detail={storeCounts && storeCounts.archivedNotTarget > 0
        ? `${storeCounts.archivedDevices} devices hold a stored backup: ${storeCounts.archivedNotTarget} of them ${storeCounts.archivedNotTarget === 1 ? "is" : "are"} not a backup target`
        : undefined}
      state={storeCounts ? "ok" : "unknown"} reason={listError ?? (listLoaded && !fleetDevices ? "The device list could not be read" : undefined)}
      note={listError ? "Store unreadable" : "Counted from the artefact store, not from inventory"} />
  );
  const retentionCard = (
    <MetricCard title="Retention policy" value={policy ? `${policy.backup_retention_days} days` : null} state={policy ? "ok" : "unknown"}
      note={policy ? retentionNote(policy) : "Policy unavailable"} />
  );
  const scheduleCard = (
    <Card sx={{ p: 2.25, minWidth: 0, borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, boxShadow: "none", display: "flex", flexDirection: "column", gap: 1 }}>
      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1 }}>
        <Typography sx={{ fontSize: 11, fontWeight: 600, letterSpacing: "0.04em", textTransform: "uppercase", color: m3.onSurfaceVar }}>Scheduled fleet backup</Typography>
        {staleWords && <StatusChip tone="warn" label={staleWords} dense />}
      </Box>
      {!policy ? (
        <Typography sx={{ fontSize: 22, lineHeight: "40px", fontWeight: 650, color: m3.neutralInk }}>UNKNOWN</Typography>
      ) : policy.schedule_enabled ? (
        <Typography sx={{ fontFamily: MONO, fontSize: 24, lineHeight: "40px", fontWeight: 600, color: m3.onSurface }}>02:00 daily</Typography>
      ) : (
        <Box sx={{ display: "flex", alignItems: "center", gap: 1, minHeight: 40 }}>
          <StatusChip tone="warn" label="Not scheduled" />
        </Box>
      )}
      <Typography variant="body2" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>
        {policy
          ? policy.schedule_enabled
            ? <>GMT+3 · last run {policy.last_scheduled_run_at ? <Stamp at={policy.last_scheduled_run_at} /> : "never"}</>
            : "No backup runs on its own. Enable the schedule under Retention & Policies."
          : "Policy unavailable"}
      </Typography>
    </Card>
  );

  return (
    <ScreenRoot screenType="list">
      {/* The fleet keeps the literal heading "Backups" (the end-to-end waits for it); the other entries name themselves. */}
      {entry === "fleet" ? (
        <ScreenHeader
          title="Backups"
          subtitle={backupsHeadline(storeCounts, policy)}
          actions={
            <M3Button deviceJob plane={PLANE_OPERATIONS} emphasis="filled" onClick={() => setFleetOpen(true)}>
              Run Fleet Backup
            </M3Button>
          }
        />
      ) : (
        <ScreenHeader
          title={entryInfo.title}
          subtitle={entryInfo.subtitle}
          actions={entry === "retention" ? (
            <M3Button emphasis="outlined" onClick={() => setPolicyOpen(true)}>
              Retention & Policies
            </M3Button>
          ) : undefined}
        />
      )}

      {successMessage && (
        <Box sx={{ mb: 2 }}>
          <Alert severity="success" onClose={() => setSuccessMessage(null)}>
            {successMessage}
          </Alert>
        </Box>
      )}

      {listError && (
        <Box sx={{ mb: 2 }}>
          <Alert severity="warning" onClose={() => setListError(null)}>
            {listError}
          </Alert>
        </Box>
      )}

      <Dialog open={fleetOpen} onClose={() => (fleetBusy ? undefined : setFleetOpen(false))} fullWidth maxWidth="sm">
        <DialogTitle>Run Fleet Backup</DialogTitle>
        <DialogContent>
          <Stack spacing={1.5} sx={{ pt: 1 }}>
            <Typography variant="body2" color="text.secondary">
              One backup is admitted per enrolled device in the backup targets below; nothing outside that list is touched.
              A backup needs an operator justification (BK-12).
            </Typography>
            <TextField
              label="Reason"
              placeholder="e.g. Weekly scheduled backup before change window"
              value={fleetReason}
              onChange={(e) => setFleetReason(e.target.value)}
              fullWidth
              size="small"
              disabled={!roleAllowed}
              helperText={roleAllowed ? undefined : ROLE_REFUSAL}
            />
            {fleetError && <Alert severity="error">{fleetError}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <M3Button emphasis="text" onClick={() => setFleetOpen(false)} disabled={fleetBusy}>Cancel</M3Button>
          <M3Button deviceJob plane={PLANE_OPERATIONS} emphasis="filled" onClick={handleFleetBackup} disabled={fleetBusy || fleetReason.trim().length < 8}>
            {fleetBusy ? "Requesting…" : "Run"}
          </M3Button>
        </DialogActions>
      </Dialog>

      {/* One context per rail entry (module contract section 9 row 8c): the same cards and table as before, split by purpose. */}
      {entry === "fleet" && (
        <MetricGrid minCard={200}>
          {targetsCard}
          {scheduleCard}
          <BackupDeviationCard deviations={deviations} onOpen={() => setDeviationsOpen(true)} />
        </MetricGrid>
      )}
      {entry === "deviations" && (
        <>
          <MetricGrid minCard={200}>
            {/* Zero deviations found and zero comparisons run look identical and mean opposite things: UNKNOWN until a device is compared. */}
            <BackupDeviationCard deviations={deviations} onOpen={() => document.getElementById("major-deviations")?.scrollIntoView?.()}
              onWindowChanged={refreshDeviations} />
          </MetricGrid>
          {deviations === null
            ? <Alert severity="warning" sx={{ mb: 2 }}>The deviation read failed, so no deviation can be claimed or ruled out.</Alert>
            : majorDeviceIds(deviations).size === 0 && (deviations.size_anomalies ?? []).length === 0
              ? <Typography variant="body2" sx={{ color: m3.onSurfaceVar, mb: 2 }}>No active major deviation or size anomaly is on record; see the card above for how many devices were compared.</Typography>
              : <MajorDeviationList deviations={deviations} onChanged={refreshDeviations} />}
        </>
      )}
      {entry === "retention" && (
        <MetricGrid minCard={200}>
          {scheduleCard}
          {retentionCard}
          <BackupStoreQuotaCard quotas={storeQuotas} onChanged={() => { getBackupStoreQuotas().then(setStoreQuotas).catch(() => setStoreQuotas(null)); }} />
        </MetricGrid>
      )}
      {entry === "jobs" && <RecoveryJobsPanel />}

      {/* UI review 2026-11-05, B2: the list opens from the card in a drawer, so the table below stays above the fold. */}
      <MajorDeviationDrawer open={deviationsOpen} onClose={() => setDeviationsOpen(false)} deviations={deviations}
        onChanged={() => { getBackupDeviations().then(setDeviations).catch(() => setDeviations(null)); }} />

      {/* One table per device (UI review 2026-09-23): target switch, latest archive, validation, deviation, latest attempt, every action in the row menu. */}
      {entry === "fleet" && <BackupFleetTable
        version={targetsVersion}
        onTargetChanged={() => setTargetsVersion((v) => v + 1)}
        fleet={fleetRows}
        fleetLoaded={listLoaded}
        fleetError={listError}
        baselines={baselines}
        busyDeviceId={loading ? triggeringId : null}
        comparisonRun={Boolean(deviations && deviations.total_deviations_checked > 0)}
        onBackupNow={(d, type) => void handleBackupNow(d, type)}
        onHistory={(d) => void openHistory(d)}
        onContents={(d) => void openContents(d)}
        onCompare={(d) => void openCompare(d)}
        onDownload={(d) => { setExportError(null); setSelectedDeviceExport(d); }}
        onDeleteOrphan={(d) => { setOrphanFor(d); setOrphanReason(""); setOrphanError(null); }}
      />}

      {/* V70: remove the backups of a device that is no longer in neXus */}
      <Dialog open={orphanFor !== null} onClose={() => !orphanBusy && setOrphanFor(null)} fullWidth maxWidth="sm">
        <DialogTitle>Delete backups of a removed device</DialogTitle>
        <DialogContent>
          <Stack spacing={1.5} sx={{ pt: 1 }}>
            <Typography variant="body2" color="text.secondary">
              This device is no longer in {PRODUCT_NAME}. Every stored backup of it is removed from the backup store for good -- keep a
              copy first (Download) if you need one. Who asked and why is recorded in the audit log.
            </Typography>
            <TextField label="Reason" value={orphanReason} onChange={(e) => setOrphanReason(e.target.value)} fullWidth size="small"
              helperText="At least 8 characters" />
            {orphanError && <Alert severity="error">{orphanError}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOrphanFor(null)} disabled={orphanBusy}>Cancel</Button>
          <Button color="error" variant="contained" disabled={orphanBusy || orphanReason.trim().length < 8}
            onClick={async () => {
              if (!orphanFor) return;
              setOrphanBusy(true);
              setOrphanError(null);
              try {
                const all = await listDeviceBackups(orphanFor.deviceId);
                const ids = (all.backups ?? []).map((b) => b.artefact_id).filter(Boolean);
                for (const id of ids.length ? ids : [orphanFor.artefactId]) {
                  await requestOrphanBackupDelete(id, orphanReason.trim());
                }
                setOrphanFor(null);
                // the worker removes them within a minute
                window.setTimeout(() => void loadFleet(), 70000);
              } catch (e) {
                const body = (e as { body?: { reason?: string; error?: string } }).body;
                setOrphanError(body?.reason ?? body?.error ?? String(e));
              } finally {
                setOrphanBusy(false);
              }
            }}>
            {orphanBusy ? "Requesting…" : "Delete"}
          </Button>
        </DialogActions>
      </Dialog>

      {/* Deviation Diff Modal */}
      {selectedDeviceDiff && (
        <Dialog
          open={true}
          onClose={() => setSelectedDeviceDiff(null)}
          maxWidth="md"
          fullWidth
        >
          <DialogTitle sx={{ fontWeight: 700 }}>Compare backups: {selectedDeviceDiff.name}</DialogTitle>
          <DialogContent dividers>
            <Typography variant="body2" sx={{ color: m3.onSurfaceVar, mb: 1.5 }}>
              Compares the archive listings (member names, sizes and digests) of two backups of this device. It
              says which files changed, never what changed inside them.
            </Typography>
            {compareError && (
              <Alert severity="warning" sx={{ mb: 2 }}>
                {compareError}
              </Alert>
            )}
            {compareHistory.length === 0 && !compareError && (
              <Alert severity="info">This device has only one backup on record; there is nothing to compare it with yet.</Alert>
            )}
            {compareHistory.length > 0 && (
              <Stack direction="row" spacing={1} alignItems="center" sx={{ mb: 2 }}>
                <TextField
                  select
                  size="small"
                  label="Compare current with"
                  value={compareOtherId}
                  onChange={(e) => setCompareOtherId(e.target.value)}
                  SelectProps={{ native: true }}
                  sx={{ minWidth: 320 }}
                >
                  {compareHistory.map((a) => (
                    <option key={a.artefact_id} value={a.artefact_id}>
                      {baselines[selectedDeviceDiff.deviceId] === a.artefact_id ? "★ baseline · " : ""}
                      <Stamp at={a.collected_at} /> · {formatBytes(a.size_bytes)} · {a.artefact_id.slice(0, 8)}
                    </option>
                  ))}
                </TextField>
                <M3Button
                  emphasis="filled"
                  disabled={compareBusy || !compareOtherId}
                  onClick={() => void runCompare(selectedDeviceDiff, compareOtherId)}
                >
                  {compareBusy ? <CircularProgress size={16} /> : "Compare"}
                </M3Button>
              </Stack>
            )}
            {compareResult && (
              <Box sx={{ p: 2, bgcolor: m3.scLow, borderRadius: "8px", border: `1px solid ${m3.outlineVar}` }}>
                <Typography variant="subtitle2" sx={{ fontWeight: 700, mb: 1 }}>
                  {compareResult.identical
                    ? "Identical listings: every member present in both with the same digest."
                    : `${compareResult.changed.length} changed · ${compareResult.added.length} added · ${compareResult.removed.length} removed · ${compareResult.unchanged} unchanged`}
                </Typography>
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar, display: "block", mb: 1 }}>
                  <Stamp at={compareResult.left.collected_at} /> ({formatBytes(compareResult.left.size_bytes)}) →{" "}
                  <Stamp at={compareResult.right.collected_at} /> ({formatBytes(compareResult.right.size_bytes)})
                </Typography>
                {(
                  [
                    ["Changed", compareResult.changed.map((c) => `${c.path} (${formatBytes(c.left_bytes)} → ${formatBytes(c.right_bytes)})`)],
                    ["Added", compareResult.added],
                    ["Removed", compareResult.removed],
                  ] as const
                ).map(([label, rows]) =>
                  rows.length === 0 ? null : (
                    <Box key={label} sx={{ mb: 1 }}>
                      <Typography variant="caption" sx={{ fontWeight: 700, color: m3.primary }}>
                        {label.toUpperCase()} ({rows.length})
                      </Typography>
                      <Box
                        component="pre"
                        sx={{ m: 0, p: 1, bgcolor: m3.surface, borderRadius: "4px", fontSize: "0.75rem", maxHeight: 220, overflow: "auto" }}
                      >
                        {rows.slice(0, 500).join("\n")}
                        {rows.length > 500 ? `\n… ${rows.length - 500} more` : ""}
                      </Box>
                    </Box>
                  ),
                )}
              </Box>
            )}
          </DialogContent>
          <DialogActions>
            <M3Button emphasis="filled" onClick={() => setSelectedDeviceDiff(null)}>
              Close
            </M3Button>
          </DialogActions>
        </Dialog>
      )}

      {/* V41 archive contents */}
      {contentsFor && (
        <Dialog open={true} onClose={() => setContentsFor(null)} maxWidth="md" fullWidth>
          <DialogTitle sx={{ fontWeight: 700 }}>Archive contents: {contentsFor.name}</DialogTitle>
          <DialogContent dividers>
            {contentsError && <Alert severity="error">{contentsError}</Alert>}
            {!contents && !contentsError && <CircularProgress size={20} />}
            {contents && contents.listing_state !== "LISTED" && (
              <Alert
                severity="info"
                action={
                  <M3Button deviceJob plane={PLANE_OPERATIONS} emphasis="tonal" disabled={relistBusy} onClick={() => void relistNow(contentsFor)}>
                    {relistBusy ? <CircularProgress size={16} /> : "List now"}
                  </M3Button>
                }
              >
                {contents.listing_state === "FAILED"
                  ? `The archive could not be listed${contents.reason ? `: ${contents.reason}` : ""}.`
                  : "This backup was stored before content listing existed; it has no listing."}
              </Alert>
            )}
            {contents && contents.listing_state === "LISTED" && (
              <>
                <Stack direction="row" spacing={2} alignItems="center" sx={{ mb: 1 }}>
                  <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
                    {contents.entry_count} members{contents.truncated ? " (first 20 000 shown)" : ""} · listed {contents.listed_at}
                  </Typography>
                  <TextField
                    size="small"
                    label="Filter by path"
                    value={contentsFilter}
                    onChange={(e) => setContentsFilter(e.target.value)}
                    sx={{ ml: "auto", minWidth: 260 }}
                  />
                </Stack>
                <TableContainer sx={{ maxHeight: 440 }}>
                  <Table size="small" stickyHeader>
                    <TableHead>
                      <TableRow>
                        <TableCell>Path</TableCell>
                        <TableCell>Type</TableCell>
                        <TableCell align="right">Size</TableCell>
                        <TableCell>Digest</TableCell>
                      </TableRow>
                    </TableHead>
                    <TableBody>
                      {contents.entries
                        .filter((e) => !contentsFilter || e.path.toLowerCase().includes(contentsFilter.toLowerCase()))
                        .slice(0, 2000)
                        .map((e) => (
                          <TableRow key={e.path}>
                            <TableCell sx={{ fontFamily: "monospace", fontSize: "0.75rem", wordBreak: "break-all" }}>{e.path}</TableCell>
                            <TableCell>{e.type}</TableCell>
                            <TableCell align="right">{e.type === "file" ? formatBytes(e.bytes) : ""}</TableCell>
                            <TableCell sx={{ fontFamily: "monospace", fontSize: "0.75rem" }}>{e.digest_prefix ?? ""}</TableCell>
                          </TableRow>
                        ))}
                    </TableBody>
                  </Table>
                </TableContainer>
              </>
            )}
          </DialogContent>
          <DialogActions>
            <M3Button emphasis="filled" onClick={() => setContentsFor(null)}>
              Close
            </M3Button>
          </DialogActions>
        </Dialog>
      )}

      {/* Export / Retrieval Command Modal */}
      {selectedDeviceExport && (
        <Dialog
          open={true}
          onClose={() => setSelectedDeviceExport(null)}
          maxWidth="sm"
          fullWidth
        >
          <DialogTitle sx={{ fontWeight: 700 }}>
            Download backup: {selectedDeviceExport.name}
          </DialogTitle>
          <DialogContent dividers>
            <Alert severity="warning" sx={{ mb: 2 }}>
              The archive is decrypted by the service and downloaded as-is. A Gaia backup carries the
              system's own account database and other secret-bearing files: the copy is yours to protect
              from here on. The service decides who may download; every download is audited with your reason.
            </Alert>

            <Typography variant="body2" sx={{ mb: 0.5, fontWeight: 500 }}>
              Artefact ID: <code>{selectedDeviceExport.artefactId}</code>
            </Typography>
            <Typography variant="body2" sx={{ mb: 1.5, color: m3.onSurfaceVar }}>
              {vendorLabel(selectedDeviceExport.vendor)} · {formatBytes(selectedDeviceExport.sizeBytes)} · collected{" "}
              <Stamp at={selectedDeviceExport.lastBackupTime} />
            </Typography>

            <TextField
              fullWidth
              label="Operator Justification / Reason (min 8 characters)"
              placeholder="e.g. Disaster recovery drill ticket SEC-4091"
              value={exportReason}
              onChange={(e) => setExportReason(e.target.value)}
              disabled={exportBusy}
              sx={{ mb: 1 }}
            />
            {exportError && (
              <Alert severity="error" sx={{ mt: 1 }}>
                {exportError}
              </Alert>
            )}
          </DialogContent>
          <DialogActions>
            <M3Button
              emphasis="text"
              disabled={exportBusy}
              onClick={() => {
                setSelectedDeviceExport(null);
                setExportError(null);
              }}
            >
              Cancel
            </M3Button>
            <M3Button
              emphasis="filled"
              disabled={exportBusy || exportReason.trim().length < 8}
              onClick={() => void handleDownload(selectedDeviceExport)}
            >
              {exportBusy ? <CircularProgress size={16} /> : "Download"}
            </M3Button>
          </DialogActions>
        </Dialog>
      )}

      {/* V44 History dialog: every backup of one device, baseline, per-artefact actions */}
      {historyFor && (
        <Dialog open={true} onClose={() => setHistoryFor(null)} maxWidth="md" fullWidth>
          <DialogTitle sx={{ fontWeight: 700 }}>Backup history: {historyFor.name}</DialogTitle>
          <DialogContent dividers>
            <Typography variant="subtitle2" sx={{ mb: 1 }}>Backup attempts</Typography>
            <BackupAttempts deviceId={historyFor.deviceId}
              archiveComplete={history ? history.some(isArchiveManifestComplete) : isArchiveManifestComplete(historyFor)} />
            <Typography variant="subtitle2" sx={{ mt: 2, mb: 1 }}>Retained archives</Typography>
            {historyError && <Alert severity="error" sx={{ mb: 1 }}>{historyError}</Alert>}
            {!history && !historyError && <CircularProgress size={20} />}
            {history && history.length === 0 && <Alert severity="info">No backup of this device is on record.</Alert>}
            {history && history.length > 0 && (
              <TableContainer sx={{ maxHeight: 460 }}>
                <Table size="small" stickyHeader>
                  <TableHead>
                    <TableRow>
                      <TableCell>Collected</TableCell>
                      <TableCell align="right">Size</TableCell>
                      <TableCell>Validation</TableCell>
                      <TableCell>Deviation</TableCell>
                      <TableCell>Baseline</TableCell>
                      <TableCell align="right">Actions</TableCell>
                    </TableRow>
                  </TableHead>
                  <TableBody>
                    {history.map((a) => {
                      const isBaseline = baselines[historyFor.deviceId] === a.artefact_id;
                      return (
                        <TableRow key={a.artefact_id} hover selected={isBaseline}>
                          <TableCell sx={{ whiteSpace: "nowrap" }}><Stamp at={a.collected_at} /></TableCell>
                          <TableCell align="right">{formatBytes(a.size_bytes)}</TableCell>
                          <TableCell>{a.validation_level || "UNKNOWN"}</TableCell>
                          <TableCell>{statusWord(a.deviation_state ? a.deviation_state.toUpperCase() : "NOT EVALUATED")}</TableCell>
                          <TableCell>
                            {isBaseline ? (
                              <Chip size="small" label="★ baseline" sx={{ bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer, fontWeight: 700 }} />
                            ) : (
                              <M3Button emphasis="text" disabled={baselineBusy !== null} onClick={() => void handleSetBaseline(historyFor, a.artefact_id)}>
                                Set as baseline
                              </M3Button>
                            )}
                          </TableCell>
                          <TableCell align="right">
                            <Stack direction="row" spacing={0.5} justifyContent="flex-end">
                              <M3Button emphasis="text" onClick={() => void openContents(asItem(historyFor, a))}>Contents</M3Button>
                              <M3Button
                                emphasis="text"
                                onClick={() => {
                                  setExportError(null);
                                  setSelectedDeviceExport(asItem(historyFor, a));
                                }}
                              >
                                Download
                              </M3Button>
                            </Stack>
                          </TableCell>
                        </TableRow>
                      );
                    })}
                  </TableBody>
                </Table>
              </TableContainer>
            )}
          </DialogContent>
          <DialogActions>
            {baselines[historyFor.deviceId] && (
              <M3Button emphasis="text" disabled={baselineBusy !== null} onClick={() => void handleSetBaseline(historyFor, null)}>
                Clear baseline
              </M3Button>
            )}
            <M3Button emphasis="filled" onClick={() => setHistoryFor(null)}>
              Close
            </M3Button>
          </DialogActions>
        </Dialog>
      )}

      {/* V44 Retention & schedule policy: the real, audited row */}
      <Dialog open={policyOpen} onClose={() => !policyBusy && setPolicyOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle sx={{ fontWeight: 700 }}>Backup Schedule & Retention</DialogTitle>
        <DialogContent dividers>
          <Stack spacing={2.5} sx={{ mt: 1 }}>
            <Stack direction="row" spacing={1.5} alignItems="center">
              <Switch checked={scheduleEnabled} onChange={(e) => setScheduleEnabled(e.target.checked)} disabled={policyBusy} />
              <Typography variant="body2">
                {scheduleEnabled ? "Scheduled fleet backup is ON: every backup target runs once a day at 02:00 GMT+3." : "Scheduled fleet backup is OFF: backups run only from this screen."}
              </Typography>
            </Stack>
            <Typography>Fleet backup schedule: daily at 02:00 GMT+3; starts allowed until 02:59.</Typography>
            <TextField
              label="Backup retention (days)"
              type="number"
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              helperText="Backups older than this are pruned with append-only ledger tombstones; a device's last backup is never pruned."
              disabled={policyBusy}
              fullWidth
            />
            <TextField
              label="Snapshot retention depth"
              type="number"
              value={snapshotDepth}
              onChange={(e) => setSnapshotDepth(Number(e.target.value))}
              helperText="Gaia snapshots kept per gateway."
              disabled={policyBusy}
              fullWidth
            />
            {policyError && <Alert severity="error">{policyError}</Alert>}
          </Stack>
        </DialogContent>
        <DialogActions>
          <M3Button emphasis="text" disabled={policyBusy} onClick={() => setPolicyOpen(false)}>
            Cancel
          </M3Button>
          <M3Button emphasis="filled" disabled={policyBusy} onClick={() => void handleSavePolicy()}>
            {policyBusy ? <CircularProgress size={16} /> : "Save Policy"}
          </M3Button>
        </DialogActions>
      </Dialog>
    </ScreenRoot>
  );
}


/** The show chips; `large` (Product Owner, 2026-11-02) is the rows whose latest archive is unusually large for its vendor. */
type Show = "all" | "targets" | "without_archive" | "large" | "failed";

/** The fleet table pages at this many rows (UI review 2026-10-18, F-4: 131 targets were one scrolling block). */
export const BACKUP_PAGE_SIZE = 50;

const blankItem = (id: string, name: string, vendor: string | null | undefined, role = ""): BackupDeviceItem => ({
  deviceId: id, name, ip: "", vendor: vendor ?? "unknown", role, lastBackupTime: "", backupType: "standard",
  validationLevel: "UNKNOWN", deviationState: "NOT EVALUATED", sizeBytes: 0, artefactId: "",
});

/**
 * One row-menu entry under the one suffix rule: the label ends with "Role: not permitted" or "Next window: HH:MM" when
 * the control is refused, and an entry that cannot run for a data reason (no archive yet) says so the same way.
 */
function GateMenuItem({ plane, deviceJob = false, disabled = false, note, destructive = false, children, ...props }: {
  readonly plane?: string;
  readonly deviceJob?: boolean;
  readonly disabled?: boolean;
  /** Why the entry is disabled when the role and the window are not the reason (for example "No archive"). */
  readonly note?: string;
  readonly destructive?: boolean;
  readonly children: string;
  readonly onClick?: () => void;
  readonly title?: string;
}) {
  const gate = useGate(plane, { deviceJob });
  const suffix = gate.suffix ?? (disabled ? note ?? null : null);
  return (
    <MenuItem {...props} disabled={disabled || gate.locked} sx={{ fontSize: 14, minWidth: 220, color: destructive ? m3.criticalInk : undefined }}>
      {suffix ? `${children} · ${suffix}` : children}
    </MenuItem>
  );
}

function RowMenu({ name, children }: { readonly name: string; readonly children: ReactNode }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  // The Menu (a Popover, a Modal, a Paper and a list: several styled layers) is built on the first open. Until then a
  // row carries only its trigger, so a 50-row page does not pay for 50 closed menus.
  const [built, setBuilt] = useState(false);
  return (
    <>
      <IconButton size="small" aria-label={`Actions for ${name}`} aria-haspopup="menu" aria-expanded={anchor ? true : undefined}
        onClick={(e) => { setBuilt(true); setAnchor(e.currentTarget); }} sx={{ color: m3.onSurfaceVar }}>
        <Icon name="more" size={20} />
      </IconButton>
      {built && (
        <Menu anchorEl={anchor} open={Boolean(anchor)} onClose={() => setAnchor(null)} onClick={() => setAnchor(null)}
          MenuListProps={{ "aria-label": `Actions for ${name}` }}>
          {children}
        </Menu>
      )}
    </>
  );
}

const HIDDEN = { position: "absolute", width: 1, height: 1, overflow: "hidden", clip: "rect(0 0 0 0)", whiteSpace: "nowrap" } as const;
const ONE_LINE = { whiteSpace: "nowrap" } as const;
/** The fleet table's columns and their share of the width (R3): percentages, so the table fills the card at 1440 and scrolls below 1100. */
export const FLEET_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ["Device", "19%"], ["Model · version", "10%"], ["Cluster", "10%"], ["Target", "8%"], ["Latest archive", "10%"], ["Size", "8%"],
  ["Validation", "9%"], ["Deviation", "10%"], ["Latest attempt", "12%"], ["Actions", "4%"],
];

/** One fleet row: the enrolled device, the newest archive the store holds for it, and the time of its latest backup attempt once read. */
interface FleetRow {
  readonly summary: DeviceSummary | null;
  readonly item: BackupDeviceItem | null;
  readonly id: string;
  readonly attemptAt: string | null;
}

/** The Model · version cell: the model without its vendor prefix and the software version; UNKNOWN for a device without a summary. */
function modelVersionText(summary: DeviceSummary | null): string {
  return summary ? [(summary.model ?? "UNKNOWN").replace(/^Check Point\s+/, ""), summary.software_version].filter(Boolean).join(" · ") : "UNKNOWN";
}

/**
 * Every fleet column orders by what its cell shows (tableSort.tsx; Product Owner, 2026-11-04): the whole filtered set,
 * then the page. A row without an archive has no size, archive time, validation or deviation and sorts last; a
 * standalone device has no cluster and sorts last; an attempt not yet read sorts last until it is. Size keeps its own
 * first step, largest first (Product Owner, 2026-11-02).
 */
const FLEET_SORT: ReadonlyArray<SortColumn<FleetRow>> = [
  { key: "device", value: (r) => r.summary?.hostname ?? r.item?.name ?? null },
  { key: "model", value: (r) => (r.summary && (r.summary.model || r.summary.software_version) ? modelVersionText(r.summary) : null) },
  { key: "cluster", value: (r) => r.summary?.cluster_member_ref ?? null },
  { key: "target", value: (r) => (r.summary ? (r.summary.backup_target ? 1 : 0) : null), kind: "number" },
  { key: "archive", value: (r) => r.item?.lastBackupTime ?? null, kind: "time" },
  { key: "size", value: (r) => r.item?.sizeBytes ?? null, kind: "number", firstDirection: "desc" },
  { key: "validation", value: (r) => r.item?.validationLevel ?? null },
  { key: "deviation", value: (r) => r.item?.deviationState ?? null },
  { key: "attempt", value: (r) => r.attemptAt, kind: "time" },
];
const TIME_WORDS = { asc: "oldest first", desc: "newest first" } as const;

/** What a row can ask of its table: one stable object, so a row's props stay equal and a memoised row is not rendered again by a sort, a page step or the filter box. */
interface FleetRowActions {
  readonly toggle: (summary: DeviceSummary, enabled: boolean) => void;
  readonly onBackupNow: (d: BackupDeviceItem, type: "standard" | "snapshot" | "mds_export") => void;
  readonly onHistory: (d: BackupDeviceItem) => void;
  readonly onContents: (d: BackupDeviceItem) => void;
  readonly onCompare: (d: BackupDeviceItem) => void;
  readonly onDownload: (d: BackupDeviceItem) => void;
  readonly onDeleteOrphan: (d: BackupDeviceItem) => void;
}

interface FleetTableRowProps {
  readonly summary: DeviceSummary | null;
  readonly item: BackupDeviceItem | null;
  readonly id: string;
  readonly latest: LatestAttempt;
  readonly large: LargeBackupFlag | null;
  readonly roleAllowed: boolean;
  readonly comparisonRun: boolean;
  /** A backup is being requested for this device (the menu entries are disabled meanwhile). */
  readonly busy: boolean;
  /** The target switch of this device is being changed. */
  readonly switchBusy: boolean;
  /** A baseline archive is set for this device (the History entry carries a star). */
  readonly baselined: boolean;
  readonly actions: FleetRowActions;
}

/**
 * One fleet row. Memoised on plain values and one stable actions object: a row costs several dozen MUI elements, and the
 * table re-renders on every header click, page step, filter keystroke and attempt read, while a row's own inputs
 * change only when its device, archive, attempt or busy state does.
 */
const FleetTableRow = memo(function FleetTableRow({ summary, item, id, latest, large, roleAllowed, comparisonRun, busy, switchBusy, baselined, actions }: FleetTableRowProps) {
  const name = summary?.hostname ?? item?.name ?? id.slice(0, 8);
  const vendor = summary?.vendor_hint ?? item?.vendor;
  const target = Boolean(summary?.backup_target);
  const modelVersion = modelVersionText(summary);
  return (
    <TableRow hover>
      <TableCell sx={{ overflow: "visible !important", textOverflow: "clip !important" }}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
          <VendorBadge vendor={vendor} size={24} />
          <Typography title={name} sx={{ fontFamily: MONO, fontSize: 12.5, fontWeight: 600, whiteSpace: "nowrap", flexShrink: 0 }}>{name}</Typography>
        </Box>
      </TableCell>
      <TableCell sx={{ color: m3.onSurfaceVar, fontSize: 12 }} title={modelVersion}>{modelVersion}</TableCell>
      <TableCell sx={{ fontFamily: MONO, fontSize: 12, color: m3.onSurfaceVar }}
        title={summary?.cluster_member_ref ?? "standalone"}>{summary?.cluster_member_ref ?? "standalone"}</TableCell>
      <TableCell align="center">
        {summary ? (
          roleAllowed ? (
            <Switch size="small" checked={target} disabled={switchBusy}
              onChange={(e) => actions.toggle(summary, e.target.checked)}
              inputProps={{ "aria-label": `Backup target ${name}` }} />
          ) : (
            // A role that cannot change the target sees the fact as plain text (the role note sits once above the
            // table), not a switch that looks live and not a "locked" pill on every row (UI review 2026-12-07, X10).
            <Typography component="span" variant="caption" sx={{ color: m3.onSurfaceVar }} role="img"
              aria-label={`Backup target ${name}: ${target ? "on" : "off"}`} title={`Backup target: ${target ? "on" : "off"}`}>
              {target ? "Target" : "Not a target"}
            </Typography>
          )
        ) : <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Not a backup target</Typography>}
      </TableCell>
      <TableCell sx={{ fontSize: 12.5 }}>
        {item ? <Stamp at={item.lastBackupTime} compact />
          : target ? <StatusChip tone="warn" label="No archive" dense />
          : <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>No archive</Typography>}
      </TableCell>
      <TableCell align="right" sx={{ fontSize: 12.5 }} title={item ? bytesTitle(item.sizeBytes) : undefined}>
        {item ? (
          <Box component="span" sx={{ display: "inline-flex", alignItems: "center", justifyContent: "flex-end", gap: 0.75, maxWidth: "100%" }}>
            {large ? <StatusChip tone="warn" label="Large" dense title={largeBackupTitle(large)} /> : null}
            <Box component="span">{formatBytes(item.sizeBytes)}</Box>
          </Box>
        ) : ""}
      </TableCell>
      <TableCell>{item ? <ValidationChip level={item.validationLevel} withLevel /> : null}</TableCell>
      <TableCell>{item ? <DeviationChip state={item.deviationState} comparisonRun={comparisonRun} /> : null}</TableCell>
      <TableCell sx={{ fontSize: 12.5 }}><LatestAttemptCell latest={latest} archiveComplete={isArchiveManifestComplete(item)} /></TableCell>
      <TableCell align="right">
        <RowMenu name={name}>
          {item || target ? (
            <GateMenuItem plane={PLANE_OPERATIONS} deviceJob disabled={busy || !target} note="Not a backup target"
              title="Take a configuration and state backup of this device now (needs it switched on as a backup target)"
              onClick={() => actions.onBackupNow(item ?? blankItem(id, name, vendor), "standard")}>Backup Now</GateMenuItem>
          ) : null}
          {vendor === "check_point" && summary?.role === "management_server" && target ? (
            <GateMenuItem plane={PLANE_OPERATIONS} deviceJob disabled={busy}
              title="Multi-Domain Server export: one mds_backup of the whole server and every domain. Locks the MDS database while it runs; after an operator-watched export, used as the daily 02:00 GMT+3 backup."
              onClick={() => actions.onBackupNow(item ?? blankItem(id, name, vendor, "management_server"), "mds_export")}>MDS export</GateMenuItem>
          ) : null}
          {vendor === "check_point" && item ? (
            <GateMenuItem plane={PLANE_OPERATIONS} deviceJob disabled={busy}
              title="Check Point only: a full Gaia OS snapshot, in addition to the configuration backup. Palo Alto has no equivalent here."
              onClick={() => actions.onBackupNow(item, "snapshot")}>Snapshot</GateMenuItem>
          ) : null}
          <GateMenuItem title={baselined ? "Every backup of this device; ★ = a baseline archive is set for comparison" : "Every backup of this device"}
            onClick={() => actions.onHistory(item ?? blankItem(id, name, vendor))}>{`History${baselined ? " ★" : ""}`}</GateMenuItem>
          <GateMenuItem disabled={!item?.artefactId} note="No archive" onClick={() => item && actions.onContents(item)}>Contents</GateMenuItem>
          <GateMenuItem disabled={!item?.artefactId} note="No archive" onClick={() => item && actions.onCompare(item)}>Compare</GateMenuItem>
          <GateMenuItem disabled={!item?.artefactId} note="No archive" onClick={() => item && actions.onDownload(item)}>Download</GateMenuItem>
          {!summary && item ? (
            <GateMenuItem destructive title={`This device is no longer in ${PRODUCT_NAME}: remove its stored backups (asks for a reason; audited)`}
              onClick={() => actions.onDeleteOrphan(item)}>Delete</GateMenuItem>
          ) : null}
        </RowMenu>
      </TableCell>
    </TableRow>
  );
});

/**
 * Backups (Product Owner, 2026-09-22; merged per the UI review 2026-09-23; one-line rows per the UI review 2026-10-18):
 * the devices the product may back up and what the store holds for each, in one table. Every enrolled gateway is
 * listed; the switch is an audited devices UPDATE (a read-only pill for a role that cannot change it); a device appears
 * with its newest archive, or "No archive". Nothing is inferred from inventory: the archive columns come from the
 * artefact store only. Every row action (Backup Now, MDS export and Snapshot where the vendor has them, History,
 * Contents, Compare, Download, and Delete for a removed device) sits in the row's ⋮ menu, a refused one disabled with
 * its suffix, so a row stays one line and the table pages at {@link BACKUP_PAGE_SIZE}. Product Owner, 2026-11-02: the
 * Size header sorts the whole filtered set (largest first, then smallest first, then back to hostname order), and an
 * archive unusually large for its vendor carries a "Large" marker with its own show chip -- a 28 GB backup on page 2
 * was invisible. Product Owner, 2026-11-04: every other header sorts the same way, over the whole filtered set.
 */
function BackupFleetTable({ version, onTargetChanged, fleet, fleetLoaded, fleetError, baselines, busyDeviceId, comparisonRun,
  onBackupNow, onHistory, onContents, onCompare, onDownload, onDeleteOrphan }: {
  readonly version: number;
  readonly onTargetChanged: () => void;
  readonly fleet: readonly BackupDeviceItem[];
  readonly fleetLoaded: boolean;
  readonly fleetError: string | null;
  readonly baselines: Record<string, string>;
  readonly busyDeviceId: string | null;
  /** True once at least one comparison has run: a byte change is then an attention word, before that it is neutral. */
  readonly comparisonRun: boolean;
  readonly onBackupNow: (d: BackupDeviceItem, type: "standard" | "snapshot" | "mds_export") => void;
  readonly onHistory: (d: BackupDeviceItem) => void;
  readonly onContents: (d: BackupDeviceItem) => void;
  readonly onCompare: (d: BackupDeviceItem) => void;
  readonly onDownload: (d: BackupDeviceItem) => void;
  /** V70: a device no longer in neXus -- its backups can be removed, with a reason. */
  readonly onDeleteOrphan: (d: BackupDeviceItem) => void;
}) {
  const roleAllowed = useRoleAllows(PLANE_OPERATIONS);
  const [devices, setDevices] = useState<DeviceSummary[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  // Opaque `device_id` / `cluster_ref` carry cross-module filters (§6.1); `q` supports local filter links; `artefact=none` from Home.
  const initialFilterFromUrl = () => urlParam("device_id") ?? urlParam("cluster_ref") ?? urlParam("q") ?? "";
  const [search, setSearch] = useState(initialFilterFromUrl);
  const [show, setShow] = useState<Show>(() => (urlParam("artefact") === "none" ? "without_archive" : "all"));
  useEffect(() => {
    const syncUrlFilters = () => {
      const nextFilter = initialFilterFromUrl();
      if (nextFilter) setSearch(nextFilter);
      if (urlParam("artefact") === "none") setShow("without_archive");
    };
    window.addEventListener("popstate", syncUrlFilters);
    window.addEventListener(URL_CHANGE_EVENT, syncUrlFilters);
    return () => {
      window.removeEventListener("popstate", syncUrlFilters);
      window.removeEventListener(URL_CHANGE_EVENT, syncUrlFilters);
    };
  }, []);
  const [page, setPage] = useState(0);
  useEffect(() => { setPage(0); }, [search, show]);
  const firstPage = useCallback(() => setPage(0), []);
  const sort = useTableSort(FLEET_SORT, { onChange: firstPage });

  useEffect(() => {
    let cancelled = false;
    listTargetSummaries()
      .then((r) => {
        if (!cancelled) {
          // every device: the counts need the enrolled targets of any role, the rows are isBackupFleetRow
          setDevices((r.targets ?? []).map(targetSummaryAsDevice));
          setError(null);
        }
      })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : "Devices could not be read."); });
    return () => { cancelled = true; };
  }, [version]);

  const toggle = async (device: DeviceSummary, enabled: boolean) => {
    setBusyId(device.device_id);
    try {
      await setBackupTarget(device.device_id, enabled);
      setDevices((prev) => prev?.map((d) => (d.device_id === device.device_id ? { ...d, backup_target: enabled } : d)) ?? prev);
      onTargetChanged();
    } catch (e) {
      setError(e instanceof Error ? e.message : "The backup target could not be changed.");
    } finally {
      setBusyId(null);
    }
  };

  // The row actions as one stable object (see FleetRowActions): each call goes to the newest handlers of this render.
  const latestHandlers = useRef({ toggle, onBackupNow, onHistory, onContents, onCompare, onDownload, onDeleteOrphan });
  latestHandlers.current = { toggle, onBackupNow, onHistory, onContents, onCompare, onDownload, onDeleteOrphan };
  const actions = useMemo<FleetRowActions>(() => ({
    toggle: (summary, enabled) => void latestHandlers.current.toggle(summary, enabled),
    onBackupNow: (d, type) => latestHandlers.current.onBackupNow(d, type),
    onHistory: (d) => latestHandlers.current.onHistory(d),
    onContents: (d) => latestHandlers.current.onContents(d),
    onCompare: (d) => latestHandlers.current.onCompare(d),
    onDownload: (d) => latestHandlers.current.onDownload(d),
    onDeleteOrphan: (d) => latestHandlers.current.onDeleteOrphan(d),
  }), []);

  const byId = new Map(fleet.map((f) => [f.deviceId, f] as const));
  // Every enrolled device neXus can back up (and any enrolled target), plus any device the store holds an archive
  // for that is not in that list.
  const summaries = (devices ?? []).filter(isBackupFleetRow);
  const counts = backupFleetCounts(devices ?? [], new Set(byId.keys()));
  const known = new Set(summaries.map((d) => d.device_id));
  const ids = [...summaries.map((d) => d.device_id), ...fleet.filter((f) => !known.has(f.deviceId)).map((f) => f.deviceId)];
  // every row's latest attempt, read once for the whole list (the LATEST ATTEMPT cells and their sort)
  const attempts = useLatestBackupAttempts(ids, version);
  const rows: FleetRow[] = [
    ...summaries.map((d) => ({ summary: d, item: byId.get(d.device_id) ?? null, id: d.device_id, attemptAt: latestAttemptTime(attempts.get(d.device_id)) })),
    ...fleet.filter((f) => !known.has(f.deviceId)).map((f) => ({ summary: null, item: f, id: f.deviceId, attemptAt: latestAttemptTime(attempts.get(f.deviceId)) })),
  ];
  const targetCount = counts.targets;
  const withoutArchive = counts.targetsWithoutArchive;
  // Each device's latest archive against its vendor's median (backupSize.ts): the whole store listing, not the page.
  // (memoised on the store listing: a flag is an object, and a fresh one per render would defeat the memoised rows)
  const largeById = useMemo(() => {
    const medians = vendorMedianSizes(fleet);
    return new Map(fleet.flatMap((f) => { const flag = largeBackupFlag(f, medians); return flag ? [[f.deviceId, flag] as const] : []; }));
  }, [fleet]);
  // Devices whose latest backup attempt failed (the same words and tone the Latest attempt cell prints).
  // Until every attempt has been read (or when a read failed) the failed count is unknown, never zero.
  const failedKnown = rows.every(({ id }) => { const a = attempts.get(id); return a !== "loading" && a !== "error"; });
  const failedIds = new Set(rows.filter(({ id, item }) => isFailedAttempt(attempts.get(id), isArchiveManifestComplete(item))).map((r) => r.id));
  const q = search.trim().toLowerCase();
  // The "Large backups" chip shows the largest first unless a header was clicked; the other chips keep hostname order.
  const order: TableSort | null = sort.sort ?? (show === "large" ? { key: "size", direction: "desc" } : null);
  const filtered = rows.filter(({ summary, item, id }) => {
    if (show === "targets" && !summary?.backup_target) return false;
    if (show === "without_archive" && (!summary?.backup_target || item !== null)) return false;
    if (show === "large" && !largeById.has(id)) return false;
    if (show === "failed" && failedKnown && !failedIds.has(id)) return false;
    if (!q) return true;
    return [summary?.hostname, summary?.model, summary?.cluster_member_ref, summary?.software_version, item?.name, summary?.device_id ?? item?.deviceId]
      .some((f) => (f ?? "").toLowerCase().includes(q));
  }).sort((a, b) => (a.summary?.hostname ?? a.item?.name ?? "").localeCompare(b.summary?.hostname ?? b.item?.name ?? ""));
  // the whole filtered set in the chosen order (ties keep hostname order), then the page of it
  const shown = sortRows(filtered, FLEET_SORT, order);

  const pageCount = Math.max(1, Math.ceil(shown.length / BACKUP_PAGE_SIZE));
  const safePage = Math.min(page, pageCount - 1);
  const pageRows = shown.slice(safePage * BACKUP_PAGE_SIZE, (safePage + 1) * BACKUP_PAGE_SIZE);

  const chip = (value: Show, label: string, count: number | null, title?: string) => (
    <Chip key={value} clickable size="small" label={`${label} · ${count ?? "—"}`} onClick={() => setShow(value)} title={title}
      sx={{ bgcolor: show === value ? m3.primaryContainer : m3.scLow, color: show === value ? m3.onPrimaryContainer : m3.onSurface,
            fontWeight: show === value ? 600 : 400, border: `1px solid ${m3.outlineVar}` }} />
  );

  return (
    <Card sx={{ borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, boxShadow: "none", overflow: "hidden" }}>
      <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 1.5, p: 2, pb: 1.5 }}>
        <Box>
          <Typography sx={{ fontSize: 16, fontWeight: 600, color: m3.onSurface }}>Backup fleet · {plural(targetCount, "target")}</Typography>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
            Only devices switched on as a backup target are ever backed up; each change is audited. Archive columns come from the artefact store.
          </Typography>
        </Box>
        <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: "wrap", gap: 1 }}>
          <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Show:</Typography>
          {chip("all", "Backup-capable", summaries.length, counts.enrolled > counts.backupCapable
            ? `Enrolled devices ${PRODUCT_NAME} can back up: ${counts.enrolled - counts.backupCapable} of ${counts.enrolled} enrolled devices have no backup method`
            : `Every enrolled device (${counts.enrolled}) can be backed up`)}
          {chip("targets", "Targets", targetCount)}
          {chip("without_archive", "Targets without archive", withoutArchive)}
          {chip("failed", "Failed", failedKnown ? failedIds.size : null,
            failedKnown ? "Devices whose latest backup attempt failed" : "Latest backup attempts are not all read yet (or could not be read): the failed count is unknown")}
          {chip("large", "Large backups", largeById.size,
            "Devices whose latest archive is at least 10x their vendor's fleet median and at least 1 GiB; largest first")}
          <TextField size="small" placeholder="Filter devices, clusters, models…" value={search} onChange={(e) => setSearch(e.target.value)}
            inputProps={{ "aria-label": "Filter the backup fleet" }} />
        </Stack>
      </Box>
      {!roleAllowed && (
        <Typography role="status" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, px: 2, pb: 1.5 }}>
          Backup targets and backup requests are locked for your role. {ROLE_REFUSAL}
        </Typography>
      )}
      {(error || fleetError) && <Alert severity="warning" sx={{ mx: 2, mb: 1.5 }}>{error ?? fleetError}</Alert>}
      {devices === null && !error ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar, px: 2, pb: 2 }}>Reading the devices…</Typography>
      ) : shown.length === 0 ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar, px: 2, pb: 2 }}>
          {rows.length === 0
            ? (fleetLoaded ? "No enrolled gateway and no stored archive yet. Nothing here is inferred from inventory." : "Reading the store…")
            : "No device matches the filter."}
        </Typography>
      ) : (
        <>
        <TableContainer sx={{ maxHeight: "70vh", overflowX: "auto" }}>
          {/* Fixed column widths (post-release review 2026-10-18, R3): LATEST ATTEMPT keeps its room, a long value clips
              inside its own cell with the full text on hover, and the two time columns show the age with the exact stamp on hover. */}
          <Table size="small" stickyHeader data-backup-fleet sx={{ tableLayout: "fixed", minWidth: 1240, "& td, & th": { px: 1, overflow: "hidden", textOverflow: "ellipsis", ...ONE_LINE }, "& td:first-of-type, & th:first-of-type": { pl: 2 }, "& td:last-of-type, & th:last-of-type": { pr: 1 } }}>
            <colgroup>
              {FLEET_COLUMNS.map(([name, width]) => <col key={name} style={{ width }} />)}
            </colgroup>
            <TableHead>
              <TableRow>
                <SortHeaderCell state={sort.header("device")} label="Device" />
                <SortHeaderCell state={sort.header("model")} label="Model · version" />
                <SortHeaderCell state={sort.header("cluster")} label="Cluster" />
                <SortHeaderCell state={sort.header("target")} label="Target" align="center" words={{ asc: "not a target first", desc: "targets first" }} />
                <SortHeaderCell state={sort.header("archive")} label="Latest archive" words={TIME_WORDS} />
                <SortHeaderCell state={sort.header("size")} label="Size" align="right" words={{ asc: "smallest first", desc: "largest first" }} />
                <SortHeaderCell state={sort.header("validation")} label="Validation" />
                <SortHeaderCell state={sort.header("deviation")} label="Deviation" />
                <SortHeaderCell state={sort.header("attempt")} label="Latest attempt" words={TIME_WORDS} />
                <TableCell align="right" sx={{ position: "relative", overflow: "hidden" }}><Box component="span" sx={HIDDEN}>Actions</Box></TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {pageRows.map(({ summary, item, id }) => (
                <FleetTableRow key={id} summary={summary} item={item} id={id} latest={attempts.get(id) ?? "loading"} large={largeById.get(id) ?? null}
                  roleAllowed={roleAllowed} comparisonRun={comparisonRun} busy={busyDeviceId === id} switchBusy={busyId === id}
                  baselined={Boolean(baselines[id])} actions={actions} />
              ))}
            </TableBody>
          </Table>
        </TableContainer>
        <Box component="nav" aria-label="Backup fleet pages">
          <TableFooterBar page={{ offset: safePage * BACKUP_PAGE_SIZE, size: BACKUP_PAGE_SIZE, total: shown.length, onPage: (offset) => setPage(Math.floor(offset / BACKUP_PAGE_SIZE)) }} />
        </Box>
        </>
      )}
    </Card>
  );
}

/** An ApiError carries the server's code and reason in its body; show them instead of "[object Object]". */
export function refusalText(error: unknown): string {
  if (error instanceof Error) return error.message;
  const body = (error as { body?: { code?: unknown; reason?: unknown; error?: unknown } } | null)?.body;
  if (body && typeof body === "object") {
    const parts = [body.code, body.reason ?? body.error].filter(v => typeof v === "string" && v.length > 0);
    if (parts.length) return parts.join(": ");
  }
  return String(error);
}
