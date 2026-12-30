import { policyForDeviceHref, shellAdminHref } from "../../contracts/links";
import { pairClaimAge } from "../../ui-kit/time";
import { SshHostKeyPanel } from "../../shared-domain/SshHostKeyPanel";
import { useState, useEffect, useMemo, useRef, useCallback, useSyncExternalStore } from "react";
import { inventoryEntryOf } from "./inventoryEntry";
import { URL_CHANGE_EVENT, navigateTo, urlParam, useLocationPathname, useLocationSearch, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { LabelsPage } from "../../shared-domain/LabelsPage";
import { ManagerReadsFleetControl } from "../../shared-domain/ManagerReads";
import { DeviceLabelLine } from "../../shared-domain/LabelChips";
import { LabelFilter, passesLabelFilter, useApprovedLabels, useLabelFilter } from "../../shared-domain/LabelFilter";
import { freshnessOf, inFreshnessBucket } from "../../ui-kit/freshness";
import Box from "@mui/material/Box";
import Chip from "@mui/material/Chip";
import Drawer from "@mui/material/Drawer";
import IconButton from "@mui/material/IconButton";
import Popover from "@mui/material/Popover";
import Tooltip from "@mui/material/Tooltip";
import Stack from "@mui/material/Stack";
import { ManagementTreePanel } from "./ManagementTreePanel";
import { NativeTitles } from "../../ui-kit/LazyTooltip";
import Typography from "@mui/material/Typography";

import { ScreenHeader, ListDetail, EmptyPanel, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { Icon } from "../../ui-kit/Icon";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { SelectField } from "../../ui-kit/SelectField";
import { PLANE_ADMIN, PLANE_COLLECT, planeGranted, useRoleAllows } from "../../app-shell/actionAccess";
import { formatCount, joinDot } from "../../ui-kit/format";
import { plural } from "../../ui-kit/plural";
import { MONO, m3 } from "../../theme/m3Theme";
import { RoleChip } from "../../ui-kit/States";
import { ASA_ONE_SIDED_NOTE, asaRoleAge, isOneSidedAsaClaim, FilterBar, ListSettingsMenu, contentVersionText, downloadText, isDeviceLive, knownHaRole, orderMembers, toCsv, vsListOf } from "./DeviceShared";
export { isDeviceLive } from "./DeviceShared";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { useListSearch } from "../../ui-kit/listSearch";
import { MASKED_SEARCH_NOTE, emptySearchText, matchLine, mergeReasons, orderByMatch, searchDevices, subscribeMasked, type DeviceMatch, type DeviceSearch } from "../../ui-kit/deviceSearch";
import { responsesAreMasked } from "../../auth/apiClient";
import { usePreferenceFlag } from "../../ui-kit/preference";
import { useSession } from "../../auth/SessionContext";
import { requestBulkInventoryCollect, requestBulkConfigurationCollect, deleteDevice, listConfigurations, getOverview, listDevices, getManagementTree, getLogFindingChips, type ApiError, type DeviceSummary, type ClusterInventory, type ManagementTree, type ManagementTreeNode, type LogFindingChipData } from "../../auth/adminApi";
import { LogFindingChip } from "./LogFindingChip";
import { LOG_CSV_HEADERS, LOG_FILTER_ROW_LABEL, LOG_FILTER_VALUES, LOG_FILTER_WORDS, clusterLogChip, deviceMatchesLogFilter, logCsvCells, logFilterCounts, logFilterFromUrl, normalizeLogChipsAnswer, type LogFilter } from "./logFindingsModel";
import { deviceNameLabel, enrollmentStateLabel, enrollmentStateTone } from "../../shared-domain/deviceCopy";
import { JobStatusIndicator } from "../../app-shell/JobStatusIndicator";
import { DeviceInventoryPanels, ClusterDetailPanels, VendorAvatar, deriveClusterTitle } from "./InventoryPanels";
import { savedConfigDiffersIds, useAsaConfigRelations } from "./AsaSavedConfigDiff";
import { ClusterConfigurationDetail, DeviceConfigurationDetail } from "./ConfigurationDetail";
import { LifecycleScreen } from "./LifecycleScreen";
import { FleetSummary } from "./FleetSummary";

function describeApiError(err: unknown): string {
  const apiErr = err as Partial<ApiError>;
  const reasonCode = typeof apiErr.body?.reason_code === "string" ? (apiErr.body.reason_code as string) : undefined;
  if (apiErr.body?.error === "VALIDATION_FAILED") {
    if (reasonCode === "DEVICE_NOT_DRAFT") {
      return "Device is already confirmed and enrolled (please refresh).";
    }
    if (reasonCode === "address_ref_invalid") {
      return "Invalid IP address or hostname. Check for whitespace or unsupported characters.";
    }
    if (reasonCode === "credential_reference_not_found") {
      return "Selected credential was not found.";
    }
    if (reasonCode === "DEVICE_NOT_FOUND") {
      return "Device not found.";
    }
    if (reasonCode) return `Validation failed: ${reasonCode}`;
  }
  if (reasonCode) return reasonCode;
  const serverError = typeof apiErr.body?.error === "string" ? (apiErr.body.error as string) : undefined;
  if (serverError) return serverError;
  return `request failed${apiErr.status ? ` (status ${apiErr.status})` : ""}`;
}

const VENDOR_LABEL: Record<string, string> = {
  check_point: "Check Point",
  palo_alto: "Palo Alto",
  fortinet: "Fortinet",
  bluecoat: "Symantec / Blue Coat",
  infoblox: "Infoblox",
  radware: "Radware",
  cisco_asa: "Cisco ASA",
  pulse_secure: "Pulse Secure",
  citrix_adc: "Citrix ADC (NetScaler)",
};

export function vendorLabel(vendorHint: string): string {
  return VENDOR_LABEL[vendorHint] ?? vendorHint;
}

function collectionFailure(device: DeviceSummary): string | null {
  if (device.latest_job_state?.toUpperCase() !== "FAILED") return null;
  return device.latest_job_terminal_reason?.trim().toLowerCase().split(":", 1)[0] === "connect_failed"
    ? "Collection failed · Connection failed"
    : "Collection failed";
}

function hasFailedCollection(device: DeviceSummary): boolean {
  return device.latest_job_state?.toUpperCase() === "FAILED";
}

/** What "Problems only" keeps (UI review 2026-11-05, C5): the latest job failed, or the device is Degraded or Unreachable. */
export const PROBLEM_DEFINITION = "Latest job failed, or the device is Degraded or Unreachable; a cluster is kept whole when one of its members is.";
export function isProblemDevice(device: DeviceSummary): boolean {
  return hasFailedCollection(device) || device.enrollment_state === "DEGRADED" || device.enrollment_state === "UNREACHABLE";
}

/** The devices "Problems only" keeps: each problem device, and every member of a cluster that has one. */
export function problemDeviceIds(devices: readonly DeviceSummary[]): ReadonlySet<string> {
  const refs = new Set(devices.filter(isProblemDevice).map((d) => d.cluster_member_ref).filter((r): r is string => Boolean(r)));
  return new Set(devices.filter((d) => isProblemDevice(d) || (d.cluster_member_ref !== null && d.cluster_member_ref !== undefined && refs.has(d.cluster_member_ref)))
    .map((d) => d.device_id));
}

// The sidebar's cluster row keeps only what tells the operator whether this cluster is worth a
// look: its name, that it is a cluster, and whether the connection is clean -- member count,
// virtual-system count and the raw cluster reference move to the detail view, which already
// shows every member's own version/serial/identity once selected.
function clusterHasCollectedEvidence(members: readonly DeviceSummary[]): boolean {
  return members.some(isDeviceLive);
}

/** Vendors with a configuration read (one device screen, PO 2026-09-25): others show no Configuration tab. */
const CONFIGURATION_VENDORS = new Set(["check_point", "palo_alto", "fortinet", "cisco_asa", "bluecoat"]);

/** Labels for the child list under a device: Palo Alto vsys, Check Point VSX virtual systems, Infoblox grid members. */
function childLabels(vendorHint: string | null | undefined, role?: string | null): { heading: string; chip: string; tag: string } {
  if (vendorHint === "palo_alto") return { heading: "Virtual Systems (VSYS)", chip: "VSYS", tag: "PAN-OS" };
  if (vendorHint === "infoblox") return { heading: "Grid members", chip: "MEMBER", tag: "NIOS" };
  if (vendorHint === "bluecoat" && role === "management_server") return { heading: "Managed devices", chip: "DEVICE", tag: "MC" };
  if (vendorHint === "fortinet" && role === "management_server") return { heading: "Managed FortiGates", chip: "FGT", tag: "FMG" };
  if (vendorHint === "fortinet") return { heading: "VDOMs", chip: "VDOM", tag: "FortiOS" };
  return { heading: "Virtual Systems (VSX)", chip: "VS", tag: "VSX" };
}

function clusterHealthTone(members: readonly DeviceSummary[]): "ok" | "warn" | "neutral" {
  const allEnrolled = members.every((m) => m.enrollment_state === "ENROLLED");
  const anyFailed = members.some(hasFailedCollection);
  if (!allEnrolled || anyFailed) return "warn";
  return clusterHasCollectedEvidence(members) ? "ok" : "neutral";
}

function clusterHealthLabel(members: readonly DeviceSummary[]): string {
  const anyFailed = members.some(hasFailedCollection);
  if (anyFailed) return "Collection issue";
  const allEnrolled = members.every((m) => m.enrollment_state === "ENROLLED");
  if (!allEnrolled) return "Not enrolled";
  return clusterHasCollectedEvidence(members) ? "Live" : "Confirmed · Not collected";
}

/** The sidebar's manager kind by vendor (a Management Center is not an MDS). */
const MANAGER_KIND: Record<string, string> = {
  check_point: "Management server (MDS)",
  palo_alto: "Panorama",
  bluecoat: "Management Center",
  fortinet: "FortiManager",
  radware: "Cyber Controller",
  infoblox: "Grid Manager",
};

function MatchWhy({ text }: { readonly text: string }) {
  return (
    <Typography component="span" variant="caption" data-match-why title={text}
      sx={{ display: "block", flexBasis: "100%", minWidth: 0, fontSize: 11, lineHeight: "15px", color: m3.primary, overflowWrap: "anywhere" }}>
      {text}
    </Typography>
  );
}

function DeviceRow({
  device,
  indented = false,
  selected = false,
  onSelect,
  logChip,
  why,
  trailingExtra,
}: {
  readonly device: DeviceSummary;
  readonly indented?: boolean;
  readonly selected?: boolean;
  readonly onSelect?: (device: DeviceSummary) => void;
  readonly logChip?: LogFindingChipData;
  /** While an address term is active: one short line saying why this row is listed. */
  readonly why?: string | null;
  readonly trailingExtra?: React.ReactNode;
}) {
  const isEnrolled = device.enrollment_state === "ENROLLED";
  // "Live" means identity-verified AND at least one interface has been read -- confirm and
  // inventory collection are separate jobs (Evidence laws: "collection success != semantic
  // correctness"), so an enrolled device with zero collected interfaces is not yet "live" in any
  // sense a reader would expect from that word (Product Owner, 2026-09-22: "Live gözüküyor ama
  // cihazdan veri çekemiyorum" -- confirmed but never collected read as fully live).
  const isLive = isDeviceLive(device);
  // The tree follows the open device (UI review 2026-10-18, F-18): a selected row scrolls into view, only as far as needed.
  const rowRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (selected) rowRef.current?.scrollIntoView?.({ block: "nearest" });
  }, [selected]);

  // Review §3/§4: compact two-line rows, the state chip only when the device is not Live -- when all are Live the chip
  // is noise; the list caption carries the Live count. Post-release review 2026-10-18, R2: the name has the first line
  // to itself and is never cut; the pills share the second line with vendor · model · version and wrap there. The tree
  // carries no HA sentence and no role outside a cluster (the header says both); a cluster member keeps its role pill.
  const treeRole = device.cluster_member_ref ? knownHaRole(device) : null;
  const metaLine = [collectionFailure(device), device.role === "management_server" ? "Management server" : vendorLabel(device.vendor_hint), device.model, device.software_version]
    .filter(Boolean).join(" · ");
  return (
    <Box
      role={onSelect ? "button" : undefined}
      tabIndex={onSelect ? 0 : undefined}
      onClick={onSelect ? () => onSelect(device) : undefined}
      onKeyDown={
        onSelect
          ? (e) => {
              if (e.key === "Enter" || e.key === " ") onSelect(device);
            }
          : undefined
      }
      data-row="device"
      data-selected={selected ? "true" : undefined}
      ref={rowRef}
      sx={{
        display: "flex",
        alignItems: "center",
        gap: 1,
        minHeight: 44,
        boxSizing: "border-box",
        px: 1,
        py: 0.5,
        ml: indented ? 2.5 : 0,
        bgcolor: selected ? m3.primaryContainer : m3.scLowest,
        border: "1px solid",
        borderColor: selected ? m3.primary : m3.outlineVar,
        borderRadius: "8px",
        cursor: onSelect ? "pointer" : undefined,
        "&:hover": { borderColor: m3.primary },
      }}
    >
      <VendorAvatar vendorHint={device.vendor_hint} model={device.model} hostname={device.hostname} />

      <Box sx={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", justifyContent: "center", gap: "2px" }}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 0.75, minWidth: 0, minHeight: 18 }}>
          <Typography
            component="span"
            data-device-name
            variant="body2"
            sx={{ fontWeight: 600, fontSize: 13, lineHeight: "18px", minWidth: 0, whiteSpace: "normal", overflowWrap: "anywhere", color: m3.onSurface }}
          >
            {deviceNameLabel(device.hostname)}
          </Typography>
          <JobStatusIndicator
            state={device.latest_job_state}
            type={device.latest_job_type}
            terminalReason={device.latest_job_terminal_reason}
          />
        </Box>
        <Box sx={{ display: "flex", alignItems: "center", gap: 0.5, flexWrap: "wrap", minWidth: 0 }}>
          <Typography component="span" variant="caption" data-device-meta title={metaLine}
            sx={{ fontSize: 11, lineHeight: "15px", color: m3.onSurfaceVar, flex: "1 1 auto", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
            {metaLine}
          </Typography>
          {treeRole && (device.vendor_hint === "cisco_asa"
            ? <span title={asaRoleAge(device)}><RoleChip role={treeRole} dense /></span>
            : <RoleChip role={treeRole} dense />)}
          {isOneSidedAsaClaim(device) && <span title={[ASA_ONE_SIDED_NOTE, pairClaimAge(device.ha_pair_claim)].filter(Boolean).join(" ")}><StatusChip tone="neutral" label="HA: peer not confirmed" dense /></span>}
          {!isLive && (
            <StatusChip
              tone={isEnrolled ? "neutral" : enrollmentStateTone(device.enrollment_state)}
              label={isEnrolled ? "Confirmed · Not collected" : enrollmentStateLabel(device.enrollment_state)}
              dense
            />
          )}
          {logChip && <LogFindingChip chip={logChip} />}
          {trailingExtra}
        </Box>
        {why && <MatchWhy text={why} />}
      </Box>
    </Box>
  );
}

/** The device list as shown (current filters and sort), names as the server returned them (masked for aiview). */
export function inventoryCsv(devices: readonly DeviceSummary[], logChips?: ReadonlyMap<string, LogFindingChipData>): string {
  // With `logChips` (given only outside the shadow period) six log columns follow; without it the file is unchanged.
  const logHeaders = logChips ? LOG_CSV_HEADERS : [];
  return toCsv([
    [...["hostname", "device_id", "vendor", "enrollment_state", "live", "model", "software_version", "ha_role", "cluster_ref",
      "management_ip", "serial_number", "hotfix_level", "content_versions", "uptime", "platform_facts_observed_at",
      "inventory_collected_at", "latest_job_state", "latest_job_terminal_reason"], ...logHeaders],
    ...devices.map((d) => {
      // A fact not read is written UNKNOWN (never blank or 0); a relation that does not exist stays empty.
      const u = (v: string | null | undefined) => (v === null || v === undefined || v === "" ? "UNKNOWN" : v);
      const row = [
        u(d.hostname), d.device_id, d.vendor_hint, d.enrollment_state, isDeviceLive(d) ? "yes" : "no", u(d.model), u(d.software_version),
        d.ha_role, d.cluster_member_ref, u(d.management_ip), u(d.serial_number),
        d.vendor_hint === "palo_alto" ? "" : u(d.hotfix_level), d.vendor_hint === "palo_alto" ? u(contentVersionText(d.content_versions)) : "",
        u(d.uptime_text), u(d.platform_facts_observed_at), u(d.inventory_collected_at), d.latest_job_state, d.latest_job_terminal_reason,
      ];
      return logChips ? [...row, ...logCsvCells(d, logChips)] : row;
    }),
  ]);
}

/** Distinct clusters in a device list: every cluster reference, and those with at least one ENROLLED member. */
export function clusterCounts(devices: readonly DeviceSummary[]): { enrolled: number; active: number } {
  const all = new Set<string>();
  const active = new Set<string>();
  for (const d of devices) {
    if (!d.cluster_member_ref) continue;
    all.add(d.cluster_member_ref);
    if (d.enrollment_state === "ENROLLED") active.add(d.cluster_member_ref);
  }
  return { enrolled: all.size, active: active.size };
}

/** The Overview's inventory evidence age buckets, over the device's newest inventory run. */
export function inAgeBucket(device: DeviceSummary, bucket: string, now: number = Date.now()): boolean {
  if (device.enrollment_state !== "ENROLLED") return false;
  return inFreshnessBucket(device.inventory_collected_at, bucket, now);
}

/** The device list's view: flat (default) or nested under each management server (PO, 2026-09-23). Remembered per browser. */
export type ListView = "flat" | "manager";
const LIST_COLLAPSED_KEY = "nx.devices.list.collapsed";
const LIST_VIEW_KEY = "nexus.deviceListView";

export function useListView(): [ListView, (v: ListView) => void] {
  const [view, setView] = useState<ListView>(() => {
    try {
      return window.localStorage.getItem(LIST_VIEW_KEY) === "manager" ? "manager" : "flat";
    } catch {
      return "flat";
    }
  });
  const set = (v: ListView) => {
    setView(v);
    try {
      window.localStorage.setItem(LIST_VIEW_KEY, v);
    } catch {
      // storage unavailable: the choice lasts for this page only
    }
  };
  return [view, set];
}

/** Which enrolled devices and clusters each management server's domains hold, from its managed-estate tree. */
export function managerGroups(tree: ManagementTree): Array<{ domain: string | null; deviceIds: Set<string> }> {
  return tree.domains.map((d) => {
    const ids = new Set<string>();
    const walk = (n: ManagementTreeNode) => {
      if (n.device_id) ids.add(n.device_id);
      n.children.forEach(walk);
    };
    d.nodes.forEach(walk);
    return { domain: d.domain, deviceIds: ids };
  }).filter((g) => g.deviceIds.size > 0);
}

type DeviceListProps = Parameters<typeof FlatDeviceList>[0] & {
  /** Nest what each management server (MDS, Panorama) manages under it, by domain (PO, 2026-09-23). Off while a filter is active. */
  readonly groupByManager?: boolean;
};

/**
 * The device list. With {@code groupByManager}, each management server is a top row; its domains and, in each, the
 * clusters and gateways it manages (the flat list's own rows, VS/VSYS included) nest under it. Devices no manager
 * lists stay at the top level. Membership comes from each manager's managed-estate tree; until it loads, or when it
 * cannot be read, the flat list is shown -- nothing is hidden.
 */
export function DeviceList(props: DeviceListProps) {
  return <NativeTitles><ManagedDeviceList {...props} /></NativeTitles>;
}

/**
 * The device list under the list search. An address or network term splits it into "Exact matches" and "Network
 * matches" (the most specific network first); any other term leaves it as {@link DeviceList} draws it.
 */
export function SearchedDeviceList({ search, ...props }: DeviceListProps & { readonly search: DeviceSearch<DeviceSummary> }) {
  if (!search.grouped) return <DeviceList {...props} matches={search.matches} />;
  return (
    <Stack spacing={1.25}>
      {(["exact", "network"] as const).map((group) => {
        const members = props.devices.filter((d) => search.matches.get(d.device_id)?.group === group);
        // One list per network specificity, so a less specific network never comes before a more specific one.
        const ranks = [...new Set(members.map((d) => search.matches.get(d.device_id)!.rank))].sort((a, b) => b - a);
        const label = group === "exact" ? "Exact matches" : "Network matches";
        // A masked view offers no network matches at all, so it draws no empty group for them.
        if (group === "network" && search.masked && members.length === 0) return null;
        return (
          <Box key={group} role="group" aria-label={label} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            <Typography variant="caption" data-match-group={group} sx={{ fontWeight: 700, color: m3.onSurfaceVar, px: 0.5 }}>
              {label} · {plural(members.length, "device")}
            </Typography>
            {ranks.map((rank) => (
              <DeviceList key={rank} {...props} groupByManager={false} matches={search.matches}
                devices={members.filter((d) => search.matches.get(d.device_id)!.rank === rank)} />
            ))}
          </Box>
        );
      })}
    </Stack>
  );
}

function ManagedDeviceList(props: DeviceListProps) {
  const { groupByManager = false, devices, ...rest } = props;
  const managers = useMemo(() => devices.filter((d) => d.role === "management_server" || d.vendor_hint === "infoblox"), [devices]);
  const treeManagers = useMemo(() => managers.filter((d) => d.role === "management_server"), [managers]);
  const [trees, setTrees] = useState<ReadonlyMap<string, ManagementTree>>(new Map());
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set());
  const managerKey = treeManagers.map((m) => m.device_id).join(",");
  useEffect(() => {
    if (!groupByManager || treeManagers.length === 0) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout>;
    const delays = [2000, 5000, 10000];
    const fetchTrees = async (ids: string[], attempt: number) => {
      const rows = await Promise.all(ids.map((id) => getManagementTree(id).then((tree) => [id, tree] as const).catch(() => null)));
      if (cancelled) return;
      const succeeded = rows.filter((row): row is readonly [string, ManagementTree] => row !== null);
      if (succeeded.length) setTrees((previous) => new Map([...previous, ...succeeded]));
      const failed = rows.filter((row): row is null => row === null);
      if (failed.length && attempt < delays.length) {
        const retryIds = ids.filter((id) => !succeeded.some(([successId]) => successId === id));
        timer = setTimeout(() => { void fetchTrees(retryIds, attempt + 1); }, delays[attempt]);
      }
    };
    void fetchTrees(treeManagers.map((m) => m.device_id), 0);
    return () => { cancelled = true; clearTimeout(timer); };
  }, [groupByManager, managerKey]);

  // By manager, the open device's manager and domain open, so the tree can scroll to it (F-18).
  const { selectedDeviceId: openDeviceId, selectedClusterRef: openClusterRef } = rest;
  useEffect(() => {
    if (!groupByManager || (!openDeviceId && !openClusterRef)) return;
    const clusterMembers = new Set(openClusterRef ? devices.filter((d) => d.cluster_member_ref === openClusterRef).map((d) => d.device_id) : []);
    setOpen((prev) => {
      const next = new Set(prev);
      for (const manager of treeManagers) {
        const tree = trees.get(manager.device_id);
        if (!tree) continue;
        managerGroups(tree).forEach((g, i) => {
          if ((openDeviceId && g.deviceIds.has(openDeviceId)) || [...clusterMembers].some((id) => g.deviceIds.has(id))) {
            next.add(manager.device_id);
            next.add(`${manager.device_id}|${g.domain ?? i}`);
          }
        });
      }
      return next.size === prev.size ? prev : next;
    });
  }, [groupByManager, openDeviceId, openClusterRef, trees]);

  if (!groupByManager || managers.length === 0 || (treeManagers.length > 0 && trees.size === 0)) return <FlatDeviceList devices={devices} {...rest} />;
  const byId = new Map(devices.map((d) => [d.device_id, d]));
  const placed = new Set<string>();
  const sections = managers.map((m) => {
    const tree = trees.get(m.device_id);
    const groups = tree ? managerGroups(tree).map((g) => {
      const members = [...g.deviceIds].map((id) => byId.get(id)).filter((d): d is DeviceSummary => d !== undefined && d.role !== "management_server");
      // a whole cluster moves with any of its members, so a cluster is never split across two places
      const refs = new Set(members.map((d) => d.cluster_member_ref).filter(Boolean));
      const all = devices.filter((d) => members.includes(d) || (d.cluster_member_ref && refs.has(d.cluster_member_ref)));
      all.forEach((d) => placed.add(d.device_id));
      return { domain: g.domain, devices: all };
    }).filter((g) => g.devices.length > 0) : [];
    placed.add(m.device_id);
    return { manager: m, groups };
  });
  const unmanaged = devices.filter((d) => !placed.has(d.device_id));
  const toggle = (k: string) => setOpen((prev) => { const n = new Set(prev); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  return (
    <Stack spacing={1.25}>
      {sections.map(({ manager, groups }) => {
        const expanded = open.has(manager.device_id);
        const total = groups.reduce((a, g) => a + g.devices.length, 0);
        // A manager whose devices are not neXus devices (a Symantec Management Center's ProxySGs): the names its own
        // inventory lists, shown under it -- before 2026-09-25 nothing appeared under the SMC.
        const listed = groups.length === 0 && manager.virtual_systems
          ? manager.virtual_systems.split(/,\s*/).filter(Boolean) : [];
        const listedLabels = childLabels(manager.vendor_hint, manager.role);
        return (
          <Box key={manager.device_id} data-row="manager" sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            <Box data-row="manager-head" sx={{ display: "flex", alignItems: "center", gap: 1, minHeight: 44, boxSizing: "border-box", px: 1, py: 0.5,
              borderRadius: "8px", border: "1px solid", minWidth: 0,
              borderColor: rest.selectedDeviceId === manager.device_id ? m3.primary : m3.outlineVar,
              bgcolor: rest.selectedDeviceId === manager.device_id ? m3.primaryContainer : m3.scLow }}>
              <Box component="span" role="button" tabIndex={0} aria-expanded={expanded}
                aria-label={expanded ? "Collapse managed devices" : "Expand managed devices"}
                onClick={() => toggle(manager.device_id)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") toggle(manager.device_id); }}
                sx={{ cursor: "pointer", width: 18, flex: "none", textAlign: "center", color: "text.secondary", fontSize: "0.8rem", "&:hover": { color: m3.primary } }}>
                {expanded ? "▾" : "▸"}
              </Box>
              <VendorAvatar vendorHint={manager.vendor_hint} model={manager.model} hostname={manager.hostname ?? manager.device_id} />
              <Box data-row-content sx={{ flex: 1, minWidth: 0, display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 1, rowGap: 0.5 }}>
              <Box role="button" tabIndex={0} onClick={() => rest.onSelectDevice(manager)}
                onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") rest.onSelectDevice(manager); }}
                sx={{ flex: "1 1 96px", minWidth: 0, cursor: "pointer" }}>
                <Typography variant="body2" sx={{ fontWeight: 600, fontSize: 13, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  title={manager.hostname ?? manager.device_id}>
                  {manager.hostname ?? "UNKNOWN"}
                </Typography>
                <Typography sx={{ fontSize: 11, color: m3.onSurfaceVar, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  title={MANAGER_KIND[manager.vendor_hint] ?? "Management server"}>
                  {MANAGER_KIND[manager.vendor_hint] ?? "Management server"}
                </Typography>
              </Box>
              {rest.logChips?.get(manager.device_id) && (
                <LogFindingChip chip={rest.logChips.get(manager.device_id)!} />
              )}
              {/* Listed manager inventory is external; Infoblox rows count their listed grid members. */}
              {manager.vendor_hint === "infoblox" ? (
                <StatusChip tone="neutral" label={plural(listed.length, "member")} dense />
              ) : (total > 0 || manager.vendor_hint === "check_point" || manager.vendor_hint === "palo_alto") && (
                <StatusChip tone="neutral" label={`${total} managed`} dense />
              )}
              {manager.vendor_hint !== "infoblox" && total === 0 && listed.length > 0 && <StatusChip tone="neutral" label={`${listed.length} managed`} dense />}
              </Box>
            </Box>
            {expanded && listed.length > 0 && (
              <Box sx={{ pl: 2, display: "flex", flexDirection: "column", gap: 0.75, borderLeft: `2px solid ${m3.outlineVar}`, ml: 1 }}>
                <Typography sx={{ fontSize: 11.5, fontWeight: 700, letterSpacing: "0.04em", color: m3.onSurfaceVar, px: 0.5 }}>
                  {listedLabels.heading.toUpperCase()} · {listed.length}
                </Typography>
                {listed.map((name) => (
                  <Box key={name} role="button" tabIndex={0} onClick={() => rest.onSelectDevice(manager, name)}
                    onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") rest.onSelectDevice(manager, name); }}
                    title="Read through the management server -- open it for this device's facts"
                    sx={{ display: "flex", alignItems: "center", gap: 1, px: 1, py: 0.75, borderRadius: "8px", cursor: "pointer",
                      border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, "&:hover": { bgcolor: m3.scLow } }}>
                    <StatusChip tone="neutral" label={listedLabels.chip} dense />
                    <Typography sx={{ fontSize: 13, fontWeight: 600, flex: 1, minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }} title={name}>{name}</Typography>
                    <Typography sx={{ fontSize: 11, color: m3.onSurfaceVar }}>{listedLabels.tag}</Typography>
                  </Box>
                ))}
              </Box>
            )}
            {expanded && groups.length > 0 && (
              <Box sx={{ pl: 2, display: "flex", flexDirection: "column", gap: 1, borderLeft: `2px solid ${m3.outlineVar}`, ml: 1 }}>
                {groups.map((g, i) => {
                  const k = `${manager.device_id}|${g.domain ?? i}`;
                  const domainOpen = groups.length === 1 || open.has(k);
                  return (
                    <Box key={k} data-domain={g.domain ?? ""} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
                      {groups.length > 1 && (
                        <Box role="button" tabIndex={0} aria-expanded={domainOpen} onClick={() => toggle(k)}
                          onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") toggle(k); }}
                          sx={{ display: "flex", alignItems: "center", gap: 1, cursor: "pointer", px: 0.5, py: 0.25 }}>
                          <Box component="span" sx={{ color: m3.onSurfaceVar, width: 12, fontSize: 12 }}>{domainOpen ? "▾" : "▸"}</Box>
                          <Typography sx={{ fontSize: 12, fontWeight: 700, letterSpacing: "0.04em", color: m3.onSurfaceVar, flex: 1, minWidth: 0, overflowWrap: "anywhere" }}>
                            {g.domain ?? "No domain"}
                          </Typography>
                          <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{g.devices.length}</Typography>
                        </Box>
                      )}
                      {domainOpen && <FlatDeviceList devices={g.devices} {...rest} />}
                    </Box>
                  );
                })}
              </Box>
            )}
          </Box>
        );
      })}
      {unmanaged.length > 0 && <FlatDeviceList devices={unmanaged} {...rest} />}
    </Stack>
  );
}

function FlatDeviceList({
  devices,
  selectedDeviceId,
  selectedClusterRef,
  selectedVs = null,
  clusterOnly = false,
  showVirtualSystems = true,
  showMembers = true,
  logChips,
  matches,
  onSelectDevice,
  onSelectCluster,
}: {
  readonly devices: readonly DeviceSummary[];
  readonly selectedDeviceId: string | null;
  readonly selectedClusterRef: string | null;
  readonly selectedVs?: string | null;
  readonly clusterOnly?: boolean;
  /** False (Configuration): virtual systems are not tree nodes; the entity's own detail lists them. */
  readonly showVirtualSystems?: boolean;
  /** Member rows under a cluster that has no virtual systems (UI review 2026-10-18, F-18); a VSX cluster lists its virtual systems instead. */
  readonly showMembers?: boolean;
  /** Log detection chips outside the shadow period, keyed by opaque `device_id`. */
  readonly logChips?: ReadonlyMap<string, LogFindingChipData>;
  /** The list search's matches, keyed by `device_id`: each row says why it is there. */
  readonly matches?: ReadonlyMap<string, DeviceMatch>;
  readonly onSelectDevice: (device: DeviceSummary, selectedVs?: string) => void;
  readonly onSelectCluster: (ref: string, members: DeviceSummary[], selectedVs?: string) => void;
}) {
  const [openMembers, setOpenMembers] = useState<ReadonlySet<string>>(new Set());
  const listRef = useRef<HTMLDivElement>(null);
  // UI review 2026-11-05, C5: every cluster's children start collapsed (a count badge on the row says how many); a
  // cluster opens when it is selected or holds the selected virtual system.
  const [expandedRefs, setExpandedRefs] = useState<ReadonlySet<string>>(() => new Set(selectedClusterRef ? [selectedClusterRef] : []));
  const [expandedStandaloneRefs, setExpandedStandaloneRefs] = useState<ReadonlySet<string>>(new Set());

  const groups = new Map<string, DeviceSummary[]>();
  const standalone: DeviceSummary[] = [];
  for (const device of devices) {
    if (device.cluster_member_ref) {
      const members = groups.get(device.cluster_member_ref) ?? [];
      members.push(device);
      groups.set(device.cluster_member_ref, members);
    } else {
      standalone.push(device);
    }
  }

  // Opening a member (from the tree, a link, the global search) opens its cluster's member rows so the open device is visible.
  const selectedClusterOfDevice = selectedDeviceId
    ? [...groups.entries()].find(([, members]) => members.some((m) => m.device_id === selectedDeviceId))?.[0] ?? null : null;
  useEffect(() => {
    if (selectedClusterOfDevice) setOpenMembers((prev) => (prev.has(selectedClusterOfDevice) ? prev : new Set(prev).add(selectedClusterOfDevice)));
  }, [selectedClusterOfDevice]);
  // The open cluster or virtual system scrolls into view too; the member rows are mounted by then (the effect follows openMembers),
  // and so are its virtual systems: the scroll runs again once the selected cluster has opened (its children start collapsed).
  const selectedOpen = selectedClusterRef ? expandedRefs.has(selectedClusterRef) : false;
  useEffect(() => {
    if (!selectedClusterRef) return;
    const marked = listRef.current?.querySelectorAll('[data-selected="true"]');
    marked?.[marked.length - 1]?.scrollIntoView?.({ block: "nearest" });
  }, [selectedClusterRef, selectedVs, selectedOpen]);
  const toggleMembers = (ref: string) => setOpenMembers((prev) => {
    const next = new Set(prev);
    if (next.has(ref)) next.delete(ref); else next.add(ref);
    return next;
  });

  useEffect(() => {
    if (selectedClusterRef) setExpandedRefs((prev) => (prev.has(selectedClusterRef) ? prev : new Set(prev).add(selectedClusterRef)));
  }, [selectedClusterRef]);
  const toggle = (ref: string) => setExpandedRefs((prev) => {
    const next = new Set(prev);
    if (next.has(ref)) next.delete(ref);
    else next.add(ref);
    return next;
  });
  const toggleStandalone = (id: string) => setExpandedStandaloneRefs((prev) => {
    const next = new Set(prev);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  });

  return (
    <Stack spacing={1.25} ref={listRef}>
      {[...groups.entries()].map(([ref, members]) => {
        const isCollapsed = !expandedRefs.has(ref);
        const firstMember = members[0];
        const isPaloAlto = firstMember?.vendor_hint === "palo_alto";
        const isSelected = selectedClusterRef === ref;
        // F-18: the cluster stays highlighted while one of its members is open (the member row carries the stronger mark).
        const holdsSelectedDevice = !isSelected && members.some((m) => m.device_id === selectedDeviceId);
        const clusterTitle = deriveClusterTitle(ref, members);
        const clusterVsList = Array.from(
          new Set(
            members.flatMap((m) =>
              m.virtual_systems ? m.virtual_systems.split(/,\s*/) : []
            )
          )
        ).filter(Boolean).sort();
        // A cluster with virtual systems lists those; one without lists its members (F-18). Either way the chevron opens something.
        const memberMode = showMembers && clusterVsList.length === 0;
        const membersOpen = openMembers.has(ref);
        const hasChevron = memberMode || (showVirtualSystems && clusterVsList.length > 0);
        const clusterChip = clusterLogChip(members, logChips);
        const clusterWhy = matchLine(mergeReasons(members.map((m) => matches?.get(m.device_id))));

        return (
          <Box key={ref} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            <Box
              role="button"
              tabIndex={0}
              onClick={() => {
                if (clusterOnly) {
                  setExpandedRefs((prev) => new Set(prev).add(ref));
                }
                onSelectCluster(ref, members);
              }}
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === " ") {
                  if (clusterOnly) {
                    setExpandedRefs((prev) => new Set(prev).add(ref));
                  }
                  onSelectCluster(ref, members);
                }
              }}
              data-row="cluster"
              data-selected={isSelected ? "true" : undefined}
              data-holds-selected={holdsSelectedDevice ? "true" : undefined}
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 1,
                minHeight: 44,
                boxSizing: "border-box",
                px: 1,
                py: 0.5,
                cursor: "pointer",
                bgcolor: isSelected ? m3.primaryContainer : holdsSelectedDevice ? m3.secondaryContainer : m3.scLow,
                borderRadius: "8px",
                border: "1px solid",
                borderColor: isSelected || holdsSelectedDevice ? m3.primary : m3.outlineVar,
                "&:hover": { borderColor: m3.primary },
              }}
            >
              <VendorAvatar
                vendorHint={firstMember?.vendor_hint ?? "check_point"}
                model={firstMember?.model}
                hostname={clusterTitle}
              />
              {/* The name keeps at least ~12 characters; the chips wrap below it instead of squeezing it to one letter (PO 2026-11-24). */}
              <Box data-row-content sx={{ flex: 1, minWidth: 0, display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1, flexWrap: "wrap", rowGap: 0.5 }}>
                <Typography
                  variant="body2"
                  data-cluster-name
                  sx={{ fontWeight: 600, fontSize: 13, flex: "1 1 auto", minWidth: 96, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}
                  title={clusterTitle}
                >
                  {clusterTitle}
                </Typography>
                <Box data-row-chips sx={{ display: "flex", alignItems: "center", gap: 0.5, flexWrap: "wrap", minWidth: 0, maxWidth: "100%" }}>
                  <StatusChip tone="neutral" label="CLS" dense />
                  {clusterHealthLabel(members) !== "Live" && (
                    <StatusChip
                      tone={clusterHealthTone(members)}
                      label={clusterHealthLabel(members)}
                      dense
                    />
                  )}
                  {clusterChip && <LogFindingChip chip={clusterChip} />}
                  {hasChevron && (
                    <span data-testid="tree-child-count">
                      <StatusChip tone="neutral" dense
                        label={memberMode ? `${members.length} ${members.length === 1 ? "member" : "members"}` : `${clusterVsList.length} ${isPaloAlto ? "VSYS" : "VS"}`} />
                    </span>
                  )}
                </Box>
                {clusterWhy && <MatchWhy text={clusterWhy} />}
              </Box>
              {hasChevron && (
                <Box
                  component="span"
                  role="button"
                  tabIndex={0}
                  aria-expanded={memberMode ? membersOpen : !isCollapsed}
                  onClick={(e) => {
                    e.stopPropagation();
                    if (memberMode) toggleMembers(ref); else toggle(ref);
                  }}
                  onKeyDown={(e) => {
                    if (e.key === "Enter" || e.key === " ") {
                      e.stopPropagation();
                      if (memberMode) toggleMembers(ref); else toggle(ref);
                    }
                  }}
                  sx={{
                    cursor: "pointer",
                    flex: "none",
                    px: 0.5,
                    color: "text.secondary",
                    fontSize: "0.875rem",
                    "&:hover": { color: m3.primary },
                  }}
                  title={memberMode
                    ? (membersOpen ? "Collapse members" : "Expand members")
                    : (isCollapsed ? "Expand virtual systems" : "Collapse virtual systems")}
                >
                  {(memberMode ? !membersOpen : isCollapsed) ? "▼" : "▲"}
                </Box>
              )}
            </Box>
            {!isCollapsed && (
              <Stack spacing={1}>
                {/* Design language §2: a member is a column or a chip inside the cluster's
                    own detail, never a sibling row in this list -- the cluster's own caption
                    line above already names every member, and its detail header repeats them
                    with IP/serial/version. Nothing here loses that information; it only stops
                    duplicating each member as its own selectable row. */}
                {showVirtualSystems && clusterVsList.length > 0 && (
                  <Box sx={{ pl: 2.5, display: "flex", flexDirection: "column", gap: 0.75, mt: 0.5 }}>
                    <Typography
                      variant="caption"
                      sx={{
                        fontWeight: 700,
                        color: m3.onSurfaceVar,
                        fontSize: "0.72rem",
                        letterSpacing: "0.04em",
                        textTransform: "uppercase",
                        display: "flex",
                        alignItems: "center",
                        gap: 0.5,
                      }}
                    >
                      <span>{isPaloAlto ? "Virtual Systems (VSYS)" : "Virtual Systems (VSX)"}</span>
                      <Chip
                        size="small"
                        label={clusterVsList.length}
                        sx={{ height: 18, fontSize: "0.65rem", fontWeight: 700, bgcolor: m3.scHigh }}
                      />
                    </Typography>
                    <Stack spacing={0.5}>
                      {clusterVsList.map((vsName) => {
                        const isVsSelected = selectedClusterRef === ref && selectedVs === vsName;
                        return (
                          <Box
                            key={vsName}
                            data-selected={isVsSelected ? "true" : undefined}
                            role="button"
                            tabIndex={0}
                            onClick={(e) => {
                              e.stopPropagation();
                              onSelectCluster(ref, members, vsName);
                            }}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.stopPropagation();
                                onSelectCluster(ref, members, vsName);
                              }
                            }}
                            sx={{
                              display: "flex",
                              alignItems: "center",
                              gap: 1,
                              p: 1,
                              borderRadius: "8px",
                              bgcolor: isVsSelected ? m3.primaryContainer : m3.scLowest,
                              border: "1px solid",
                              borderColor: isVsSelected ? m3.primary : m3.outlineVar,
                              cursor: "pointer",
                              "&:hover": { borderColor: m3.primary },
                            }}
                          >
                            <Chip
                              label={isPaloAlto ? "VSYS" : "VS"}
                              size="small"
                              sx={{
                                height: 20,
                                fontSize: "0.68rem",
                                fontWeight: 700,
                                bgcolor: m3.scHigh,
                                color: m3.onSurface,
                                borderRadius: "4px",
                              }}
                            />
                            <Typography
                              variant="body2"
                              title={vsName}
                              sx={{
                                fontWeight: isVsSelected ? 700 : 500,
                                color: isVsSelected ? m3.primary : m3.onSurface,
                                flex: 1,
                                minWidth: 0,
                                overflow: "hidden",
                                textOverflow: "ellipsis",
                                whiteSpace: "nowrap",
                                fontSize: "0.82rem",
                              }}
                            >
                              {vsName}
                            </Typography>
                            <Typography variant="caption" sx={{ color: "text.secondary", fontSize: "0.7rem" }}>
                              {isPaloAlto ? "PAN-OS" : "VSX"}
                            </Typography>
                          </Box>
                        );
                      })}
                    </Stack>
                  </Box>
                )}
              </Stack>
            )}
            {memberMode && membersOpen && (
              // F-18: the members of a cluster with no virtual systems, M1 then M2, each opening its own device screen. The
              // cluster row above stays highlighted while one of them is open.
              <Stack spacing={0.75} data-members={ref}>
                {orderMembers(members).map((member) => (
                  <DeviceRow
                    key={member.device_id}
                    device={member}
                    indented
                    selected={member.device_id === selectedDeviceId && !selectedVs}
                    logChip={logChips?.get(member.device_id)}
                    why={matchLine(matches?.get(member.device_id)?.reasons ?? [])}
                    onSelect={(dev) => onSelectDevice(dev)}
                  />
                ))}
              </Stack>
            )}
          </Box>
        );
      })}
      {!clusterOnly && standalone.map((device) => {
        const labels = childLabels(device.vendor_hint, device.role);
        const standaloneVsList = device.virtual_systems
          ? device.virtual_systems.split(/,\s*/).filter(Boolean)
          : [];
        const isDeviceSelected = device.device_id === selectedDeviceId;
        const isExpanded = expandedStandaloneRefs.has(device.device_id);
        const childCountLabel = device.vendor_hint === "infoblox" ? "members" : labels.chip;
        const why = matchLine(matches?.get(device.device_id)?.reasons ?? []);

        if (standaloneVsList.length === 0 || !showVirtualSystems) {
          return (
            <DeviceRow
              key={device.device_id}
              device={device}
              selected={isDeviceSelected && !selectedVs}
              logChip={logChips?.get(device.device_id)}
              why={why}
              onSelect={(dev) => onSelectDevice(dev)}
              trailingExtra={standaloneVsList.length > 0
                ? <StatusChip tone="neutral" label={`${standaloneVsList.length} ${childCountLabel}`} dense />
                : undefined}
            />
          );
        }

        return (
          <Box key={device.device_id} sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
            <DeviceRow
              device={device}
              selected={isDeviceSelected && !selectedVs}
              logChip={logChips?.get(device.device_id)}
              why={why}
              onSelect={(dev) => onSelectDevice(dev)}
              trailingExtra={
                <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
                  <StatusChip
                    tone="neutral"
                    label={`${standaloneVsList.length} ${childCountLabel}`}
                    dense
                  />
                  <Box
                    component="span"
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleStandalone(device.device_id);
                    }}
                    sx={{
                      cursor: "pointer",
                      px: 0.5,
                      color: "text.secondary",
                      fontSize: "0.875rem",
                      "&:hover": { color: m3.primary },
                    }}
                    title={isExpanded ? "Collapse virtual systems" : "Expand virtual systems"}
                  >
                    {isExpanded ? "▾" : "▸"}
                  </Box>
                </Box>
              }
            />
            {isExpanded && (
              <Box sx={{ pl: 2.5, display: "flex", flexDirection: "column", gap: 0.75, mt: 0.25 }}>
                <Typography
                  variant="caption"
                  sx={{
                    fontWeight: 700,
                    color: m3.onSurfaceVar,
                    fontSize: "0.72rem",
                    letterSpacing: "0.04em",
                    textTransform: "uppercase",
                    display: "flex",
                    alignItems: "center",
                    gap: 0.5,
                  }}
                >
                  <span>{labels.heading}</span>
                  <Chip
                    size="small"
                    label={standaloneVsList.length}
                    sx={{ height: 18, fontSize: "0.65rem", fontWeight: 700, bgcolor: m3.scHigh }}
                  />
                </Typography>
                <Stack spacing={0.5}>
                  {standaloneVsList.map((vsName) => {
                    const isVsSelected = isDeviceSelected && selectedVs === vsName;
                    return (
                      <Box
                        key={vsName}
                        role="button"
                        tabIndex={0}
                        onClick={(e) => {
                          e.stopPropagation();
                          onSelectDevice(device, vsName);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.stopPropagation();
                            onSelectDevice(device, vsName);
                          }
                        }}
                        sx={{
                          display: "flex",
                          alignItems: "center",
                          gap: 1,
                          p: 1,
                          borderRadius: "8px",
                          bgcolor: isVsSelected ? m3.primaryContainer : m3.scLowest,
                          border: "1px solid",
                          borderColor: isVsSelected ? m3.primary : m3.outlineVar,
                          cursor: "pointer",
                          "&:hover": { borderColor: m3.primary },
                        }}
                      >
                        <Chip
                          label={labels.chip}
                          size="small"
                          sx={{
                            height: 20,
                            fontSize: "0.68rem",
                            fontWeight: 700,
                            bgcolor: m3.scHigh,
                            color: m3.onSurface,
                            borderRadius: "4px",
                          }}
                        />
                        <Typography
                          variant="body2"
                          title={vsName}
                          sx={{
                            fontWeight: isVsSelected ? 700 : 500,
                            color: isVsSelected ? m3.primary : m3.onSurface,
                            flex: 1,
                            minWidth: 0,
                            overflow: "hidden",
                            textOverflow: "ellipsis",
                            whiteSpace: "nowrap",
                            fontSize: "0.82rem",
                          }}
                        >
                          {vsName}
                        </Typography>
                        <Typography variant="caption" sx={{ color: "text.secondary", fontSize: "0.7rem" }}>
                          {labels.tag}
                        </Typography>
                      </Box>
                    );
                  })}
                </Stack>
              </Box>
            )}
          </Box>
        );
      })}
    </Stack>
  );
}

/**
 * The Devices screen's one count sentence, from the one /devices list, for both the header and the landing text
 * (UI review 2026-10-18, F-3: the landing said "135 devices are enrolled" under a header saying 133 enrolled).
 * Enrolled means ENROLLED, as on the Overview ({@link estateDevicesLabel}: "133 enrolled devices"); every other
 * registered device (drafts included) is named, never folded in.
 */
/**
 * The left list's caption (UI review 2026-12-07, Lane J): counts evidenced devices plainly without calling stale
 * devices "Live", and calls out devices whose latest inventory read is over 72 h old (or 24–72 h when none are over 72 h)
 * so the list caption never contradicts the Fleet summary's freshness card.
 */
export function deviceListCaption(devices: readonly DeviceSummary[], now: number = Date.now()): string {
  const withEvidence = devices.filter(isDeviceLive);
  const staleOver72h = withEvidence.filter((d) => freshnessOf(d.inventory_collected_at, now) === "stale").length;
  const ageing24_72h = withEvidence.filter((d) => freshnessOf(d.inventory_collected_at, now) === "ageing").length;
  return joinDot([
    `${formatCount(devices.length)} ${devices.length === 1 ? "device" : "devices"}`,
    `${formatCount(withEvidence.length)} with evidence`,
    staleOver72h > 0
      ? `${formatCount(staleOver72h)} over 72 h`
      : ageing24_72h > 0
        ? `${formatCount(ageing24_72h)} aged 24–72 h`
        : null,
  ]);
}

export function registeredLabel(devices: ReadonlyArray<{ enrollment_state: string }>): string {
  const enrolled = devices.filter((d) => d.enrollment_state === "ENROLLED").length;
  return enrolled === devices.length
    ? `${enrolled} enrolled device${enrolled === 1 ? "" : "s"}`
    : `${devices.length} registered · ${enrolled} enrolled`;
}

/**
 * The Devices screen's one-row header while an object is open (local helper; a candidate for ScreenLayout once the
 * design language settles): the way back, the title with its count beside it, and the unchanged fleet controls.
 */
function CompactScreenHeader({ title, subtitle, back, actions }: { readonly title: string; readonly subtitle: string; readonly back: React.ReactNode; readonly actions: React.ReactNode }) {
  const [open, setOpen] = useState(false);
  const anchorRef = useRef<HTMLDivElement>(null);
  return (
    <Box data-testid="compact-screen-header" sx={{ display: "flex", alignItems: "center", flexWrap: "wrap", columnGap: 2, rowGap: 1, px: 0.5, minHeight: 40 }}>
      {back}
      <Box sx={{ display: "flex", alignItems: "baseline", columnGap: 1.25, minWidth: 0 }}>
        <Typography variant="h4" component="h2" sx={{ whiteSpace: "nowrap" }}>{title}</Typography>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar, whiteSpace: "nowrap" }}>{subtitle}</Typography>
      </Box>
      {/* The five fleet controls, unchanged (names, gating, order), behind one button while an object has the room. */}
      <Box ref={anchorRef} sx={{ ml: "auto" }}>
        <M3Button emphasis="outlined" icon="operations" onClick={() => setOpen(true)}>Fleet actions</M3Button>
      </Box>
      <Popover open={open} anchorEl={anchorRef.current} onClose={() => setOpen(false)}
        anchorOrigin={{ vertical: "bottom", horizontal: "right" }} transformOrigin={{ vertical: "top", horizontal: "right" }}>
        <Box role="group" aria-label="Fleet actions" sx={{ display: "flex", flexDirection: "column", alignItems: "stretch", gap: 1, p: 1.5, minWidth: 260 }}
          onClick={(e) => { if ((e.target as HTMLElement).closest("button, a")) setOpen(false); }}>
          {actions}
        </Box>
      </Popover>
    </Box>
  );
}

export type FormFilter = "all" | "cluster" | "standalone" | "manager" | "appliance";
const FORM_FILTERS: readonly FormFilter[] = ["all", "cluster", "standalone", "manager", "appliance"];

const FILTER_URL_PARAMS = ["vendor", "form", "scope", "problems", "inventory_age", "hotfix_level", "sw_version", "sw_major", "hw_model", "change_state", "cluster_diff", "log"] as const;

/** `?form=cluster|standalone|manager|appliance` (the Fleet summary's Form chips); the older `?scope=cluster` still lands on clusters. */
export function formFromUrl(form: string | null, scope: string | null): FormFilter {
  if (form && (FORM_FILTERS as readonly string[]).includes(form)) return form as FormFilter;
  return scope === "cluster" ? "cluster" : "all";
}

/** One device's form: a cluster member, a management server, an appliance, else a standalone gateway. */
export function matchesForm(device: Pick<DeviceSummary, "cluster_member_ref" | "role">, form: FormFilter): boolean {
  switch (form) {
    case "cluster": return Boolean(device.cluster_member_ref);
    case "manager": return device.role === "management_server";
    case "appliance": return device.role === "appliance";
    case "standalone": return !device.cluster_member_ref && device.role !== "management_server" && device.role !== "appliance";
    default: return true;
  }
}

/** The Inventory screen: the Labels page at its own address (`/m/inventory/labels`), else the devices and their lifecycle view. */
function linkedDeviceIdOf(pathname: string): string | null {
  const match = /^\/m\/inventory\/devices\/([^/]+)\/?$/.exec(pathname);
  return match ? decodeURIComponent(match[1]) : null;
}

export function InventoryScreen() {
  const pathname = useLocationPathname();
  const search = useLocationSearch();
  if (inventoryEntryOf(pathname, search) !== "labels") return <DevicesScreen />;
  return <ScreenRoot screenType="list">
    <ScreenHeader title="Labels" subtitle="Classify firewalls and policies, and filter by the class" />
    <LabelsPage />
  </ScreenRoot>;
}

function DevicesScreen() {
  const isLifecycleAddress = () =>
    typeof window !== "undefined" && inventoryEntryOf(window.location.pathname, window.location.search) === "lifecycle";
  const [lifecycleView, setLifecycleView] = useState(isLifecycleAddress);
  // The view is part of the address (`/m/inventory/lifecycle` or legacy `?screen=inventory&view=lifecycle`), so it can be
  // bookmarked, the browser's Back leaves it, and the navigation lights "Lifecycle and security" rather than "Devices".
  const showLifecycle = (on: boolean) => {
    setLifecycleView(on);
    if (typeof window !== "undefined" && window.location.pathname.startsWith("/m/inventory/")) {
      navigateTo(on ? "/m/inventory/lifecycle" : "/m/inventory/devices", "push");
    } else {
      writeUrlParams({ view: on ? "lifecycle" : null }, "push");
    }
  };
  useEffect(() => {
    const syncLifecycle = () => setLifecycleView(isLifecycleAddress());
    window.addEventListener("popstate", syncLifecycle);
    window.addEventListener(URL_CHANGE_EVENT, syncLifecycle);
    return () => {
      window.removeEventListener("popstate", syncLifecycle);
      window.removeEventListener(URL_CHANGE_EVENT, syncLifecycle);
    };
  }, []);
  useUrlParamSync("view", useCallback(() => setLifecycleView(isLifecycleAddress()), []));
  const { data, error, refresh } = useFetchOnMount(
    () => listDevices().then((result) => result.devices ?? []),
    describeApiError,
  );
  const [selectedDevice, setSelectedDevice] = useState<DeviceSummary | null>(null);
  const [selectedDeviceVs, setSelectedDeviceVs] = useState<string | null>(null);
  const [selectedCluster, setSelectedCluster] = useState<{ ref: string; members: DeviceSummary[]; initialVs?: string } | null>(null);
  const clusterCacheRef = useRef<Map<string, ClusterInventory>>(new Map());
  const [bulkBusy, setBulkBusy] = useState(false);
  const [bulkResult, setBulkResult] = useState<{ enrolled_devices: number; admitted: number; refused: number } | null>(null);
  // The top bar's search narrows this list (one search box, PO 2026-09-24).
  const searchTerm = useListSearch();
  const masked = useSyncExternalStore(subscribeMasked, responsesAreMasked);
  // Review §4: one chip row per filter dimension, each labelled; the dimensions combine.
  const [vendorFilter, setVendorFilter] = useState<string>(
    () => urlParam("vendor") || "all");
  // Form (Fleet summary quick filters): clusters, standalone gateways, management servers, appliances; `?form=` carries it.
  const [scopeFilter, setScopeFilter] = useState<FormFilter>(() => formFromUrl(urlParam("form"), urlParam("scope")));
  const [stateFilter, setStateFilter] = useState<"all" | "draft" | "failed" | "stale">("all");
  const [problemsOnly, setProblemsOnly] = useState<boolean>(() => urlParam("problems") === "1");
  // V253: ASAs whose newest backup differs from their startup configuration ("Saved config differs").
  const [savedDiffers, setSavedDiffers] = useState(false);
  const asaRelations = useAsaConfigRelations(data?.some((d) => d.vendor_hint === "cisco_asa") === true);
  const savedDiffersIds = useMemo(() => savedConfigDiffersIds(asaRelations), [asaRelations]);
  // Log detection chips (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md §9, §10): fetched for Check Point / Palo Alto fleets when
  // the session has log-read access, and rendered in the Devices list ONLY outside the shadow period (`enabled && !shadow`).
  const session = useSession();
  const canReadLogFindings = planeGranted(session?.permissions, "PacketAnalysis");
  const hasSystemLogDevices = data?.some((d) => d.vendor_hint === "check_point" || d.vendor_hint === "palo_alto") === true;
  const [logChips, setLogChips] = useState<ReadonlyMap<string, LogFindingChipData>>(() => new Map());
  const [logChipsTruncated, setLogChipsTruncated] = useState<string | null>(null);
  const [logChipsError, setLogChipsError] = useState<string | null>(null);
  // `?log=critical|attention|unknown|findings`. The filter and its row exist only outside the shadow period (chips present) or
  // when the chips could not be read; otherwise a link to it changes nothing.
  const [logFilterChoice, setLogFilterChoice] = useState<LogFilter>(() => logFilterFromUrl(urlParam("log")));
  const logRowVisible = logChips.size > 0 || logChipsError !== null;
  const logFilter: LogFilter = logRowVisible ? logFilterChoice : "";
  const logReadProblem = logChipsError !== null || logChipsTruncated !== null;
  useEffect(() => {
    if (!hasSystemLogDevices || !canReadLogFindings) {
      setLogChips((prev) => (prev.size === 0 ? prev : new Map()));
      setLogChipsTruncated(null);
      setLogChipsError(null);
      return undefined;
    }
    let live = true;
    Promise.resolve(getLogFindingChips())
      .then((ans) => {
        if (!live) return;
        const normalized = normalizeLogChipsAnswer(ans);
        setLogChips(normalized.chips);
        setLogChipsTruncated(normalized.truncatedNote);
        setLogChipsError(null);
      })
      .catch((err) => {
        if (!live) return;
        setLogChips(new Map());
        setLogChipsTruncated(null);
        setLogChipsError(describeApiError(err));
      });
    return () => { live = false; };
  }, [hasSystemLogDevices, canReadLogFindings]);
  // Cross-screen links (global search, cluster context strip): preselect a cluster or a device once the list is in.
  const [pendingClusterRef, setPendingClusterRef] = useState<string | null>(() => urlParam("cluster_ref"));
  // `/m/inventory/devices/<device_id>` (links, bookmarks, mails) is this same screen with that device open.
  const linkedDeviceId = linkedDeviceIdOf(useLocationPathname());
  const [pendingDeviceId, setPendingDeviceId] = useState<string | null>(
    () => urlParam("device_id") ?? linkedDeviceIdOf(window.location.pathname));
  useEffect(() => { if (linkedDeviceId) setPendingDeviceId(linkedDeviceId); }, [linkedDeviceId]);
  // The device a link asked for, once it was looked up in the list; `missingDeviceId` when the list does not hold it.
  const [appliedDeviceId, setAppliedDeviceId] = useState<string | null>(null);
  const [missingDeviceId, setMissingDeviceId] = useState<string | null>(null);
  const [deleteError, setDeleteError] = useState<string | null>(null);
  const canDelete = useRoleAllows(PLANE_ADMIN);
  useUrlParamSync("cluster_ref", useCallback((value: string | null) => { if (value) setPendingClusterRef(value); }, []));
  useUrlParamSync("device_id", useCallback((value: string | null) => { if (value) setPendingDeviceId(value); }, []));
  // Overview links (OVERVIEW_EXCEPTION_SCREEN_CONTRACT §4.2): inventory evidence age bucket and hotfix level.
  const [ageFilter, setAgeFilter] = useState<string | null>(() => urlParam("inventory_age"));
  const [hotfixFilter, setHotfixFilter] = useState<string | null>(() => urlParam("hotfix_level"));
  // Overview version donuts: an exact software version, or a Palo Alto major (x.y) / Check Point version.
  const [versionFilter, setVersionFilter] = useState<{ kind: "exact" | "major"; value: string } | null>(() =>
    urlParam("sw_version") ? { kind: "exact", value: urlParam("sw_version")! } : urlParam("sw_major") ? { kind: "major", value: urlParam("sw_major")! } : null);
  // Overview model donuts: Check Point appliance family (show asset system) or Palo Alto model.
  const [modelFilter, setModelFilter] = useState<string | null>(() => urlParam("hw_model"));
  // One device screen (PO 2026-09-25): old Config links land here -- ?tab=configuration opens that tab, and the
  // configuration filters (changed since the previous read, clusters whose members differ) narrow this list.
  const [initialTab] = useState<string | null>(() => urlParam("tab"));
  const [changedOnly, setChangedOnly] = useState<boolean>(() => urlParam("change_state") === "changed");
  const [diffOnly, setDiffOnly] = useState<boolean>(() => urlParam("cluster_diff") === "present");
  // Fleet summary chips link to `?screen=inventory&...` while this screen may already be mounted: re-apply the URL-backed
  // filters when (and only when) one of them changes in the address, clearing any that the new address no longer carries.
  const filterUrlSignature = () => FILTER_URL_PARAMS.map((n) => urlParam(n) ?? "").join("\u0001");
  const lastFilterUrlRef = useRef<string>(filterUrlSignature());
  // A local change of a URL-backed filter drops the stale filter params from the address, so that clicking the same
  // Fleet summary chip again is a real address change and re-applies its filter.
  const dropUrlFilters = () => {
    lastFilterUrlRef.current = FILTER_URL_PARAMS.map(() => "").join("\u0001");
    writeUrlParams(Object.fromEntries(FILTER_URL_PARAMS.map((n) => [n, null])), "replace");
  };
  useEffect(() => {
    const onUrlChange = () => {
      const screen = urlParam("screen");
      if (screen && screen !== "inventory") return;
      const currentPath = window.location.pathname;
      if (currentPath !== "/" && currentPath !== "/m/inventory/devices") return;
      const signature = filterUrlSignature();
      if (signature === lastFilterUrlRef.current) return;
      lastFilterUrlRef.current = signature;
      setVendorFilter(urlParam("vendor") || "all");
      setScopeFilter(formFromUrl(urlParam("form"), urlParam("scope")));
      setProblemsOnly(urlParam("problems") === "1");
      setAgeFilter(urlParam("inventory_age"));
      setHotfixFilter(urlParam("hotfix_level"));
      setVersionFilter(urlParam("sw_version") ? { kind: "exact", value: urlParam("sw_version")! }
        : urlParam("sw_major") ? { kind: "major", value: urlParam("sw_major")! } : null);
      setModelFilter(urlParam("hw_model"));
      setChangedOnly(urlParam("change_state") === "changed");
      setDiffOnly(urlParam("cluster_diff") === "present");
      setLogFilterChoice(logFilterFromUrl(urlParam("log")));
      if (FILTER_URL_PARAMS.some((n) => urlParam(n))) { setStateFilter("all"); setSavedDiffers(false); setListCollapsed(false); setListOverlay(false); }
    };
    window.addEventListener("popstate", onUrlChange);
    window.addEventListener(URL_CHANGE_EVENT, onUrlChange);
    return () => {
      window.removeEventListener("popstate", onUrlChange);
      window.removeEventListener(URL_CHANGE_EVENT, onUrlChange);
    };
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  const [changedIds, setChangedIds] = useState<ReadonlySet<string> | null>(null);
  const [diffRefs, setDiffRefs] = useState<ReadonlySet<string> | null>(null);
  useEffect(() => {
    if (changedOnly && !changedIds) {
      listConfigurations().then((r) => setChangedIds(new Set((r.devices ?? []).filter((d) => d.change_state === "changed").map((d) => d.device_id))))
        .catch(() => setChangedIds(new Set()));
    }
    if (diffOnly && !diffRefs) {
      getOverview().then((o) => setDiffRefs(new Set(o.exceptions?.cluster_diff?.all_refs ?? []))).catch(() => setDiffRefs(new Set()));
    }
  }, [changedOnly, diffOnly, changedIds, diffRefs]);
  const [configBulkBusy, setConfigBulkBusy] = useState(false);
  const handleConfigBulk = async () => {
    setConfigBulkBusy(true);
    setBulkResult(null);
    try {
      setBulkResult(await requestBulkConfigurationCollect());
    } catch (err) {
      console.error("Bulk configuration collect failed:", err);
    } finally {
      setConfigBulkBusy(false);
    }
  };
  const [sortMode, setSortMode] = useState<"name_asc" | "name_desc" | "vendor">("name_asc");
  const [listView, setListView] = useListView();
  // The device list folds to a slim strip (PO 2026-10-20), remembered per viewer; while folded, `Devices` opens it over the page.
  const [listCollapsed, setListCollapsed] = usePreferenceFlag(LIST_COLLAPSED_KEY, false);
  const [listOverlay, setListOverlay] = useState(false);

  const devices = data;
  const clusters = clusterCounts(devices ?? []);
  const vendorCounts = new Map<string, number>();
  devices?.forEach(d => vendorCounts.set(d.vendor_hint, (vendorCounts.get(d.vendor_hint) ?? 0) + 1));
  const draftCount = devices?.filter((d) => d.enrollment_state === "DRAFT").length ?? 0;
  const staleCount = devices?.filter((d) => d.enrollment_state === "DEGRADED" || d.enrollment_state === "UNREACHABLE").length ?? 0;
  const failedCount = devices?.filter(hasFailedCollection).length ?? 0;

  // Auto-refresh when jobs are executing or queued
  useEffect(() => {
    const hasRunningJobs = devices?.some((d) => {
      const s = d.latest_job_state?.toUpperCase();
      return s === "EXECUTING" || s === "CLAIMED" || s === "REQUESTED";
    });
    if (!hasRunningJobs) return undefined;

    const interval = setInterval(() => {
      refresh();
    }, 2500);

    return () => clearInterval(interval);
  }, [devices, refresh]);

  // Sync selectedDevice with updated devices list from refresh
  useEffect(() => {
    if (selectedDevice && devices) {
      const updated = devices.find((d) => d.device_id === selectedDevice.device_id);
      if (
        updated &&
        (updated.enrollment_state !== selectedDevice.enrollment_state ||
          updated.latest_job_state !== selectedDevice.latest_job_state ||
          updated.latest_job_terminal_reason !== selectedDevice.latest_job_terminal_reason)
      ) {
        setSelectedDevice(updated);
      }
    }
  }, [devices, selectedDevice]);

  // `?cluster_ref=` / `?device_id=` open that cluster or device once the list is in (applied once).
  useEffect(() => {
    if (!devices) return;
    if (pendingClusterRef) {
      const members = devices.filter((d) => d.cluster_member_ref === pendingClusterRef);
      if (members.length > 0) {
        setSelectedCluster({ ref: pendingClusterRef, members });
        setSelectedDevice(null);
      }
      setPendingClusterRef(null);
      setPendingDeviceId(null);
      return;
    }
    if (pendingDeviceId) {
      const found = devices.find((d) => d.device_id === pendingDeviceId);
      if (found) {
        setSelectedDevice(found);
        setSelectedCluster(null);
      }
      setAppliedDeviceId(pendingDeviceId);
      setMissingDeviceId(found ? null : pendingDeviceId);
      setPendingDeviceId(null);
    }
  }, [devices, pendingClusterRef, pendingDeviceId]);

  // Once the reader moves off the linked device, the address stops naming it (a reload must not bring it back).
  useEffect(() => {
    if (!linkedDeviceId || appliedDeviceId !== linkedDeviceId || selectedDevice?.device_id === linkedDeviceId) return;
    if (missingDeviceId === linkedDeviceId && !selectedDevice && !selectedCluster) return;
    setAppliedDeviceId(null);
    setDeleteError(null);
    navigateTo(`/m/inventory/devices${window.location.search}`, "replace");
  }, [linkedDeviceId, appliedDeviceId, missingDeviceId, selectedDevice, selectedCluster]);

  const onDeleteLinked = async (deviceId: string) => {
    if (!window.confirm("Delete this device and all of its collected records? This cannot be undone.")) return;
    setDeleteError(null);
    try {
      await deleteDevice(deviceId);
      setSelectedDevice(null);
      refresh();
    } catch (err) {
      const message = describeApiError(err);
      setDeleteError(message === "BACKUP_DISPOSITION_REQUIRED"
        ? "This device has backups. Delete it in Administration, which asks what to do with them." : message);
    }
  };

  const formCounts = {
    standalone: devices?.filter((d) => matchesForm(d, "standalone")).length ?? 0,
    manager: devices?.filter((d) => matchesForm(d, "manager")).length ?? 0,
    appliance: devices?.filter((d) => matchesForm(d, "appliance")).length ?? 0,
  };
  const problemIds = useMemo(() => problemDeviceIds(devices ?? []), [devices]);
  // Labels filter (`?labels=`): approved labels only; unlabelled devices stay counted beside the filter.
  const labelRead = useApprovedLabels();
  const [labelValues, setLabelValues] = useLabelFilter();
  const searchable = (devices ?? []).filter((device) => {
    if (problemsOnly && !problemIds.has(device.device_id)) return false;
    if (!passesLabelFilter(labelRead, "DEVICE", device.device_id, labelValues)) return false;
    if (savedDiffers && !savedDiffersIds.has(device.device_id)) return false;
    if (logFilter && !deviceMatchesLogFilter(device, logChips, logFilter, logReadProblem)) return false;
    if (!matchesForm(device, scopeFilter)) return false;
    if (vendorFilter !== "all" && device.vendor_hint !== vendorFilter) return false;
    if (stateFilter === "draft" && device.enrollment_state !== "DRAFT") return false;
    if (stateFilter === "failed" && !hasFailedCollection(device)) return false;
    if (stateFilter === "stale" && device.enrollment_state !== "DEGRADED" && device.enrollment_state !== "UNREACHABLE") return false;
    if (ageFilter && !inAgeBucket(device, ageFilter)) return false;
    if (changedOnly && changedIds && !changedIds.has(device.device_id)) return false;
    if (diffOnly && diffRefs && !(device.cluster_member_ref && diffRefs.has(device.cluster_member_ref))) return false;
    if (versionFilter) {
      const sw = device.software_version?.trim() || null;
      if (versionFilter.value === "unknown") { if (sw !== null) return false; }
      else if (versionFilter.kind === "exact" ? sw !== versionFilter.value
        : !(sw === versionFilter.value || (device.vendor_hint === "palo_alto" && sw !== null && (sw === versionFilter.value || sw.startsWith(`${versionFilter.value}.`))))) return false;
    }
    if (hotfixFilter && (hotfixFilter === "unknown" ? Boolean(device.hotfix_level) || device.role === "management_server" : device.hotfix_level !== hotfixFilter)) return false;
    if (modelFilter) {
      const model = (device.vendor_hint === "check_point" ? device.platform_family : device.model)?.trim() || null;
      if (modelFilter === "unknown" ? model !== null : model !== modelFilter) return false;
    }

    return true;
  });
  // The search runs over what the other filters left, so they keep combining with it.
  const listSearch = searchDevices(searchable, searchTerm, masked);
  const filteredDevices = listSearch.devices;
  const emptySearch = emptySearchText(listSearch);

  const filteredCountLabel = `${filteredDevices.length} device${filteredDevices.length === 1 ? "" : "s"}`;
  const sortedDevices = orderByMatch([...filteredDevices].sort((a, b) => {
    const nameCmp = deviceNameLabel(a.hostname).localeCompare(deviceNameLabel(b.hostname), undefined, { sensitivity: "base" });
    if (sortMode === "vendor") {
      const vendorCmp = vendorLabel(a.vendor_hint).localeCompare(vendorLabel(b.vendor_hint));
      return vendorCmp !== 0 ? vendorCmp : nameCmp;
    }
    return sortMode === "name_desc" ? -nameCmp : nameCmp;
  }), listSearch);

  const handleBulkCollect = async () => {
    setBulkBusy(true);
    setBulkResult(null);
    try {
      const result = await requestBulkInventoryCollect();
      setBulkResult(result);
      refresh();
    } catch (err) {
      console.error("Bulk collect failed:", err);
    } finally {
      setBulkBusy(false);
    }
  };

  if (lifecycleView) return <ScreenRoot screenType="list">
    <ScreenHeader title="Lifecycle and security" subtitle="End of support, licenses, support contracts and Live Patch"
      actions={<M3Button emphasis="tonal" onClick={() => showLifecycle(false)}>Back to Devices</M3Button>} />
    <LifecycleScreen />
  </ScreenRoot>;

  const objectOpen = Boolean(selectedCluster || selectedDevice);
  const closeObject = () => { setSelectedDevice(null); setSelectedCluster(null); setSelectedDeviceVs(null); };
  const subtitle = devices === null ? "Loading…" : registeredLabel(devices);
  // Secondary actions stay outlined so only Add device carries the primary fill (UI review 2026-12-07, Lane J).
  const actions = (
    <>
      <M3Button emphasis="outlined" onClick={() => showLifecycle(true)}>Lifecycle and security</M3Button>
      <M3Button emphasis="outlined" icon="download" disabled={!devices || devices.length === 0}
        onClick={() => downloadText(`devices-${new Date().toISOString().replace(/[:.]/g, "-")}.csv`, inventoryCsv(sortedDevices, logRowVisible ? logChips : undefined))}>
        Export inventory
      </M3Button>
      {/* A role that may not start collection does not see the two collect buttons at all; the one disabled
          "Add device" below carries the single role note (UI review 2026-12-07, X10). */}
      {planeGranted(session?.permissions, PLANE_COLLECT) && <>
        <M3Button deviceJob plane={PLANE_COLLECT} emphasis="outlined" icon="operations" disabled={bulkBusy} onClick={handleBulkCollect}>
          {bulkBusy ? "Starting..." : "Bulk Collect"}
        </M3Button>
        <M3Button deviceJob plane={PLANE_COLLECT} emphasis="outlined" icon="config" disabled={configBulkBusy} onClick={handleConfigBulk}>
          {configBulkBusy ? "Starting..." : "Read configuration, all"}
        </M3Button>
      </>}
      <M3Button emphasis="filled" icon="plus" href={shellAdminHref()} plane={PLANE_ADMIN}>Add device</M3Button>
    </>
  );

  const filterSelectSx = (active: boolean) => ({
    flex: "1 1 0",
    minWidth: 0,
    "& .MuiInputBase-root": {
      minHeight: 38,
      fontSize: 12,
      borderRadius: "8px",
      bgcolor: active ? m3.primaryContainer : m3.scLowest,
    },
    "& .MuiSelect-select": {
      py: 0.75,
      pl: 1,
      pr: "24px !important",
      fontWeight: active ? 600 : 500,
      color: active ? m3.onPrimaryContainer : m3.onSurface,
    },
    "& .MuiInputLabel-root": { fontSize: 12 },
    ...(active ? { "& .MuiOutlinedInput-notchedOutline": { borderColor: m3.primary } } : {}),
  });

  // The list column: in its grid column, or over the page while the column is folded (the same list, the same handlers).
  const deviceListColumn = (overlay: boolean) => (
    <Box
      data-testid="device-list-column"
      sx={overlay
        ? { display: "flex", flexDirection: "column", gap: 1.25, minHeight: 0 }
        : { display: "flex", flexDirection: "column", gap: 1.25, minHeight: 0, maxHeight: "calc(100vh - 160px)", overflowY: "auto", overflowX: "hidden", position: "sticky", top: 16, pr: 0.5 }}
    >
      <Box sx={{ display: "flex", alignItems: "center", justifyContent: "flex-end", mb: -0.5 }}>
        {overlay
          ? <IconButton aria-label="Close device list" onClick={() => setListOverlay(false)} size="small" sx={{ borderRadius: "8px" }}><Icon name="close" size={18} /></IconButton>
          : (
            <Tooltip title="Hide device list" placement="right">
              <IconButton aria-label="Hide device list" onClick={() => setListCollapsed(true)} size="small" sx={{ borderRadius: "8px", color: m3.onSurfaceVar }}>
                <Icon name="chevron-left" size={18} />
              </IconButton>
            </Tooltip>
          )}
      </Box>
            <ManagerReadsFleetControl present={(devices ?? []).some((d) => d.role === "management_server")}
              actions={scopeFilter === "manager" || listView === "manager"} />
            {(ageFilter || hotfixFilter || versionFilter || modelFilter || changedOnly || diffOnly) && (
              <Box sx={{ display: "flex", alignItems: "center", gap: 1, mb: 1, flexWrap: "wrap" }}>
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>From Overview:</Typography>
                {ageFilter && <StatusChip tone="attn" label={`inventory ${({ stale: "older than 24 h or never", lt24h: "under 24 h", "24h_72h": "24–72 h", gt72h: "over 72 h", never: "never collected" } as Record<string, string>)[ageFilter] ?? ageFilter}`} dense />}
                {hotfixFilter && <StatusChip tone="attn" label={`hotfix ${hotfixFilter === "unknown" ? "UNKNOWN" : hotfixFilter}`} dense />}
                {versionFilter && <StatusChip tone="attn" label={`version ${versionFilter.value === "unknown" ? "UNKNOWN" : versionFilter.value}${versionFilter.kind === "major" ? " (major)" : ""}`} dense />}
                {modelFilter && <StatusChip tone="attn" label={`model ${modelFilter === "unknown" ? "UNKNOWN" : modelFilter}`} dense />}
                {changedOnly && <StatusChip tone="attn" label="configuration changed since the previous read" dense />}
                {diffOnly && <StatusChip tone="attn" label="clusters whose members differ" dense />}
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{filteredCountLabel}</Typography>
                <Box component="span" role="button" tabIndex={0} sx={{ cursor: "pointer", fontSize: 12, color: m3.primary }}
                  onClick={() => { dropUrlFilters(); setAgeFilter(null); setHotfixFilter(null); setVersionFilter(null); setModelFilter(null); setChangedOnly(false); setDiffOnly(false); }}>clear</Box>
              </Box>
            )}
            <FilterBar settings={<ListSettingsMenu settings={[{ title: "View", options: [{ value: "flat", label: "Flat list" }, { value: "manager", label: "By manager" }], value: listView, onChange: (x: string) => setListView(x as typeof listView) }, { title: "Sort", options: [{ value: "name_asc", label: "Name (A→Z)" }, { value: "name_desc", label: "Name (Z→A)" }, { value: "vendor", label: "Vendor (A→Z)" }], value: sortMode, onChange: (x: string) => setSortMode(x as typeof sortMode) }]} />}>
            <SelectField
              label="Vendor"
              value={vendorFilter}
              minWidth={0}
              sx={filterSelectSx(vendorFilter !== "all")}
              onChange={(v: string) => { dropUrlFilters(); setVendorFilter(v); }}
              options={[
                { value: "all", label: "All" },
                ...[...vendorCounts].sort(([a], [b]) => vendorLabel(a).localeCompare(vendorLabel(b)))
                  .map(([value, count]) => ({ value, label: `${vendorLabel(value)} · ${count}` })),
              ]}
            />
            <SelectField
              label="Scope"
              value={scopeFilter}
              minWidth={0}
              sx={filterSelectSx(scopeFilter !== "all")}
              onChange={(v: string) => { dropUrlFilters(); setScopeFilter(v as FormFilter); }}
              options={[
                { value: "all", label: "All" },
                { value: "cluster", label: `Clusters · ${clusters.enrolled} enrolled · ${clusters.active} active` },
                { value: "standalone", label: `Standalone gateways · ${formCounts.standalone}` },
                { value: "manager", label: `Management servers · ${formCounts.manager}` },
                { value: "appliance", label: `Appliances · ${formCounts.appliance}` },
              ]}
            />
            <SelectField
              label="State"
              value={stateFilter}
              minWidth={0}
              sx={filterSelectSx(stateFilter !== "all")}
              onChange={(v: string) => setStateFilter(v as typeof stateFilter)}
              options={[
                { value: "all", label: "All" },
                { value: "draft", label: `Draft · ${draftCount}` },
                // "Latest job failed" on ANY registered device, drafts included; Administration's "Last collection failed
                // (enrolled)" counts enrolled devices only -- two populations, both named (review 2026-09-23).
                { value: "failed", label: `Latest job failed · ${failedCount}` },
                { value: "stale", label: `Stale · ${staleCount}` },
              ]}
            />
            </FilterBar>
            {devices !== null && devices.length > 0 && (
              <LabelFilter read={labelRead} kind="DEVICE" ids={devices.map((d) => d.device_id)} value={labelValues} onChange={setLabelValues} />
            )}
            {logRowVisible && devices !== null && (
              <Box data-testid="log-filter-row" role="group" aria-label={LOG_FILTER_ROW_LABEL}
                sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap" }}>
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>{LOG_FILTER_ROW_LABEL}</Typography>
                {LOG_FILTER_VALUES.map((value) => {
                  const pressed = logFilterChoice === value;
                  const count = logFilterCounts(devices, logChips, logReadProblem)[value];
                  // Zero counts are greyed and inert, except the pressed chip (so it can be released) and UNKNOWN while the read failed.
                  const disabled = count === 0 && !pressed && !(value === "unknown" && logChipsError !== null);
                  return (
                    <Chip key={value} size="small" clickable={!disabled} disabled={disabled} aria-pressed={pressed}
                      onClick={() => { dropUrlFilters(); setLogFilterChoice(pressed ? "" : value); }}
                      title={LOG_FILTER_WORDS[value].title}
                      label={`${LOG_FILTER_WORDS[value].label} · ${count}`}
                      sx={{ height: 24, fontSize: 12, borderRadius: "8px", border: `1px solid ${pressed ? m3.primary : m3.outlineVar}`,
                        bgcolor: pressed ? m3.secondaryContainer : m3.scLow, color: pressed ? m3.onSecondaryContainer : m3.onSurface }} />
                  );
                })}
                {logChipsTruncated && (
                  <Typography variant="caption" data-testid="log-filter-partial" sx={{ color: m3.onSurfaceVar }}>{logChipsTruncated}</Typography>
                )}
              </Box>
            )}
            <Box sx={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 1, flexWrap: "wrap" }}>
              <Typography variant="caption" data-testid="device-list-caption" sx={{ color: m3.onSurfaceVar }}
                title="Enrolled devices with collected inventory evidence; devices without collected evidence or not enrolled show a state chip">
                {devices === null ? "" : deviceListCaption(filteredDevices)}
              </Typography>
              {/* UI review 2026-11-05, C5: one click to the devices that need a look. */}
              <Box sx={{ display: "flex", gap: 0.75, flexWrap: "wrap" }}>
              {savedDiffersIds.size > 0 && (
                <Chip size="small" clickable aria-pressed={savedDiffers} onClick={() => setSavedDiffers((v) => !v)}
                  title="Cisco ASA units whose running configuration has changes not saved to startup"
                  label={`Saved config differs · ${savedDiffersIds.size}`}
                  sx={{ height: 24, fontSize: 12, borderRadius: "8px", border: `1px solid ${savedDiffers ? m3.primary : m3.outlineVar}`,
                    bgcolor: savedDiffers ? m3.secondaryContainer : m3.scLow, color: savedDiffers ? m3.onSecondaryContainer : m3.onSurface }} />
              )}
              {devices !== null && (
                <Chip size="small" clickable aria-pressed={problemsOnly} onClick={() => { dropUrlFilters(); setProblemsOnly((v) => !v); }} title={PROBLEM_DEFINITION}
                  label={`Problems only · ${devices.filter(isProblemDevice).length}`}
                  sx={{ height: 24, fontSize: 12, borderRadius: "8px", border: `1px solid ${problemsOnly ? m3.primary : m3.outlineVar}`,
                    bgcolor: problemsOnly ? m3.secondaryContainer : m3.scLow, color: problemsOnly ? m3.onSecondaryContainer : m3.onSurface }} />
              )}
              </Box>
            </Box>
            {error && (
              <EmptyPanel title="Inventory unavailable" body={error}>
                <Box sx={{ display: "flex", justifyContent: "flex-end" }}>
                  <M3Button emphasis="outlined" onClick={refresh}>Retry</M3Button>
                </Box>
              </EmptyPanel>
            )}
            {!error && devices === null && <EmptyPanel title="Devices" body="Loading…" />}
            {!error && devices !== null && devices.length === 0 && (
              <EmptyPanel title="No devices" body="Nothing is enrolled yet." />
            )}
            {devices !== null && listSearch.grouped && listSearch.masked && (
              <Typography variant="caption" data-testid="masked-search-note" sx={{ color: m3.onSurfaceVar }}>{MASKED_SEARCH_NOTE}</Typography>
            )}
            {!error && devices !== null && devices.length > 0 && filteredDevices.length === 0 && (
              <EmptyPanel title={emptySearch?.title ?? "No matches"} body={emptySearch?.body ?? "No devices match the current search and filter criteria."} />
            )}
            {logChipsError && (
              <Box
                data-testid="log-chips-error"
                role="status"
                sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap", px: 1, py: 0.5, borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLow }}
              >
                <StatusChip tone="unknown" label="LOG FINDINGS UNKNOWN" dense />
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                  {`Log detection chips could not be read (${logChipsError}).`}
                </Typography>
              </Box>
            )}
            {logChipsTruncated && (
              <Box
                data-testid="log-chips-truncated"
                role="status"
                sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap", px: 1, py: 0.5, borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLow }}
              >
                <StatusChip tone="warn" label="LOG CHIPS PARTIAL" dense />
                <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                  {logChipsTruncated}
                </Typography>
              </Box>
            )}
            {!error && devices !== null && filteredDevices.length > 0 && (
              <SearchedDeviceList
                search={listSearch}
                groupByManager={listView === "manager" && filteredDevices.length === (devices?.length ?? 0)}
                devices={sortedDevices}
                logChips={logChips}
                selectedDeviceId={selectedDevice?.device_id ?? null}
                selectedClusterRef={selectedCluster?.ref ?? null}
                selectedVs={selectedCluster ? selectedCluster.initialVs : selectedDeviceVs}
                clusterOnly={scopeFilter === "cluster"}
                onSelectDevice={(dev, vsName) => {
                  setSelectedDevice(dev);
                  setSelectedDeviceVs(vsName ?? null);
                  setSelectedCluster(null);
                  setListOverlay(false);
                }}
                onSelectCluster={(ref, members, vsName) => {
                  setSelectedCluster({ ref, members, initialVs: vsName });
                  setSelectedDevice(null);
                  setSelectedDeviceVs(null);
                  setListOverlay(false);
                }}
              />
            )}
    </Box>
  );

  return (
    <ScreenRoot screenType="object">
      {objectOpen
        // An open object gets the room (post-release review 2026-10-18, R13: tab content within ~420 px at 1440 × 900):
        // the title, its count, the way back to the landing and the five fleet controls share one 40 px row.
        ? <CompactScreenHeader title="Devices" subtitle={subtitle} actions={canDelete && linkedDeviceId && selectedDevice?.device_id === linkedDeviceId
            ? <>{actions}<M3Button emphasis="outlined" onClick={() => void onDeleteLinked(linkedDeviceId)}>Delete Device</M3Button></>
            : actions}
            back={<M3Button emphasis="text" onClick={closeObject}>← Fleet summary</M3Button>} />
        : <ScreenHeader title="Devices" subtitle={subtitle} actions={
            <Box data-testid="devices-header-actions" sx={{ display: "flex", alignItems: "center", gap: 0.75, flexWrap: "wrap", "& .MuiButton-root": { height: 34, px: 1.5, borderRadius: "8px", fontSize: 13 } }}>
              {actions}
            </Box>
          } />}
      {bulkResult && (
        <Box sx={{ px: 3, pb: 2 }}>
          <Typography variant="body2" sx={{ color: m3.primary }}>
            Bulk collect admitted {bulkResult.admitted} of {bulkResult.enrolled_devices} enrolled devices.
            {bulkResult.refused > 0 && ` (${bulkResult.refused} refused.)`} View Operations &gt; Jobs for progress.
          </Typography>
        </Box>
      )}
      {deleteError && (
        <Box sx={{ px: 3, pb: 2 }}>
          <Typography variant="body2" color="error" role="status">Delete failed: {deleteError}</Typography>
        </Box>
      )}
      <ListDetail
        list={deviceListColumn(false)}
        collapsed={listCollapsed}
        strip={
          <Box data-testid="device-list-strip" sx={{ display: "flex", flexDirection: "column", alignItems: "center", gap: 1, position: "sticky", top: 16, width: 40 }}>
            <Tooltip title="Show device list" placement="right">
              <IconButton aria-label="Show device list" onClick={() => setListCollapsed(false)} size="small"
                sx={{ borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, color: m3.primary }}>
                <Icon name="chevron-right" size={18} />
              </IconButton>
            </Tooltip>
            <Tooltip title="Open the device list over the page" placement="right">
              <Box component="button" type="button" aria-label="Devices" onClick={() => setListOverlay(true)}
                sx={{ all: "unset", cursor: "pointer", writingMode: "vertical-rl", fontSize: 12, fontWeight: 600, letterSpacing: "0.06em", color: m3.onSurfaceVar,
                  px: "6px", py: 1, borderRadius: "8px", "&:hover": { bgcolor: m3.scHigh, color: m3.onSurface }, "&:focus-visible": { outline: `2px solid ${m3.primary}` } }}>
                Devices
              </Box>
            </Tooltip>
          </Box>
        }
        detail={
          <Box sx={{ display: "flex", flexDirection: "column", gap: 1.5, minHeight: 0, minWidth: 0 }}>
            {/* The way back to the landing (P1-1) is in the compact header row above while an object is open. */}
            {selectedCluster ? (
              <ClusterDetailPanels
                key={selectedCluster.ref}
                clusterRef={selectedCluster.ref}
                members={selectedCluster.members}
                initialVs={selectedCluster.initialVs}
                onSelectVs={(vs) => setSelectedCluster((current) => current ? { ...current, initialVs: vs ?? undefined } : current)}
                onSelectMember={(member) => {
                  const vs = selectedCluster.initialVs && vsListOf(member).includes(selectedCluster.initialVs) ? selectedCluster.initialVs : null;
                  setSelectedCluster(null);
                  setSelectedDeviceVs(vs);
                  setSelectedDevice(member);
                }}
                cache={clusterCacheRef.current}
                onCacheUpdate={(ref, inv) => clusterCacheRef.current.set(ref, inv)}
                initialTab={initialTab}
                configuration={CONFIGURATION_VENDORS.has(selectedCluster.members[0]?.vendor_hint ?? "")
                  ? <ClusterConfigurationDetail key={selectedCluster.ref} clusterRef={selectedCluster.ref} members={selectedCluster.members} embedded />
                  : undefined}
              />
            ) : selectedDevice ? (
              <Stack spacing={2}>
                <SshHostKeyPanel key={selectedDevice.device_id} deviceId={selectedDevice.device_id} />
                <DeviceLabelLine read={labelRead} deviceId={selectedDevice.device_id} />
                <DeviceInventoryPanels
                  key={selectedDevice.device_id}
                  device={selectedDevice}
                  initialVs={selectedDeviceVs ?? undefined}
                  onSelectVs={(vs) => setSelectedDeviceVs(vs)}
                  policyHref={policyForDeviceHref(selectedDevice.device_id)}
                  managedEstate={selectedDevice.role === "management_server" && selectedDevice.vendor_hint !== "bluecoat" && selectedDevice.vendor_hint !== "fortinet" ? (
                    <ManagementTreePanel
                      deviceId={selectedDevice.device_id}
                      onOpenDevice={(id) => {
                        const d = devices?.find((x) => x.device_id === id);
                        if (d) { setSelectedCluster(null); setSelectedDeviceVs(null); setSelectedDevice(d); }
                      }}
                      onOpenCluster={(ref) => {
                        const members = (devices ?? []).filter((x) => x.cluster_member_ref === ref);
                        if (members.length > 0) { setSelectedDevice(null); setSelectedCluster({ ref, members }); }
                      }}
                    />
                  ) : undefined}
                  onDeviceStateChange={refresh}
                  onOpenCluster={(ref) => {
                    const members = (devices ?? []).filter((x) => x.cluster_member_ref === ref);
                    if (members.length > 0) { setSelectedDevice(null); setSelectedDeviceVs(null); setSelectedCluster({ ref, members }); }
                  }}
                  initialTab={initialTab}
                  configuration={CONFIGURATION_VENDORS.has(selectedDevice.vendor_hint)
                    && (selectedDevice.vendor_hint !== "bluecoat" || selectedDevice.role === "gateway")
                    ? <DeviceConfigurationDetail key={selectedDevice.device_id} device={selectedDevice} embedded />
                    : undefined}
                />
              </Stack>
            ) : missingDeviceId && linkedDeviceId === missingDeviceId ? (
              <EmptyPanel title="Device not found" body="The device this address names is not in the device list. It may have been deleted." />
            ) : (devices?.length ?? 0) === 0 ? (
              <EmptyPanel
                title="No device to show"
                body="Enrol a device from Administration; its interfaces, routing, cluster members and identity appear here once it is read."
              />
            ) : (
              // The landing (P1-1): the estate inventory summary where the empty "Select a device" pane was; the detail tabs
              // (Interfaces, Routing, Cluster members, Backup, Identity) appear once a device or cluster is chosen.
              <FleetSummary countLabel={registeredLabel(devices ?? [])} fleet={devices ?? []} />
            )}
          </Box>
        }
      />
      {listCollapsed && (
        <Drawer anchor="left" open={listOverlay} onClose={() => setListOverlay(false)}
          PaperProps={{ role: "dialog", "aria-label": "Device list", sx: { width: 420, maxWidth: "92vw", p: 2, bgcolor: m3.surface } }}>
          {deviceListColumn(true)}
        </Drawer>
      )}
    </ScreenRoot>
  );
}
