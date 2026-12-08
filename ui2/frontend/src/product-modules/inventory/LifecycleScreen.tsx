import { inventoryDeviceHref, shellReportsHref } from "../../contracts/links";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Alert, Box, Checkbox, Link, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography } from "@mui/material";
import { getLifecycle, getDeviceLifecycle, type LifecycleDevice, type LifecycleLicense } from "../../auth/adminApi";
import { DataTable, sortColumnsOf, type DataColumn } from "../../ui-kit/DataTable";
import { DetailDrawer, useDrawerItem } from "../../ui-kit/DetailDrawer";
import { FilterToolbar, type ToolbarFilter } from "../../ui-kit/FilterToolbar";
import { formatCount } from "../../ui-kit/format";
import { KpiCard, KpiRow } from "../../ui-kit/KpiCard";
import { Loadable } from "../../ui-kit/Loadable";
import { M3Button, M3Tabs } from "../../ui-kit/M3Widgets";
import { SeverityPill } from "../../ui-kit/severity";
import { StatePanel, VendorBadge } from "../../ui-kit/States";
import { StatusPill } from "../../ui-kit/StatusPill";
import { useTableSort } from "../../ui-kit/tableSort";
import { DISPLAY_TZ_LABEL, formatStamp } from "../../ui-kit/time";
import { Timestamp } from "../../ui-kit/Timestamp";
import { navigateTo, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { downloadText, toCsv } from "./DeviceShared";
import { LifecycleCatalogPanel, lifecycleError } from "./LifecycleCatalogPanel";
import {
  LifecycleVulnerabilitiesPanel, VULN_SCORE_FORMULA, VULN_SEVERITY_OPTIONS, VulnScoreCell, VulnerabilityCell,
  VulnerabilityDetail, advisorySourceName, matchesVulnerabilitySeverity, parseVulnSeverityParam,
  serializeVulnSeverityParam, severityWord, vulnScoreSummary, vulnerabilityRank, vulnerabilityScore,
  vulnerabilitySummary, type VulnSeverityFilter,
} from "./LifecycleVulnerabilitiesPanel";
import { m3 } from "../../theme/m3Theme";
import { LABEL_UPPER, RADIUS, TYPE } from "../../theme/tokens";
import { RecentUpgradesPanel } from "./SoftwareHistoryPanel";
import { LIFECYCLE_TABS, lifecycleTabOf, type LifecycleTab } from "./inventoryEntry";

const headings = ["Device / cluster", "Vendor", "Model", "Version", "Vulnerabilities", "Vuln score", "Hardware end of support", "Software end of support", "Next milestone", "Nearest license expiry", "Risk", "Match basis", "Licenses", "Live Patch"];
const SEVERITY_OPTION_LABELS = new Map<string, string>(VULN_SEVERITY_OPTIONS);
const VENDOR_WORDS: Readonly<Record<string, string>> = { CHECKPOINT: "Check Point", PALOALTO: "Palo Alto", CISCO_ASA: "Cisco ASA", BLUECOAT: "Blue Coat", PULSE_SECURE: "Pulse Secure" };
/** A backend vendor token as the operator reads it (`CISCO_ASA` -> `Cisco ASA`); an unlisted token is title-cased. */
export function vendorWords(token: string | null | undefined): string {
  if (!token) return "UNKNOWN";
  return VENDOR_WORDS[token] ?? token.toLowerCase().split("_").map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}
const shown = (value: string | null | undefined) => value || "UNKNOWN";
/** A support date, or why there is none; a vendor date given only as a month is shown as that month. */
export function supportText(m: LifecycleDevice["hardware"]): string {
  if (m.status === "NOT_EVALUATED" || m.status === "NEEDS_REVIEW") return m.status;
  const date = m.catalog?.end_of_support;
  if (!date) return "UNKNOWN";
  return m.catalog?.month_only?.includes("end_of_support") ? date.slice(0, 7) : date;
}
/** Default rows per page for the Fleet lifecycle table. */
export const LIFECYCLE_PAGE = 50;
const LIFECYCLE_PAGE_SIZES = [25, 50, 100] as const;

/** Compact license state of the table: "Problem", else the nearest expiry, else Collected / Unknown / Not collected. */
export function licensesCell(d: LifecycleDevice): string {
  if (d.license_problem) return "Problem";
  if (d.nearest_license?.expiry) return d.nearest_license.expiry;
  return d.license_status === "COLLECTED" ? "Collected" : d.license_status === "UNKNOWN" ? "Unknown" : "Not collected";
}
/** "take N · A armed" for a Check Point device; an em dash for other vendors. The not-active part is {@link notActive}. */
export function livePatchCell(d: LifecycleDevice): string {
  const p = d.live_patch;
  if (!p) return "—";
  return `${livePatchBase(d)}${p.ready > 0 ? ` · ${p.ready} not active` : ""}`;
}
/** The package take and the armed count. "0 armed" is only said when the patch list was actually read. */
function livePatchBase(d: LifecycleDevice): string {
  const p = d.live_patch;
  if (!p) return "—";
  if (p.missing) return "No Live Patch package";
  if (p.read_outcome === "COLLECTED") return `take ${p.package_take ?? "UNKNOWN"} · ${p.armed} armed`;
  return p.package_take ? `take ${p.package_take} · patches not read` : "Not collected";
}
const notActive = (d: LifecycleDevice) => (d.live_patch?.ready ?? 0) > 0;
function matchBasisText(d: LifecycleDevice): string {
  return d.reason
    ? [d.hardware.status === "MATCHED" ? d.hardware.basis : null, d.software.status === "MATCHED" ? d.software.basis : null, d.reason].filter(Boolean).join(" · ")
    : [d.hardware.basis ?? d.hardware.reason, d.software.basis ?? d.software.reason].filter(Boolean).join(" · ");
}
function nextMilestoneText(d: LifecycleDevice): string {
  return d.next_milestone
    ? `${d.next_milestone.name}: ${d.next_milestone.precision === "MONTH" ? d.next_milestone.date.slice(0, 7) : d.next_milestone.date} (${d.next_milestone.days_remaining} days)`
    : "UNKNOWN";
}
export function lifecycleCells(d: LifecycleDevice): string[] {
  return [shown(d.hostname) + (d.cluster_member_ref ? ` · ${d.cluster_member_ref}` : ""), d.vendor, shown(d.model), shown(d.software_version),
    vulnerabilitySummary(d.vulnerabilities), vulnScoreSummary(d.vulnerabilities),
    supportText(d.hardware), supportText(d.software),
    nextMilestoneText(d),
    d.nearest_license?.expiry ?? "UNKNOWN", d.risk,
    matchBasisText(d),
    licensesCell(d), livePatchCell(d)];
}
const CATEGORIES: [string, string][] = [["LICENSE", "Licenses"], ["SUBSCRIPTION", "Subscriptions"], ["SUPPORT_CONTRACT", "Support contracts"], ["SMART_LICENSING", "Smart Licensing"]];
/** One license row as text: label, member, expiry or Permanent or the state word, days remaining. */
export function licenseLine(l: LifecycleLicense): string {
  const when = l.status === "PERMANENT" ? "Permanent" : l.expiry ?? (l.label || l.status);
  const days = l.expiry && l.days_remaining != null ? (l.days_remaining < 0 ? `expired ${-l.days_remaining} days ago` : `${l.days_remaining} days remaining`) : null;
  const word = l.status === "PERMANENT" || l.status === "DATED" || l.status === when ? null : l.status;
  const earlier = l.earlier_entries ? `${l.earlier_entries} earlier ${l.earlier_entries === 1 ? "entry" : "entries"}` : null;
  return [l.name ?? "License", l.member, when, word, days, earlier].filter(Boolean).join(" · ");
}
/** A ready patch waits for its process: with none running there is nothing to patch; with one running it is not active yet. */
const patchStatus = (x: { status: string; idle?: boolean }) => x.status !== "ready" ? x.status : x.idle ? "installed, process not running" : "installed, not active";
const readsText = (d: LifecycleDevice) => (d.license_reads ?? []).map(r => `${r.kind}: ${r.outcome}`).join("; ");
/** The vulnerability columns of the export, after the support milestones and before the license columns: the state, the counts and what they were compared against. */
const vulnerabilityCsvHeadings = ["Vulnerability state", "Vulnerability reason", "Advisories affecting", "Affecting and exploited", "Affecting and critical or high",
  "Advisories not judged", "Advisories fixed", "Worst severity", "Advisory source", "Advisories compared", "Oldest advisory", "Newest advisory", "Advisory source age (days)"];
function vulnerabilityCsvCells(d: LifecycleDevice): (string | number | null | undefined)[] {
  const v = d.vulnerabilities;
  if (!v) return vulnerabilityCsvHeadings.map(() => undefined);
  // Counts are only numbers for an evaluated device: a device that was not judged exports blanks, never zeros.
  const n = (value: number | undefined) => (v.state === "EVALUATED" ? value ?? 0 : undefined);
  const b = v.compared;
  return [v.state, v.reason, n(v.affected), n(v.affected_exploited), n(v.affected_critical_high), n(v.not_evaluable), n(v.fixed),
    v.state === "EVALUATED" && v.worst_severity ? severityWord(v.worst_severity) : undefined,
    b ? advisorySourceName(b.source) : undefined, b?.advisories, b?.oldest, b?.newest, b?.age_days];
}
export function lifecycleCsv(devices: LifecycleDevice[]) {
  return toCsv([[...headings, "Hardware end of sale", "Hardware end of engineering", "Software end of sale", "Software end of engineering", ...vulnerabilityCsvHeadings, "License details", "License collection", "Support contract collection",
    "License problem", "License collection by kind", "Live Patch package take", "Live Patch armed", "Live Patch ready", "Live Patch jumbofix"],
    ...devices.map(d => [...lifecycleCells(d), d.hardware.catalog?.end_of_sale, d.hardware.catalog?.end_of_engineering,
      d.software.catalog?.end_of_sale, d.software.catalog?.end_of_engineering, ...vulnerabilityCsvCells(d),
      d.licenses.map(l => [l.name, l.kind, l.member, l.expiry ?? l.label, l.status].filter(Boolean).join(" · ")).join("; "),
      d.license_status, d.support_contract_status,
      d.license_problem ? "yes" : "no", readsText(d), d.live_patch?.package_take, d.live_patch?.armed, d.live_patch?.ready, d.live_patch?.jumbofix])]);
}

const RISK_ORDER: Readonly<Record<LifecycleDevice["risk"], number>> = {
  EXPIRED: 0, HIGH: 1, MEDIUM: 2, LOW: 3, NOT_EVALUATED: 4, UNKNOWN: 5,
};

function RiskBadge({ risk }: { readonly risk: LifecycleDevice["risk"] }) {
  switch (risk) {
    case "EXPIRED": return <StatusPill tone="bad" word="Expired" dense fact="lifecycle:risk" />;
    case "HIGH": return <SeverityPill severity="HIGH" label="High" dense fact="lifecycle:risk" />;
    case "MEDIUM": return <SeverityPill severity="MEDIUM" label="Medium" dense fact="lifecycle:risk" />;
    case "LOW": return <SeverityPill severity="LOW" label="Low" dense fact="lifecycle:risk" />;
    case "NOT_EVALUATED": return <StatusPill tone="unknown" word="Not evaluated" dense fact="lifecycle:risk" />;
    default: return <StatusPill tone="unknown" word="UNKNOWN" dense fact="lifecycle:risk" />;
  }
}

function SupportDateCell({ match }: { readonly match: LifecycleDevice["hardware"] }) {
  const value = supportText(match);
  if (value === "NOT_EVALUATED") return <StatusPill tone="unknown" word="Not evaluated" dense fact="lifecycle:support" />;
  if (value === "NEEDS_REVIEW") return <StatusPill tone="warn" word="Needs review" dense fact="lifecycle:support" />;
  if (value === "UNKNOWN") return <Box component="span" sx={{ color: m3.neutralInk }}>UNKNOWN</Box>;
  return <>{value}</>;
}

function AsOfStamp({ asOf }: { readonly asOf: string | null | undefined }) {
  if (!asOf) return <>UNKNOWN</>;
  if (asOf.includes("T")) return <Timestamp at={asOf} age={false} />;
  return <>{`${asOf} ${DISPLAY_TZ_LABEL}`}</>;
}

function DrawerFact({ label, value, mono = false }: { readonly label: string; readonly value: React.ReactNode; readonly mono?: boolean }) {
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography component="dt" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>{label}</Typography>
      <Box component="dd" sx={{ m: 0, mt: 0.25, fontSize: mono ? TYPE.mono.fontSize : TYPE.body.fontSize, lineHeight: mono ? TYPE.mono.lineHeight : TYPE.body.lineHeight, fontFamily: mono ? TYPE.mono.fontFamily : "inherit", overflowWrap: "anywhere" }}>
        {value}
      </Box>
    </Box>
  );
}

/**
 * The device detail shown inside the lifecycle drawer: hardware and software end-of-support / end-of-sale /
 * end-of-engineering milestones, match basis, licenses by category, read outcomes when collection is UNKNOWN,
 * vulnerability verdict, and the Live Patch list.
 */
export function LifecycleDetail({ d }: { d: LifecycleDevice }) {
  const groups = CATEGORIES.map(([key, title]) => [title, d.licenses.filter(l => (l.category ?? "LICENSE") === key)] as const).filter(([, rows]) => rows.length > 0);
  const p = d.live_patch;
  const hasMilestones = Boolean(d.hardware || d.software);
  const basis = hasMilestones ? matchBasisText(d) : "";
  return <Stack spacing={2} aria-label={`Details of ${shown(d.hostname)}`} role="group">
    {hasMilestones && (
      <Box>
        <Typography variant="subtitle2" sx={{ mb: 1 }}>Support milestones</Typography>
        <Box component="dl" sx={{ m: 0, display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(180px, 1fr))", gap: 1.5, mb: 1.5 }}>
          {d.vendor && <DrawerFact label="Vendor" value={<VendorBadge vendor={d.vendor} size={22} fullName />} />}
          <DrawerFact label="Model" value={shown(d.model)} mono />
          <DrawerFact label="Version" value={shown(d.software_version)} mono />
          {d.risk && <DrawerFact label="Risk" value={<RiskBadge risk={d.risk} />} />}
          <DrawerFact label="Next milestone" value={nextMilestoneText(d)} />
          <DrawerFact label="Nearest license expiry" value={d.nearest_license?.expiry ?? "UNKNOWN"} mono />
        </Box>
        {d.hardware && (
          <Box sx={{ mb: 1 }}>
            <Typography variant="caption" display="block" sx={{ fontWeight: 600 }}>Hardware: {supportText(d.hardware)}</Typography>
            <Typography variant="caption" display="block" color="text.secondary">
              End of sale: {shown(d.hardware.catalog?.end_of_sale)} · End of engineering: {shown(d.hardware.catalog?.end_of_engineering)}
            </Typography>
            {(d.hardware.basis || d.hardware.reason) && (
              <Typography variant="caption" display="block" color="text.secondary">{d.hardware.basis ?? d.hardware.reason}</Typography>
            )}
          </Box>
        )}
        {d.software && (
          <Box sx={{ mb: 1 }}>
            <Typography variant="caption" display="block" sx={{ fontWeight: 600 }}>Software: {supportText(d.software)}</Typography>
            <Typography variant="caption" display="block" color="text.secondary">
              End of sale: {shown(d.software.catalog?.end_of_sale)} · End of engineering: {shown(d.software.catalog?.end_of_engineering)}
            </Typography>
            {(d.software.basis || d.software.reason) && (
              <Typography variant="caption" display="block" color="text.secondary">{d.software.basis ?? d.software.reason}</Typography>
            )}
          </Box>
        )}
        {(basis || (d.status && d.status !== "MATCHED")) && (
          <Typography variant="caption" display="block" color="text.secondary">
            {`Match basis: ${basis || "UNKNOWN"}${d.status && d.status !== "MATCHED" ? ` · ${d.status}` : ""}`}
          </Typography>
        )}
      </Box>
    )}
    {groups.map(([title, rows]) => <Box key={title}>
      <Typography variant="subtitle2">{title}</Typography>
      {rows.map((l, i) => <Typography key={i} variant="caption" display="block">{licenseLine(l)}
        {l.evidence === "MANAGER_REPORTED" && <Typography component="span" variant="caption" color="text.secondary">{" · reported by manager"}</Typography>}</Typography>)}
    </Box>)}
    {d.license_problem && <Typography variant="caption" color="error">License problems: {(d.license_problems ?? []).map(x => `${x.label} (${x.status})`).join(", ")}</Typography>}
    {d.license_status === "NOT_COLLECTED" && <Typography variant="caption">License data not collected for this device</Typography>}
    {d.license_status === "UNKNOWN" && <Box><Typography variant="caption" display="block">License collection status UNKNOWN</Typography>
      {(d.license_reads ?? []).map((r, i) => <Typography key={i} variant="caption" display="block">{`Read ${r.kind}: ${r.outcome}${r.reason ? ` (${r.reason})` : ""}${r.observed_at ? ` · ${formatStamp(r.observed_at)}` : ""}`}</Typography>)}</Box>}
    {d.support_contract_status === "NOT_COLLECTED" && <Typography variant="caption">Support contract not collected for this device</Typography>}
    {d.vulnerabilities && <VulnerabilityDetail v={d.vulnerabilities} />}
    {p && <Box>
      <Typography variant="subtitle2">Live Patch</Typography>
      <Typography variant="caption" display="block">{`Package take ${p.package_take ?? "UNKNOWN"} · Jumbo ${p.jumbo ?? "UNKNOWN"} · read ${p.read_outcome ?? "not collected"}${p.observed_at ? ` · ${formatStamp(p.observed_at)}` : ""}`}</Typography>
      <Typography variant="caption" display="block">{p.missing ? "The patch list was read and is empty, and the device names no Live Patch package."
        : `${p.armed} armed · ${p.ready} installed, not active · ${p.idle ?? 0} installed, process not running · ${p.jumbofix} jumbofix · ${p.other} other`}</Typography>
      {p.items.length > 0 && <Table size="small" aria-label="Live Patch patches"><TableHead><TableRow>{["Patch", "Status", "Mode", "Processes", "Installed", "References"].map(h => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead><TableBody>
        {p.items.map(x => <TableRow key={x.patch}><TableCell>{x.patch}</TableCell><TableCell sx={x.status === "ready" && !x.idle ? { color: "warning.main" } : undefined}>{patchStatus(x)}</TableCell>
          <TableCell>{x.mode ?? "—"}</TableCell><TableCell>{x.running ?? "?"} of {x.total ?? "?"}</TableCell><TableCell>{x.installed_at ?? "—"}</TableCell><TableCell>{x.refs.join(", ") || "—"}</TableCell></TableRow>)}
      </TableBody></Table>}
    </Box>}
  </Stack>;
}

/** The Overview link's `focus`: licenses with a problem or an expiry in the next 60 days, or a Check Point device with no Live Patch package. */
function focusMatches(focus: string, d: LifecycleDevice): boolean {
  if (focus === "licenses") return d.license_problem || (d.nearest_license?.days_remaining ?? Infinity) <= 60;
  if (focus === "live_patch") return Boolean(d.live_patch?.missing);
  return true;
}

/** The Vulnerability state filter: the label and the test of a device. */
const vulnerabilityFilters: Record<string, [string, (d: LifecycleDevice) => boolean]> = {
  all: ["Any vulnerability state", () => true],
  exploited: ["Exploited advisory", d => vulnerabilityRank(d.vulnerabilities) === 0],
  affected: ["Affected", d => vulnerabilityRank(d.vulnerabilities) < 3],
  not_evaluated: ["Not evaluated", d => d.vulnerabilities?.state === "NOT_EVALUATED" || d.vulnerabilities?.state === "VERSION_UNKNOWN"],
  not_covered: ["No advisory source", d => d.vulnerabilities?.state === "NOT_COVERED"],
};

function missingMatches(missing: string, d: LifecycleDevice): boolean {
  if (missing === "all") return true;
  if (missing === "missing") return d.status !== "MATCHED";
  if (missing === "no_data") return d.status === "NO_LIFECYCLE_DATA";
  if (missing === "not_evaluated") return d.status === "NOT_EVALUATED";
  if (missing === "needs_review") return d.status === "NEEDS_REVIEW";
  return true;
}

function licenseMatches(licenseFilter: string, d: LifecycleDevice): boolean {
  if (licenseFilter === "all") return true;
  if (licenseFilter === "problem") return Boolean(d.license_problem);
  if (licenseFilter === "within_60_days") return (d.nearest_license?.days_remaining ?? Infinity) <= 60;
  if (licenseFilter === "not_collected") return d.license_status !== "COLLECTED";
  return true;
}

function livePatchMatches(livePatchFilter: string, d: LifecycleDevice): boolean {
  if (livePatchFilter === "all") return true;
  if (livePatchFilter === "not_active") return notActive(d);
  if (livePatchFilter === "missing") return Boolean(d.live_patch?.missing);
  return true;
}

/**
 * The four headline vulnerability KPIs: every count is neutral (`KpiCard`), every absent counter renders the hatched
 * `UNKNOWN` word, and the advisory source age is always a numeric count of days (0 with "Loaded today", never a word
 * in place of a number) with stale / ageing colour on a status pill beside the label rather than on the figure.
 */
function VulnerabilityCards({ summary, devices }: { summary: Record<string, number | null>; devices: LifecycleDevice[] }) {
  const figure = (key: string) => (typeof summary[key] === "number" ? summary[key] as number : null);
  const reported = devices.some(d => d.vulnerabilities);
  const evaluated = reported ? `of ${formatCount(devices.filter(d => d.vulnerabilities?.state === "EVALUATED").length)} evaluated` : "No vulnerability summary reported";
  const uncovered = devices.filter(d => d.vulnerabilities?.state === "NOT_COVERED").length;
  const exploited = figure("vuln_devices_exploited");
  const affected = figure("vuln_devices_affected");
  const notEvaluated = figure("vuln_devices_not_evaluated");
  const age = figure("vuln_oldest_source_age_days");
  const ageDays = age === null ? null : Math.max(0, age);
  const ageBadge = ageDays === null ? undefined
    : ageDays > 30 ? <StatusPill tone="warn" word="Stale" dense fact="advisory:source-age" />
    : ageDays > 7 ? <StatusPill tone="warn" word="Ageing" dense fact="advisory:source-age" />
    : undefined;
  const ageSentence = ageDays === null ? "No advisory source load age reported"
    : ageDays === 0 ? "Loaded today"
    : ageDays > 30 ? "Older than 30 days · evaluation paused"
    : ageDays > 7 ? "Older than 7 days"
    : "Current advisory load";

  return (
    <Box role="group" aria-label="Vulnerability summary">
      <KpiRow minCard={220}>
        <Box data-vulnerability-card="vuln_devices_exploited" sx={{ display: "grid" }}>
          <KpiCard label="Devices with an exploited advisory" value={exploited === null ? null : formatCount(exploited)}
            state={exploited === null ? "unknown" : undefined} sentence={evaluated} />
        </Box>
        <Box data-vulnerability-card="vuln_devices_affected" sx={{ display: "grid" }}>
          <KpiCard label="Devices affected by an advisory" value={affected === null ? null : formatCount(affected)}
            state={affected === null ? "unknown" : undefined} sentence={evaluated} />
        </Box>
        <Box data-vulnerability-card="vuln_devices_not_evaluated" sx={{ display: "grid" }}>
          <KpiCard label="Devices not evaluated" value={notEvaluated === null ? null : formatCount(notEvaluated)}
            state={notEvaluated === null ? "unknown" : undefined}
            sentence={uncovered ? `${formatCount(uncovered)} more without an advisory source` : "Devices with an advisory source"} />
        </Box>
        <Box data-vulnerability-card="vuln_oldest_source_age_days" sx={{ display: "grid" }}>
          <KpiCard label="Oldest advisory source load" value={ageDays === null ? null : formatCount(ageDays)}
            unit={ageDays === null ? undefined : ageDays === 1 ? "day" : "days"}
            state={ageDays === null ? "unknown" : undefined} badge={ageBadge} sentence={ageSentence} />
        </Box>
      </KpiRow>
    </Box>
  );
}

interface CompactTileDef {
  readonly key: string;
  readonly label: string;
  readonly value: number | null | undefined;
  readonly active?: boolean;
  readonly onToggle?: () => void;
}

/** One horizontal row of six compact lifecycle summary tiles (consolidated from 11; the other 5 are filters). */
function CompactLifecycleStrip({ tiles }: { readonly tiles: readonly CompactTileDef[] }) {
  return (
    <Box role="group" aria-label="Lifecycle summary" sx={{
      display: "grid", gap: 1.5,
      gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", sm: "repeat(3, minmax(0, 1fr))", lg: "repeat(6, minmax(0, 1fr))" },
    }}>
      {tiles.map((tile) => {
        const hasValue = typeof tile.value === "number" && Number.isFinite(tile.value);
        const display = hasValue ? formatCount(tile.value) : "UNKNOWN";
        const interactive = Boolean(tile.onToggle);
        return (
          <Box key={tile.key} component={interactive ? "button" : "div"} type={interactive ? "button" : undefined}
            aria-pressed={interactive ? Boolean(tile.active) : undefined}
            data-lifecycle-tile={tile.key}
            onClick={tile.onToggle}
            sx={{
              px: 1.5, py: 1, textAlign: "left", fontFamily: "inherit",
              bgcolor: tile.active ? m3.primaryContainer : m3.scLowest,
              border: `1px solid ${tile.active ? m3.primary : m3.outlineVar}`,
              borderRadius: `${RADIUS.card}px`,
              display: "flex", alignItems: "baseline", justifyContent: "space-between", gap: 1, minWidth: 0,
              cursor: interactive ? "pointer" : "default",
              "&:hover": interactive ? { borderColor: m3.primary } : undefined,
              "&:focus-visible": interactive ? { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } : undefined,
            }}>
            <Typography variant="caption" component="span" sx={{ color: m3.onSurfaceVar, whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>{tile.label}</Typography>
            <Typography variant="subtitle1" component="span" sx={{
              fontWeight: 600, fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap",
              color: hasValue ? m3.onSurface : m3.neutralInk,
              fontSize: hasValue ? undefined : TYPE.label.fontSize,
            }}>{display}</Typography>
          </Box>
        );
      })}
    </Box>
  );
}

function drawerHref(deviceId: string): string {
  if (typeof window === "undefined") return `/m/inventory/lifecycle?lifecycle_device=${encodeURIComponent(deviceId)}`;
  const next = new URLSearchParams(window.location.search);
  next.set("lifecycle_device", deviceId);
  return `?${next.toString()}`;
}

export function LifecycleScreen() {
  const fleet = useFetchOnMount(getLifecycle, lifecycleError);
  const [tab, setTab] = useState<LifecycleTab>(() => (typeof window === "undefined" ? "fleet" : lifecycleTabOf(window.location.search)));
  useUrlParamSync("tab", useCallback(() => setTab(lifecycleTabOf(window.location.search)), []));
  const [search, setSearch] = useState("");
  const [vendor, setVendor] = useState("all");
  const [risk, setRisk] = useState("all");
  const [missing, setMissing] = useState("all");
  const [licenseFilter, setLicenseFilter] = useState("all");
  const [livePatchFilter, setLivePatchFilter] = useState("all");
  // `focus` arrives from the Overview's attention links: it narrows the table to what the item names.
  const [focus, setFocus] = useState(() => urlParam("focus") ?? "");
  useUrlParamSync("focus", useCallback((v: string | null) => setFocus(v ?? ""), []));
  const [vulnerability, setVulnerability] = useState(() => (({ exploited: "exploited", affected: "affected" } as Record<string, string>)[urlParam("focus") ?? ""] ?? "all"));
  const [vulnSeverity, setVulnSeverityState] = useState<VulnSeverityFilter[]>(() =>
    typeof window === "undefined" ? [] : parseVulnSeverityParam(window.location.search));
  useUrlParamSync("vuln_severity", useCallback(() => {
    setVulnSeverityState(parseVulnSeverityParam(window.location.search));
  }, []));
  const setVulnSeverity = (next: VulnSeverityFilter[]) => {
    const serialized = serializeVulnSeverityParam(next);
    setVulnSeverityState(serialized ? parseVulnSeverityParam(`?vuln_severity=${serialized}`) : []);
    writeUrlParams({ vuln_severity: serialized });
  };
  const { id: openDeviceId, open: openDevice, close: closeDevice } = useDrawerItem("lifecycle_device");
  const [offset, setOffset] = useState(0);
  const [pageSize, setPageSize] = useState<number>(LIFECYCLE_PAGE);
  const resetPage = useCallback(() => setOffset(0), []);
  useEffect(() => { setOffset(0); }, [search, vendor, risk, missing, licenseFilter, livePatchFilter, focus, vulnerability, vulnSeverity]);

  const rows = fleet.data?.devices ?? [];
  const showLivePatchInline = livePatchFilter !== "all" || focus === "live_patch";

  const columns = useMemo<DataColumn<LifecycleDevice>[]>(() => [
    {
      key: "device",
      header: "Device / cluster",
      priority: 1,
      width: 164,
      sort: { value: d => shown(d.hostname) },
      title: d => `${shown(d.hostname)}${d.cluster_member_ref ? ` · ${d.cluster_member_ref}` : ""}`,
      render: d => (
        <Box sx={{ minWidth: 0 }}>
          <Link href={drawerHref(d.device_id)} underline="hover"
            onClick={(e) => {
              e.stopPropagation();
              if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
                e.preventDefault();
                openDevice(d.device_id);
              }
            }}
            sx={{ fontWeight: 500, color: m3.primary, whiteSpace: "nowrap", display: "block" }}>
            {shown(d.hostname)}
          </Link>
          {d.cluster_member_ref && (
            <Typography variant="caption" component="span" sx={{ display: "block", color: m3.onSurfaceVar, lineHeight: "14px", whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis" }}>
              {d.cluster_member_ref}
            </Typography>
          )}
        </Box>
      ),
    },
    {
      key: "vendor",
      header: "Vendor",
      priority: 1,
      width: 114,
      sort: { value: d => vendorWords(d.vendor) },
      title: d => vendorWords(d.vendor),
      render: d => <VendorBadge vendor={d.vendor} size={22} fullName />,
    },
    {
      key: "model",
      header: "Model",
      priority: 3,
      width: 130,
      mono: true,
      render: d => shown(d.model),
    },
    {
      key: "version",
      header: "Version",
      priority: 1,
      width: 118,
      mono: true,
      render: d => shown(d.software_version),
    },
    {
      key: "vulnerabilities",
      header: "Vulnerabilities",
      priority: 1,
      title: d => vulnerabilitySummary(d.vulnerabilities),
      render: d => <VulnerabilityCell v={d.vulnerabilities} />,
    },
    {
      key: "vuln_score",
      header: (
        <Tooltip describeChild title={VULN_SCORE_FORMULA}>
          <span>Vuln score</span>
        </Tooltip>
      ),
      priority: 1,
      width: 124,
      sort: {
        kind: "number",
        firstDirection: "desc",
        value: d => vulnerabilityScore(d.vulnerabilities).score,
        words: { asc: "lowest score first", desc: "highest score first" },
      },
      title: d => vulnScoreSummary(d.vulnerabilities),
      render: d => <VulnScoreCell v={d.vulnerabilities} />,
    },
    {
      key: "hardware",
      header: <Box component="span" title="Hardware end of support">HW support</Box>,
      priority: 2,
      width: 102,
      mono: true,
      sort: { value: d => d.hardware.catalog?.end_of_support ?? null },
      title: d => supportText(d.hardware),
      render: d => <SupportDateCell match={d.hardware} />,
    },
    {
      key: "software",
      header: <Box component="span" title="Software end of support">SW support</Box>,
      priority: 2,
      width: 102,
      mono: true,
      sort: { value: d => d.software.catalog?.end_of_support ?? null },
      title: d => supportText(d.software),
      render: d => <SupportDateCell match={d.software} />,
    },
    {
      key: "next_milestone",
      header: "Next milestone",
      priority: 3,
      width: 180,
      render: d => nextMilestoneText(d),
    },
    {
      key: "nearest_license",
      header: "Nearest license expiry",
      priority: 3,
      width: 120,
      mono: true,
      render: d => d.nearest_license?.expiry ?? "UNKNOWN",
    },
    {
      key: "risk",
      header: "Risk",
      priority: 1,
      width: 110,
      sort: { kind: "number", value: d => RISK_ORDER[d.risk] ?? 99 },
      title: d => d.risk,
      render: d => <RiskBadge risk={d.risk} />,
    },
    {
      key: "basis",
      header: "Match basis",
      priority: 3,
      width: 180,
      wrap: true,
      title: d => matchBasisText(d),
      render: d => (
        <>
          {matchBasisText(d)}
          {d.status !== "MATCHED" && <Typography variant="caption" display="block" color="text.secondary">{d.status}</Typography>}
        </>
      ),
    },
    {
      key: "licenses",
      header: "Licenses",
      priority: 2,
      width: 98,
      title: d => licensesCell(d),
      render: d => <Typography variant="body2" component="span" color={d.license_problem ? "error" : "text.primary"} sx={{ fontSize: "inherit" }}>{licensesCell(d)}</Typography>,
    },
    {
      key: "live_patch",
      header: "Live Patch",
      priority: showLivePatchInline ? 2 : 3,
      width: 136,
      title: d => livePatchCell(d),
      render: d => d.live_patch ? (
        <>
          {d.live_patch.missing
            ? <Typography variant="body2" component="span" sx={{ color: "warning.main", fontSize: "inherit" }}>{livePatchBase(d)}</Typography>
            : livePatchBase(d)}
          {notActive(d) && <Typography variant="body2" component="span" sx={{ color: "warning.main", fontSize: "inherit" }}>{` · ${d.live_patch.ready} not active`}</Typography>}
        </>
      ) : "—",
    },
  ], [openDevice, showLivePatchInline]);

  const sortColumns = useMemo(() => sortColumnsOf(columns), [columns]);
  const tableSort = useTableSort(sortColumns, { onChange: resetPage });

  // Devices affected by an exploited advisory come first, then the other affected devices; the rest keep the server's order.
  const filtered = useMemo(() => rows.filter(d => (vendor === "all" || d.vendor === vendor)
    && (risk === "all" || d.risk === risk)
    && missingMatches(missing, d)
    && licenseMatches(licenseFilter, d)
    && livePatchMatches(livePatchFilter, d)
    && vulnerabilityFilters[vulnerability]?.[1](d) !== false
    && focusMatches(focus, d)
    && matchesVulnerabilitySeverity(d.vulnerabilities, vulnSeverity)
    && lifecycleCells(d).join(" ").toLowerCase().includes(search.toLowerCase()))
    .map((d, i) => [d, i] as const)
    .sort((a, b) => vulnerabilityRank(a[0].vulnerabilities) - vulnerabilityRank(b[0].vulnerabilities) || a[1] - b[1])
    .map(([d]) => d), [rows, vendor, risk, missing, licenseFilter, livePatchFilter, vulnerability, focus, vulnSeverity, search]);

  const sorted = useMemo(() => tableSort.apply(filtered), [tableSort, filtered]);
  const safeOffset = Math.min(offset, Math.max(0, Math.floor(Math.max(0, sorted.length - 1) / pageSize) * pageSize));
  const visible = sorted.slice(safeOffset, safeOffset + pageSize);
  const selectedDevice = openDeviceId ? rows.find(d => d.device_id === openDeviceId) ?? null : null;

  const vendorOptions = useMemo(() => [
    { value: "all", label: "All vendors" },
    ...[...new Set(rows.map(d => d.vendor))].sort().map(v => ({ value: v, label: vendorWords(v) })),
  ], [rows]);

  const toolbarFilters = useMemo<ToolbarFilter[]>(() => [
    {
      id: "risk",
      label: "Risk",
      kind: "select",
      value: risk,
      defaultValue: "all",
      onChange: setRisk,
      options: [
        { value: "all", label: "All risks" },
        { value: "EXPIRED", label: "Expired (past end of support)" },
        { value: "HIGH", label: "High (within 180 days)" },
        { value: "MEDIUM", label: "Medium (within 365 days)" },
        { value: "LOW", label: "Low" },
        { value: "UNKNOWN", label: "UNKNOWN" },
        { value: "NOT_EVALUATED", label: "Not evaluated" },
      ],
    },
    {
      id: "vulnerability",
      label: "Vulnerability state",
      kind: "select",
      value: vulnerability,
      defaultValue: "all",
      onChange: setVulnerability,
      options: Object.entries(vulnerabilityFilters).map(([key, [label]]) => ({ value: key, label })),
    },
    {
      id: "vendor",
      label: "Vendor",
      kind: "select",
      value: vendor,
      defaultValue: "all",
      onChange: setVendor,
      overflow: true,
      options: vendorOptions,
    },
    {
      id: "missing",
      label: "Lifecycle data",
      kind: "select",
      value: missing,
      defaultValue: "all",
      onChange: setMissing,
      overflow: true,
      options: [
        { value: "all", label: "All devices" },
        { value: "missing", label: "Not matched (any gap)" },
        { value: "no_data", label: "No lifecycle data" },
        { value: "not_evaluated", label: "Lifecycle not evaluated" },
        { value: "needs_review", label: "Lifecycle needs review" },
      ],
    },
    {
      id: "licenses",
      label: "Licenses",
      kind: "select",
      value: licenseFilter,
      defaultValue: "all",
      onChange: setLicenseFilter,
      overflow: true,
      options: [
        { value: "all", label: "All devices" },
        { value: "problem", label: "License problems" },
        { value: "within_60_days", label: "Licenses within 60 days" },
        { value: "not_collected", label: "Not collected or unknown" },
      ],
    },
    {
      id: "live_patch",
      label: "Live Patch",
      kind: "select",
      value: livePatchFilter,
      defaultValue: "all",
      onChange: setLivePatchFilter,
      overflow: true,
      options: [
        { value: "all", label: "All devices" },
        { value: "not_active", label: "Live Patch not active" },
        { value: "missing", label: "No Live Patch package" },
      ],
    },
  ], [risk, vulnerability, vendor, vendorOptions, missing, licenseFilter, livePatchFilter]);

  const clearAllFilters = useCallback(() => {
    setSearch("");
    setVendor("all");
    setRisk("all");
    setMissing("all");
    setLicenseFilter("all");
    setLivePatchFilter("all");
    setVulnerability("all");
    if (focus) {
      setFocus("");
      writeUrlParams({ focus: null });
    }
    if (vulnSeverity.length > 0) setVulnSeverity([]);
  }, [focus, vulnSeverity.length]);

  const summary = fleet.data?.summary ?? {};
  const compactTiles: CompactTileDef[] = [
    { key: "devices", label: "Devices", value: typeof summary.devices === "number" ? summary.devices : rows.length },
    { key: "past_end_of_support", label: "Past end of support", value: summary.past_end_of_support, active: risk === "EXPIRED", onToggle: () => setRisk(r => r === "EXPIRED" ? "all" : "EXPIRED") },
    { key: "within_window", label: "Within 180 days", value: summary.within_180_days, active: risk === "HIGH", onToggle: () => setRisk(r => r === "HIGH" ? "all" : "HIGH") },
    { key: "no_lifecycle_data", label: "No lifecycle data", value: summary.no_lifecycle_data, active: missing === "no_data", onToggle: () => setMissing(m => m === "no_data" ? "all" : "no_data") },
    { key: "license_problems", label: "License problems", value: summary.license_problems, active: licenseFilter === "problem", onToggle: () => setLicenseFilter(l => l === "problem" ? "all" : "problem") },
    { key: "live_patch_not_active", label: "Live Patch not active", value: summary.live_patch_not_active, active: livePatchFilter === "not_active", onToggle: () => setLivePatchFilter(lp => lp === "not_active" ? "all" : "not_active") },
  ];

  const panel = (
    <Stack spacing={1.5}>
      {fleet.error && (
        <StatePanel variant="error" title="Could not load lifecycle data" body={fleet.error}
          action={<M3Button emphasis="tonal" onClick={fleet.refresh}>Retry</M3Button>} />
      )}
      <Loadable loading={!fleet.data && !fleet.error} label="Loading lifecycle…">
        {fleet.data && (
          <>
            <Stack direction="row" alignItems="center" justifyContent="space-between" flexWrap="wrap" gap={1}>
              <Typography variant="caption" data-lifecycle-as-of sx={{ color: m3.onSurfaceVar }}>
                Stored inventory · as of <AsOfStamp asOf={fleet.data.as_of} />. Each cluster member is a separate evidence entity.
              </Typography>
              <Stack direction="row" spacing={1} alignItems="center">
                <M3Button emphasis="outlined" onClick={() => navigateTo(shellReportsHref({ template: "LIC-01" }), "push")}>Expired licenses report</M3Button>
                <M3Button emphasis="outlined" onClick={fleet.refresh}>Refresh</M3Button>
              </Stack>
            </Stack>
            <VulnerabilityCards summary={fleet.data.summary} devices={rows} />
            <CompactLifecycleStrip tiles={compactTiles} />
            {(focus === "licenses" || focus === "live_patch") && (
              <Alert severity="info" data-lifecycle-focus action={<M3Button emphasis="text" onClick={() => { setFocus(""); writeUrlParams({ focus: null }); }}>Clear filter</M3Button>}>
                Table narrowed to {focus === "licenses" ? "devices with a license problem or an expiry within 60 days" : "devices with no Live Patch package"}: {filtered.length} of {rows.length} devices. The summary cards above count the whole fleet.
              </Alert>
            )}
            <FilterToolbar
              ariaLabel="Fleet lifecycle filters"
              search={{ label: "Search lifecycle", placeholder: "Device, model, version or basis", value: search, onChange: setSearch }}
              filters={toolbarFilters}
              onClearAll={clearAllFilters}
              trailing={
                <TextField
                  label="Vulnerability severity"
                  select
                  size="small"
                  value={vulnSeverity}
                  sx={{ minWidth: 185, "& .MuiInputBase-root": { minHeight: 44 } }}
                  InputLabelProps={{ shrink: true }}
                  SelectProps={{
                    multiple: true,
                    displayEmpty: true,
                    renderValue: selected => {
                      const items = Array.isArray(selected) ? selected : [];
                      return items.length === 0 ? "Any severity" : items.map(k => SEVERITY_OPTION_LABELS.get(String(k)) ?? String(k)).join(", ");
                    },
                  }}
                  onChange={e => {
                    const raw = e.target.value;
                    const next = (Array.isArray(raw) ? raw : String(raw).split(",")).filter(Boolean) as VulnSeverityFilter[];
                    setVulnSeverity(next);
                  }}
                >
                  {VULN_SEVERITY_OPTIONS.map(([key, label]) => (
                    <MenuItem key={key} value={key}>
                      <Checkbox size="small" checked={vulnSeverity.includes(key)} tabIndex={-1} disableRipple sx={{ p: 0, mr: 1 }} />
                      {label}
                    </MenuItem>
                  ))}
                </TextField>
              }
            />
            <Box component="details" data-lifecycle-notes>
              <Box component="summary" sx={{ cursor: "pointer", color: m3.onSurfaceVar, fontSize: "0.8125rem" }}>How to read this table</Box>
              <Typography variant="caption" display="block">Support windows overlap; the 60-day filter selects devices with at least one license, subscription or contract expiry in the next 60 days (all vendors); license problems are devices with an expired, evaluation-expired, unregistered or out-of-compliance item.</Typography>
              <Typography variant="caption" display="block">Risk uses the earliest known hardware/software end of support: Expired before today, High under 180 days, Medium under 365 days. Low requires both support dates; missing dates remain UNKNOWN. Not evaluated: no current vendor source or catalog row to compare with (see the Catalog tab). End of sale and engineering are in the device detail drawer.</Typography>
              <Typography variant="caption" display="block">Vulnerabilities compares each device's software version with the vendor's security advisories. Affected: an advisory names this version (by version alone; exposure depends on configuration). Exploited: the advisory is listed in the CISA Known Exploited Vulnerabilities catalog. "None affected" is only said with what was compared; a device that was not evaluated is not known to be safe. Advisory sources turn amber after 7 days and stop evaluating devices after 30.</Typography>
            </Box>
            <DataTable
              ariaLabel="Fleet lifecycle"
              testId="lifecycle-fleet-table"
              columns={columns}
              rows={visible}
              rowKey={(d) => d.device_id}
              fitColumns
              sort={tableSort}
              selectedKey={openDeviceId}
              onRowClick={(d) => openDevice(d.device_id)}
              maxHeight="70vh"
              emptyText="No devices match these filters"
              footer={
                <M3Button emphasis="outlined" disabled={!sorted.length} onClick={() => downloadText("lifecycle.csv", lifecycleCsv(sorted))}>
                  Export lifecycle CSV
                </M3Button>
              }
              page={{
                offset: safeOffset,
                size: pageSize,
                total: sorted.length,
                onPage: setOffset,
                noun: "devices",
                sizes: LIFECYCLE_PAGE_SIZES,
                onSize: (size) => { setPageSize(size); setOffset(0); },
              }}
            />
            <DetailDrawer
              open={selectedDevice !== null}
              onClose={closeDevice}
              width="triage"
              title={selectedDevice ? `${shown(selectedDevice.hostname)}${selectedDevice.cluster_member_ref ? ` · ${selectedDevice.cluster_member_ref}` : ""}` : ""}
              actions={selectedDevice ? (
                <M3Button emphasis="outlined" onClick={() => navigateTo(inventoryDeviceHref(selectedDevice.device_id), "push")}>
                  Open in Devices
                </M3Button>
              ) : undefined}
            >
              {selectedDevice && <LifecycleDetail d={selectedDevice} />}
            </DetailDrawer>
          </>
        )}
      </Loadable>
    </Stack>
  );

  return (
    <Box sx={{ minWidth: 0 }}>
      {/* The tab is part of the address (`?tab=catalog`), so it can be bookmarked and Back leaves it; the fleet is the bare address.
          The labels stay literal: tests/tabCoverage.test.ts reads them from this strip, in the order of LIFECYCLE_TABS. */}
      <M3Tabs ariaLabel="Lifecycle view" tabs={[
        { label: "Fleet", panel: panel },
        { label: "Catalog", panel: <LifecycleCatalogPanel onChanged={fleet.refresh} /> },
        { label: "Vulnerabilities", panel: <LifecycleVulnerabilitiesPanel /> },
        { label: "Recent upgrades", panel: <RecentUpgradesPanel /> },
      ]}
        value={LIFECYCLE_TABS.findIndex((t) => t.id === tab)}
        onChange={(next) => writeUrlParams({ tab: next === 0 ? null : LIFECYCLE_TABS[next]!.id }, "push")} />
    </Box>
  );
}

/** The one lifecycle sentence of a device: its risk word, then the support dates and licence expiry that explain it. */
export function lifecycleSentence(data: LifecycleDevice | null | undefined, error: string | null): string {
  return `${error ? "Unavailable" : data?.risk ?? "UNKNOWN"}`
    + `${data?.status === "NO_LIFECYCLE_DATA" ? " (no lifecycle data imported)" : data?.status === "NOT_EVALUATED" ? " (lifecycle not evaluated)"
      : data?.status === "NEEDS_REVIEW" ? " (lifecycle entry needs review)" : ""}`
    + `${data?.reason ? ` · Reason: ${data.reason}` : ""}`
    + `${data?.hardware?.catalog?.end_of_support ? ` · Hardware support: ${data.hardware.catalog.end_of_support}` : ""}`
    + `${data?.software?.catalog?.end_of_support ? ` · Software support: ${data.software.catalog.end_of_support}` : ""}`
    + `${data?.nearest_license?.expiry ? ` · License expiry: ${data.nearest_license.expiry}` : ""}`
    + `${error ? ` · ${error}` : ""}`;
}

/** The loose line, for a device whose screen has no Platform identity grid to hold the cell (no Configuration tab). */
export function DeviceLifecycleLine({ deviceId }: { deviceId: string }) {
  const data = useFetchOnMount(() => getDeviceLifecycle(deviceId), lifecycleError);
  return <Typography variant="body2" color="text.secondary">Lifecycle: {lifecycleSentence(data.data, data.error)}</Typography>;
}

/** The same sentence as a cell of the Platform identity grid (UI review 2026-10-18, F-9). */
export function LifecycleCell({ deviceId }: { deviceId: string }) {
  const data = useFetchOnMount(() => getDeviceLifecycle(deviceId), lifecycleError);
  return <>{data.data === null && data.error === null ? "Loading…" : lifecycleSentence(data.data, data.error)}</>;
}
