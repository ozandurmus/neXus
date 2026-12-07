import { Fragment, type ReactNode, useState, useMemo, useEffect, useCallback, useRef } from "react";
import { ComplianceGuidance, observedValue } from "./ComplianceGuidance";
import { PRODUCT_NAME } from "../brand/product";
import { downloadRemediationReport } from "./complianceReport";
import { urlParam, useUrlParamSync, writeUrlParams } from "../shell/urlParams";
import { evidencedHeadline, evidencedShares, noEvidenceFromCoverage, primaryFrameworksFirst } from "./overview/executiveHome";
import { StaleEvidenceBanner } from "../shell/StaleEvidenceBanner";
import type { FleetFreshness } from "../shell/freshness";
import { ComplianceLayoutToggle, useComplianceLayout } from "./ComplianceLayout";
import { ComplianceWorkspace } from "./ComplianceWorkspace";

/**
 * The one-line headline under the title (UI review 2026-11-05, B4 / Fable F-1): `37.5% of evidenced controls pass, 19.9%
 * have no evidence · 2,491 checks · 118 of 123 firewalls · 164 critical failing`. A check without evidence is never
 * counted as failed: the pass share is taken over the checks that could be judged (pass + fail, the service's
 * `observed_compliance_pct`), and the checks without evidence are their own share (100 % minus `evidence_coverage_pct`).
 * The service records no evaluation time, so that age is stated as not recorded rather than invented. A failed read
 * says UNKNOWN, never 0.
 */
export function complianceHeadline(overview: { readonly evaluated_firewalls: number; readonly total_firewalls: number; readonly critical_deficiencies: number;
  readonly data_gaps: number; readonly control_checks?: number; readonly observed_compliance_pct?: number; readonly evidence_coverage_pct?: number } | null,
  checksFromControls: number, state: "loading" | "failed" | "loaded"): string {
  if (state === "loading") return "Reading the compliance evaluation…";
  if (state === "failed" || !overview) return `${evidencedHeadline(null, null)} · checks UNKNOWN · firewalls UNKNOWN · critical failing UNKNOWN`;
  if (overview.evaluated_firewalls === 0) return "No framework assigned · nothing assessed yet";
  const checks = overview.control_checks ?? checksFromControls;
  return `${evidencedHeadline(overview.observed_compliance_pct, noEvidenceFromCoverage(overview.evidence_coverage_pct))} · `
    + `${checks.toLocaleString("en-US")} checks · ${overview.evaluated_firewalls} of ${overview.total_firewalls} firewalls · `
    + `${overview.critical_deficiencies} critical failing · re-check time not recorded`;
}

/**
 * One device's checks as the control list needs them (`?device=<opaque id>`, from the device header's Compliance pill):
 * the masked name the service answered with, and each control's status on that device. NOT_APPLICABLE is not a check
 * (the header pill counts the same way); anything but PASS / FAIL is a check without evidence.
 */
export interface DeviceScope {
  readonly id: string;
  readonly name: string;
  readonly statuses: ReadonlyMap<string, ComplianceControlItem["status"]>;
}

export function deviceScopeOf(id: string, result: Pick<DeviceComplianceResult, "hostname" | "items">): DeviceScope {
  const statuses = new Map<string, ComplianceControlItem["status"]>();
  for (const item of result.items ?? []) {
    const status = String(item.displayStatus ?? "").toUpperCase();
    if (status === "NOT_APPLICABLE") continue;
    statuses.set(item.controlId, status === "PASS" ? "PASS" : status === "FAIL" ? "FAIL" : "DATA_UNAVAILABLE");
  }
  return { id, name: result.hostname || "name UNKNOWN", statuses };
}

/** Overview link values -> this screen's filter values (framework names are matched by keyword). */
function frameworkFromUrl(name: string | null): string {
  const n = (name ?? "").toUpperCase();
  if (n.includes("CIS")) return "CIS";
  if (n.includes("PCI")) return "PCI";
  if (n.includes("NIST")) return "NIST";
  if (n.includes("FINANCIAL")) return "FINANCIAL";
  return "ALL";
}
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Chip from "@mui/material/Chip";
import Drawer from "@mui/material/Drawer";
import IconButton from "@mui/material/IconButton";
import InputBase from "@mui/material/InputBase";
import Stack from "@mui/material/Stack";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableContainer from "@mui/material/TableContainer";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";
import { LABEL_UPPER, ROLE_COLORS, TYPE, UNKNOWN_HATCH } from "../theme/tokens";

import { ScreenHeader, ScreenRoot } from "../shell/ScreenLayout";
import { Icon } from "../shell/Icon";
import { M3Button } from "../shell/M3Widgets";
import { StackedBar, STATUS } from "../shell/Charts";
import { StatePanel, isRestricted } from "../shell/States";
import { formatUtc } from "../shell/time";
import { Presented } from "../shell/PresentedText";
import { FINANCIAL_BASELINE_NOTICE } from "../shell/frameworkNotice";
import { vendorLabel } from "../shell/presenters";
import { MONO, m3 } from "../theme/m3Theme";
import { responsesAreMasked } from "../auth/adminApi";
import {
  getDeviceCompliance,
  getComplianceOverview,
  getComplianceControls,
  getComplianceFirewalls,
  getOverview,
  getComplianceControlDetail,
  triggerComplianceEvaluation,
  type ComplianceOverview,
  type ComplianceFirewallsResponse,
  type ComplianceControlItem,
  type ComplianceControlDetail,
  type DeviceComplianceResult,
} from "../auth/adminApi";

type StatusFilter = "ALL" | "FAILING" | "UNAVAILABLE" | "PASSING";
type SortMode = "SEVERITY" | "ID";
type ComplianceView = "controls" | "firewalls" | "families";
const VIEWS: readonly { readonly id: ComplianceView; readonly label: string }[] = [
  { id: "controls", label: "Controls" }, { id: "firewalls", label: "By Firewall" }, { id: "families", label: "Control Families" },
];
const FRAMEWORK_PILLS: readonly { readonly key: string; readonly label: string }[] = [
  { key: "ALL", label: "All" }, { key: "CIS", label: "CIS Benchmark" }, { key: "NIST", label: "NIST SP 800-53" },
  { key: "PCI", label: "PCI-DSS v4.0.1" }, { key: "FINANCIAL", label: "Financial Baseline" },
];
const FRAMEWORK_QUERY: Record<string, string> = { CIS: "CIS", NIST: "NIST", PCI: "PCI", FINANCIAL: "FINANCIAL" };
const viewFromUrl = (): ComplianceView => {
  const v = urlParam("view");
  return v === "firewalls" || v === "families" ? v : "controls";
};

/** The requirement a control maps to in one framework (`NIST AC-7`); a control can map to several, or to none. */
export function requirementsOf(c: ComplianceControlItem, framework: string): string[] {
  const out: string[] = [];
  for (const f of c.frameworks ?? []) {
    if (!f.framework.toUpperCase().includes(framework)) continue;
    const ref = (f.reference || f.clauseId || "").trim();
    if (ref && !out.includes(ref)) out.push(ref);
  }
  return out;
}

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const STATUS_RANK: Record<string, number> = { FAIL: 0, DATA_UNAVAILABLE: 1, PASS: 2 };

/**
 * The default order of the control list (UI review 2026-10-18, F-14): non-compliant first and, inside each outcome,
 * the most severe first, so a non-compliant critical control opens the list; then the most firewalls failing, then the
 * control id so two renders agree. Control-ID order stays one choice away.
 */
export function compareControls(a: ComplianceControlItem, b: ComplianceControlItem, mode: SortMode = "SEVERITY"): number {
  if (mode === "ID") return a.control_id.localeCompare(b.control_id);
  return (STATUS_RANK[a.status] ?? 3) - (STATUS_RANK[b.status] ?? 3)
    || (SEVERITY_RANK[a.severity] ?? 4) - (SEVERITY_RANK[b.severity] ?? 4)
    || b.fail_count - a.fail_count
    || a.control_id.localeCompare(b.control_id);
}

/** NIST SP 800-53 Rev. 5 control families. */
const NIST_FAMILIES: Record<string, string> = {
  AC: "Access Control", AT: "Awareness and Training", AU: "Audit and Accountability", CA: "Assessment, Authorization and Monitoring",
  CM: "Configuration Management", CP: "Contingency Planning", IA: "Identification and Authentication", IR: "Incident Response",
  MA: "Maintenance", MP: "Media Protection", PE: "Physical and Environmental Protection", PL: "Planning", PM: "Program Management",
  PS: "Personnel Security", PT: "PII Processing and Transparency", RA: "Risk Assessment", SA: "System and Services Acquisition",
  SC: "System and Communications Protection", SI: "System and Information Integrity", SR: "Supply Chain Risk Management",
};

export function familyOf(c: ComplianceControlItem): string {
  if (c.family) return `${c.family} · ${NIST_FAMILIES[c.family] ?? "NIST family"}`;
  if (c.category && c.category !== "null") return c.category;
  for (const f of c.frameworks ?? []) {
    if (!/NIST/i.test(f.framework)) continue;
    const m = /^([A-Z]{2})-/.exec((f.reference || f.clauseId || "").trim());
    if (m) return `${m[1]} · ${NIST_FAMILIES[m[1]] ?? "NIST family"}`;
  }
  return "Unmapped";
}

/** A pass / fail / no-evidence bar whose accessible name states the three counts (the hatch is the no-evidence mark). */
function CheckBar({ pass, fail, gap, width = 120 }: { readonly pass: number; readonly fail: number; readonly gap: number; readonly width?: number }) {
  const total = pass + fail + gap;
  return (
    <Box role="img" aria-label={`${pass} pass · ${fail} fail · ${gap} no evidence of ${total}`}
      sx={{ display: "flex", height: 8, width, borderRadius: "4px", overflow: "hidden", bgcolor: m3.scHigh }}>
      {total > 0 && <>
        <Box sx={{ width: `${(100 * pass) / total}%`, bgcolor: STATUS.good }} />
        <Box sx={{ width: `${(100 * fail) / total}%`, bgcolor: STATUS.critical }} />
        <Box sx={{ width: `${(100 * gap) / total}%`, bgcolor: STATUS.neutral, backgroundImage: UNKNOWN_HATCH }} />
      </>}
    </Box>
  );
}

/** One figure of the Executive Strip: label with an info tooltip, the figure (UNKNOWN, never 0, when not read), one unit phrase. */
function StripStat({ label, value, unit, help, children }: { readonly label: string; readonly value: string | null; readonly unit?: string; readonly help: string; readonly children?: ReactNode }) {
  return (
    <Box data-kpi={label} sx={{ flex: "1 1 200px", minWidth: 0, px: 2, py: 1, borderRight: `1px solid ${m3.outlineVar}`, "&:last-of-type": { borderRight: "none" } }}>
      <Stack direction="row" spacing={0.5} alignItems="center">
        <Typography component="span" sx={{ ...LABEL_UPPER, color: m3.onSurfaceVar }}>{label}</Typography>
        <Tooltip title={help} arrow>
          <Box component="span" role="img" aria-label={`About ${label}: ${help}`} tabIndex={0} sx={{ cursor: "help", color: m3.onSurfaceVar, display: "inline-flex" }}><Icon name="info" size={14} /></Box>
        </Tooltip>
      </Stack>
      <Stack direction="row" spacing={1} alignItems="baseline" sx={{ flexWrap: "wrap" }}>
        {value === null
          ? <Typography component="span" data-kpi-word sx={{ fontSize: 20, fontWeight: 600, color: ROLE_COLORS.unknown.fg, px: 0.75, borderRadius: "4px", bgcolor: ROLE_COLORS.unknown.bg, backgroundImage: UNKNOWN_HATCH }}>UNKNOWN</Typography>
          : <Typography component="span" data-kpi-figure sx={{ fontSize: 22, fontWeight: 600, color: m3.onSurface }}>{value}</Typography>}
        {unit && value !== null ? <Typography component="span" sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>{unit}</Typography> : null}
        {children}
      </Stack>
    </Box>
  );
}

const SEVERITY_SX = (severity: string) => ({
  fontWeight: 600, fontSize: 11, height: 22,
  bgcolor: severity === "CRITICAL" ? m3.errorContainer : severity === "HIGH" ? m3.attentionContainer : severity === "MEDIUM" ? m3.warningContainer : m3.scHigh,
  color: severity === "CRITICAL" ? m3.onErrorContainer : severity === "HIGH" ? m3.onAttentionContainer : severity === "MEDIUM" ? m3.onWarningContainer : m3.onSurfaceVar,
});

const pctOrNull = (n: number | undefined | null) => (n === undefined || n === null ? null : `${n}%`);

/**
 * The Compliance screen: the Classic layout (below) or, beside it, the three-view workspace; a switch in the header
 * chooses (default Classic, remembered, `?view=workspace`).
 */
export function ComplianceScreen() {
  const [layout, chooseLayout] = useComplianceLayout();
  const toggle = <ComplianceLayoutToggle layout={layout} onChange={chooseLayout} />;
  return layout === "workspace" ? <ComplianceWorkspace layoutToggle={toggle} /> : <ComplianceClassic layoutToggle={toggle} />;
}

function ComplianceClassic({ layoutToggle }: { readonly layoutToggle: ReactNode }) {
  const [overview, setOverview] = useState<ComplianceOverview | null>(null);
  const [controls, setControls] = useState<readonly ComplianceControlItem[]>([]);
  const [firewalls, setFirewalls] = useState<ComplianceFirewallsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [reEvaluating, setReEvaluating] = useState(false);
  const [recheckError, setRecheckError] = useState(false);
  const [view, setView] = useState<ComplianceView>(viewFromUrl);
  const [groupByRequirement, setGroupByRequirement] = useState(() => urlParam("group") === "requirement");
  const [searchQuery, setSearchQuery] = useState(() => urlParam("q") ?? "");
  const [statusFilter, setStatusFilter] = useState<StatusFilter>(() =>
    urlParam("result") === "fail" ? "FAILING" : urlParam("result") === "unavailable" ? "UNAVAILABLE" : "ALL");
  const [severityFilter, setSeverityFilter] = useState<string>(() => (urlParam("severity") ? urlParam("severity")!.toUpperCase() : "ALL"));
  const [frameworkFilter, setFrameworkFilter] = useState<string>(() => frameworkFromUrl(urlParam("framework")));
  const [selectedControl, setSelectedControl] = useState<ComplianceControlItem | null>(null);
  const [detail, setDetail] = useState<ComplianceControlDetail | null>(null);
  const [detailError, setDetailError] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState(false);
  const [deviceFilter, setDeviceFilter] = useState("ALL");
  // `?device=<opaque id>` narrows the list to one device's checks (the device header's Compliance pill lands here).
  const [deviceParam, setDeviceParam] = useState<string | null>(() => urlParam("device"));
  const [deviceScope, setDeviceScope] = useState<{ readonly id: string; readonly state: "loading" } | { readonly id: string; readonly state: "failed" } | (DeviceScope & { readonly state: "loaded" }) | null>(null);
  useUrlParamSync("device", useCallback((id: string | null) => setDeviceParam(id), []));
  useEffect(() => {
    if (!deviceParam) { setDeviceScope(null); return; }
    let active = true;
    setDeviceScope({ id: deviceParam, state: "loading" });
    getDeviceCompliance(deviceParam)
      .then((result) => { if (active) setDeviceScope({ ...deviceScopeOf(deviceParam, result), state: "loaded" }); })
      .catch(() => { if (active) setDeviceScope({ id: deviceParam, state: "failed" }); });
    return () => { active = false; };
  }, [deviceParam]);
  const clearDevice = () => { setDeviceParam(null); writeUrlParams({ device: null }); };
  const [familyFilter, setFamilyFilter] = useState(() => urlParam("family") ?? "");
  const [vendorFilter, setVendorFilter] = useState(() => urlParam("vendor") ?? "ALL");
  const [sortMode, setSortMode] = useState<SortMode>("SEVERITY");
  const [loadError, setLoadError] = useState<{ message: string; restricted: boolean } | null>(null);
  // B1: the fleet's data freshness for the stale-evidence banner, from the Overview read; a failed read shows no banner.
  const [fleetFreshness, setFleetFreshness] = useState<{ readonly freshness: FleetFreshness; readonly newestAt: string | null } | null>(null);
  useEffect(() => {
    let active = true;
    getOverview().then((o) => {
      const age = o?.inventory_age;
      if (!active || !age || typeof age.of !== "number" || typeof age.lt24h !== "number" || (age.state && age.state !== "OK")) return;
      setFleetFreshness({ freshness: { fresh: age.lt24h, of: age.of, never: age.never }, newestAt: o.evidence?.inventory?.at ?? null });
    }).catch(() => { if (active) setFleetFreshness(null); });
    return () => { active = false; };
  }, []);

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [ov, ctrlRes, fwRes] = await Promise.all([
        getComplianceOverview(),
        getComplianceControls(),
        // The firewall roll-up is additive: its failure leaves the other views whole and the By Firewall view UNKNOWN.
        getComplianceFirewalls().catch(() => null),
      ]);
      setOverview(ov);
      setControls(ctrlRes.controls ?? []);
      setFirewalls(fwRes && Array.isArray(fwRes.firewalls) ? fwRes : null);
      setLoadError(null);
    } catch (e) {
      const err = e as { status?: number; message?: string };
      setLoadError({ message: err?.message ?? `status ${err?.status ?? "?"}`, restricted: isRestricted(e) });
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  // The control drawer is addressable (roadmap 3.6): `?control=<id>` opens it once the controls are read; opening pushes
  // the id, closing replaces it away, and the browser's Back closes the drawer.
  const linkedControlApplied = useRef(false);
  useEffect(() => {
    if (linkedControlApplied.current || controls.length === 0) return;
    linkedControlApplied.current = true;
    const id = urlParam("control");
    const linked = id ? controls.find((c) => c.control_id === id) : undefined;
    if (linked) setSelectedControl(linked);
  }, [controls]);
  const openControl = (c: ComplianceControlItem) => { setSelectedControl(c); writeUrlParams({ control: c.control_id }, "push"); };
  const closeControl = () => { setSelectedControl(null); writeUrlParams({ control: null }); };
  useUrlParamSync("control", useCallback((id: string | null) => {
    setSelectedControl((current) => id === null ? null : current?.control_id === id ? current : (controls.find((c) => c.control_id === id) ?? current));
  }, [controls]));

  useEffect(() => {
    if (!selectedControl) { setDetail(null); return; }
    let active = true;
    setDetail(null);
    setDetailError(false);
    setDeviceFilter("ALL");
    getComplianceControlDetail(selectedControl.control_id)
      .then((value) => { if (active) setDetail(value); })
      .catch(() => { if (active) setDetailError(true); });
    return () => { active = false; };
  }, [selectedControl]);

  const exportDeviceReport = async (deviceId: string, format: "csv" | "html") => {
    setExporting(true);
    setExportError(false);
    try {
      const result = await getDeviceCompliance(deviceId);
      downloadRemediationReport(result, format, responsesAreMasked());
    } catch {
      setExportError(true);
    } finally {
      setExporting(false);
    }
  };

  const changeView = (next: ComplianceView) => { setView(next); writeUrlParams({ view: next === "controls" ? null : next }); };
  const changeGroup = (on: boolean) => { setGroupByRequirement(on); writeUrlParams({ group: on ? "requirement" : null }); };
  const changeFramework = (key: string) => { setFrameworkFilter(key); writeUrlParams({ framework: key === "ALL" ? null : FRAMEWORK_QUERY[key] }); };

  const selectFamily = (name: string) => {
    const family = name.split(" · ")[0];
    setFamilyFilter(family);
    writeUrlParams({ family: family || null }, "push");
    if (family) changeView("controls");
  };

  useEffect(() => {
    const onPop = () => { setFamilyFilter(urlParam("family") ?? ""); setView(viewFromUrl()); };
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const handleReEvaluate = async () => {
    try {
      setReEvaluating(true);
      setRecheckError(false);
      await triggerComplianceEvaluation();
      await loadData();
    } catch {
      setRecheckError(true);
    } finally {
      setReEvaluating(false);
    }
  };

  // With a device in scope the list holds that device's checks and every outcome word is the device's own; the fleet
  // counts in each row stay (they are the control's). A scope still loading or failed shows no row rather than the fleet.
  const scoped = useMemo(() => {
    if (!deviceScope) return { controls, statusOf: (c: ComplianceControlItem) => c.status };
    if (deviceScope.state !== "loaded") return { controls: [] as readonly ComplianceControlItem[], statusOf: (c: ComplianceControlItem) => c.status };
    const statuses = deviceScope.statuses;
    return { controls: controls.filter((c) => statuses.has(c.control_id)), statusOf: (c: ComplianceControlItem) => statuses.get(c.control_id) ?? c.status };
  }, [controls, deviceScope]);
  const statusOf = scoped.statusOf;

  const filteredControls = useMemo(() => {
    return scoped.controls.filter((c) => {
      if (familyFilter && familyOf(c).split(" · ")[0] !== familyFilter) return false;
      // Search (the raw control id stays searchable although the row no longer shows it)
      const q = searchQuery.toLowerCase().trim();
      if (q) {
        const inTitle = c.title.toLowerCase().includes(q);
        const inId = c.control_id.toLowerCase().includes(q);
        const inDesc = (c.description ?? "").toLowerCase().includes(q) || (c.category ?? "").toLowerCase().includes(q);
        const inFw = c.frameworks?.some((f) => {
          const ref = f.reference || f.clauseId || "";
          const fw = f.framework || "";
          return ref.toLowerCase().includes(q) || fw.toLowerCase().includes(q);
        });
        if (!inTitle && !inId && !inDesc && !inFw) return false;
      }

      // Status (the device's own when one is in scope)
      const status = statusOf(c);
      if (statusFilter === "FAILING" && status !== "FAIL") return false;
      if (statusFilter === "UNAVAILABLE" && status !== "DATA_UNAVAILABLE") return false;
      if (statusFilter === "PASSING" && status !== "PASS") return false;

      // Severity
      if (severityFilter !== "ALL" && c.severity !== severityFilter) return false;

      // Vendor: a control with no recorded vendor cannot be shown to apply to the chosen one
      if (vendorFilter !== "ALL" && !(c.vendors ?? []).includes(vendorFilter)) return false;

      // Framework
      if (frameworkFilter !== "ALL") {
        const hasFw = c.frameworks?.some((f) => f.framework.toUpperCase().includes(frameworkFilter));
        if (!hasFw) return false;
      }

      return true;
    }).sort((a, b) => compareControls(deviceScope ? { ...a, status: statusOf(a) } : a, deviceScope ? { ...b, status: statusOf(b) } : b, sortMode));
  }, [scoped, statusOf, deviceScope, searchQuery, statusFilter, severityFilter, frameworkFilter, familyFilter, vendorFilter, sortMode]);

  /**
   * Group by requirement: the clause of the selected framework is the join key (catalog data, never the title), so
   * `NIST AC-7` shows each vendor's control under one header. Under `All` the grouping framework is NIST, the one
   * whose clauses are not per vendor. A control mapped to several clauses appears under each, and a control with no
   * mapping is listed last rather than dropped.
   */
  const groupingFramework = frameworkFilter === "ALL" ? "NIST" : frameworkFilter;
  const requirementGroups = useMemo(() => {
    if (!groupByRequirement) return null;
    const by = new Map<string, ComplianceControlItem[]>();
    for (const c of filteredControls) {
      const reqs = requirementsOf(c, groupingFramework);
      for (const r of reqs.length > 0 ? reqs : [""]) by.set(r, [...(by.get(r) ?? []), c]);
    }
    return [...by.entries()].sort(([a], [b]) => (a === "" ? 1 : b === "" ? -1 : a.localeCompare(b, "en", { numeric: true })));
  }, [groupByRequirement, filteredControls, groupingFramework]);

  /** The vendors the controls were evaluated on, with how many controls each covers (the order a reader expects). */
  const vendorOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const c of controls) for (const v of c.vendors ?? []) counts.set(v, (counts.get(v) ?? 0) + 1);
    const order = ["check_point", "palo_alto"];
    return [...counts.entries()].sort(([a], [b]) => (order.indexOf(a) < 0 ? 9 : order.indexOf(a)) - (order.indexOf(b) < 0 ? 9 : order.indexOf(b)) || vendorLabel(a).localeCompare(vendorLabel(b)));
  }, [controls]);

  const failingCount = useMemo(() => scoped.controls.filter((c) => statusOf(c) === "FAIL").length, [scoped, statusOf]);
  const unavailCount = useMemo(() => scoped.controls.filter((c) => statusOf(c) === "DATA_UNAVAILABLE").length, [scoped, statusOf]);
  const passingCount = useMemo(() => scoped.controls.filter((c) => statusOf(c) === "PASS").length, [scoped, statusOf]);

  /**
   * Control families (review §3): the NIST SP 800-53 family of each control's NIST mapping (AC, IA, AU, ...), the
   * grouping an auditor already uses; the product's own category when the catalog carries one; else "Unmapped".
   */
  const families = useMemo(() => {
    const by = new Map<string, { controls: number; pass: number; fail: number; unavailable: number }>();
    for (const c of controls) {
      const key = familyOf(c);
      const f = by.get(key) ?? { controls: 0, pass: 0, fail: 0, unavailable: 0 };
      f.controls++; f.pass += c.pass_count; f.fail += c.fail_count; f.unavailable += c.data_unavailable_count;
      by.set(key, f);
    }
    return [...by.entries()].map(([name, f]) => ({ name, ...f, checks: f.pass + f.fail + f.unavailable }))
      .sort((a, b) => b.fail - a.fail || a.name.localeCompare(b.name));
  }, [controls]);

  /**
   * Export Audit Report (review §6): a cover section (as-of time, frameworks, device scope, mask state) and one row
   * per control with its per-firewall counts and the firewalls it fails on, then the data gaps with their reason.
   * Built from exactly what this screen read; nothing is re-evaluated.
   */
  const exportAuditReport = () => {
    const esc = (v: unknown) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const now = new Date().toISOString();
    const lines: string[] = [];
    lines.push(`# ${PRODUCT_NAME} compliance audit report`);
    lines.push(`# as of,${esc(now)} (UTC)`);
    lines.push(`# frameworks evaluated,${esc((overview?.frameworks ?? []).map((f) => f.framework).join("; "))}`);
    lines.push(`# device scope,${esc(overview ? `${overview.evaluated_firewalls} of ${overview.total_firewalls} firewalls evaluated` : "UNKNOWN")}`);
    lines.push(`# assured / observed / coverage,${esc(overview ? `${overview.assured_compliance_pct}% / ${overview.observed_compliance_pct}% / ${overview.evidence_coverage_pct}%` : "UNKNOWN")}`);
    lines.push(`# names,${esc(responsesAreMasked() ? "masked (aiview pseudonyms)" : "as recorded")}`);
    lines.push("");
    lines.push(["control_id", "title", "category", "severity", "status", "framework_references", "firewalls", "pass", "fail", "unavailable", "failing_firewalls", "data_gap_reason"].join(","));
    for (const c of controls) {
      lines.push([c.control_id, c.title, c.category, c.severity, c.status,
        (c.frameworks ?? []).map((f) => `${f.framework} ${f.reference || f.clauseId || ""}`.trim()).join("; "),
        c.target_device_count, c.pass_count, c.fail_count, c.data_unavailable_count,
        (c.affected_devices ?? []).join("; "), c.data_unavailable_count > 0 ? (c.missing_reason ?? "evidence not collected") : ""].map(esc).join(","));
    }
    const blob = new Blob([lines.join("\n")], { type: "text/csv" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `nexus-compliance-audit-${formatUtc(now, false).replace(/[: ]/g, "-")}Z.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const scopeChecks = controls.reduce((n, c) => n + c.pass_count + c.fail_count + c.data_unavailable_count, 0);
  const headline = complianceHeadline(overview, scopeChecks, loading && !overview ? "loading" : loadError ? "failed" : "loaded");
  // The compact header line: firewall coverage and the last check, stated only from what the service recorded.
  const lastCheck = overview?.newest_evaluated_at ? `last check ${formatUtc(overview.newest_evaluated_at)}` : "last check time not recorded";
  const subtitle = loading && !overview ? "Reading the compliance evaluation…"
    : !overview ? "Firewall coverage UNKNOWN · last check UNKNOWN"
    : overview.evaluated_firewalls === 0 ? "No framework assigned · nothing assessed yet"
    : `${overview.evaluated_firewalls} of ${overview.total_firewalls} firewalls assessed · ${lastCheck}`
      + (overview.oldest_evaluated_at && overview.oldest_evaluated_at !== overview.newest_evaluated_at ? ` (oldest ${formatUtc(overview.oldest_evaluated_at)})` : "")
      + ((overview.pending_reevaluation ?? 0) > 0 ? ` · ${overview.pending_reevaluation} catching up` : "");

  // The strip follows the framework pill: a framework's own pass / fail / no-evidence counts re-base the figures.
  const frameworkEntry = frameworkFilter === "ALL" ? null
    : (overview?.frameworks ?? []).find((f) => frameworkFromUrl(f.framework) === frameworkFilter) ?? null;
  const stripPassPct = !overview ? null : frameworkEntry ? evidencedShares(frameworkEntry.pass_count, frameworkEntry.fail_count, frameworkEntry.data_unavailable_count).passPct : overview.observed_compliance_pct;
  const stripCoverage = !overview ? null : frameworkEntry
    ? (frameworkEntry.total_controls > 0 ? Math.round((1000 * (frameworkEntry.pass_count + frameworkEntry.fail_count)) / frameworkEntry.total_controls) / 10 : null)
    : overview.evidence_coverage_pct;
  const stripChecks = frameworkEntry ? frameworkEntry.total_controls : (overview?.control_checks ?? (controls.length > 0 ? scopeChecks : null));
  const stripGaps = !overview ? null : frameworkEntry ? frameworkEntry.data_unavailable_count : overview.data_gaps;
  const criticalControls = controls.filter((c) => c.severity === "CRITICAL" && c.fail_count > 0
    && (frameworkFilter === "ALL" || c.frameworks?.some((f) => f.framework.toUpperCase().includes(frameworkFilter))));
  const stripCritical = !overview ? null : frameworkEntry ? (controls.length > 0 ? criticalControls.reduce((n, c) => n + c.fail_count, 0) : null) : overview.critical_deficiencies;
  const criticalFirewalls = controls.length > 0 ? new Set(criticalControls.flatMap((c) => c.affected_devices ?? [])).size : null;
  const gapBreakdown = overview?.data_gap_breakdown ? Object.entries(overview.data_gap_breakdown).filter(([, n]) => n > 0) : [];

  const gapReasonWord = (code: string) => ({
    COMMAND_NOT_APPROVED: "command not approved for collection",
    NO_STORED_CONFIGURATION: "no stored configuration",
    NOT_DECIDABLE_FROM_CONFIGURATION: "configuration does not decide it",
  } as Record<string, string>)[code] ?? "reason not classified";

  const renderControlRow = (c: ComplianceControlItem, key: string) => {
    const status = statusOf(c);
    const mappedRef = c.frameworks?.find((f) => frameworkFilter === "ALL" || f.framework.toUpperCase().includes(frameworkFilter)) ?? c.frameworks?.[0];
    return (
      <TableRow key={key} hover data-control-id={c.control_id} onClick={() => openControl(c)} sx={{ cursor: "pointer" }}>
        <TableCell>
          <Stack spacing={0.25}>
            <Typography sx={{ fontWeight: 600, fontSize: 14, color: m3.onSurface }}>{c.title}</Typography>
            <Stack direction="row" spacing={1} alignItems="center" sx={{ flexWrap: "wrap", gap: 0.5 }}>
              {(c.vendors ?? []).map((v) => (
                <Chip key={v} size="small" variant="outlined" label={vendorLabel(v)} title={v}
                  sx={{ height: 20, fontSize: 10.5, color: m3.onSurfaceVar, borderColor: m3.outlineVar }} />
              ))}
              {mappedRef && (
                <Typography variant="body2" sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}
                  title={(c.frameworks ?? []).map((f) => `${f.framework.replace("_", " ")} ${f.reference || f.clauseId || ""}`.trim()).join(" · ")}>
                  {`${mappedRef.framework.replace("_", " ")} ${mappedRef.reference || mappedRef.clauseId || ""}`.trim()}
                </Typography>
              )}
            </Stack>
          </Stack>
        </TableCell>
        <TableCell><Chip size="small" label={c.severity} sx={SEVERITY_SX(c.severity)} /></TableCell>
        <TableCell>
          {deviceScope?.state === "loaded" ? (
            <Chip size="small" title={`${deviceScope.name}: ${status}`}
              label={status === "PASS" ? "Pass" : status === "FAIL" ? "Fail" : "No evidence"}
              sx={{ fontWeight: 600, fontSize: 12, bgcolor: status === "PASS" ? m3.successContainer : status === "FAIL" ? m3.errorContainer : m3.scHigh,
                color: status === "PASS" ? m3.onSuccessContainer : status === "FAIL" ? m3.onErrorContainer : m3.neutralInk,
                backgroundImage: status === "DATA_UNAVAILABLE" ? UNKNOWN_HATCH : undefined }} />
          ) : c.pass_count + c.fail_count === 0 && c.data_unavailable_count > 0 ? (
            <Typography sx={{ fontSize: 13, color: m3.neutralInk }}>No evidence on {c.data_unavailable_count}</Typography>
          ) : (
            <Typography sx={{ fontSize: 13, fontWeight: c.fail_count > 0 ? 700 : 400, color: c.fail_count > 0 ? m3.criticalInk : m3.onSurface }}>
              {c.fail_count} / {c.target_device_count} fail
            </Typography>
          )}
        </TableCell>
        <TableCell>
          <Stack direction="row" spacing={1} alignItems="center">
            <CheckBar pass={c.pass_count} fail={c.fail_count} gap={c.data_unavailable_count} />
            <Typography component="span" sx={{ fontSize: 11.5, color: m3.neutralInk, whiteSpace: "nowrap" }}>
              {c.data_unavailable_count > 0 ? `${c.data_unavailable_count} no evidence` : ""}
            </Typography>
          </Stack>
        </TableCell>
        <TableCell align="right"><IconButton size="small" aria-label={`Open ${c.title}`} onClick={(e) => { e.stopPropagation(); openControl(c); }}>→</IconButton></TableCell>
      </TableRow>
    );
  };

  const selectStyle = { padding: "8px 12px", borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, backgroundColor: m3.scLow, fontSize: 13, fontWeight: 500, color: m3.onSurface } as const;
  const search = searchQuery.toLowerCase().trim();
  const visibleFirewalls = (firewalls?.firewalls ?? []).filter((f) => !search || (f.hostname ?? "").toLowerCase().includes(search) || f.vendor.toLowerCase().includes(search));
  const tableCard = { bgcolor: m3.scLowest, borderRadius: "10px", boxShadow: "none", border: "1px solid", borderColor: m3.outlineVar, overflow: "hidden" } as const;

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader
        overline="Compliance Posture"
        title="Compliance"
        subtitle={subtitle}
        actions={
          <Stack direction="row" spacing={1.5} alignItems="center">
            {layoutToggle}
            <M3Button emphasis="outlined" onClick={handleReEvaluate} disabled={reEvaluating || loading}>
              {reEvaluating ? "Checking..." : "Re-check"}
            </M3Button>
            <M3Button emphasis="filled" icon="download" onClick={exportAuditReport} disabled={loading || controls.length === 0}>
              Export Audit Report
            </M3Button>
          </Stack>
        }
      />
      {recheckError && <Typography role="alert" sx={{ color: m3.criticalInk, fontSize: 13 }}>The re-check could not be completed. The figures below are the last stored evaluation.</Typography>}

      <StaleEvidenceBanner freshness={fleetFreshness?.freshness ?? null} newestAt={fleetFreshness?.newestAt} what="Compliance results" />

      {loadError && (loadError.restricted
        ? <StatePanel variant="restricted" title="Compliance" body="This account cannot view compliance results." />
        : <StatePanel variant="error" title="Compliance could not be read" body="The results below may be missing." code={loadError.message}
            action={<M3Button emphasis="text" onClick={loadData}>Retry</M3Button>} />)}

      {/* Executive Strip: four figures, one row; the explanations are in the info tooltips (the headline is the strip's accessible description). */}
      <Card data-testid="executive-strip" role="group" aria-label="Compliance summary" aria-description={headline}
        sx={{ ...tableCard, display: "flex", flexWrap: "wrap" }}>
        <StripStat label="Evidenced Passing" value={pctOrNull(stripPassPct)} unit={stripChecks !== null && overview ? `of checks with evidence` : undefined}
          help="Passing checks among the checks with evidence (pass + fail). A check without evidence is not counted as failed." />
        <StripStat label="Evidence Coverage" value={pctOrNull(stripCoverage)} unit={stripChecks !== null ? `of ${stripChecks.toLocaleString("en-US")} checks` : undefined}
          help="Checks whose data was collected over all checks. A check is one control on one firewall." />
        <StripStat label="Critical Failing Checks" value={stripCritical === null ? null : String(stripCritical)}
          unit={criticalFirewalls !== null && (stripCritical ?? 0) > 0 ? `on ${criticalFirewalls} ${criticalFirewalls === 1 ? "firewall" : "firewalls"}` : undefined}
          help="Failed checks of critical-severity controls. A zero is shown as 0, never as a pass." />
        <StripStat label="Data Gaps (No Evidence)" value={stripGaps === null ? null : String(stripGaps)} unit={stripGaps !== null ? "checks" : undefined}
          help={`Checks that could not be judged: neither pass nor fail.${gapBreakdown.length > 0 ? ` By reason: ${gapBreakdown.map(([k, n]) => `${n} ${gapReasonWord(k)}`).join("; ")}.` : ""}`}>
          {(stripGaps ?? 0) > 0 && <M3Button emphasis="text" onClick={() => { setStatusFilter("UNAVAILABLE"); changeView("controls"); }}>Show controls</M3Button>}
        </StripStat>
      </Card>

      {/* Framework filter pills: one row, the same filter the table below applies (and `?framework=`). */}
      <Stack direction="row" role="group" aria-label="Framework" spacing={1} sx={{ flexWrap: "wrap", gap: 1 }}>
        {FRAMEWORK_PILLS.map(({ key, label }) => {
          const entry = key === "ALL" ? null : (overview?.frameworks ?? []).find((f) => frameworkFromUrl(f.framework) === key) ?? null;
          const pct = key === "ALL" ? overview?.observed_compliance_pct ?? null
            : entry ? evidencedShares(entry.pass_count, entry.fail_count, entry.data_unavailable_count).passPct : null;
          const active = frameworkFilter === key;
          return (
            <Chip key={key} clickable data-framework={entry?.framework ?? label} aria-pressed={active} onClick={() => changeFramework(key)}
              title={entry ? `${entry.pass_count} pass · ${entry.fail_count} fail · ${entry.data_unavailable_count} no evidence of ${entry.total_controls} checks` : undefined}
              label={`${label} ${pct === null ? (overview ? "UNKNOWN" : "") : `${pct}%`}`.trim()}
              sx={{ bgcolor: active ? m3.primaryContainer : m3.scLow, color: active ? m3.onPrimaryContainer : m3.onSurface, fontWeight: active ? 600 : 400 }} />
          );
        })}
      </Stack>
      {frameworkFilter === "FINANCIAL" && (
        <Typography data-testid="financial-baseline-notice" sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>
          Financial baseline: {FINANCIAL_BASELINE_NOTICE}
        </Typography>
      )}

      {/* Three views of one evaluation */}
      <Stack direction="row" role="tablist" aria-label="Compliance view" spacing={0.5}
        sx={{ alignSelf: "flex-start", p: 0.5, bgcolor: m3.scLow, borderRadius: "10px", border: `1px solid ${m3.outlineVar}` }}>
        {VIEWS.map(({ id, label }) => (
          <Box key={id} component="button" type="button" role="tab" aria-selected={view === id} onClick={() => changeView(id)}
            sx={{ border: 0, cursor: "pointer", px: 2, py: 0.75, borderRadius: "8px", fontSize: 13.5, fontWeight: view === id ? 600 : 500,
              bgcolor: view === id ? m3.primaryContainer : "transparent", color: view === id ? m3.onPrimaryContainer : m3.onSurface }}>{label}</Box>
        ))}
      </Stack>

      {view === "controls" && (<>
      {/* Filter and Search Bar: sticky, so the filters stay in reach on a 64-control page (UI review 2026-10-18, F-14) */}
      <Card data-sticky-filter-bar sx={{ position: "sticky", top: 0, zIndex: 3, bgcolor: m3.scLowest, borderRadius: "10px", p: 1.5, boxShadow: "none", border: "1px solid", borderColor: m3.outlineVar }}>
        <Stack spacing={1.25}>
          <Stack direction={{ xs: "column", md: "row" }} spacing={1.5} alignItems="center">
            <Box sx={{ flex: 1, display: "flex", alignItems: "center", gap: 1, px: 1.5, py: 0.5, bgcolor: m3.scLow, border: "1px solid", borderColor: m3.outlineVar, borderRadius: "10px", width: "100%" }}>
              <Icon name="search" size={20} />
              <InputBase placeholder="Search controls (ID, title, PCI / CIS reference, keyword)..." value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)} sx={{ flex: 1, fontSize: 14 }} />
              {searchQuery && <IconButton size="small" onClick={() => setSearchQuery("")}>✕</IconButton>}
            </Box>
            <Stack direction="row" spacing={1} alignItems="center">
              <select aria-label="Severity Filter" value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} style={selectStyle}>
                <option value="ALL">All Severities</option>
                <option value="CRITICAL">Critical</option>
                <option value="HIGH">High</option>
                <option value="MEDIUM">Medium</option>
                <option value="LOW">Low</option>
              </select>
              <select aria-label="Sort controls" value={sortMode} onChange={(e) => setSortMode(e.target.value as SortMode)} style={selectStyle}>
                <option value="SEVERITY">Sort: non-compliant, most severe first</option>
                <option value="ID">Sort: control ID</option>
              </select>
              <Chip clickable aria-pressed={groupByRequirement} label="Group by requirement" onClick={() => changeGroup(!groupByRequirement)}
                sx={{ bgcolor: groupByRequirement ? m3.secondaryContainer : m3.scLow, fontWeight: groupByRequirement ? 600 : 400 }} />
            </Stack>
          </Stack>

          <Stack direction="row" spacing={1} sx={{ flexWrap: "wrap", gap: 1 }}>
            {/* One device's checks (the device header's Compliance pill): named by its masked name, removable here. */}
            {deviceScope && (
              <Chip data-testid="device-filter-chip" color="primary" variant="outlined"
                label={deviceScope.state === "loaded" ? `Device: ${deviceScope.name} · ${scoped.controls.length} checks`
                  : deviceScope.state === "loading" ? "Device: reading its checks…" : "Device: UNKNOWN · its checks could not be read"}
                onDelete={clearDevice} deleteIcon={<span aria-label="Remove device filter" role="img">✕</span>} />
            )}
            {familyFilter && <Chip label={`Family: ${familyFilter} · ${NIST_FAMILIES[familyFilter] ?? "Unmapped"}`} onDelete={() => selectFamily("")} />}
            <Chip clickable label={`All · ${scoped.controls.length}`} onClick={() => setStatusFilter("ALL")}
              sx={{ bgcolor: statusFilter === "ALL" ? m3.primaryContainer : m3.scLow, color: statusFilter === "ALL" ? m3.onPrimaryContainer : m3.onSurface, fontWeight: statusFilter === "ALL" ? 600 : 400 }} />
            <Chip clickable label={`Failing · ${failingCount}`} onClick={() => setStatusFilter("FAILING")}
              sx={{ bgcolor: statusFilter === "FAILING" ? m3.errorContainer : m3.scLow, color: statusFilter === "FAILING" ? m3.onErrorContainer : m3.onSurface, fontWeight: statusFilter === "FAILING" ? 600 : 400 }} />
            <Chip clickable label={`Not yet checked · ${unavailCount}`} onClick={() => setStatusFilter("UNAVAILABLE")}
              sx={{ bgcolor: statusFilter === "UNAVAILABLE" ? m3.warningContainer : m3.scLow, color: statusFilter === "UNAVAILABLE" ? m3.onWarningContainer : m3.onSurface, fontWeight: statusFilter === "UNAVAILABLE" ? 600 : 400 }} />
            <Chip clickable label={`Passing · ${passingCount}`} onClick={() => setStatusFilter("PASSING")}
              sx={{ bgcolor: statusFilter === "PASSING" ? m3.successContainer : m3.scLow, color: statusFilter === "PASSING" ? m3.onSuccessContainer : m3.onSurface, fontWeight: statusFilter === "PASSING" ? 600 : 400 }} />
            {/* Vendor pills beside the outcome pills: neutral, they are identity, not status */}
            {vendorOptions.length > 0 && <Box component="span" aria-hidden sx={{ width: "1px", alignSelf: "stretch", bgcolor: m3.outlineVar, mx: 0.5 }} />}
            {vendorOptions.length > 0 && (
              <Stack direction="row" spacing={1} role="group" aria-label="Vendor filter" sx={{ flexWrap: "wrap", gap: 1 }}>
                <Chip clickable label="All vendors" aria-pressed={vendorFilter === "ALL"} onClick={() => setVendorFilter("ALL")}
                  sx={{ bgcolor: vendorFilter === "ALL" ? m3.secondaryContainer : m3.scLow, fontWeight: vendorFilter === "ALL" ? 600 : 400 }} />
                {vendorOptions.map(([v, n]) => (
                  <Chip key={v} clickable label={`${vendorLabel(v)} · ${n}`} title={v} aria-pressed={vendorFilter === v} onClick={() => setVendorFilter(v)}
                    sx={{ bgcolor: vendorFilter === v ? m3.secondaryContainer : m3.scLow, fontWeight: vendorFilter === v ? 600 : 400 }} />
                ))}
              </Stack>
            )}
          </Stack>
        </Stack>
      </Card>

      {requirementGroups && (
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
          Grouped by {groupingFramework === "NIST" ? "NIST SP 800-53" : FRAMEWORK_PILLS.find((p) => p.key === groupingFramework)?.label} requirement
          {frameworkFilter === "ALL" ? " (select a framework to group by its clauses)" : ""} · a control mapped to more than one requirement appears under each, so group totals are not added up.
        </Typography>
      )}

      <Card sx={tableCard}>
        <TableContainer>
          <Table size="medium">
            <TableHead sx={{ bgcolor: m3.scLow }}>
              <TableRow>
                <TableCell>Control</TableCell>
                <TableCell sx={{ width: 110 }}>Severity</TableCell>
                <TableCell sx={{ width: 170 }}>{deviceScope?.state === "loaded" ? `Outcome on ${deviceScope.name}` : "Failing / Firewalls"}</TableCell>
                <TableCell sx={{ width: 280 }}>Pass · Fail · No evidence</TableCell>
                <TableCell sx={{ width: 70 }} align="right">Detail</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {loading ? (
                <TableRow><TableCell colSpan={5} align="center" sx={{ py: 6 }}>
                  <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>Loading compliance controls...</Typography>
                </TableCell></TableRow>
              ) : filteredControls.length === 0 ? (
                <TableRow><TableCell colSpan={5} align="center" sx={{ py: 6 }}>
                  <Typography variant="body2" role="status" sx={{ color: m3.onSurfaceVar }}>
                    {deviceScope?.state === "loading" ? "Reading the device's checks…"
                      : deviceScope?.state === "failed" ? "The device's checks could not be read. Remove the device filter, or reload to try again."
                      : "No controls matching filter criteria."}
                  </Typography>
                </TableCell></TableRow>
              ) : requirementGroups ? (
                requirementGroups.map(([req, list]) => {
                  const fail = list.reduce((n, c) => n + c.fail_count, 0);
                  const total = list.reduce((n, c) => n + c.target_device_count, 0);
                  return (
                    <Fragment key={`group-${req}`}>
                      <TableRow data-requirement={req || "none"} sx={{ bgcolor: m3.scLow }}>
                        <TableCell colSpan={5} sx={{ fontWeight: 600 }}>
                          {req ? `${groupingFramework === "NIST" ? "NIST" : groupingFramework} ${req}` : "No mapped requirement"}
                          <Typography component="span" sx={{ ml: 1.5, fontSize: 12.5, fontWeight: 400, color: m3.onSurfaceVar }}>
                            {list.length} {list.length === 1 ? "control" : "controls"} · {[...new Set(list.flatMap((c) => c.vendors ?? []))].map(vendorLabel).join(", ") || "vendor not recorded"} · {fail} of {total} checks fail
                          </Typography>
                        </TableCell>
                      </TableRow>
                      {list.map((c) => renderControlRow(c, `${req}|${c.control_id}`))}
                    </Fragment>
                  );
                })
              ) : (
                filteredControls.map((c) => renderControlRow(c, c.control_id))
              )}
            </TableBody>
          </Table>
        </TableContainer>
      </Card>
      </>)}

      {view === "firewalls" && (
        <Card sx={tableCard}>
          <Box sx={{ px: 2, pt: 1.5, pb: 1 }}>
            <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
              {firewalls === null
                ? (loading ? "Reading the firewalls…" : "The firewall roll-up could not be read: firewall status UNKNOWN.")
                : `${firewalls.failing_firewalls} failing · ${firewalls.passing_firewalls} passing with evidence · ${firewalls.data_unavailable_firewalls} with no evidence (neither passing nor failing) · all frameworks`}
            </Typography>
          </Box>
          <TableContainer>
            <Table size="small">
              <TableHead sx={{ bgcolor: m3.scLow }}>
                <TableRow>
                  <TableCell>Firewall</TableCell>
                  <TableCell>Vendor</TableCell>
                  <TableCell>Status</TableCell>
                  <TableCell align="right">Critical failing</TableCell>
                  <TableCell align="right">Failing</TableCell>
                  <TableCell align="right">No evidence</TableCell>
                  <TableCell sx={{ width: 160 }}>Pass · Fail · No evidence</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {visibleFirewalls.length === 0 ? (
                  <TableRow><TableCell colSpan={7} align="center" sx={{ py: 5 }}>
                    <Typography variant="body2" role="status" sx={{ color: m3.onSurfaceVar }}>{firewalls === null ? "No firewall rows." : "No firewalls matching the search."}</Typography>
                  </TableCell></TableRow>
                ) : visibleFirewalls.map((f) => (
                  <TableRow key={f.device_id} hover data-device-id={f.device_id} sx={{ cursor: "pointer" }}
                    onClick={() => { setDeviceParam(f.device_id); writeUrlParams({ device: f.device_id, view: null }, "push"); setView("controls"); }}>
                    <TableCell sx={{ fontWeight: 600 }}>{f.hostname ?? "name UNKNOWN"}</TableCell>
                    <TableCell>{vendorLabel(f.vendor)}</TableCell>
                    <TableCell>
                      <Chip size="small" label={f.status === "FAIL" ? "Failing" : f.status === "PASS" ? "Passing" : "No evidence"}
                        title={f.status === "DATA_UNAVAILABLE" ? "No check could be judged on this firewall; it is not compliant and not failing." : undefined}
                        sx={{ fontWeight: 600, fontSize: 12,
                          bgcolor: f.status === "FAIL" ? m3.errorContainer : f.status === "PASS" ? m3.successContainer : m3.scHigh,
                          color: f.status === "FAIL" ? m3.onErrorContainer : f.status === "PASS" ? m3.onSuccessContainer : m3.neutralInk,
                          backgroundImage: f.status === "DATA_UNAVAILABLE" ? UNKNOWN_HATCH : undefined }} />
                    </TableCell>
                    <TableCell align="right" sx={{ fontWeight: f.critical_fail_count > 0 ? 700 : 400 }}>{f.critical_fail_count}</TableCell>
                    <TableCell align="right">{f.fail_count}</TableCell>
                    <TableCell align="right">{f.data_unavailable_count}</TableCell>
                    <TableCell><CheckBar pass={f.pass_count} fail={f.fail_count} gap={f.data_unavailable_count} width={140} /></TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </TableContainer>
        </Card>
      )}

      {view === "families" && (
        <Card sx={tableCard}>
          <Box sx={{ px: 2, pt: 1.75, pb: 0.5 }}>
            <Typography sx={{ fontSize: 16, fontWeight: 600 }}>Control families</Typography>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>grouped by NIST SP 800-53 family · a check is one control on one firewall · coverage = checks with evidence · click a family to see its controls</Typography>
          </Box>
          <Table size="small">
            <TableHead>
              <TableRow>
                <TableCell>Family</TableCell>
                <TableCell align="right">Controls</TableCell>
                <TableCell align="right">Checks</TableCell>
                <TableCell sx={{ width: 220 }}>Pass · Fail · Unavailable</TableCell>
                <TableCell align="right">Coverage</TableCell>
                <TableCell align="right">Failing checks</TableCell>
              </TableRow>
            </TableHead>
            <TableBody>
              {families.map((f) => (
                <TableRow key={f.name} hover sx={{ cursor: "pointer" }} onClick={() => selectFamily(f.name)}>
                  <TableCell sx={{ fontWeight: 600 }}>{f.name}</TableCell>
                  <TableCell align="right">{f.controls}</TableCell>
                  <TableCell align="right">{f.checks}</TableCell>
                  <TableCell><CheckBar pass={f.pass} fail={f.fail} gap={f.unavailable} width={200} /></TableCell>
                  <TableCell align="right">{f.checks > 0 ? `${Math.round((100 * (f.pass + f.fail)) / f.checks)}%` : "UNKNOWN"}</TableCell>
                  <TableCell align="right" sx={{ fontWeight: 600, color: f.fail > 0 ? m3.criticalInk : m3.onSurfaceVar }}>{f.fail}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Card>
      )}

      {/* Control Detail Drawer */}
      <Drawer
        anchor="right"
        open={Boolean(selectedControl)}
        onClose={closeControl}
        PaperProps={{
          sx: {
            width: { xs: "100%", md: 720 },
            p: 3,
            bgcolor: m3.surface,
          },
        }}
      >
        {selectedControl && (
          <Stack spacing={2.5}>
            <Stack direction="row" justifyContent="space-between" alignItems="flex-start">
              <Stack spacing={0.5}>
                <Typography variant="h3" sx={{ color: m3.onSurface, fontWeight: 600 }}>
                  {selectedControl.title}
                </Typography>
                <Typography variant="body2" sx={{ fontFamily: "monospace", color: m3.onSurfaceVar }}>
                  {selectedControl.control_id}
                </Typography>
              </Stack>
              <Stack direction="row" spacing={0.5} alignItems="center">
                <M3Button emphasis="text" onClick={() => { void navigator.clipboard.writeText(window.location.href); }}>Copy link</M3Button>
                <IconButton aria-label="Close control detail" onClick={closeControl}>
                  ✕
                </IconButton>
              </Stack>
            </Stack>

            <Stack direction="row" spacing={1.5} alignItems="center">
              <Chip
                label={selectedControl.severity}
                sx={{
                  fontWeight: 600,
                  bgcolor:
                    selectedControl.severity === "CRITICAL"
                      ? m3.errorContainer
                      : selectedControl.severity === "HIGH"
                      ? m3.attentionContainer
                      : m3.warningContainer,
                  color:
                    selectedControl.severity === "CRITICAL"
                      ? m3.onErrorContainer
                      : selectedControl.severity === "HIGH"
                      ? m3.onAttentionContainer
                      : m3.onWarningContainer,
                }}
              />
              <Chip
                title={selectedControl.status}
                label={
                  selectedControl.status === "PASS"
                    ? "Compliant"
                    : selectedControl.status === "FAIL"
                    ? "Non-Compliant"
                    : "Evidence not collected"
                }
                sx={{
                  fontWeight: 600,
                  bgcolor:
                    selectedControl.status === "PASS"
                      ? m3.successContainer
                      : selectedControl.status === "FAIL"
                      ? m3.errorContainer
                      : m3.warningContainer,
                  color:
                    selectedControl.status === "PASS"
                      ? m3.onSuccessContainer
                      : selectedControl.status === "FAIL"
                      ? m3.onErrorContainer
                      : m3.onWarningContainer,
                }}
              />
            </Stack>

            {detailError && <Typography>Could not load control detail.</Typography>}
            {!detail && !detailError && <Typography>Loading control detail...</Typography>}
            {detail?.rationale && <Card sx={{ p: 2 }}><Typography sx={{ fontWeight: 600 }}>Why it matters</Typography><Typography>{detail.rationale}</Typography></Card>}
            {detail && <Card sx={{ p: 2 }}>
              <Typography sx={{ fontWeight: 600 }}>What it should be</Typography>
              {detail.expected.map((line, i) => <Typography key={i}>{vendorLabel(line.vendor)}: {line.text}</Typography>)}
            </Card>}
            {detail && <Card sx={{ p: 2 }}>
              <Typography sx={{ fontWeight: 600, mb: 1 }}>Devices</Typography>
              <Stack direction="row" spacing={1} sx={{ mb: 1, flexWrap: "wrap" }}>
                {(["ALL", "FAIL", "PASS", "DATA_UNAVAILABLE"] as const).map((status) => <Chip key={status} clickable
                  label={`${({ ALL: "All", FAIL: "Failing", PASS: "Passing", DATA_UNAVAILABLE: "Not yet checked" })[status]} · ${status === "ALL" ? detail.devices.length : detail.devices.filter((d) => d.status === status).length}`}
                  color={deviceFilter === status ? "primary" : "default"} onClick={() => setDeviceFilter(status)} />)}
              </Stack>
              <TableContainer><Table size="small"><TableHead><TableRow>
                <TableCell>Device</TableCell><TableCell>Vendor</TableCell><TableCell>Status</TableCell><TableCell>Observed</TableCell><TableCell>Message</TableCell>
              </TableRow></TableHead><TableBody>
                {detail.devices.filter((d) => deviceFilter === "ALL" || d.status === deviceFilter).map((d) => <Fragment key={d.device_id}><TableRow>
                  <TableCell>{d.hostname ?? d.device_id}</TableCell><TableCell><Presented label={vendorLabel(d.vendor)} raw={d.vendor} /></TableCell>
                  <TableCell><Chip size="small" label={d.status === "FAIL" ? "Fail" : d.status === "PASS" ? "Pass" : "Not yet checked"} /></TableCell>
                  <TableCell>{d.message === "Evidence withheld" ? "withheld" : observedValue(d.observed_value)}</TableCell><TableCell>{d.message ?? "—"}</TableCell>
                </TableRow><TableRow><TableCell colSpan={5}>
                  <ComplianceGuidance guidance={d.guidance} status={d.status} />
                  <Stack direction="row" spacing={1} sx={{ mt: 1 }}>
                    <M3Button emphasis="outlined" disabled={exporting} onClick={() => exportDeviceReport(d.device_id, "csv")}>Remediation CSV</M3Button>
                    <M3Button emphasis="outlined" disabled={exporting} onClick={() => exportDeviceReport(d.device_id, "html")}>Printable HTML</M3Button>
                  </Stack>
                </TableCell></TableRow></Fragment>)}
              </TableBody></Table></TableContainer>
              {exportError && <Typography role="alert">Could not export the remediation report. Try again.</Typography>}
            </Card>}
            {detail && <Card sx={{ p: 2 }}>
              <Typography sx={{ fontWeight: 600 }}>Framework mappings</Typography>
              <Typography variant="body2" sx={{ fontFamily: MONO, color: m3.onSurfaceVar, mb: 0.5 }}>Control ID: {selectedControl.control_id}</Typography>
              <Stack direction="row" sx={{ flexWrap: "wrap", gap: 0.5 }}>
                {detail.frameworks?.map((f, i) => <Chip key={i} size="small" label={`${f.framework.replace("_", " ")} · ${f.reference || f.clauseId || ""}`}
                  sx={{ bgcolor: m3.secondaryContainer, color: m3.onSecondaryContainer }} />)}
              </Stack>
            </Card>}
          </Stack>
        )}
      </Drawer>
    </ScreenRoot>
  );
}
