import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Chip from "@mui/material/Chip";
import InputBase from "@mui/material/InputBase";
import Stack from "@mui/material/Stack";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";
import { LABEL_UPPER, ROLE_COLORS, TYPE, UNKNOWN_HATCH } from "../../theme/tokens";
import { m3 } from "../../theme/m3Theme";
import { ScreenHeader, ScreenRoot } from "../../ui-kit/ScreenLayout";
import { Icon } from "../../ui-kit/Icon";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel, isRestricted } from "../../ui-kit/States";
import { STATUS } from "../../ui-kit/Charts";
import { formatUtc } from "../../ui-kit/time";
import { vendorLabel } from "../../ui-kit/presenters";
import { urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { writePreference } from "../../ui-kit/preference";
import { COMPLIANCE_LAYOUT_PREFERENCE } from "./ComplianceLayout";
import { evidencedShares } from "../../ui-kit/complianceMath";
import {
  getComplianceControls,
  getComplianceFirewalls,
  getComplianceOverview,
  triggerComplianceEvaluation,
  type ComplianceControlItem,
  type ComplianceFirewallRow,
  type ComplianceFirewallsResponse,
  type ComplianceOverview,
} from "../../auth/adminApi";

/**
 * The alternative Compliance workspace (PO 2026-12-07): three views of one stored evaluation -- Controls, Firewalls and
 * Evidence gaps. It reads the same three endpoints as the Classic layout and changes nothing on the server. Laws it keeps:
 * a check without evidence is in no pass rate and no fail count; every figure says what it counts; a firewall that
 * returned no evaluation, or was never assessed, is counted on screen OUTSIDE the totals; the assured percentage is not
 * shown (two percentages with named denominators are enough); a read that failed is UNKNOWN, never 0; a capped list says
 * "+N more". Opening a control or a firewall goes to the Classic layout, which holds the drawer.
 */

export type WorkspaceSection = "controls" | "firewalls" | "gaps";
const SECTIONS: readonly { readonly id: WorkspaceSection; readonly label: string }[] = [
  { id: "controls", label: "Controls" }, { id: "firewalls", label: "Firewalls" }, { id: "gaps", label: "Evidence gaps" },
];
const sectionFromUrl = (): WorkspaceSection => {
  const v = urlParam("section");
  return v === "firewalls" || v === "gaps" ? v : "controls";
};

const FRAMEWORKS: readonly { readonly key: string; readonly label: string; readonly match: string }[] = [
  { key: "ALL", label: "All frameworks", match: "" }, { key: "CIS", label: "CIS Benchmark", match: "CIS" }, { key: "NIST", label: "NIST SP 800-53", match: "NIST" },
  { key: "PCI", label: "PCI-DSS v4.0.1", match: "PCI" }, { key: "FINANCIAL", label: "Financial Baseline", match: "FINANCIAL" },
];
const frameworkKeyFromUrl = (name: string | null): string => {
  const n = (name ?? "").toUpperCase();
  return FRAMEWORKS.find((f) => f.match && n.includes(f.match))?.key ?? "ALL";
};
const matchesFramework = (c: ComplianceControlItem, key: string) => {
  const match = FRAMEWORKS.find((f) => f.key === key)?.match ?? "";
  return !match || (c.frameworks ?? []).some((f) => f.framework.toUpperCase().includes(match));
};

/** Rows shown before "+N more": a long list stays scannable and the count of what is hidden is never hidden. */
export const WORKSPACE_ROW_CAP = 50;

const SEVERITY_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
const STATUS_RANK: Record<string, number> = { FAIL: 0, DATA_UNAVAILABLE: 1, PASS: 2 };

/** Failing first, then no evidence, then passing; the most severe first inside each; the control id last so two renders agree. */
function compareWorkspaceControls(a: ComplianceControlItem, b: ComplianceControlItem): number {
  return (STATUS_RANK[a.status] ?? 3) - (STATUS_RANK[b.status] ?? 3)
    || (SEVERITY_RANK[a.severity] ?? 4) - (SEVERITY_RANK[b.severity] ?? 4)
    || b.fail_count - a.fail_count
    || a.control_id.localeCompare(b.control_id);
}

/**
 * The firewall roll-up split by what the totals may count. A firewall with at least one check is IN the totals; one the
 * projection lists with no check at all (its evaluation failed or returned nothing) and the devices the estate has but
 * the projection does not list (never assessed) are OUTSIDE them. `unknown` when either read failed: the split cannot be
 * stated, and 0 would claim there is none.
 */
export interface FirewallSplit {
  readonly estate: number;
  readonly inTotals: readonly ComplianceFirewallRow[];
  readonly noResult: readonly ComplianceFirewallRow[];
  readonly notAssessed: number;
}

export function splitFirewalls(overview: Pick<ComplianceOverview, "total_firewalls"> | null, firewalls: ComplianceFirewallsResponse | null): FirewallSplit | null {
  if (!overview || !firewalls) return null;
  const rows = firewalls.firewalls;
  return {
    estate: overview.total_firewalls,
    inTotals: rows.filter((r) => r.total_checks > 0),
    noResult: rows.filter((r) => r.total_checks === 0),
    notAssessed: Math.max(0, overview.total_firewalls - rows.length),
  };
}

const GAP_REASON_WORDS: Record<string, string> = {
  COMMAND_NOT_APPROVED: "Command not approved for collection",
  NO_STORED_CONFIGURATION: "No stored configuration",
  NOT_DECIDABLE_FROM_CONFIGURATION: "The configuration does not decide it",
};
export const gapReasonWord = (code: string) => GAP_REASON_WORDS[code] ?? "Reason not classified";

/**
 * The no-evidence checks by closed reason. What the reasons do not add up to is its own line ("not classified"), so the
 * list always sums to the figure it explains; null when the overview carries no breakdown.
 */
export function gapReasons(overview: Pick<ComplianceOverview, "data_gaps" | "data_gap_breakdown"> | null): { readonly reasons: readonly (readonly [string, number])[]; readonly unclassified: number } | null {
  if (!overview?.data_gap_breakdown) return null;
  const reasons = Object.entries(overview.data_gap_breakdown).filter(([, n]) => n > 0).sort(([, a], [, b]) => b - a);
  const sum = reasons.reduce((n, [, c]) => n + c, 0);
  return { reasons, unclassified: Math.max(0, overview.data_gaps - sum) };
}

/** A pass / fail / no-evidence bar; its accessible name states the three counts (the hatch marks no evidence). */
function CheckBar({ pass, fail, gap, width = 140 }: { readonly pass: number; readonly fail: number; readonly gap: number; readonly width?: number }) {
  const total = pass + fail + gap;
  return (
    <Box role="img" aria-label={`${pass} pass · ${fail} fail · ${gap} no evidence of ${total} checks`}
      sx={{ display: "flex", height: 8, width, borderRadius: "4px", overflow: "hidden", bgcolor: m3.scHigh }}>
      {total > 0 && <>
        <Box sx={{ width: `${(100 * pass) / total}%`, bgcolor: STATUS.good }} />
        <Box sx={{ width: `${(100 * fail) / total}%`, bgcolor: STATUS.critical }} />
        <Box sx={{ width: `${(100 * gap) / total}%`, bgcolor: STATUS.neutral, backgroundImage: UNKNOWN_HATCH }} />
      </>}
    </Box>
  );
}

function Stat({ label, value, unit, help }: { readonly label: string; readonly value: string | null; readonly unit?: string; readonly help: string }) {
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
      </Stack>
    </Box>
  );
}

const severityPill = (severity: string) => ({
  fontWeight: 600, fontSize: 11, height: 22,
  bgcolor: severity === "CRITICAL" ? m3.errorContainer : severity === "HIGH" ? "transparent" : severity === "MEDIUM" ? m3.warningContainer : m3.scHigh,
  color: severity === "CRITICAL" ? m3.onErrorContainer : severity === "HIGH" ? m3.onErrorContainer : severity === "MEDIUM" ? m3.onWarningContainer : m3.onSurfaceVar,
  border: severity === "HIGH" ? `1px solid ${m3.onErrorContainer}` : undefined,
});

const outcomeWord = (status: string) => (status === "PASS" ? "Pass" : status === "FAIL" ? "Fail" : "No evidence");
function OutcomeChip({ status }: { readonly status: string }) {
  return (
    <Chip size="small" label={outcomeWord(status)}
      sx={{ fontWeight: 600, fontSize: 12, bgcolor: status === "PASS" ? m3.successContainer : status === "FAIL" ? m3.errorContainer : m3.scHigh,
        color: status === "PASS" ? m3.onSuccessContainer : status === "FAIL" ? m3.onErrorContainer : m3.neutralInk,
        backgroundImage: status === "PASS" || status === "FAIL" ? undefined : UNKNOWN_HATCH }} />
  );
}

/** "+N more" under a capped list; nothing when everything is shown. */
function MoreLine({ shown, total, noun, onShowAll }: { readonly shown: number; readonly total: number; readonly noun: string; readonly onShowAll: () => void }) {
  if (total <= shown) return null;
  return (
    <Stack direction="row" spacing={1} alignItems="center" sx={{ px: 2, py: 1 }}>
      <Typography data-testid="more-line" sx={{ fontSize: 13, color: m3.onSurfaceVar }}>+{total - shown} more {noun}</Typography>
      <M3Button emphasis="text" onClick={onShowAll}>Show all</M3Button>
    </Stack>
  );
}

const card = { bgcolor: m3.scLowest, borderRadius: "10px", boxShadow: "none", border: "1px solid", borderColor: m3.outlineVar, overflow: "hidden" } as const;
const rowSx = { display: "flex", alignItems: "center", gap: 2, px: 2, py: 1, borderTop: `1px solid ${m3.outlineVar}`, cursor: "pointer", textAlign: "left", width: "100%", border: 0, bgcolor: "transparent", font: "inherit", color: m3.onSurface, "&:hover": { bgcolor: m3.scLow } } as const;

/** Opens a record in the Classic layout (which holds the control drawer and the device scope): the workspace itself changes nothing. */
function openInClassic(params: Readonly<Record<string, string>>) {
  writePreference(COMPLIANCE_LAYOUT_PREFERENCE, "classic");
  writeUrlParams({ view: null, section: null, ...params }, "push");
}

export function ComplianceWorkspace({ layoutToggle }: { readonly layoutToggle: ReactNode }) {
  const [overview, setOverview] = useState<ComplianceOverview | null>(null);
  const [controls, setControls] = useState<readonly ComplianceControlItem[] | null>(null);
  const [firewalls, setFirewalls] = useState<ComplianceFirewallsResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<{ message: string; restricted: boolean } | null>(null);
  const [reEvaluating, setReEvaluating] = useState(false);
  const [recheckError, setRecheckError] = useState(false);
  const [section, setSection] = useState<WorkspaceSection>(sectionFromUrl);
  const [framework, setFramework] = useState<string>(() => frameworkKeyFromUrl(urlParam("framework")));
  const [search, setSearch] = useState(() => urlParam("q") ?? "");
  const [statusFilter, setStatusFilter] = useState<"ALL" | "FAIL" | "DATA_UNAVAILABLE" | "PASS">(() =>
    urlParam("result") === "fail" ? "FAIL" : urlParam("result") === "unavailable" ? "DATA_UNAVAILABLE" : "ALL");
  const [severityFilter, setSeverityFilter] = useState<string>(() => (urlParam("severity") ?? "ALL").toUpperCase());
  const [expanded, setExpanded] = useState<Readonly<Record<string, boolean>>>({});
  useUrlParamSync("section", useCallback(() => setSection(sectionFromUrl()), []));

  const loadData = useCallback(async () => {
    try {
      setLoading(true);
      const [ov, ctrl, fw] = await Promise.all([
        getComplianceOverview(),
        getComplianceControls(),
        // The firewall roll-up is additive: its failure leaves the other views whole and the Firewalls view UNKNOWN.
        getComplianceFirewalls().catch(() => null),
      ]);
      setOverview(ov);
      setControls(ctrl.controls ?? []);
      setFirewalls(fw && Array.isArray(fw.firewalls) ? fw : null);
      setLoadError(null);
    } catch (e) {
      const err = e as { status?: number; message?: string };
      setLoadError({ message: err?.message ?? `status ${err?.status ?? "?"}`, restricted: isRestricted(e) });
    } finally {
      setLoading(false);
    }
  }, []);
  useEffect(() => { void loadData(); }, [loadData]);

  const recheck = async () => {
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

  const changeSection = (next: WorkspaceSection) => { setSection(next); writeUrlParams({ section: next === "controls" ? null : next }); };
  const changeFramework = (key: string) => { setFramework(key); writeUrlParams({ framework: key === "ALL" ? null : FRAMEWORKS.find((f) => f.key === key)!.match }); };
  const showAll = (key: string) => setExpanded((e) => ({ ...e, [key]: true }));

  // The strip follows the framework pill: the framework's own counts re-base the figures.
  const entry = framework === "ALL" ? null : (overview?.frameworks ?? []).find((f) => frameworkKeyFromUrl(f.framework) === framework) ?? null;
  const evidencedPct = !overview ? null : entry ? evidencedShares(entry.pass_count, entry.fail_count, entry.data_unavailable_count).passPct : overview.observed_compliance_pct;
  const checks = !overview ? null : entry ? entry.total_controls : overview.control_checks ?? null;
  const coveragePct = !overview ? null : entry
    ? (entry.total_controls > 0 ? Math.round((1000 * (entry.pass_count + entry.fail_count)) / entry.total_controls) / 10 : null)
    : overview.evidence_coverage_pct;
  const criticalFailing = !overview ? null : entry
    ? (controls ? controls.filter((c) => c.severity === "CRITICAL" && matchesFramework(c, framework)).reduce((n, c) => n + c.fail_count, 0) : null)
    : overview.critical_deficiencies;
  const split = useMemo(() => splitFirewalls(overview, firewalls), [overview, firewalls]);
  const outsideTotals = split ? split.noResult.length + split.notAssessed : null;

  const visibleControls = useMemo(() => {
    const q = search.toLowerCase().trim();
    return (controls ?? []).filter((c) => {
      if (!matchesFramework(c, framework)) return false;
      if (statusFilter !== "ALL" && c.status !== statusFilter) return false;
      if (severityFilter !== "ALL" && c.severity !== severityFilter) return false;
      if (!q) return true;
      return c.title.toLowerCase().includes(q) || c.control_id.toLowerCase().includes(q)
        || (c.frameworks ?? []).some((f) => `${f.framework} ${f.reference ?? ""} ${f.clauseId ?? ""}`.toLowerCase().includes(q));
    }).sort(compareWorkspaceControls);
  }, [controls, framework, statusFilter, severityFilter, search]);

  const gapControls = useMemo(() => (controls ?? []).filter((c) => c.data_unavailable_count > 0 && matchesFramework(c, framework))
    .sort((a, b) => b.data_unavailable_count - a.data_unavailable_count || (SEVERITY_RANK[a.severity] ?? 4) - (SEVERITY_RANK[b.severity] ?? 4) || a.control_id.localeCompare(b.control_id)), [controls, framework]);

  const firewallRows = useMemo(() => {
    const q = search.toLowerCase().trim();
    return (split?.inTotals ?? []).filter((r) => !q || (r.hostname ?? "").toLowerCase().includes(q) || r.vendor.toLowerCase().includes(q));
  }, [split, search]);
  const noResultRows = useMemo(() => {
    const q = search.toLowerCase().trim();
    return (split?.noResult ?? []).filter((r) => !q || (r.hostname ?? "").toLowerCase().includes(q) || r.vendor.toLowerCase().includes(q));
  }, [split, search]);

  const lastCheck = overview?.newest_evaluated_at ? `evidence read ${formatUtc(overview.newest_evaluated_at)}` : "evidence time not recorded";
  const subtitle = loading && !overview ? "Reading the compliance evaluation…"
    : !overview ? "Firewall coverage UNKNOWN · evidence time UNKNOWN"
    : `${overview.evaluated_firewalls} of ${overview.total_firewalls} firewalls assessed · ${lastCheck}`
      + (overview.oldest_evaluated_at && overview.oldest_evaluated_at !== overview.newest_evaluated_at ? ` (oldest ${formatUtc(overview.oldest_evaluated_at)})` : "");

  const selectStyle = { padding: "6px 10px", borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, backgroundColor: m3.scLow, fontSize: 13, color: m3.onSurface } as const;
  const searchBox = (
    <Stack direction="row" alignItems="center" spacing={1} sx={{ px: 1.5, py: 0.5, borderRadius: "8px", border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLow }}>
      <Icon name="search" size={16} />
      <InputBase placeholder={section === "firewalls" ? "Search firewalls" : "Search controls"} value={search} inputProps={{ "aria-label": "Search" }}
        onChange={(e) => { setSearch(e.target.value); writeUrlParams({ q: e.target.value || null }); }} sx={{ fontSize: 13, minWidth: 180 }} />
    </Stack>
  );

  return (
    <ScreenRoot screenType="list">
      <ScreenHeader title="Compliance" subtitle={subtitle}
        actions={
          <Stack direction="row" spacing={1.5} alignItems="center">
            {layoutToggle}
            <M3Button emphasis="outlined" onClick={recheck} disabled={reEvaluating || loading}>{reEvaluating ? "Checking..." : "Re-check"}</M3Button>
          </Stack>
        } />
      {recheckError && <Typography role="alert" sx={{ color: m3.criticalInk, fontSize: 13 }}>The re-check could not be completed. The figures below are the last stored evaluation.</Typography>}
      {loadError && (loadError.restricted
        ? <StatePanel variant="restricted" title="Compliance" body="This account cannot view compliance results." />
        : <StatePanel variant="error" title="Compliance could not be read" body="The figures below may be missing." code={loadError.message}
            action={<M3Button emphasis="text" onClick={() => void loadData()}>Retry</M3Button>} />)}

      <Card data-testid="workspace-strip" role="group" aria-label="Compliance summary" sx={{ ...card, display: "flex", flexWrap: "wrap" }}>
        <Stat label="Evidenced passing" value={evidencedPct === null ? null : `${evidencedPct}%`} unit="of checks with evidence"
          help="Passing checks among the checks with evidence (pass + fail). A check without evidence is not counted as failed." />
        <Stat label="Evidence coverage" value={coveragePct === null ? null : `${coveragePct}%`} unit={checks === null ? undefined : `of ${checks.toLocaleString("en-US")} checks`}
          help="Checks whose data was collected over all checks. A check is one control on one firewall." />
        <Stat label="Critical failing checks" value={criticalFailing === null ? null : String(criticalFailing)} unit="checks"
          help="Failed checks of critical-severity controls. A zero is shown as 0, never as a pass." />
        <Stat label="Outside the totals" value={outsideTotals === null ? null : String(outsideTotals)} unit={outsideTotals === null ? undefined : outsideTotals === 1 ? "firewall" : "firewalls"}
          help="Firewalls with no evaluation result or never assessed. None of the figures here count them." />
      </Card>
      {split && split.noResult.length + split.notAssessed > 0 && (
        <Typography role="status" data-testid="outside-totals-note" sx={{ fontSize: 13, color: m3.warningInk }}>
          {`${split.inTotals.length} of ${split.estate} firewalls are in these totals; ${split.noResult.length} returned no evaluation result and ${split.notAssessed} were never assessed.`}
        </Typography>
      )}

      <Stack direction="row" role="group" aria-label="Framework" spacing={1} sx={{ flexWrap: "wrap", gap: 1 }}>
        {FRAMEWORKS.map(({ key, label }) => (
          <Chip key={key} clickable aria-pressed={framework === key} onClick={() => changeFramework(key)} label={label}
            sx={{ bgcolor: framework === key ? m3.primaryContainer : m3.scLow, color: framework === key ? m3.onPrimaryContainer : m3.onSurface, fontWeight: framework === key ? 600 : 400 }} />
        ))}
      </Stack>
      {framework !== "ALL" && section === "firewalls" && (
        <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>The firewall rows count the checks of every framework; the framework choice narrows the Controls and Evidence gaps views and the strip.</Typography>
      )}

      <Stack direction="row" role="tablist" aria-label="Compliance workspace view" spacing={0.5}
        sx={{ alignSelf: "flex-start", p: 0.5, bgcolor: m3.scLow, borderRadius: "10px", border: `1px solid ${m3.outlineVar}` }}>
        {SECTIONS.map(({ id, label }) => (
          <Box key={id} component="button" type="button" role="tab" aria-selected={section === id} onClick={() => changeSection(id)}
            sx={{ border: 0, cursor: "pointer", px: 2, py: 0.75, borderRadius: "8px", fontSize: 13.5, fontWeight: section === id ? 600 : 500,
              bgcolor: section === id ? m3.primaryContainer : "transparent", color: section === id ? m3.onPrimaryContainer : m3.onSurface }}>{label}</Box>
        ))}
      </Stack>

      {section === "controls" && (
        <Card data-testid="workspace-controls" sx={card}>
          <Stack direction="row" spacing={1.5} alignItems="center" sx={{ p: 1.5, flexWrap: "wrap", gap: 1 }}>
            {searchBox}
            <select aria-label="Result" style={selectStyle} value={statusFilter} onChange={(e) => setStatusFilter(e.target.value as typeof statusFilter)}>
              <option value="ALL">Any result</option><option value="FAIL">Failing</option><option value="DATA_UNAVAILABLE">No evidence</option><option value="PASS">Passing</option>
            </select>
            <select aria-label="Severity" style={selectStyle} value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)}>
              <option value="ALL">Any severity</option><option value="CRITICAL">Critical</option><option value="HIGH">High</option><option value="MEDIUM">Medium</option><option value="LOW">Low</option>
            </select>
            <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar }}>
              {controls === null ? "Controls UNKNOWN" : `${visibleControls.length} of ${controls.length} controls`}
            </Typography>
          </Stack>
          {controls === null && !loading && <Typography sx={{ px: 2, pb: 2, color: m3.onSurfaceVar }}>The control list could not be read.</Typography>}
          {controls !== null && visibleControls.length === 0 && <Typography sx={{ px: 2, pb: 2, color: m3.onSurfaceVar }}>No control matches these filters.</Typography>}
          {(expanded.controls ? visibleControls : visibleControls.slice(0, WORKSPACE_ROW_CAP)).map((c) => {
            const ref = c.frameworks?.find((f) => framework === "ALL" || f.framework.toUpperCase().includes(FRAMEWORKS.find((x) => x.key === framework)!.match)) ?? c.frameworks?.[0];
            return (
              <Box key={c.control_id} component="button" type="button" data-control-id={c.control_id} onClick={() => openInClassic({ control: c.control_id })} sx={rowSx}
                aria-label={`Open ${c.title} in the Classic layout`}>
                <Stack spacing={0.25} sx={{ flex: 1, minWidth: 0 }}>
                  <Typography sx={{ fontWeight: 600, fontSize: 14 }}>{c.title}</Typography>
                  <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>
                    {(c.vendors ?? []).map(vendorLabel).join(", ")}{ref ? `${(c.vendors ?? []).length > 0 ? " · " : ""}${ref.framework.replace("_", " ")} ${ref.reference || ref.clauseId || ""}`.trim() : ""}
                  </Typography>
                </Stack>
                <Chip size="small" label={c.severity} sx={severityPill(c.severity)} />
                <Box sx={{ width: 110 }}><OutcomeChip status={c.status} /></Box>
                <Stack spacing={0.25} sx={{ width: 170 }}>
                  <CheckBar pass={c.pass_count} fail={c.fail_count} gap={c.data_unavailable_count} />
                  <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{`${c.pass_count} pass · ${c.fail_count} fail · ${c.data_unavailable_count} no evidence`}</Typography>
                </Stack>
              </Box>
            );
          })}
          <MoreLine shown={expanded.controls ? visibleControls.length : WORKSPACE_ROW_CAP} total={visibleControls.length} noun="controls" onShowAll={() => showAll("controls")} />
        </Card>
      )}

      {section === "firewalls" && (
        <Card data-testid="workspace-firewalls" sx={card}>
          <Stack direction="row" spacing={1.5} alignItems="center" sx={{ p: 1.5, flexWrap: "wrap", gap: 1 }}>
            {searchBox}
            <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar }}>
              {split ? `${split.inTotals.length} assessed firewalls in the totals` : "Firewalls UNKNOWN"}
            </Typography>
          </Stack>
          {!split && !loading && <Typography role="status" sx={{ px: 2, pb: 2, color: m3.onSurfaceVar }}>The firewall roll-up could not be read, so no firewall is shown as compliant.</Typography>}
          {(expanded.firewalls ? firewallRows : firewallRows.slice(0, WORKSPACE_ROW_CAP)).map((r) => (
            <Box key={r.device_id} component="button" type="button" data-device-id={r.device_id} onClick={() => openInClassic({ device: r.device_id })} sx={rowSx}
              aria-label={`Open the checks of ${r.hostname ?? "a firewall with no recorded name"} in the Classic layout`}>
              <Stack spacing={0.25} sx={{ flex: 1, minWidth: 0 }}>
                <Typography sx={{ fontWeight: 600, fontSize: 14 }}>{r.hostname ?? "name UNKNOWN"}</Typography>
                <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{`${vendorLabel(r.vendor)} · evidence ${r.evaluated_at ? formatUtc(r.evaluated_at) : "time not recorded"}`}</Typography>
              </Stack>
              <Box sx={{ width: 110 }}><OutcomeChip status={r.status} /></Box>
              <Typography sx={{ width: 150, fontSize: 13, color: r.critical_fail_count > 0 ? m3.criticalInk : m3.onSurfaceVar }}>{`${r.critical_fail_count} critical failing`}</Typography>
              <Stack spacing={0.25} sx={{ width: 170 }}>
                <CheckBar pass={r.pass_count} fail={r.fail_count} gap={r.data_unavailable_count} />
                <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{`${r.pass_count} pass · ${r.fail_count} fail · ${r.data_unavailable_count} no evidence`}</Typography>
              </Stack>
            </Box>
          ))}
          <MoreLine shown={expanded.firewalls ? firewallRows.length : WORKSPACE_ROW_CAP} total={firewallRows.length} noun="firewalls" onShowAll={() => showAll("firewalls")} />

          {split && (noResultRows.length > 0 || split.notAssessed > 0) && (
            <Box data-testid="outside-totals" sx={{ borderTop: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLow }}>
              <Typography sx={{ px: 2, py: 1, ...LABEL_UPPER, color: m3.onSurfaceVar }}>Outside the totals</Typography>
              {noResultRows.map((r) => (
                <Box key={r.device_id} data-outside-device-id={r.device_id} sx={{ ...rowSx, cursor: "default", backgroundImage: UNKNOWN_HATCH }}>
                  <Typography sx={{ flex: 1, fontWeight: 600, fontSize: 14 }}>{r.hostname ?? "name UNKNOWN"}</Typography>
                  <Typography sx={{ fontSize: 13, color: m3.neutralInk }}>{`${vendorLabel(r.vendor)} · no evaluation result`}</Typography>
                </Box>
              ))}
              {split.notAssessed > 0 && (
                <Typography data-testid="not-assessed-line" sx={{ px: 2, py: 1, fontSize: 13, color: m3.neutralInk }}>
                  {`${split.notAssessed} ${split.notAssessed === 1 ? "firewall was" : "firewalls were"} never assessed (not listed: the evaluation has no row for ${split.notAssessed === 1 ? "it" : "them"}).`}
                </Typography>
              )}
            </Box>
          )}
        </Card>
      )}

      {section === "gaps" && (
        <Card data-testid="workspace-gaps" sx={card}>
          <GapsView overview={overview} loading={loading} framework={framework} gapControls={gapControls} expanded={!!expanded.gaps} onShowAll={() => showAll("gaps")} />
        </Card>
      )}
    </ScreenRoot>
  );
}

function GapsView({ overview, loading, framework, gapControls, expanded, onShowAll }: {
  readonly overview: ComplianceOverview | null; readonly loading: boolean; readonly framework: string;
  readonly gapControls: readonly ComplianceControlItem[]; readonly expanded: boolean; readonly onShowAll: () => void;
}) {
  const reasons = gapReasons(overview);
  const shown = expanded ? gapControls : gapControls.slice(0, WORKSPACE_ROW_CAP);
  return (
    <Box>
      <Box sx={{ p: 2 }}>
        <Typography sx={{ fontSize: 16, fontWeight: 600 }}>Checks without evidence</Typography>
        {!overview
          ? <Typography role="status" sx={{ color: m3.onSurfaceVar }}>{loading ? "Reading…" : "The figure could not be read: UNKNOWN."}</Typography>
          : <Typography sx={{ fontSize: 13, color: m3.onSurfaceVar }}>
              {`${overview.data_gaps.toLocaleString("en-US")} checks across all frameworks could not be judged: neither pass nor fail. They are in no pass rate and no fail count.`}
            </Typography>}
        {overview && !reasons && <Typography sx={{ fontSize: 13, color: m3.neutralInk }}>Reasons are not recorded for this evaluation.</Typography>}
        {reasons && (
          <Stack component="ul" data-testid="gap-reasons" spacing={0.5} sx={{ listStyle: "none", p: 0, mt: 1 }}>
            {reasons.reasons.map(([code, n]) => (
              <Box component="li" key={code} sx={{ fontSize: 13.5 }}>{`${n.toLocaleString("en-US")} · ${gapReasonWord(code)}`}</Box>
            ))}
            {reasons.unclassified > 0 && <Box component="li" sx={{ fontSize: 13.5 }}>{`${reasons.unclassified.toLocaleString("en-US")} · Reason not classified`}</Box>}
          </Stack>
        )}
      </Box>
      <Typography sx={{ px: 2, py: 1, ...LABEL_UPPER, color: m3.onSurfaceVar, borderTop: `1px solid ${m3.outlineVar}` }}>
        {framework === "ALL" ? "Controls with checks without evidence" : "Controls with checks without evidence in this framework"}
      </Typography>
      {gapControls.length === 0 && <Typography sx={{ px: 2, pb: 2, color: m3.onSurfaceVar }}>No control has checks without evidence{framework === "ALL" ? "" : " in this framework"}.</Typography>}
      {shown.map((c) => (
        <Box key={c.control_id} component="button" type="button" data-control-id={c.control_id} onClick={() => openInClassic({ control: c.control_id })} sx={rowSx}
          aria-label={`Open ${c.title} in the Classic layout`}>
          <Stack spacing={0.25} sx={{ flex: 1, minWidth: 0 }}>
            <Typography sx={{ fontWeight: 600, fontSize: 14 }}>{c.title}</Typography>
            <Typography sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{c.missing_reason ?? "evidence not collected"}</Typography>
          </Stack>
          <Chip size="small" label={c.severity} sx={severityPill(c.severity)} />
          <Typography sx={{ width: 200, fontSize: 13 }}>{`No evidence on ${c.data_unavailable_count} of ${c.pass_count + c.fail_count + c.data_unavailable_count} firewalls`}</Typography>
        </Box>
      ))}
      <MoreLine shown={expanded ? gapControls.length : WORKSPACE_ROW_CAP} total={gapControls.length} noun="controls" onShowAll={onShowAll} />
    </Box>
  );
}
