import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Collapse from "@mui/material/Collapse";
import Link from "@mui/material/Link";
import Tooltip from "@mui/material/Tooltip";
import Typography from "@mui/material/Typography";

import { FINANCIAL_BASELINE_NOTICE } from "../ui-kit/frameworkNotice";
import { PRODUCT_NAME } from "../brand/product";
import { ScreenHeader, ScreenRoot } from "../ui-kit/ScreenLayout";
import { Icon, type IconName } from "../ui-kit/Icon";
import { StatusChip } from "../ui-kit/M3Widgets";
import { Donut, STATUS, STATUS_INK, StackedBar, UNKNOWN_COLOR } from "../ui-kit/Charts";
import { formatCount } from "../ui-kit/format";
import { StatePanel, Ts, isRestricted } from "../ui-kit/States";
import { useDisplayMode } from "../ui-kit/displayMode";
import { DISPLAY_TZ_LABEL, formatStamp, formatUtc, relativeAge } from "../ui-kit/time";
import { MONO, m3 } from "../theme/m3Theme";
import { getChangeFeed, getComplianceControls, getLifecycle, getOverview, listCpFailoverSummary, listDevices, type ChangeFeedPage, type ComplianceControlItem, type CpFailoverSummary, type DeviceSummary, type CountTile, type EvidenceChip, type FailureReason, type LifecycleFleet, type OverviewView, type VersionSlice } from "../auth/adminApi";
import { useSession } from "../auth/SessionContext";
import { planeGranted } from "../ui-kit/actionAccess";
import { EXEC } from "./overview/EstateMap";
import { AttentionList } from "./overview/AttentionList";
import { buildAttention, CHANGE_WINDOW_DAYS, sourceWanted, type SourceRead } from "./overview/attentionRules";
import { getZoneMatrixSummaryForOverview } from "./overview/zoneMatrixAttention";
import { RankedBars, majorVersionVerdict, rankRows, reportedVersionVerdict } from "./overview/RankedBars";
import { vendorDisplayName } from "../ui-kit/States";
import { jobTypeLabel } from "../ui-kit/presenters";
import { groupClusters, haReadinessItems, readinessCounts, readinessFreshness } from "./HaReadinessList";
import { freshnessOf, type FleetFreshness, type FreshnessLevel } from "../ui-kit/freshness";
import { StaleEvidenceBanner } from "../ui-kit/StaleEvidenceBanner";
import { evidencedShares, primaryFrameworksFirst } from "./overview/executiveHome";

export { relativeAge } from "../ui-kit/time";

/**
 * Overview -- the executive summary over stored evidence (OVERVIEW_EXCEPTION_SCREEN_CONTRACT, FROZEN 2026-09-23,
 * amendments A and B of the same day; layout from UI_VISUAL_REVIEW_2026_09_23_FABLE.md §2):
 *   A  title, "as of" with active-of-enrolled denominators, mask chip, one freshness chip (expands to six)
 *   B  the headline in three lines: Act now / Review / Evidence
 *   C  six posture tiles, each count + "of N", status word, bar, context, since-yesterday delta, one click
 *   D  compliance by framework | why jobs failed
 *   E  software and hardware (inventory facts, not exceptions -- below the fold)
 *   F  configuration changes | cluster member DIFF | inventory evidence age
 * Every figure is a stored-evidence query with its evidence time; UNKNOWN is written as UNKNOWN, never 0; zero is
 * neutral; every figure opens the list behind it. `?wall=1` shows rows B, C and the failure causes beside the queue.
 *
 * The default view (PO direction 2026-11-13, docs/design/OVERVIEW_ATTENTION_LIST_DESIGN_2026_11_13.md, DRAFT) answers
 * "what should I look at today": the attention list first, then a compact fleet summary and the framework bars.
 */

const CARD = { borderRadius: "10px", bgcolor: m3.scLowest, border: `1px solid ${m3.outlineVar}`, p: 2.25, boxShadow: "none" } as const;
const q = (params: Record<string, string>) => `?${new URLSearchParams(params).toString()}`;
const pct = (a: number, b: number) => (b > 0 ? Math.round((100 * a) / b) : 0);
/** A figure the server may have left out (its section failed): the word UNKNOWN, never 0. */
const figure = (v: number | null | undefined): string => (typeof v === "number" ? String(v) : "UNKNOWN");
/** A count tile that was built and read (state OK); one that failed or is missing is UNKNOWN. */
const tileKnown = (t: CountTile | undefined): t is CountTile => !!t && t.state === "OK";

/** The inventory read ages when the section was built and carries every bucket; null (UNKNOWN) otherwise, never zeros. */
export function readAges(age: OverviewView["inventory_age"] | null | undefined): { lt24h: number; h24_72: number; gt72h: number; never: number; of: number } | null {
  if (!age || (age.state ?? "OK") !== "OK") return null;
  const { lt24h, h24_72, gt72h, never, of } = age;
  return typeof lt24h === "number" && typeof h24_72 === "number" && typeof gt72h === "number" && typeof never === "number" && typeof of === "number"
    ? { lt24h, h24_72, gt72h, never, of } : null;
}

interface HaOverview { total: number; ready: number; notReady: number; unknown: number; unsupported: number; evaluated: number; stale: number; mostlyStale: boolean;
  /** The newest readiness evaluation among the not-ready / unknown clusters (the age on the "needs attention" line). */
  notReadyAt?: string | null; unknownAt?: string | null }

/** The row text, for the page and for the link's accessible name: "20 ready of 45 clusters · 4 not ready · 16 unknown". */
export function haReadinessSentence(h: Pick<HaOverview, "total" | "ready" | "notReady" | "unknown" | "unsupported">): string {
  return `${h.ready} ready of ${h.total} clusters · ${h.notReady} not ready · ${h.unknown} unknown${h.unsupported > 0 ? ` · ${h.unsupported} not supported` : ""}`;
}

/**
 * Software versions of a vendor the overview payload carries no version breakdown for (Fortinet, Cisco ASA), read
 * from the device list exactly as the devices report them: no recommended build, no judgement of age. A device that
 * reports no version is counted as Unknown. A management server (FortiManager) runs a different product and is left out.
 */
export function reportedVersions(devices: readonly DeviceSummary[], vendor: string, includeManagers = false): Array<{ label: string | null; count: number }> {
  const counts = new Map<string | null, number>();
  for (const d of devices) {
    if (d.vendor_hint !== vendor || d.enrollment_state !== "ENROLLED" || (!includeManagers && d.role === "management_server")) continue;
    const label = d.software_version?.trim() || null;
    counts.set(label, (counts.get(label) ?? 0) + 1);
  }
  return [...counts.entries()].map(([label, count]) => ({ label, count }));
}

/** The chart tone of a read time on the product's one freshness scale: neutral when fresh, warn when ageing/stale (never green, never red). */
const FRESHNESS_STATUS: Record<FreshnessLevel, keyof typeof STATUS> = { fresh: "neutral", ageing: "warning", stale: "warning", unknown: "neutral" };
function ageTone(iso: string | null | undefined): keyof typeof STATUS {
  return FRESHNESS_STATUS[freshnessOf(iso)];
}

function SectionTitle({ icon, title, hint, right }: { readonly icon: IconName; readonly title: string; readonly hint?: string; readonly right?: ReactNode }) {
  return (
    <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "center", mb: 1.5, gap: 1, flexWrap: "wrap" }}>
      <Box sx={{ display: "flex", alignItems: "center", gap: 1.25 }}>
        <Box sx={{ width: 30, height: 30, borderRadius: "8px", bgcolor: m3.primaryContainer, color: m3.primary, display: "grid", placeItems: "center" }}>
          <Icon name={icon} size={17} />
        </Box>
        <Box>
          <Typography sx={{ fontSize: 16, lineHeight: "24px", fontWeight: 600, color: m3.onSurface }}>{title}</Typography>
          {hint && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{hint}</Typography>}
        </Box>
      </Box>
      {right}
    </Box>
  );
}

const EVIDENCE_KEYS: Array<[string, string, string]> = [
  ["inventory", "Inventory", q({ screen: "operations", tab: "jobs", job_type: "inventory_collect" })],
  ["configuration", "Configuration", q({ screen: "operations", tab: "jobs", job_type: "configuration_collect" })],
  ["compliance", "Compliance", "?screen=compliance"],
  ["backup", "Backup", q({ screen: "operations", tab: "jobs", job_type: "backup" })],
  ["jobs", "Jobs", q({ screen: "operations", tab: "jobs" })],
  ["platform_facts", "Platform facts", "?screen=inventory"],
];

function EvidenceDot({ label, chip, href }: { readonly label: string; readonly chip: EvidenceChip | undefined; readonly href: string }) {
  const tone = chip?.state === "OK" ? ageTone(chip.at) : "neutral";
  const text = chip?.state === "OK" ? relativeAge(chip.at) : chip?.state === "UNKNOWN" ? "UNKNOWN — no stored evidence" : "READ FAILED";
  return (
    <Tooltip title={chip?.at ? `${formatUtc(chip.at)} ${DISPLAY_TZ_LABEL}` : text}>
      <Link href={href} underline="none" sx={{ color: "inherit" }}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 0.75, px: 1.25, py: 0.4, borderRadius: "999px", border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest }}>
          <Box data-freshness-dot={tone} sx={{ width: 8, height: 8, borderRadius: "50%", bgcolor: STATUS[tone] }} />
          <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{label}</Typography>
          <Typography sx={{ fontSize: 12, fontWeight: 600, color: m3.onSurface }}>{text}</Typography>
        </Box>
      </Link>
    </Tooltip>
  );
}

/** One chip, "All evidence 2 h ago" (the oldest of the six), that expands to the six per-domain chips. */
function FreshnessChip({ evidence: raw }: { readonly evidence: OverviewView["evidence"] }) {
  const [open, setOpen] = useState(false);
  const evidence = raw as unknown as Record<string, EvidenceChip | undefined>;
  const chips = EVIDENCE_KEYS.map(([k]) => evidence[k]);
  const missing = chips.filter((c) => !c || c.state !== "OK").length;
  const oldest = chips.filter((c) => c?.state === "OK" && c.at).map((c) => c!.at as string).sort()[0] ?? null;
  const tone = missing > 0 ? "neutral" : ageTone(oldest);
  // The oldest of the six latest runs -- "latest evidence", not a claim that every device was read (review 2026-09-23).
  const label = missing === chips.length ? "Data freshness UNKNOWN" : `Latest data ${relativeAge(oldest)}${missing ? ` · ${missing} UNKNOWN` : ""}`;
  return (
    <Box sx={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 0.75 }}>
      <Box component="button" type="button" aria-expanded={open} onClick={() => setOpen(!open)}
        sx={{ display: "flex", alignItems: "center", gap: 0.75, px: 1.25, py: 0.5, borderRadius: "999px", cursor: "pointer",
              border: `1px solid ${m3.outlineVar}`, bgcolor: m3.scLowest, color: m3.onSurface, font: "inherit" }}>
        <Box data-freshness-dot={tone} sx={{ width: 8, height: 8, borderRadius: "50%", bgcolor: STATUS[tone] }} />
        <Typography sx={{ fontSize: 12, fontWeight: 600 }}>{label}</Typography>
        <Typography sx={{ fontSize: 11, color: m3.onSurfaceVar }}>{open ? "hide" : "details"}</Typography>
      </Box>
      <Collapse in={open}>
        <Box sx={{ display: "flex", gap: 0.75, flexWrap: "wrap", justifyContent: "flex-end", maxWidth: 640 }}>
          {EVIDENCE_KEYS.map(([k, name, href]) => <EvidenceDot key={k} label={name} chip={evidence[k]} href={href} />)}
        </Box>
      </Collapse>
    </Box>
  );
}

type Severity = "critical" | "serious" | "warning";
const WORD: Record<Severity, string> = { critical: "Act now", serious: "Review", warning: "Watch" };

/** "+3 since yesterday" / "−2" / "no change"; nothing when the product keeps no history for the figure. */
function Delta({ count, previous }: { readonly count: number; readonly previous: number | null | undefined }) {
  if (previous === null || previous === undefined) {
    return <Tooltip title="No stored history for this figure yet"><Box component="span" sx={{ color: m3.onSurfaceVar }}>no history</Box></Tooltip>;
  }
  const d = count - previous;
  return (
    <Tooltip title={`${previous} the day before`}>
      <Box component="span" sx={{ color: m3.onSurfaceVar, fontFamily: MONO }}>{d === 0 ? "no change" : `${d > 0 ? "+" : "−"}${Math.abs(d)} since yesterday`}</Box>
    </Tooltip>
  );
}

/** A posture tile (row C): eyebrow, count "of N", status word chip, thin bar, one context line, delta; one link. */
function PostureTile({ title, count, of, unknown, severity, icon, context, previous, href, big = false }: {
  readonly title: string; readonly count: number; readonly of?: number; readonly unknown: boolean; readonly severity: Severity;
  readonly icon: IconName; readonly context: string; readonly previous?: number | null; readonly href: string; readonly big?: boolean;
}) {
  const active = !unknown && count > 0;
  const fill = active ? STATUS[severity] : STATUS.neutral;
  const ink = active ? STATUS_INK[severity] : m3.onSurfaceVar;
  const word = unknown ? "UNKNOWN" : active ? WORD[severity] : "Clear";
  return (
    <Link href={href} underline="none" sx={{ color: "inherit", display: "block" }} aria-label={`${title}: ${unknown ? "UNKNOWN" : count}${of !== undefined ? ` of ${of}` : ""}, ${word}`}>
      <Card sx={{ ...CARD, p: big ? 2.5 : 2, height: "100%", display: "flex", flexDirection: "column", gap: 0.75, "&:hover": { borderColor: m3.outline } }}>
        <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", gap: 1 }}>
          <Box sx={{ display: "flex", alignItems: "flex-start", gap: 0.75, color: ink, minWidth: 0 }}>
            <Icon name={icon} size={16} />
            <Typography sx={{ fontSize: 11, lineHeight: "14px", fontWeight: 600, letterSpacing: "0.04em", textTransform: "uppercase", color: m3.onSurfaceVar, minHeight: 28 }}>{title}</Typography>
          </Box>
          <Box sx={{ px: 1, py: 0.2, borderRadius: "6px", fontSize: 11, fontWeight: 700, whiteSpace: "nowrap",
                     bgcolor: active ? `${fill}26` : m3.sc, color: ink }}>{word}</Box>
        </Box>
        <Typography sx={{ fontSize: big ? 44 : 32, lineHeight: 1.1, fontWeight: 700, color: unknown ? m3.neutralInk : m3.onSurface }}>
          {unknown ? "UNKNOWN" : count}
          {!unknown && of !== undefined && <Typography component="span" sx={{ fontSize: big ? 18 : 14, fontWeight: 500, color: m3.onSurfaceVar }}> of {of}</Typography>}
        </Typography>
        {/* A bar only where it has a denominator (review 2026-09-23: a full red bar under a bare count said nothing). */}
        {of !== undefined && of > 0 ? (
          <Box sx={{ height: 4, borderRadius: "2px", bgcolor: m3.sc, overflow: "hidden" }}>
            <Box sx={{ width: `${Math.min(100, (100 * count) / of)}%`, height: "100%", bgcolor: fill }} />
          </Box>
        ) : <Box sx={{ height: 4 }} />}
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontSize: big ? 13 : 11.5 }}>{context}</Typography>
        {!unknown && <Typography variant="caption" sx={{ fontSize: big ? 13 : 11.5 }}><Delta count={count} previous={previous} /></Typography>}
      </Card>
    </Link>
  );
}

/** Legend text only: the full label stays in the tooltip and the link. */
function shortLabel(vendor: "check_point" | "palo_alto", kind: "major" | "minor" | "model", label: string): string {
  if (vendor === "check_point" && kind === "minor") return label.replace(/\s*Jumbo\s+Take\s+/i, " · Take ");
  if (vendor === "check_point" && kind === "model") return label.replace(/^Check Point\s+/i, "");
  return label;
}

function VendorVersions({ vendor, name, majorTitle, minorTitle, modelTitle, versions, fallbackMinor, total }: {
  readonly vendor: "check_point" | "palo_alto"; readonly name: string; readonly majorTitle: string; readonly minorTitle: string;
  readonly modelTitle: string;
  readonly versions: { major: VersionSlice[]; minor: VersionSlice[]; model?: VersionSlice[] } | undefined;
  readonly fallbackMinor?: Array<{ level: string | null; count: number }>;
  /** undefined when the platform section could not be read. */
  readonly total: number | undefined;
}) {
  const accent = vendor === "check_point" ? m3.cp : m3.pan;
  const all = q({ screen: "inventory", vendor });
  const link = (kind: "major" | "minor" | "model", label: string | null) => {
    const value = label ?? "unknown";
    if (kind === "major") return q({ screen: "inventory", vendor, sw_major: value });
    if (kind === "model") return q({ screen: "inventory", vendor, hw_model: value });
    return vendor === "check_point" ? q({ screen: "inventory", vendor, hotfix_level: value }) : q({ screen: "inventory", vendor, sw_version: value });
  };
  const minorRaw = versions?.minor ?? (fallbackMinor ?? []).map((h) => ({ label: h.level, count: h.count }));
  // UI review 2026-11-05, C5: ranked bars, largest first, full labels (the donuts repeated the total and cut the names).
  const part = (kind: "major" | "minor" | "model", title: string, raw: readonly VersionSlice[]) => (
    <RankedBars key={kind} title={title} rows={rankRows(raw.map((s) => ({ ...s, href: link(kind, s.label) })), { otherHref: all })
      .map((r) => (r.kind === "named" ? { ...r, display: shortLabel(vendor, kind, r.display) } : r))} />
  );
  return (
    <Card sx={CARD}>
      <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", mb: 1.5 }}>
        <Box sx={{ display: "flex", alignItems: "center", gap: 1 }}>
          <Box sx={{ width: 9, height: 9, borderRadius: "2px", bgcolor: accent }} />
          <Typography sx={{ fontSize: 16, fontWeight: 600 }}>{name}</Typography>
        </Box>
        <Link href={all} sx={{ fontSize: 13 }}>{formatCount(total)} devices</Link>
      </Box>
      <Typography data-testid="version-verdict" sx={{ fontSize: 13.5, fontWeight: 600, color: m3.onSurface, mb: 1.5 }}>
        {majorVersionVerdict(vendor, versions?.major ?? [])}
      </Typography>
      <Box sx={{ display: "grid", gap: 2.5, gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
        {part("major", majorTitle, versions?.major ?? [])}
        {part("minor", minorTitle, minorRaw)}
        {part("model", modelTitle, versions?.model ?? [])}
      </Box>
    </Card>
  );
}

/** Link text for the Jobs filter: the reason up to its first folded number. */
function reasonSearch(reason: string): string {
  return reason.replace(/(^|[^A-Za-z])N([^A-Za-z]|$).*$/, "$1").trim();
}

/** Failed jobs, 24 h, grouped by cause first, then the contract's list as the three latest rows. */
function FailedJobsCard({ total, reasons, rows, allHref, latest = true }: {
  /** null when the server could not build the failed-jobs list: UNKNOWN, not "no failed jobs". */
  readonly total: number | null; readonly reasons: readonly FailureReason[];
  readonly rows: NonNullable<OverviewView["exceptions"]["failed_jobs"]>["rows"]; readonly allHref: string; readonly latest?: boolean;
}) {
  const max = Math.max(1, ...reasons.map((r) => r.count));
  return (
    <Card sx={CARD}>
      <SectionTitle icon="operations" title="Why jobs failed" hint={total !== null && total > 0 ? "last 24 h, grouped by cause" : undefined}
        right={total !== null && total > 0 ? <Link href={allHref} sx={{ fontSize: 13 }}>Show all · {total}</Link> : null} />
      {total === null ? (
        <Typography variant="body2" sx={{ color: m3.neutralInk }}>UNKNOWN — the failed jobs of the last 24 h could not be read.</Typography>
      ) : total === 0 ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No failed jobs in the last 24 h.</Typography>
      ) : (
        <>
          {reasons.map((r) => (
            <Link key={r.reason} href={q({ screen: "operations", tab: "jobs", state: "FAILED", since_hours: "24", q: reasonSearch(r.reason) })}
              underline="none" sx={{ color: "inherit", display: "block", mb: 1.25 }}>
              <Box sx={{ display: "flex", justifyContent: "space-between", gap: 1, alignItems: "baseline" }}>
                <Typography sx={{ fontSize: 12.5, color: m3.onSurface, fontFamily: MONO, overflowWrap: "anywhere" }}>{r.reason}</Typography>
                <Typography sx={{ fontSize: 15, fontWeight: 700, color: m3.onSurface }}>{r.count}</Typography>
              </Box>
              <Box sx={{ height: 5, borderRadius: "3px", bgcolor: m3.sc, my: 0.5 }}>
                <Box sx={{ width: `${(100 * r.count) / max}%`, minWidth: 4, height: "100%", borderRadius: "3px", bgcolor: STATUS.critical }} />
              </Box>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {r.devices} device{r.devices === 1 ? "" : "s"} · {r.job_types.map((t) => jobTypeLabel(t)).join(", ")} · last {relativeAge(r.last_at)}
              </Typography>
            </Link>
          ))}
          {latest && (
            <>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar, letterSpacing: "0.06em", fontWeight: 600, display: "block", mt: 2, mb: 0.5 }}>LATEST</Typography>
              {rows.slice(0, 3).map((r) => (
                <Link key={r.job_id} href={q({ screen: "operations", tab: "jobs", q: r.job_id })} underline="none"
                  sx={{ color: "inherit", display: "block", py: 0.75, borderTop: `1px solid ${m3.outlineVar}` }}>
                  <Box sx={{ display: "flex", justifyContent: "space-between", gap: 1 }}>
                    <Typography sx={{ fontSize: 12.5, fontWeight: 600 }}>{r.label ?? (r.device_id ? r.device_id.slice(0, 8) : "no device")} <Box component="span" title={r.job_type} sx={{ fontWeight: 400, color: m3.onSurfaceVar }}>· {jobTypeLabel(r.job_type)}</Box></Typography>
                    <Typography sx={{ fontSize: 12 }}><Ts at={r.finished_at} seconds={false} /></Typography>
                  </Box>
                  <Typography noWrap title={r.terminal_reason ?? ""} sx={{ fontSize: 11.5, color: m3.onSurfaceVar }}>{r.terminal_reason ?? "—"}</Typography>
                </Link>
              ))}
            </>
          )}
        </>
      )}
    </Card>
  );
}

/**
 * When each active gateway last had a policy installed, as the gateway reports it (read every evening at 23:00):
 * counts per calendar day and the oldest date. Dates only -- no threshold, no "outdated" word (PO, 2026-09-23).
 */
function PolicyInstallCard({ p, hideOpenLink = false }: { readonly p: OverviewView["policy_install"]; readonly hideOpenLink?: boolean }) {
  const buckets: Array<[string, number | undefined]> = [
    ["Today", p?.today], ["Yesterday", p?.yesterday], ["2–7 days ago", p?.days_2_7], ["Earlier", p?.older], ["Not read yet", p?.unknown],
  ];
  return (
    <Card sx={CARD}>
      <SectionTitle icon="config" title="Policy installed" hint={`as each gateway reports it · read every evening 23:00${p?.last_read_at ? ` · last read ${relativeAge(p.last_read_at)}` : ""}`}
        right={hideOpenLink ? undefined : <Link href="?screen=inventory" sx={{ fontSize: 13 }}>Open Configuration</Link>} />
      {!p || p.state !== "OK" ? (
        <StatePanel variant="not_evaluated" title="Not read yet" body="The first read runs at 23:00 with the nightly inventory collection." />
      ) : (
        <>
          <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(120px, 1fr))", gap: 1.5 }}>
            {buckets.map(([label, n]) => (
              <Box key={label} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: "8px", px: 1.5, py: 1 }}>
                <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{label}</Typography>
                <Typography sx={{ fontSize: 20, fontWeight: 600, fontVariantNumeric: "tabular-nums" }}>{formatCount(n)}</Typography>
              </Box>
            ))}
          </Box>
          <Box data-testid="policy-install-meta" sx={{ mt: 1.5, pt: 1.25, borderTop: `1px solid ${m3.outlineVar}`, display: "flex", flexWrap: "wrap", columnGap: 3, rowGap: 0.75, alignItems: "baseline" }}>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Gateways</Typography>
              <Typography sx={{ fontSize: 13, fontWeight: 600, color: m3.onSurface, fontVariantNumeric: "tabular-nums" }}>{formatCount(p.of)}</Typography>
            </Box>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Oldest install</Typography>
              <Ts at={p.oldest_at} />
            </Box>
            <Box sx={{ display: "inline-flex", alignItems: "baseline", gap: 0.75 }}>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Newest install</Typography>
              <Ts at={p.newest_at} />
            </Box>
          </Box>
        </>
      )}
    </Card>
  );
}

function ComplianceCard({ c, evidenceAt }: { readonly c: OverviewView["compliance"]; readonly evidenceAt: string | null | undefined }) {
  return (
    <Card sx={CARD}>
      <SectionTitle icon="compliance" title="Compliance by framework" hint={`control checks (control × firewall) · evidence ${relativeAge(evidenceAt)}`}
        right={<Link href="?screen=compliance" sx={{ fontSize: 13 }}>Open Compliance</Link>} />
      {c.state !== "OK" ? (
        <StatePanel variant="not_evaluated" title="Compliance has not been evaluated yet" body={<>Open <Link href="?screen=compliance">Compliance</Link> to evaluate.</>} />
      ) : (
        <>
          <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap", mb: 2 }}>
            <StatusChip tone="neutral" label={`${c.evaluated} of ${c.of_firewalls} firewalls evaluated`} />
            <Tooltip title="Assured: passing checks among all assigned checks (a check without evidence counts against). Observed: passing checks among checks that could be judged (pass + fail).">
              <Box component="span"><StatusChip tone="neutral" label={`Assured ${c.assured_pct}% · observed ${c.observed_pct}% · coverage ${c.coverage_pct}%`} /></Box>
            </Tooltip>
            <Link href={q({ screen: "compliance", severity: "critical", result: "fail" })} underline="none"><StatusChip tone={(c.critical_deficiencies ?? 0) > 0 ? "bad" : "neutral"} label={`${c.critical_deficiencies} critical failing checks`} /></Link>
            <Link href={q({ screen: "compliance", result: "unavailable" })} underline="none"><StatusChip tone={(c.data_gaps ?? 0) > 0 ? "warn" : "neutral"} label={`${c.data_gaps} data gaps`} /></Link>
            {(c.pending_reevaluation ?? 0) > 0 && (
              <Tooltip title="Their configuration or the rule set changed; they show their previous evaluation until the background re-evaluation (within a minute) completes.">
                <Box component="span"><StatusChip tone="neutral" label={`${c.pending_reevaluation} being re-evaluated`} /></Box>
              </Tooltip>
            )}
          </Box>
          {(c.frameworks ?? []).map((f) => (
            <Link key={f.name} href={q({ screen: "compliance", framework: f.name })} underline="none" sx={{ color: "inherit", display: "block", mb: 1.5 }}>
              <Box sx={{ display: "flex", justifyContent: "space-between", mb: 0.5 }}>
                <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{f.name}</Typography>
                <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>{f.pass} / {f.total} checks pass · <b style={{ color: "inherit" }}>{f.score_pct}%</b></Typography>
              </Box>
              <StackedBar parts={[
                { label: "Pass", count: f.pass, color: STATUS.good },
                { label: "Fail", count: f.fail, color: STATUS.critical },
                { label: "Unavailable (no evidence)", count: f.unavailable, color: STATUS.neutral },
              ]} />
            </Link>
          ))}
          <Box sx={{ display: "flex", gap: 2, mt: 0.5 }}>
            {[["Pass", STATUS.good], ["Fail", STATUS.critical], ["Unavailable", STATUS.neutral]].map(([l, col]) => (
              <Box key={l} sx={{ display: "flex", alignItems: "center", gap: 0.5 }}><Box sx={{ width: 10, height: 10, borderRadius: "3px", bgcolor: col }} /><Typography variant="caption">{l}</Typography></Box>
            ))}
          </Box>
        </>
      )}
    </Card>
  );
}

function ListCard<T>({ icon, title, total, rows, empty, cells, rowHref, allHref }: {
  readonly icon: IconName; readonly title: string; readonly total: number; readonly rows: readonly T[]; readonly empty: string;
  readonly cells: (r: T) => ReactNode; readonly rowHref: (r: T) => string; readonly allHref: string;
}) {
  return (
    <Card sx={CARD}>
      <SectionTitle icon={icon} title={title} right={total > rows.length ? <Link href={allHref} sx={{ fontSize: 13 }}>Show all · {total}</Link> : null} />
      {rows.length === 0 ? (
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{empty}</Typography>
      ) : rows.map((r, i) => (
        <Link key={i} href={rowHref(r)} underline="none" sx={{ color: "inherit", display: "block", py: 0.9, borderTop: i ? `1px solid ${m3.outlineVar}` : "none", "&:hover": { bgcolor: m3.sc } }}>
          {cells(r)}
        </Link>
      ))}
    </Card>
  );
}

/**
 * The devices in the header are the devices on the map: the enrolled ones (`active_devices`). The backend's
 * `enrolled_devices` counts every registered device, drafts included (135 against 133 tiles, UI review 2026-10-17),
 * so the difference is named instead of folded in.
 */
export function estateDevicesLabel(d: { active_devices: number; enrolled_devices?: number }): string {
  const registered = d.enrolled_devices ?? d.active_devices;
  const notEnrolled = Math.max(0, registered - d.active_devices);
  return `${d.active_devices} enrolled devices${notEnrolled > 0 ? ` (${notEnrolled} more registered, not enrolled)` : ""}`;
}

/**
 * "Estate details": policy installed, software and hardware per vendor, inventory evidence age. One component for the
 * Overview's disclosure and the Devices landing (UI review 2026-10-18, P1-1), so the two can not drift; every slice and
 * bucket keeps its link to the filtered device list. {@code onDevicesScreen} drops the one link that would lead back to
 * the screen it is on.
 */
/** The vendors whose versions come only from the device list (no platform donut): one bar each on the Fleet summary (1.5). */
export const REPORTED_VERSION_VENDORS = ["fortinet", "cisco_asa", "bluecoat", "radware", "infoblox"] as const;

/**
 * Freshness donut colours (UI review 2026-12-07, Lane J & PO UD-2c):
 * never green (freshness is an age, not corroborated health) and never red (stale over 72 h is `warn`, not a fault).
 */
export const FRESHNESS_DONUT_COLOR: Readonly<Record<FreshnessLevel, string>> = {
  fresh: "#3b6ea5",
  ageing: "#e8c468",
  stale: "#d98200",
  unknown: UNKNOWN_COLOR,
};

const OTHER_VENDOR_SWATCH: Readonly<Record<string, string>> = {
  fortinet: m3.ftnt,
  cisco_asa: m3.asa,
};

/** One population bar per vendor of the versions its enrolled devices report (managers included: a FortiManager is in service too). */
function ReportedVersionBars({ fleet }: { readonly fleet: readonly DeviceSummary[] }) {
  const bars = REPORTED_VERSION_VENDORS.map((vendor) => ({ vendor, slices: reportedVersions(fleet, vendor, true) })).filter((b) => b.slices.length > 0);
  if (bars.length === 0) return null;
  return (
    <Card sx={{ ...CARD, display: "flex", flexDirection: "column", gap: 1.75 }} data-reported-versions>
      <SectionTitle icon="grid" title="Other vendors · version as reported" hint="From the device list · enrolled devices · each slice opens the device list" />
      <Box data-testid="reported-versions-grid" sx={{ display: "grid", gap: 2.5, gridTemplateColumns: { xs: "1fr", lg: "1fr 1fr" }, alignItems: "start" }}>
        {bars.map(({ vendor, slices }) => {
          const total = slices.reduce((n, x) => n + x.count, 0);
          return (
            <Box key={vendor} sx={{ minWidth: 0 }}>
              <Box sx={{ display: "flex", alignItems: "center", gap: 1, mb: 0.25 }}>
                <Box sx={{ width: 9, height: 9, borderRadius: "2px", bgcolor: OTHER_VENDOR_SWATCH[vendor] ?? m3.outline, flex: "none" }} />
                <Typography sx={{ fontSize: 13, fontWeight: 600 }}>{vendorDisplayName(vendor)} · {formatCount(total)} {total === 1 ? "device" : "devices"}</Typography>
              </Box>
              <Typography data-testid="version-verdict" sx={{ fontSize: 12.5, color: m3.onSurfaceVar, mb: 0.75 }}>{reportedVersionVerdict(slices)}</Typography>
              <RankedBars title="Version as reported" rows={rankRows(
                slices.map((x) => ({ label: x.label, count: x.count, href: x.label ? q({ screen: "inventory", vendor, sw_version: x.label }) : q({ screen: "inventory", vendor }) })),
                { otherHref: q({ screen: "inventory", vendor }), unknownWord: "Unknown" })} />
            </Box>
          );
        })}
      </Box>
    </Card>
  );
}

/** Running-jobs summary value: never claims "oldest none" when jobs are actually running. */
export function runningJobsSummary(running: number | null | undefined, oldestSubmittedAt: string | null | undefined): string {
  if (typeof running !== "number") return "UNKNOWN";
  if (running === 0) return "0";
  return oldestSubmittedAt
    ? `${formatCount(running)} · oldest started ${relativeAge(oldestSubmittedAt)}`
    : `${formatCount(running)} · oldest start UNKNOWN`;
}

export function EstateDetails({ data, onDevicesScreen = false, fleet }: { readonly data: OverviewView; readonly onDevicesScreen?: boolean;
  /** The device list the Devices screen already holds: the other vendors' version slices come from it (1.5). */
  readonly fleet?: readonly DeviceSummary[] }) {
  const age = readAges(data.inventory_age);
  const p = data.platform ?? {};
  const n = data.nexus ?? {};
  return (
      <Box sx={{ display: "flex", flexDirection: "column", gap: 2 }}>
      <PolicyInstallCard p={data.policy_install} hideOpenLink={onDevicesScreen} />

      {/* Row E -- inventory facts, below the fold */}
      <Box>
        <SectionTitle icon="grid" title="Software and hardware" hint={`Per vendor, from the latest reads · facts ${relativeAge(p.evidence_at)} · each slice opens the device list`} />
        <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", lg: "1fr 1fr" } }}>
          <VendorVersions vendor="check_point" name={vendorDisplayName("check_point")} majorTitle="Major version" minorTitle="Jumbo hotfix"
            modelTitle="Appliance" versions={p.versions?.check_point} fallbackMinor={p.hotfix_levels} total={p.check_point} />
          <VendorVersions vendor="palo_alto" name={vendorDisplayName("palo_alto")} majorTitle="PAN-OS major" minorTitle="Exact version"
            modelTitle="Model" versions={p.versions?.palo_alto} total={p.palo_alto} />
        </Box>
      </Box>
      {fleet && <ReportedVersionBars fleet={fleet} />}

      {/* Evidence age and collection activity: full-width balanced two-column card (UI review 2026-12-07, Lane J). */}
      <Card sx={CARD} data-testid="freshness-card">
        <SectionTitle icon="devices" title="Data freshness per device"
          hint={age ? `${formatCount(age.of)} active devices · newest read per device` : "UNKNOWN active devices · newest read per device"}
          right={<Link href={q({ screen: "operations", tab: "jobs" })} underline="hover" sx={{ fontSize: 13 }}>{PRODUCT_NAME} jobs →</Link>} />
        <Box sx={{ display: "grid", gap: 3, gridTemplateColumns: { xs: "1fr", md: "minmax(0, 1.15fr) minmax(0, 1fr)" }, alignItems: "center" }}>
          <Box sx={{ minWidth: 0 }}>
            {age ? (
              <Donut title="Last successful inventory" centerLabel="devices" slices={[
                { label: "under 24 h", display: "under 24 h", count: age.lt24h, color: FRESHNESS_DONUT_COLOR.fresh, href: q({ screen: "inventory", inventory_age: "lt24h" }) },
                { label: "24–72 h", display: "24–72 h", count: age.h24_72, color: FRESHNESS_DONUT_COLOR.ageing, href: q({ screen: "inventory", inventory_age: "24h_72h" }) },
                { label: "over 72 h", display: "over 72 h", count: age.gt72h, color: FRESHNESS_DONUT_COLOR.stale, href: q({ screen: "inventory", inventory_age: "gt72h" }) },
                { label: "never", display: "never", count: age.never, color: FRESHNESS_DONUT_COLOR.unknown, href: q({ screen: "inventory", inventory_age: "never" }) },
              ].filter((s) => s.count > 0)} />
            ) : (
              <Typography data-testid="read-ages-unknown" variant="body2" sx={{ color: m3.neutralInk }}>UNKNOWN — the read ages of the devices could not be read.</Typography>
            )}
          </Box>
          <Box data-testid="collection-activity" sx={{ minWidth: 0, display: "flex", flexDirection: "column", gap: 0.75,
            borderLeft: { xs: "none", md: `1px solid ${m3.outlineVar}` }, borderTop: { xs: `1px solid ${m3.outlineVar}`, md: "none" },
            pl: { xs: 0, md: 3 }, pt: { xs: 1.5, md: 0 } }}>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar, letterSpacing: "0.06em", fontWeight: 600 }}>COLLECTION ACTIVITY</Typography>
            {[
              ["Completed (24 h)", formatCount(n.completed_24h)],
              ["Running now", runningJobsSummary(n.running, n.oldest_running_submitted_at)],
              ["Last Check Point inventory", relativeAge(n.last_inventory?.check_point)],
              ["Last Palo Alto inventory", relativeAge(n.last_inventory?.palo_alto)],
            ].map(([label, value]) => (
              <Box key={label} sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 1.5 }}>
                <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>{label}</Typography>
                <Typography sx={{ fontSize: 12.5, fontWeight: 600, color: value === "UNKNOWN" ? m3.neutralInk : m3.onSurface, fontVariantNumeric: "tabular-nums", textAlign: "right" }}>
                  {value}
                </Typography>
              </Box>
            ))}
          </Box>
        </Box>
      </Card>
      </Box>
  );
}

export function OverviewScreen() {
  const [data, setData] = useState<OverviewView | null>(null);
  const [error, setError] = useState<{ message: string; restricted: boolean } | null>(null);
  const [controls, setControls] = useState<readonly ComplianceControlItem[] | null>(null);
  const { wall } = useDisplayMode();
  // HA readiness comes from the same reads the Operations screen makes; the lifecycle facts and the change feed feed the
  // attention list. Each read is kept with its outcome: a refusal for this role is not a failure, and a failure is
  // UNKNOWN, never drawn as zero.
  const session = useSession();
  const permissions = session?.permissions;
  const planesKey = (permissions ?? []).join(",");
  const [ha, setHa] = useState<HaOverview | "loading" | "unknown">("loading");
  const [failover, setFailover] = useState<SourceRead<{ devices: readonly DeviceSummary[]; rows: readonly CpFailoverSummary[] }> | null>(null);
  const [lifecycle, setLifecycle] = useState<SourceRead<LifecycleFleet> | null>(null);
  const [changes, setChanges] = useState<SourceRead<ChangeFeedPage> | null>(null);
  const [zoneMatrix, setZoneMatrix] = useState<SourceRead<unknown> | null>(null);
  useEffect(() => {
    let active = true;
    const settle = <T,>(p: Promise<T>): Promise<SourceRead<T>> => p.then(
      (value) => ({ state: "ok", value }) as SourceRead<T>,
      (e: unknown) => ({ state: isRestricted(e) ? "restricted" : "failed" }) as SourceRead<T>);
    Promise.all([settle(listDevices()), settle(listCpFailoverSummary())]).then(([dv, fo]) => {
      if (!active) return;
      const devices = dv.state === "ok" && Array.isArray(dv.value?.devices) ? dv.value.devices : null;
      const rows = fo.state === "ok" && Array.isArray(fo.value) ? fo.value : null;
      if (!devices || !rows) {
        setHa("unknown");
        setFailover(fo.state === "restricted" ? { state: "restricted" } : { state: "failed" });
        return;
      }
      setFailover({ state: "ok", value: { devices, rows } });
      const byRef: Record<string, typeof rows> = {};
      for (const row of rows) (byRef[row.cluster_member_ref] ??= []).push(row);
      const items = haReadinessItems(groupClusters(devices), byRef);
      const fresh = readinessFreshness(items, new Date());
      const newestOf = (status: string) => items.filter((i) => i.status === status).map((i) => i.base?.readiness?.observedAt)
        .filter((t): t is string => Boolean(t)).sort().at(-1) ?? null;
      setHa({ ...readinessCounts(items), evaluated: fresh.evaluatedAts.length, stale: fresh.staleAts.length, mostlyStale: fresh.mostlyStale,
        notReadyAt: newestOf("NOT_READY"), unknownAt: newestOf("UNKNOWN") });
    });
    const grants = planesKey ? planesKey.split(",") : undefined;
    if (sourceWanted("lifecycle", grants)) settle(getLifecycle()).then((r) => {
      if (active) setLifecycle(r.state === "ok" && !Array.isArray(r.value?.devices) ? { state: "failed" } : r);
    });
    else setLifecycle({ state: "skipped" });
    if (sourceWanted("changes", grants)) {
      settle(getChangeFeed({ from: new Date(Date.now() - CHANGE_WINDOW_DAYS * 86_400_000).toISOString(), kinds: ["USER"], limit: 200 })).then((r) => {
        if (active) setChanges(r.state === "ok" && !Array.isArray(r.value?.events) ? { state: "failed" } : r);
      });
    } else setChanges({ state: "skipped" });
    // The stored zone matrix summary (contract 7.2): read only for a session with the Policy plane, so no refused request is made.
    if (sourceWanted("zonematrix", grants)) settle(getZoneMatrixSummaryForOverview()).then((r) => { if (active) setZoneMatrix(r); });
    else setZoneMatrix({ state: "skipped" });
    return () => { active = false; };
  }, [planesKey]);

  const load = useCallback(() => {
    getOverview().then((d) => {
      setData(d); setError(null);
      getComplianceControls().then((r) => setControls(Array.isArray(r?.controls) ? r.controls : null)).catch(() => setControls(null));
    })
      .catch((e: { status?: number; message?: string }) => setError({
        message: e?.message ?? `The overview could not be read (status ${e?.status ?? "?"})`, restricted: isRestricted(e) }));
  }, []);

  useEffect(() => {
    load();
    const t = setInterval(load, 60_000);
    const onFocus = () => load();
    window.addEventListener("focus", onFocus);
    return () => { clearInterval(t); window.removeEventListener("focus", onFocus); };
  }, [load]);

  // The attention list (design note §3), once every source has answered; recomputed when any read changes.
  const attention = useMemo(() => (data && failover && lifecycle && changes && zoneMatrix
    ? buildAttention({ now: new Date(), overview: data, failover, lifecycle, changes, zoneMatrix, controls }, planesKey ? planesKey.split(",") : undefined)
    : null), [data, failover, lifecycle, changes, zoneMatrix, controls, planesKey]);

  if (error) {
    return (
      <ScreenRoot>
        <ScreenHeader title="Overview" subtitle="The overview could not be read" />
        {error.restricted
          ? <StatePanel variant="restricted" title="Overview" body="This account cannot view the overview." />
          : <StatePanel variant="error" title="Overview unavailable" body="The overview could not be read. It retries every 60 s." code={error.message}
              action={<Link component="button" onClick={load}>Retry</Link>} />}
      </ScreenRoot>
    );
  }
  if (!data) {
    return <ScreenRoot><ScreenHeader title="Overview" subtitle="Reading the fleet…" /></ScreenRoot>;
  }

  // Every section below `denominators` can arrive as { state: "READ_FAILED" } without its fields (OverviewService.section).
  const a = data.attention ?? {};
  const ex = data.exceptions ?? {};
  const age = readAges(data.inventory_age);
  const c = data.compliance ?? { state: "READ_FAILED" as const };
  const n = data.nexus ?? {};
  const d = data.denominators;
  const tileUnknown = (t: CountTile | undefined) => !tileKnown(t);
  const failedJobs = tileKnown(a.failed_jobs_24h) ? a.failed_jobs_24h : null;
  const failed = failedJobs?.count ?? 0;
  const backupMissing = tileKnown(a.backup_missing) ? a.backup_missing : null;
  const clusterDiff = tileKnown(a.cluster_diff) ? a.cluster_diff : null;
  const configChanged = tileKnown(a.config_changed) ? a.config_changed : null;
  const neverRead = age?.never ?? 0;
  const complianceWord = c.state === "READ_FAILED" ? "Compliance could not be read — UNKNOWN." : "Compliance not evaluated.";

  // Row B -- three lines, Act now / Review / Evidence (review §2 wording: "n of N", no adjectives).
  const actNow: string[] = [];
  if (failedJobs) actNow.push(failed > 0
    ? `${failed} of ${figure(failedJobs.terminal_24h)} jobs failed in 24 h${failedJobs.last_at ? `, latest ${relativeAge(failedJobs.last_at)}` : ""}.`
    : "No job failed in 24 h.");
  else actNow.push("Failed jobs could not be read — UNKNOWN.");
  if (backupMissing) actNow.push(backupMissing.count > 0
    ? `${backupMissing.count} of ${figure(backupMissing.of)} backup targets have no archive.`
    : `Every one of ${figure(backupMissing.of)} backup targets holds an archive.`);
  else actNow.push("Backup archives could not be read — UNKNOWN.");
  const review: string[] = [];
  if (clusterDiff) review.push(`${clusterDiff.count} of ${figure(clusterDiff.of)} active clusters show member differences${clusterDiff.unknown ? ` (${clusterDiff.unknown} not comparable)` : ""}.`);
  else review.push("Cluster member differences could not be read — UNKNOWN.");
  if (a.managed_not_enrolled && !tileUnknown(a.managed_not_enrolled) && a.managed_not_enrolled.count > 0) {
    review.push(`${a.managed_not_enrolled.count} gateway${a.managed_not_enrolled.count === 1 ? "" : "s"} managed by ${a.managed_not_enrolled.of === 1 ? "the management server" : `${a.managed_not_enrolled.of} management servers`} ${a.managed_not_enrolled.count === 1 ? "is" : "are"} not in ${PRODUCT_NAME}.`);
  }
  if (configChanged) review.push(`${configChanged.count} device${configChanged.count === 1 ? "" : "s"} changed configuration since the previous collection.`);
  else review.push("Configuration changes could not be read — UNKNOWN.");
  const evidence: string[] = [];
  evidence.push(age
    ? `Evidence read in 24 h for ${age.lt24h} of ${age.of} active devices${neverRead ? `; ${neverRead} never read` : ""}.`
    : "Device read ages could not be read — UNKNOWN.");
  evidence.push(c.state === "OK"
    ? `Compliance evidence covers ${figure(c.coverage_pct)}% of control checks: ${figure(c.critical_deficiencies)} critical failing checks, ${figure(c.data_gaps)} data gaps.`
    : complianceWord);

  const headline = (
    <Card sx={{ ...CARD, p: { xs: 2, md: 2.5 }, bgcolor: m3.scLowest }}>
      {([["Act now", actNow, STATUS_INK.critical], ["Review", review, STATUS_INK.serious], ["Evidence", evidence, m3.onSurfaceVar]] as Array<[string, string[], string]>).map(([word, lines, ink]) => (
        <Box key={word} sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", sm: "96px 1fr" }, gap: { xs: 0, sm: 2 }, py: 0.6 }}>
          <Typography sx={{ fontSize: wall ? 22 : 15, fontWeight: 700, color: ink }}>{word}</Typography>
          <Typography sx={{ fontSize: wall ? 22 : 15, lineHeight: 1.45, color: m3.onSurface }}>{lines.length ? lines.join(" ") : "Nothing to report."}</Typography>
        </Box>
      ))}
    </Card>
  );

  const tiles = (
    <Box sx={{ display: "grid", gap: 1.5, gridTemplateColumns: "repeat(auto-fit, minmax(min(100%, 200px), 1fr))" }}>
      <PostureTile big={wall} icon="operations" severity="critical" title="Failed jobs, 24 h" count={failed} of={failedJobs?.terminal_24h}
        unknown={!failedJobs} previous={failedJobs?.previous}
        context={failedJobs ? `${failedJobs.last_at ? `latest ${relativeAge(failedJobs.last_at)}` : "no failure in 24 h"}${failedJobs.other_terminal_24h ? ` · +${failedJobs.other_terminal_24h} outcome unknown / rejected` : ""}` : "could not be read"}
        href={q({ screen: "operations", tab: "jobs", state: "FAILED", since_hours: "24" })} />
      <PostureTile big={wall} icon="backup" severity="critical" title="Backup targets without archive" count={backupMissing?.count ?? 0} of={backupMissing?.of}
        unknown={!backupMissing} previous={backupMissing?.previous}
        context={`latest backup ${relativeAge(data.evidence?.backup?.at)}`} href={q({ screen: "backups", artefact: "none" })} />
      <PostureTile big={wall} icon="config" severity="serious" title="Clusters with member differences" count={clusterDiff?.count ?? 0} of={clusterDiff?.of}
        unknown={!clusterDiff} previous={clusterDiff?.previous}
        context={clusterDiff ? `${typeof clusterDiff.of === "number" ? `${clusterDiff.of - clusterDiff.count} in agreement` : "agreement UNKNOWN"}${clusterDiff.unknown ? ` · ${clusterDiff.unknown} not comparable` : ""} · interface physical settings and member addresses excluded` : "could not be read"}
        href={q({ screen: "inventory", cluster_diff: "present" })} />
      <PostureTile big={wall} icon="config" severity="serious" title="Configuration changed" count={configChanged?.count ?? 0} of={configChanged?.of}
        unknown={!configChanged} previous={configChanged?.previous}
        context={`since the previous collection · latest ${relativeAge(data.evidence?.configuration?.at)}`} href={q({ screen: "inventory", change_state: "changed" })} />
      <PostureTile big={wall} icon="devices" severity="warning" title="Devices without evidence, 24 h" count={a.stale_inventory?.count ?? 0} of={a.stale_inventory?.of}
        unknown={tileUnknown(a.stale_inventory)} previous={a.stale_inventory?.previous}
        context={age ? `${age.h24_72} aging · ${age.gt72h} stale · ${neverRead} never read` : "read ages UNKNOWN"} href={q({ screen: "inventory", inventory_age: "stale" })} />
      <PostureTile big={wall} icon="compliance" severity="critical" title="Compliance deficiencies" count={c.state === "OK" ? (c.critical_deficiencies ?? 0) : 0}
        unknown={c.state !== "OK"} previous={null}
        context={c.state === "OK" ? `critical failing checks (control × firewall) · ${figure(c.coverage_pct)}% coverage · ${figure(c.data_gaps)} data gaps` : c.state === "READ_FAILED" ? "could not be read" : "not evaluated"}
        href={q({ screen: "compliance", severity: "critical", result: "fail" })} />
    </Box>
  );

  const failedCard = (
    <FailedJobsCard total={typeof ex.failed_jobs?.total === "number" ? ex.failed_jobs.total : null} reasons={ex.failed_jobs?.reasons ?? []} rows={ex.failed_jobs?.rows ?? []} latest={!wall}
      allHref={q({ screen: "operations", tab: "jobs", state: "FAILED", since_hours: "24" })} />
  );

  if (wall) {
    return (
      <ScreenRoot>
        {headline}
        {tiles}
        <Box sx={{ display: "grid", gap: 2, gridTemplateColumns: { xs: "1fr", lg: (n.running ?? 0) > 0 ? "2fr 1fr" : "3fr 1fr" }, alignItems: "start" }}>
          {failedCard}
          <Card sx={CARD}>
            <SectionTitle icon="operations" title="Queue" hint={`${PRODUCT_NAME} jobs`} />
            <Typography sx={{ fontSize: 40, fontWeight: 700 }}>{figure(n.running)}<Typography component="span" sx={{ fontSize: 16, color: m3.onSurfaceVar }}> running</Typography></Typography>
            <Typography sx={{ color: m3.onSurfaceVar }}>completed in 24 h: <b>{figure(n.completed_24h)}</b></Typography>
            <Typography sx={{ color: m3.onSurfaceVar }}>oldest running: {typeof n.running !== "number" ? "UNKNOWN" : n.oldest_running_submitted_at ? relativeAge(n.oldest_running_submitted_at) : "none"}</Typography>
            <Typography sx={{ color: m3.onSurfaceVar }}>last inventory: Check Point {relativeAge(n.last_inventory?.check_point)} · Palo Alto {relativeAge(n.last_inventory?.palo_alto)}</Typography>
          </Card>
        </Box>
      </ScreenRoot>
    );
  }

  const clustersEnrolled = d.clusters_enrolled ?? d.clusters;

  // Below the attention list only what serves it: the fleet in four facts (each opening its list) and the framework
  // bars. Plain words; every figure from the reads this screen already made; UNKNOWN is never drawn as zero.
  const est = data.estate;
  const bk = est?.facts?.backups;
  const ev = est?.facts?.evidence;
  const backups = bk ? { archived: bk.a, of: bk.b }
    : backupMissing && typeof backupMissing.of === "number" ? { archived: backupMissing.of - backupMissing.count, of: backupMissing.of } : null;
  const freshness: FleetFreshness | null = ev ? { fresh: ev.r, of: ev.d, never: ev.never }
    : age ? { fresh: age.lt24h, of: age.of, never: age.never } : null;
  const haFig = typeof ha === "object" ? ha : null;
  const reads = (est?.devices ?? []).map((x) => x.last_read_at).filter((t): t is string => Boolean(t)).sort();
  const newestRead = data.evidence.inventory?.at ?? reads.at(-1) ?? null;
  const devicesOpen = planeGranted(permissions, "Devices");
  const facts: Array<{ key: string; value: string; label: string; href: string | null }> = [
    { key: "devices", value: String(d.active_devices), label: "enrolled devices", href: devicesOpen ? q({ screen: "inventory" }) : null },
    { key: "ha", value: haFig ? `${haFig.ready} of ${haFig.total}` : ha === "loading" ? "…" : "UNKNOWN", label: "clusters ready for failover", href: q({ screen: "operations" }) },
    { key: "backups", value: backups ? `${backups.archived} of ${backups.of}` : "UNKNOWN", label: "backup targets backed up", href: q({ screen: "backups" }) },
    { key: "freshness", value: freshness ? `${freshness.fresh} of ${freshness.of}` : "UNKNOWN", label: "devices read in 24 h", href: devicesOpen ? q({ screen: "inventory", inventory_age: "stale" }) : null },
  ];
  const frameworks = primaryFrameworksFirst(c.frameworks ?? [], (f) => f.name);

  return (
    <ScreenRoot>
      <ScreenHeader
        title="Overview"
        // "Estate assurance · N enrolled devices" is also the e2e suite's populated-data check (e2e/screens.spec.ts).
        subtitle={`Estate assurance · ${estateDevicesLabel(d)} · ${clustersEnrolled} clusters · as of ${formatUtc(data.generated_at, false)} ${DISPLAY_TZ_LABEL}`}
        actions={<FreshnessChip evidence={data.evidence ?? {}} />}
      />

      <StaleEvidenceBanner freshness={freshness} newestAt={newestRead} />

      <Card sx={{ ...CARD, display: "flex", flexDirection: "column", gap: 1.5 }} data-testid="fleet-summary">
        <Typography sx={{ fontSize: 16, fontWeight: 700 }}>Fleet</Typography>
        <Box sx={{ display: "grid", gap: 1.5, gridTemplateColumns: { xs: "1fr 1fr", md: "repeat(4, 1fr)" } }}>
          {facts.map((f) => {
            const body = (
              <>
                <Typography sx={{ fontSize: 20, fontWeight: 700, color: f.value === "UNKNOWN" ? m3.neutralInk : m3.onSurface, fontVariantNumeric: "tabular-nums" }}>{f.value}</Typography>
                <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>{f.label}</Typography>
              </>
            );
            const box = { display: "block", border: `1px solid ${m3.outlineVar}`, borderRadius: "8px", px: 1.5, py: 1, color: "inherit" } as const;
            return f.href
              ? <Link key={f.key} href={f.href} underline="none" data-fact={f.key} sx={{ ...box, "&:hover": { borderColor: m3.outline } }}>{body}</Link>
              : <Box key={f.key} data-fact={f.key} sx={box}>{body}</Box>;
          })}
        </Box>
      </Card>

      <AttentionList result={attention} />


      {planeGranted(permissions, "Compliance") && (
        <Card sx={{ ...CARD, display: "flex", flexDirection: "column", gap: 1.5 }} data-testid="framework-bars">
          <Box sx={{ display: "flex", justifyContent: "space-between", alignItems: "baseline", gap: 1 }}>
            <Box>
              <Typography sx={{ fontSize: 16, fontWeight: 700 }}>Compliance by framework</Typography>
              <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>Technical checks. Not an audit certification.</Typography>
            </Box>
            <Link href={q({ screen: "compliance" })} underline="hover" sx={{ fontSize: 13, whiteSpace: "nowrap" }}>Open →</Link>
          </Box>
          {c.state === "OK" && frameworks.length > 0 ? (
            <Box sx={{ display: "flex", flexDirection: "column", gap: 1.75 }}>
              {frameworks.map((f) => {
                const t = f.pass + f.fail + f.unavailable;
                const name = f.name === "Financial Baseline" ? "Financial baseline" : f.name;
                const sh = evidencedShares(f.pass, f.fail, f.unavailable);
                return (
                  <Box key={f.name} data-framework={f.name}>
                    <Box sx={{ display: "flex", justifyContent: "space-between", gap: 1, mb: 0.5, flexWrap: "wrap" }}>
                      <Link href={q({ screen: "compliance", framework: f.name })} underline="hover" sx={{ fontSize: 13.5, fontWeight: 600, color: m3.onSurface }}
                        title={f.name === "Financial Baseline" ? FINANCIAL_BASELINE_NOTICE : undefined}>{name}</Link>
                      <Tooltip title="A check is one control on one firewall. A check without evidence is not counted as failed.">
                        <Typography sx={{ fontSize: 12.5, color: m3.onSurfaceVar }}>
                          {t ? <><b style={{ color: m3.onSurface }}>{sh.passPct === null ? "UNKNOWN" : `${sh.passPct}%`}</b> of evidenced controls pass · {sh.noEvidencePct}% have no evidence</> : "Not assessed"}
                        </Typography>
                      </Tooltip>
                    </Box>
                    <Box sx={{ display: "flex", height: 14, borderRadius: 7, overflow: "hidden", gap: "2px" }}>
                      {[{ n: "Pass", c: f.pass, bg: EXEC.green }, { n: "Fail", c: f.fail, bg: EXEC.red }, { n: "No evidence", c: f.unavailable, bg: EXEC.hatch }]
                        .filter((x) => x.c > 0).map((x) => (
                          <Tooltip key={x.n} title={`${x.n}: ${x.c}`}><Box sx={{ width: `${(100 * x.c) / Math.max(1, t)}%`, background: x.bg }} /></Tooltip>
                        ))}
                    </Box>
                  </Box>
                );
              })}
              <Box sx={{ display: "flex", gap: 2 }}>
                {[{ n: "Pass", bg: EXEC.green }, { n: "Fail", bg: EXEC.red }, { n: "No evidence", bg: EXEC.hatch }].map((x) => (
                  <Box key={x.n} sx={{ display: "flex", alignItems: "center", gap: 0.6 }}>
                    <Box sx={{ width: 10, height: 10, borderRadius: "2px", background: x.bg }} />
                    <Typography sx={{ fontSize: 12, color: m3.onSurfaceVar }}>{x.n}</Typography>
                  </Box>
                ))}
              </Box>
            </Box>
          ) : <Typography sx={{ color: m3.onSurfaceVar }}>{c.state === "READ_FAILED" ? "Compliance could not be read — UNKNOWN." : "Compliance has not been evaluated yet."}</Typography>}
        </Card>
      )}
    </ScreenRoot>
  );
}
