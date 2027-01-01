import { JobButton, jobWindowUsable, useJobWindow } from "../../app-shell/JobWindow";
import { ManagerReadsNotice } from "../../shared-domain/ManagerReads";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { SelectField } from "../../ui-kit/SelectField";
import { Box, Button, Tabs, Tab, Checkbox, Chip, Drawer, IconButton, InputAdornment, Menu, MenuItem, type MenuItemProps, Popover, Popper, ClickAwayListener, Paper, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, FormControl, InputLabel, Select, Stack, TextField, Typography } from "@mui/material";
import { ScreenRoot, EmptyPanel } from "../../ui-kit/ScreenLayout";
import { ScopeBar } from "../../ui-kit/ScopeBar";
import { Ts, VendorBadge } from "../../ui-kit/States";
import { Icon } from "../../ui-kit/Icon";
import { LazyTooltip } from "../../ui-kit/LazyTooltip";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { useServerTableSort } from "../../ui-kit/tableSort";
import { JobTranscriptDrawer } from "../../shared-domain/JobTranscriptDrawer";
import { LiveJobWindow } from "../../shared-domain/LiveJobWindow";
import { m3 } from "../../theme/m3Theme";
import { formatBytes } from "../../ui-kit/bytes";
import { cancelJob, listPolicies, getPolicyCollectionStatus, type PolicyCollectionMode, type PolicyCollectionStatus, listPolicySources, collectPolicies, type PolicyCollectionSource, getPolicy, downloadPolicyRules, downloadPolicyRulesXlsx, downloadAllPolicies, getPolicyObject, type PolicyTarget, type PolicyMetadata, type PolicyDistinctRules, type PolicyObject, type PolicyRule, type PolicyPage, getPolicyRule, type PolicyRuleDetail } from "../../auth/adminApi";

import { useRuleLedger } from "./useRuleLedger";
import { LOG_FILTER_UNAVAILABLE_SENTENCE, LOG_STATE_CHOICES, LOG_STATE_LABEL, hasRuleLedger, logFilterSentence, logStateRequest, type LogStateChoice } from "./ruleLedgerWords";
import { rulesIncomplete } from "./narrowingEligibility";
import { PolicyRuleTable, RuleDetailPanel, policyVendorKind, RuleHistory, SnapshotFreshnessChip, freshnessColor, scheduleLabel, snapshotFreshness, reportPolicyLoadError, policyFailureText, hitsNotReadVendorName, type FreshnessState } from "./PolicyRuleViewer";
import { installationSummary, syncStatusWords } from "./policyFirewalls";
import { distinctRuleLines, ruleCountsBrief, ruleCountsOf, ruleCountsText, SHARED_RULES_SENTENCE, sumRuleCounts, type RuleCountTotals } from "./policyRuleCounts";
export { collectedLabel, snapshotFreshness } from "./PolicyRuleViewer";
import { TableFooterBar } from "../../ui-kit/DataTable";

/**
 * Usage presets over the existing hit filter and query grammar (frontend only): `unused90` (the id stays; it means "unused for the
 * operator's unused-days setting", default 90) and `inactive` are the server's
 * `hitFilter=inactive`, `never` is `hitFilter=never`, `recent30` is the query clause `lasthit.days<30` ANDed to the typed
 * query. Rules without hit evidence never match a preset (the server answers UNKNOWN, not a guess).
 */
export type UsagePreset = "" | "unused90" | "inactive" | "never" | "recent30";
export function usageRequest(preset: UsagePreset, days: number, query: string, unusedDays = 90): { hitFilter: string; days: number; q: string } {
  if (preset === "unused90") return { hitFilter: "inactive", days: unusedDays, q: query };
  if (preset === "inactive" || preset === "never") return { hitFilter: preset, days, q: query };
  if (preset === "recent30") return { hitFilter: "", days, q: query.trim() ? `(${query.trim()}) AND lasthit.days<30` : "lasthit.days<30" };
  return { hitFilter: "", days, q: query };
}
/** The usage request with the Time objects preset ANDed to its query; with "All rules" it is exactly `usageRequest`. */
const rulesRequest = (usage: UsagePreset, days: number, query: string, schedule: SchedulePreset, unusedDays: number) => {
  const request = usageRequest(usage, days, query, unusedDays);
  return schedule ? { ...request, q: withScheduleClause(request.q, schedule) } : request;
};

import { expiringHorizonDays } from "../../auth/policyScheduleSettingsApi";
import { SCHEDULE_PRESETS, schedulePresetLabels, schedulePresetSentences, SCHEDULE_UNKNOWN_SENTENCE, scheduleNotReadSentence, scheduleNotReadVendorName, withScheduleClause, type SchedulePreset } from "./policyScheduleFilter";
import { PolicyInsightsTab } from "./PolicyInsightsTab";
import { PolicyRulePlan } from "./PolicyRulePlan";
import { NO_PICKS, type DisableQueue, type PlanPicks } from "./policyRulePlanModel";
import { insightsQueueForFinding, parseInsightRuleKey, parseBroadAction, parseInsightsQueue, parseInsightsShow, type BroadActionFilter } from "./policyInsightsDeepLink";
import { PolicyDomainTab } from "./PolicyDomainTabs";
import { PolicyContainerPrompt } from "./PolicyContainerPrompt";
import { LabelFilter, passesLabelFilter, useApprovedLabels, useLabelFilter } from "../../shared-domain/LabelFilter";
import { LabelChips } from "../../shared-domain/LabelChips";
import { PolicyHygieneFleet } from "./PolicyHygieneFleet";
import { PolicyObjectSearch } from "./PolicyObjectSearch";
import { policyRevisionsHref, lookupInPolicyHref } from "../../app-shell/legacyRoutes";
import { URL_CHANGE_EVENT, urlParam, useUrlParamSync, writeUrlParams } from "../../app-shell/urlParams";
import { statusWord } from "../../ui-kit/presenters";
import { csvCell } from "./offlineCsv";
import { joinRuleFiles, readBlobText } from "./selectedRulesCsv";
import { DEFAULT_THRESHOLD_NOTE, UnusedDaysContext, unusedDaysShort } from "./unusedDaysSetting";
import { usePolicyScheduleRead } from "./policyScheduleSettingsRead";
import { DEFAULT_FRESHNESS_NOTE, DEFAULT_FRESHNESS_THRESHOLDS, SnapshotFreshnessContext, useFreshnessThresholds, type FreshnessThresholds } from "./snapshotFreshnessSetting";
import { plural } from "../../ui-kit/plural";
import { collectionOutcome, isRunning } from "./policyCollectionOutcome";
import { inventoryAgeNote } from "./policyInventoryAgeWords";
import { NOT_ITEMISED, failureLines, failureProblem, failureText, isMapperFailure } from "./policyCollectionFailureWords";

export { collectionOutcome };
// The policy page API returns a fixed 200 rules per page (PolicyQueryService.page); the client does not choose it.
const RULE_PAGE_SIZE = 200;
// The content pane's padding; the sticky rule toolbar extends over it so scrolled rows never show above the toolbar.
const PANE_PADDING = 16;
/** A window this low cannot hold the header card and a useful list together: the page scrolls and the list keeps this height. */
const SHORT_WINDOW = "@media (max-height: 700px)";
const SHORT_WINDOW_PANE_PX = 480;
const QUERY_HELP = "Fields: source.ip, destination.ip, service, application, action, name, comment, uid, user, zone.from, zone.to, enabled, expired, time. Schedule filters: schedule='active' (always, active, upcoming, expired), expiring=true, recurring=true. Hit filters: lasthit.days>90, hits=0. AND / OR / NOT, parentheses; plain text searches names and comments, and matches a full rule UID.";
// Labels are presentation only; identifiers remain unchanged as request keys.
const displayName = (name: string | undefined, fallback: string) =>
  !name || /[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}/i.test(name) ? fallback : name;
export const bounded = (step: number, total: number) => Math.min(Math.max(0, Number.isFinite(step) ? step : 0), total > 0 && Number.isFinite(total) ? total : Infinity);
export function progress(step: number, total: number, sentence = true) {
  const count = bounded(step, total);
  return total > 0 && Number.isFinite(total) ? sentence ? `step ${count} of ${total}` : `${count}/${total}` : `${count} steps`;
}
export function sourceStatusLabel(job: PolicyCollectionStatus, now: Date) {
  const age = relativeAge(job.collectedAt, now);
  const outcome = collectionOutcome(job);
  if (outcome === "COMPLETED") return `Collected · ${age}`;
  if (outcome === "PARTIAL") return `Completed with gaps (${job.gapUnits === undefined || job.gapUnits === 0 ? "unit count unknown" : `${job.gapUnits} units`}) · ${age}`;
  if (outcome === "CANCELLED") return `Cancelled · ${job.reason || "Collection cancelled"}`;
  if (outcome === "FAILED") return failureSentence(job.reason, job.step, job.total) + (job.collectedAt ? ` · ${age}` : "");
  return "Collection status unknown";
}
export function collectionStalled(job: PolicyCollectionStatus, now: Date) {
  const activity = Date.parse(job.lastActivityAt ?? "");
  return isRunning(job) && Number.isFinite(activity) && (job.readTimeoutSeconds ?? 0) > 0
    && now.getTime() - activity > job.readTimeoutSeconds! * 2000;
}
export function runningLabel(job: PolicyCollectionStatus, now: Date) {
  const started = Date.parse(job.startedAt ?? "");
  const elapsed = Number.isFinite(started) ? Math.max(0, Math.floor((now.getTime() - started) / 60000)) : undefined;
  const activity = Date.parse(job.lastActivityAt ?? "");
  const seconds = Number.isFinite(activity) ? Math.max(0, Math.floor((now.getTime() - activity) / 1000)) : undefined;
  const total = job.packagesTotal ?? 0;
  const discovering = (job.domainsTotal ?? 0) > (job.domainsDone ?? 0);
  const denominator = total === 0 && !job.domainsTotal ? "?" : `${discovering ? "at least " : ""}${total}`;
  return `Running${elapsed === undefined ? "" : ` for ${elapsed} min`} · ${job.packagesDone ?? 0}/${denominator} packages · ${(job.rulesFetched ?? 0).toLocaleString("en-US")} rules · last activity ${seconds === undefined ? "unknown" : `${seconds} s ago`}`;
}
export { csvCell };
function failureSentence(reason: string, step?: number, total?: number) {
  const scope = step === undefined ? "" : ` at collection ${progress(step, total ?? 0)}`;
  const problem = failureProblem(reason);
  return `Last collection ${reason.startsWith("PARTIAL_SNAPSHOT") ? "was incomplete" : "failed"}${scope} — ${problem}`;
}
/** Fixed-list UNKNOWN parts: readable evidence is complete; this part is explicitly unknown, never silently missing. */
export const UNKNOWN_PART_SENTENCE = "NAT: unknown — vendor reported a name that is not unique";
export const isUnknownPart = (failure: { reason: string }) => failure.reason === "VENDOR_NAME_NOT_UNIQUE";
export function unknownPartsLine(job: PolicyCollectionStatus) {
  const units = (job.unknownParts ?? []).filter(p => p.part === "NAT" && p.reasonCode === "VENDOR_NAME_NOT_UNIQUE")
    .reduce((sum, p) => sum + p.units, 0);
  return units > 0 ? `${UNKNOWN_PART_SENTENCE} (${plural(units, "package")})` : "";
}
function CollectionProgress({ job }: { job: PolicyCollectionStatus }) {
  return <Typography variant="caption" display="block">Collection progress: {job.packagesTotal === undefined ? progress(job.step, job.total) : `${job.packagesDone ?? 0}/${job.packagesTotal} packages`}</Typography>;
}
function FailureDetails({ reason, allowed, job }: { reason: string; allowed: boolean; job?: PolicyCollectionStatus }) {
  return allowed ? <Box component="details" sx={{ mt: 0.5, overflowWrap: "anywhere" }}>
    <Box component="summary" sx={{ cursor: "pointer", color: m3.primary, fontSize: 12 }}>Details</Box>
    {job && <CollectionProgress job={job} />}
    <Typography component="pre" variant="caption" sx={{ whiteSpace: "pre-wrap", m: 0 }}>{reason}</Typography>
    {job && <JobTranscriptDrawer jobId={job.jobId} jobType="policy-collection" submittedAt={job.startedAt ?? job.collectedAt} hasTranscript={job.hasTranscript === true} title="Policy collection transcript" />}
  </Box> : null;
}
/** One compact line for the source card: domain outcome counts and unit failures, never the per-domain dump. */
export function collectionSummaryLine(job: PolicyCollectionStatus, partial: boolean) {
  const parts: string[] = [];
  const domains = job.domains ?? [];
  if (domains.length) {
    const by = (status: string) => domains.filter(d => d.status === status).length;
    const states = [[by("REUSED"), "reused"], [by("COLLECTED"), "collected"], [by("COLLECTING"), "collecting"]] as const;
    const incomplete = domains.filter(d => d.status === "COLLECTED" && d.complete === false).length;
    parts.push(`${plural(domains.length, "domain")}: ${states.filter(([n]) => n > 0).map(([n, label]) => `${n} ${label}`).join(", ")}${incomplete ? ` (${incomplete} incomplete)` : ""}`);
  }
  if (partial) {
    const codes = (job.unitFailureCodes ?? []).filter(code => code !== "VENDOR_NAME_NOT_UNIQUE").length;
    parts.push(codes ? plural(codes, "unit failure") : "unit failures not itemised");
  }
  const unknown = unknownPartsLine(job);
  if (unknown) parts.push(unknown);
  return parts.join(" · ");
}
/**
 * Everything the card used to print inline -- domain list, rule counts, unit failure codes -- behind one disclosure.
 * Failure codes are safe enums and stay visible to every reader; progress and the transcript keep their admin gate.
 */
export function CollectionDetails({ job, partial, allowed, domainName }: { job: PolicyCollectionStatus; partial: boolean; allowed: boolean; domainName: (containerId: string) => string }) {
  const itemised = (job.unitFailureCodes ?? []).filter(code => code !== "VENDOR_NAME_NOT_UNIQUE");
  const failures = failureLines(itemised);
  return <Box sx={{ mt: 0.25 }}>
    <Typography variant="caption" display="block">{collectionSummaryLine(job, partial)}</Typography>
    <Box component="details" sx={{ overflowWrap: "anywhere" }}>
      <Box component="summary" sx={{ cursor: "pointer", color: m3.primary, fontSize: 12 }}>Details</Box>
      {!!job.domains?.length && <>
        <Typography variant="caption" display="block">Domains: {job.domainsReused ?? 0} reused · {job.domainsCollected ?? 0} collected · Rules: {job.rulesReused ?? 0} reused · {job.rulesFetched ?? 0} fetched</Typography>
        <Box component="ul" aria-label="Collection domains" sx={{ m: 0, pl: 2 }}>
          {job.domains.map(domain => <Typography component="li" key={domain.containerId} variant="caption" display="list-item">
            {domainName(domain.containerId)}: {domain.status === "REUSED"
              ? <>reused · unchanged since <Ts at={domain.publishTime} /> · hits collected at <Ts at={domain.hitsCollectedAt} /></>
              : domain.status === "COLLECTED" ? (domain.complete === false ? "collected · incomplete" : "collected") : "collecting"}
          </Typography>)}
        </Box>
      </>}
      {partial && (itemised.length === 0
        ? !(job.unitFailureCodes ?? []).length && <Typography variant="caption" display="block">{NOT_ITEMISED}</Typography>
        : <Box component="ul" aria-label="Unit failures" sx={{ m: 0, pl: 2 }}>
          {failures.lines.map(line => <Typography component="li" key={line.code} variant="caption" display="list-item">
            {plural(line.count, "unit")}: {line.text} ({line.code})
          </Typography>)}
          {failures.more > 0 && <Typography component="li" variant="caption" display="list-item">+{failures.more} more codes</Typography>}
        </Box>)}
      {partial && allowed && <><CollectionProgress job={job} />
        <JobTranscriptDrawer jobId={job.jobId} jobType="policy-collection" submittedAt={job.startedAt ?? job.collectedAt} hasTranscript={job.hasTranscript === true} title="Policy collection transcript" /></>}
    </Box>
  </Box>;
}

/** Disclosure arrow for a tree node; the owning button carries aria-expanded, so the glyph is decorative. */
function Chevron({ open }: { open: boolean }) {
  return <Box component="span" aria-hidden="true" data-chevron={open ? "open" : "closed"}
    sx={{ display: "inline-flex", alignItems: "center", justifyContent: "center", width: 16, height: 16, flexShrink: 0, mr: 0.5, transform: open ? "rotate(90deg)" : "none", transition: "transform 120ms" }}>
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round"><path d="M9 5l7 7-7 7" /></svg>
  </Box>;
}
/** A menu entry for an action that is only allowed inside the device job window; mirrors JobButton. */
function JobMenuItem({ disabled, children, ...props }: MenuItemProps) {
  const window = useJobWindow();
  const usable = jobWindowUsable(window);
  return <MenuItem {...props} disabled={disabled || !usable}>{children}{!usable && window.label && ` · ${window.label}`}</MenuItem>;
}
/** The per-source / per-domain collection actions behind one compact trigger, so they do not crowd the tree. */
function CollectMenu({ name, disabled, onCollect }: { name: string; disabled: boolean; onCollect: (mode: PolicyCollectionMode) => void }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  // Built on the first open: the tree carries one of these per source and per domain.
  const [built, setBuilt] = useState(false);
  const run = (mode: PolicyCollectionMode) => { setAnchor(null); onCollect(mode); };
  return <>
    <IconButton size="small" aria-label={`Collection actions for ${name}`} aria-haspopup="menu" aria-expanded={anchor ? true : undefined}
      onClick={event => { setBuilt(true); setAnchor(event.currentTarget); }} sx={{ ml: "auto", flexShrink: 0 }}><Icon name="more" size={18} /></IconButton>
    {built && <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)} MenuListProps={{ "aria-label": `Collection actions for ${name}` }}>
      <JobMenuItem disabled={disabled} onClick={() => run("CHANGED_ONLY")}>Collect changes</JobMenuItem>
      <JobMenuItem disabled={disabled} onClick={() => run("FULL")}>Full refresh (incl. hit counts)</JobMenuItem>
    </Menu>}
  </>;
}
/** Batch actions for the ticked policies behind one trigger; every action stays reachable, none takes a row of the narrow tree pane. */
function SelectionMenu({ canCollect, collectDisabled, exporting, nothingSelected, onCollect, onExport }:
  { canCollect: boolean; collectDisabled: boolean; exporting: boolean; nothingSelected: boolean; onCollect: () => void; onExport: () => void }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  return <>
    <Button size="small" aria-label="Selection actions" aria-haspopup="menu" aria-expanded={anchor ? true : undefined}
      onClick={event => setAnchor(event.currentTarget)} endIcon={<Box component="span" aria-hidden="true" sx={{ fontSize: 10 }}>▾</Box>}>Actions</Button>
    <Menu anchorEl={anchor} open={!!anchor} onClose={() => setAnchor(null)} MenuListProps={{ "aria-label": "Selection actions" }}>
      {canCollect && <JobMenuItem disabled={collectDisabled} title="PAN collects the source; CP collects selected domains sequentially"
        onClick={() => { setAnchor(null); onCollect(); }}>Collect selected</JobMenuItem>}
      <MenuItem disabled={exporting || nothingSelected} onClick={() => { setAnchor(null); onExport(); }}>Export selected rules (CSV)</MenuItem>
    </Menu>
  </>;
}
/** One stored container (Panorama device group / MDS domain) as the summary table shows it; built from the catalog already loaded. */
export interface ContainerSummary {
  key: string; sourceId: string; sourceName: string; vendor: string; containerId: string; containerName: string;
  /** The rules of the container's policies by rulebase (access and NAT apart); undefined while any policy has no such counts. */
  policyIds: string[]; counts?: RuleCountTotals; gateways: string[]; collectedAt: string;
  /** The management server's reported sync state of every (package, target) pair, raw (UNKNOWN when it made no claim). */
  syncStates?: string[];
  /** How many of the container's policies the manager no longer delivers. */
  notDelivered?: number;
}
export function summarizeContainers(policies: readonly PolicyMetadata[]): ContainerSummary[] {
  const groups = new Map<string, PolicyMetadata[]>();
  policies.forEach(p => {
    const key = JSON.stringify([p.sourceId, p.containerId]);
    groups.set(key, [...(groups.get(key) ?? []), p]);
  });
  return [...groups.entries()].map(([key, items]) => {
    const stamps = items.map(p => Date.parse(p.collectedAt)).filter(Number.isFinite);
    const gateways = [...new Map(items.flatMap(p => p.targets).map(t => [t.deviceId, displayName(t.name, "Device")])).values()];
    return { key, sourceId: items[0].sourceId, sourceName: items[0].sourceName, vendor: items[0].vendor, containerId: items[0].containerId,
      containerName: items[0].containerName, policyIds: items.map(p => p.id), gateways,
      syncStates: items.flatMap(p => p.targets.map(t => t.syncStatus)),
      counts: sumRuleCounts(items),
      notDelivered: items.filter(p => p.delivery === "NOT_DELIVERED").length,
      collectedAt: stamps.length ? new Date(Math.max(...stamps)).toISOString() : "" };
  });
}
const GATEWAYS_SHOWN = 3;
/** Up to this many assigned gateways sit inline in the scope bar; more collapse into an `N gateways` pill. */
const GATEWAYS_INLINE = 3;
const vendorLabel = (vendor: string) => vendor === "PAN" ? "Panorama" : vendor === "CP" ? "MDS" : vendor === "ASA" ? "Cisco ASA" : vendor === "FGT" ? "FortiGate" : "Management server";

type PolicyTab = "Rules & Containers" | "Objects" | "Policy Insights" | "Rule improvements";
/** The part of the address that says which package and which Insights view are open. */
const readInsightsAddress = () => ({ policy_id: urlParam("policy_id") ?? "", queue: urlParam("queue") ?? "", insightRule: urlParam("insightRule") ?? "", insightShow: urlParam("insightShow") ?? "", broadAction: urlParam("broadAction") ?? "" });
/**
 * The four tabs in their two kinds (UI review 2026-11-05, C2; Argon R-16; module structure step 8b): browse the stored policy (the
 * rules, with the containers and their installation, and the objects, searchable across containers) and judge it (insights, with the
 * fleet summary until one container is open). Hygiene is merged into Insights (PO 2026-12-09, design section 9 item 3): `?tab=hygiene`
 * lands on Insights, one screen with one count per finding. The fifth tab, Changes, is not lost: it is Changes and install >
 * Policy rule revisions (`/m/policy/changes?view=policy`), and `?tab=changes` is rewritten there for good, the open policy kept.
 * The seven tabs of the 2026-10-18 layout are not lost either: Installation is a column and a section of Rules & Containers,
 * Lookup is Trace > Policy rule lookup (reached from the "Search in this policy" link), and Offline analysis is Rule object
 * usage, a screen of its own. `?tab=` takes the slug of a tab; the old slugs are rewritten in `legacyRoutes`.
 */
export const POLICY_TAB_GROUPS: ReadonlyArray<{ readonly group: string; readonly tabs: readonly PolicyTab[] }> = [
  { group: "Browse", tabs: ["Rules & Containers", "Objects"] },
  { group: "Judge", tabs: ["Policy Insights", "Rule improvements"] },
];
const POLICY_TAB_SLUG: Readonly<Record<PolicyTab, string>> = { "Rules & Containers": "rules", Objects: "objects", "Policy Insights": "insights", "Rule improvements": "improvements" };
export function policyTabFromSlug(slug: string | null, queue: string | null = null): PolicyTab {
  // The old addresses: the Rule decisions view of Insights (and `plan`) is Rule improvements; Hygiene and `findings` are Policy Insights.
  if (slug === "insights" && queue === "decisions" || slug === "plan") return "Rule improvements";
  if (slug === "findings" || slug === "hygiene") return "Policy Insights";
  return (Object.entries(POLICY_TAB_SLUG).find(([, value]) => value === slug)?.[0] as PolicyTab | undefined) ?? "Rules & Containers";
}

/**
 * The one-line headline under the title (review §4.3): `59 containers · 2 sources · 69,000 rules · newest snapshot 4 h
 * ago · oldest 29 d ago`, from the catalog the screen already loads. The rule counts are the access and the NAT rules apart, and UNKNOWN while any stored policy
 * has no count by rulebase; the age is UNKNOWN when nothing carries a collection time. The newest snapshot's age alone
 * would hide the stale ones, so the oldest is named whenever it is more than a day behind. Nothing here is invented.
 */
export function policyHeadline(input: { readonly catalog: readonly PolicyMetadata[]; readonly sources: number; readonly loading: boolean; readonly now: Date }): string {
  if (input.loading && input.catalog.length === 0) return "Reading stored policy snapshots…";
  const containers = summarizeContainers(input.catalog);
  // Access rules and NAT rules are two counts, never one total (PO 2026-12-09, section 9 item 4); UNKNOWN while a policy has no counts by rulebase.
  const rules = ruleCountsText(sumRuleCounts(input.catalog), { inheritedNote: true });
  const stamps = input.catalog.map(p => Date.parse(p.collectedAt)).filter(Number.isFinite);
  if (!stamps.length) return `${plural(containers.length, "container")} · ${plural(input.sources, "source")} · ${rules} · collected UNKNOWN`;
  const newest = Math.max(...stamps), oldest = Math.min(...stamps);
  const age = relativeAge(new Date(newest).toISOString(), input.now);
  const spread = newest - oldest > 86_400_000 ? ` · oldest ${relativeAge(new Date(oldest).toISOString(), input.now)}` : "";
  return `${plural(containers.length, "container")} · ${plural(input.sources, "source")} · ${rules} · newest snapshot ${age}${spread}`;
}
/** The oldest collection time among the policies given (ISO), or undefined when none carries one: a container is as fresh as its stalest package. */
export function oldestCollectedAt(policies: readonly Pick<PolicyMetadata, "collectedAt">[]): string | undefined {
  const stamps = policies.map(p => Date.parse(p.collectedAt)).filter(Number.isFinite);
  return stamps.length ? new Date(Math.min(...stamps)).toISOString() : undefined;
}
/**
 * The tree's snapshot dot, coloured by the snapshot's age against the refresh schedule (neutral within a day, amber past
 * it, grey without a collection time) instead of a fixed green that read "current" on an age. The accessible name
 * carries the state; the hover carries the collected sentence.
 */
export function snapshotDot(collectedAt: string | null | undefined, now: Date, thresholds: FreshnessThresholds = DEFAULT_FRESHNESS_THRESHOLDS): { color: string; state: FreshnessState; label: string; title: string } {
  const fresh = snapshotFreshness(collectedAt, now, thresholds);
  const staleWord = thresholds.staleHours === 24 ? "a day" : `${thresholds.staleHours} h`;
  const oldWord = thresholds.oldDays === 7 ? "a week" : thresholds.oldDays === 1 ? "a day" : `${thresholds.oldDays} days`;
  const word = fresh.state === "fresh" ? "current" : fresh.state === "stale" ? `older than ${staleWord}` : fresh.state === "old" ? `older than ${oldWord}` : "age unknown";
  return { color: freshnessColor(fresh.state) ?? m3.neutralInk, state: fresh.state, label: `Stored snapshot · ${word}`, title: fresh.label };
}
/** The container table's columns and their share of the width at 1440; the count columns keep their whole header (access and NAT rules apart). */
const CONTAINER_COLUMNS: ReadonlyArray<readonly [string, string]> = [
  ["Container", "16%"], ["Source", "13%"], ["Policies", "7%"], ["Access rules", "9%"], ["NAT rules", "8%"], ["Installation targets", "21%"], ["Installation status", "12%"], ["Last collected", "9%"], ["", "5%"],
];
function ContainerSummaryTable({ rows, sourceCount, now, open }: { rows: ContainerSummary[]; sourceCount: number; now: Date; open: (row: ContainerSummary) => void }) {
  const thresholds = useFreshnessThresholds();
  return <Box component="section" aria-label="Stored policy containers">
    <Typography variant="body2" sx={{ color: m3.onSurfaceVar, mb: 1 }}>
      {plural(rows.length, "stored container")} from {plural(sourceCount, "source")}. Open one to browse its rules; nothing is collected from here.
    </Typography>
    <Box sx={{ overflowX: "auto" }}>
      {/* Fixed layout with whole header words (post-release review 2026-10-20, N7): `POLICIES` and `RULES` no longer wrap
          mid-word; a long container or gateway value wraps inside its own cell instead of squeezing the count columns. */}
      <Table size="small" aria-label="Stored policy containers" sx={{ tableLayout: "fixed", minWidth: 880, "& td, & th": { px: 1, py: 0.75, overflowWrap: "anywhere" }, "& th": { whiteSpace: "nowrap" } }}>
        <colgroup>{CONTAINER_COLUMNS.map(([, width], index) => <col key={index} style={{ width }} />)}</colgroup>
        <TableHead><TableRow>
          {CONTAINER_COLUMNS.map(([label], index) => <TableCell key={index} scope="col">{label}</TableCell>)}
        </TableRow></TableHead>
        <TableBody>
          {rows.map(row => {
            const name = displayName(row.containerName, "Policy container");
            const fresh = snapshotFreshness(row.collectedAt, now, thresholds);
            return <TableRow key={row.key} hover>
              <TableCell scope="row">{name}</TableCell>
              <TableCell>{displayName(row.sourceName, "Management server")}<Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{vendorLabel(row.vendor)}</Typography></TableCell>
              <TableCell>{row.policyIds.length}
                {!!row.notDelivered && <Typography variant="caption" display="block" sx={{ color: m3.warningInk }}>{row.notDelivered} no longer delivered by the manager</Typography>}</TableCell>
              <TableCell>{row.counts ? row.counts.access.toLocaleString("en-US") : "UNKNOWN"}
                {row.counts && row.counts.inheritedAccess > 0 && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{row.counts.inheritedAccess.toLocaleString("en-US")} inherited</Typography>}</TableCell>
              <TableCell>{row.counts ? row.counts.nat.toLocaleString("en-US") : "UNKNOWN"}
                {row.counts && row.counts.inheritedNat > 0 && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{row.counts.inheritedNat.toLocaleString("en-US")} inherited</Typography>}</TableCell>
              <TableCell>{row.gateways.length === 0 ? "Unassigned"
                : <LazyTooltip title={row.gateways.join(", ")}><span>{row.gateways.slice(0, GATEWAYS_SHOWN).map((g, i) => <Box component="span" key={g + i} sx={{ whiteSpace: "nowrap", display: "inline-block" }}>{g}{i < Math.min(row.gateways.length, GATEWAYS_SHOWN) - 1 ? ", " : ""}</Box>)}{row.gateways.length > GATEWAYS_SHOWN ? ` +${row.gateways.length - GATEWAYS_SHOWN} more` : ""}</span></LazyTooltip>}</TableCell>
              {/* Installation as a column with its status (UI review 2026-11-05, C2): what the management server reports per
                  target, in one line; a target it made no claim about is "not reported", never a fault of the target. */}
              <TableCell>{(() => { const status = installationSummary(row.vendor, row.syncStates ?? []);
                return <LazyTooltip title={status.reason}><Box component="span" data-installation={status.tone} sx={{ color: m3.onSurfaceVar }}>
                  {status.text.split(" · ").map((part, idx) => {
                    const outMatch = /^(\d+\s+)(out of sync)$/i.exec(part);
                    return <Fragment key={idx}>{idx > 0 ? " · " : ""}{outMatch
                      ? <>{outMatch[1]}<Box component="span" data-installation-word="out-of-sync" sx={{ color: m3.warningInk, fontWeight: 600 }}>{outMatch[2]}</Box></>
                      : part}</Fragment>;
                  })}
                </Box></LazyTooltip>; })()}</TableCell>
              {/* The age in freshness ink: a snapshot the refresh has not touched for a day, or a week, is visible before it is opened. */}
              <TableCell title={row.collectedAt ? `${row.collectedAt} · ${fresh.reason}` : undefined}>
                <Box component="span" data-freshness={fresh.state} sx={{ color: freshnessColor(fresh.state), fontWeight: fresh.state === "old" ? 600 : undefined }}>
                  {row.collectedAt ? relativeAge(row.collectedAt, now) : "UNKNOWN"}</Box></TableCell>
              <TableCell align="right"><Button size="small" aria-label={`Open ${name}`} onClick={() => open(row)}>Open</Button></TableCell>
            </TableRow>;
          })}
        </TableBody>
      </Table>
    </Box>
  </Box>;
}

export function PolicyScreen({ preview = false }: { preview?: boolean }) {
  const [catalog, setCatalog] = useState<PolicyMetadata[]>([]);
  const [distinctRules, setDistinctRules] = useState<PolicyDistinctRules | undefined>(undefined);
  const [sources, setSources] = useState<PolicyCollectionSource[]>([]);
  const [expandedSources, setExpandedSources] = useState<Set<string>>(new Set());
  const [expandedContainers, setExpandedContainers] = useState<Set<string>>(new Set());
  const [loadingTree, setLoadingTree] = useState(false);
  const firstSourceOpened = useRef(false);
  const [jobs, setJobs] = useState<(PolicyCollectionStatus & { sourceId: string })[]>([]);
  const [targets, setTargets] = useState<PolicyTarget[]>([]);
  const [scrollTop, setScrollTop] = useState(0);
  const [viewport, setViewport] = useState(0);
  const [stickyTop, setStickyTop] = useState(0);
  const content = useRef<HTMLElement>(null), rulebase = useRef<HTMLDivElement>(null), ruleToolbar = useRef<HTMLDivElement>(null);
  const [treeSearch, setTreeSearch] = useState("");
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [selectedRules, setSelectedRules] = useState<Set<string>>(new Set());
  const [selectingRules, setSelectingRules] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [ruleExport, setRuleExport] = useState<{ busy: boolean; note: string }>({ busy: false, note: "" });
  /** One choice for both downloads: object names only, or names and what the objects contain. */
  const [exportContents, setExportContents] = useState(false);
  const [allExport, setAllExport] = useState<{ busy: boolean; note: string }>({ busy: false, note: "" });
  /** The running download of all policies: cancels it, and refuses a second press before the button is redrawn. */
  const allExportAbort = useRef<AbortController | null>(null);
  useEffect(() => () => allExportAbort.current?.abort(), []);
  const [bulkQueue, setBulkQueue] = useState<{ source: string; domain: string }[]>([]);
  const [canCollect, setCanCollect] = useState(false);
  const [canCancel, setCanCancel] = useState(false);
  const [cancelling, setCancelling] = useState<string[]>([]);
  const [liveJobId, setLiveJobId] = useState<string | null>(null);
  const [eligibleSources, setEligibleSources] = useState<Set<string>>(new Set());
  const [collecting, setCollecting] = useState(false);
  const [collectionStatus, setCollectionStatus] = useState("");
  const [selected, setSelected] = useState(() => new URLSearchParams(window.location.search).get("policy_id") ?? "");
  const [device, setDevice] = useState(() => new URLSearchParams(window.location.search).get("device_id") ?? "");
  const [tab, setTabState] = useState<PolicyTab>(() => policyTabFromSlug(urlParam("tab"), urlParam("queue")));
  useUrlParamSync("tab", useCallback((next: string | null) => setTabState(policyTabFromSlug(next, urlParam("queue"))), []));
  // The last package and Insights view this screen knows of. Its own writes go through writeAddress, so a later difference between this
  // and the address is a navigation from outside (a count link, Back, Forward) that the screen has to follow.
  const address = useRef(readInsightsAddress());
  const writeAddress = useCallback((changes: Record<string, string | null>) => {
    for (const key of Object.keys(address.current) as (keyof typeof address.current)[]) if (key in changes) address.current[key] = changes[key] ?? "";
    writeUrlParams(changes);
  }, []);
  // The Insights queue and rule filter are part of the address too (`queue=`, `insightRule=`, `insightShow=`); an unknown value is ignored, the tab opens on all insights.
  const [insightsQueue, setInsightsStart] = useState(() => parseInsightsQueue(urlParam("queue")));
  // Bumped when a link opens Insights on a queue or a rule, so the tab opens afresh on it.
  const [insightsOpens, setInsightsOpens] = useState(0);
  const [insightsRuleKey, setRuleKeyStart] = useState(() => parseInsightRuleKey(urlParam("insightRule")));
  const [insightsShow, setShowStart] = useState(() => parseInsightsShow(urlParam("insightShow")));
  const [insightsBroadAction, setBroadActionStart] = useState(() => parseBroadAction(urlParam("broadAction")));
  // The tab is part of the address (a shared link opens on it); replaced, never pushed.
  const setTab = useCallback((next: PolicyTab) => {
    setTabState(next);
    if (next !== "Policy Insights") { setInsightsStart("all"); setRuleKeyStart(""); setShowStart(""); setBroadActionStart("all"); }
    writeAddress({ tab: next === "Rules & Containers" ? null : POLICY_TAB_SLUG[next],
      ...(next !== "Policy Insights" ? { queue: null, insightRule: null, insightShow: null, broadAction: null } : urlParam("queue") === "decisions" ? { queue: null } : {}) });
  }, [writeAddress]);
  const setInsightsQueue = useCallback((next: string) => {
    setInsightsStart(parseInsightsQueue(next)); setShowStart("");
    if (next !== "broad") setBroadActionStart("all");
    writeAddress({ queue: next === "all" ? null : next, insightShow: null, ...(next === "broad" ? {} : { broadAction: null }) });
  }, [writeAddress]);
  const setInsightsBroadAction = useCallback((next: BroadActionFilter) => {
    setBroadActionStart(next); writeAddress({ broadAction: next === "all" ? null : next });
  }, [writeAddress]);
  const setInsightsRuleKey = useCallback((next: string) => { setRuleKeyStart(next); writeAddress({ insightRule: next === "" ? null : next }); }, [writeAddress]);
  const [installationOpen, setInstallationOpen] = useState(false);
  const [pickerOpen, setPickerOpen] = useState(false), [gatewaysOpen, setGatewaysOpen] = useState(false);
  const pickerAnchor = useRef<HTMLButtonElement>(null), gatewayAnchor = useRef<HTMLButtonElement>(null);
  const [usageChoice, setUsage] = useState<UsagePreset>("");
  // The unused threshold: the stored setting, read once per Policy screen; the "Days without hits" field overrides it for the custom preset.
  // The snapshot freshness thresholds come from the same single read (the container list needs them before any policy is open, so the read starts on mount).
  const scheduleRead = usePolicyScheduleRead(true);
  const unusedSetting = scheduleRead.unused, unusedDays = unusedSetting.days, freshnessSetting = scheduleRead.freshness;
  const [hitDaysOverride, setHitDays] = useState<number | null>(null);
  const hitDays = hitDaysOverride ?? unusedDays;
  /** A rule's finding link: Insights opens on the queue that holds that finding class (shadowed and conflict are one queue). */
  const openFinding = useCallback((findingClass: string) => {
    const queue = insightsQueueForFinding(findingClass);
    setInsightsStart(queue); setRuleKeyStart(""); setShowStart(""); setBroadActionStart("all"); setInsightsOpens(n => n + 1);
    writeAddress({ queue: queue === "all" ? null : queue, insightRule: null, insightShow: null, broadAction: null });
    setTab("Policy Insights"); setDrawer(null); drawerRequest.current++;
  }, [setTab]);
  /** The next step of a rule to disable in Rule improvements: Policy Insights opens on the queue that holds its finding, narrowed to the rule. */
  const openRuleInQueue = useCallback((queue: DisableQueue, ruleId: string) => {
    setInsightsStart(queue); setRuleKeyStart(ruleId); setShowStart(""); setBroadActionStart("all"); setInsightsOpens(n => n + 1);
    writeAddress({ queue, insightRule: ruleId, insightShow: null, broadAction: null });
    setTab("Policy Insights");
  }, [setTab, writeAddress]);
  // The rules ticked in Rule improvements; held here so that a look at another tab keeps them, dropped with the policy.
  const [planPicks, setPlanPicks] = useState<PlanPicks>(NO_PICKS);
  useEffect(() => { setPlanPicks(previous => previous.policy && previous.policy !== selected ? NO_PICKS : previous); }, [selected]);
  const [page, setPage] = useState(0);
  const resetPage = useCallback(() => setPage(0), []);
  const ruleSort = useServerTableSort({ onChange: resetPage });
  const ruleSortKey = ruleSort.sort?.key ?? "";
  const ruleSortOrder = ruleSort.sort?.direction ?? "";
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [data, setData] = useState<PolicyPage | null>(null);
  // How far ahead the server counts a schedule end as expiring: the horizon of the last rules page (14 until a page says otherwise).
  const scheduleHorizon = expiringHorizonDays(data);
  // Log evidence of the visible page (the usage ledger), read after the page renders; never blocks the table.
  const pageRuleIds = useMemo(() => data ? data.sections.flatMap(section => section.rules.map(rule => rule.id)) : [], [data]);
  const ruleLedger = useRuleLedger(data?.metadata.id, pageRuleIds);
  // Cisco ASA and FortiGate hit counters are not read in this phase (PO 2026-11-14 decision 7): no usage preset can match, so none is ever sent for them.
  const usageVendor = selected ? (data?.metadata.id === selected ? data.metadata : catalog.find(policy => policy.id === selected))?.vendor : undefined;
  const hitsNotReadName = hitsNotReadVendorName(usageVendor);
  const usage: UsagePreset = hitsNotReadName ? "" : usageChoice;
  useEffect(() => { if (hitsNotReadName && usageChoice) setUsage(""); }, [hitsNotReadName, usageChoice]);
  // Cisco ASA and FortiGate time objects are not mapped yet: the server answers UNKNOWN for every rule, so no time preset is ever sent for them.
  const [scheduleChoice, setSchedule] = useState<SchedulePreset>("");
  const scheduleNotReadName = scheduleNotReadVendorName(usageVendor);
  const schedule: SchedulePreset = scheduleNotReadName ? "" : scheduleChoice;
  useEffect(() => { if (scheduleNotReadName && scheduleChoice) setSchedule(""); }, [scheduleNotReadName, scheduleChoice]);
  // The "Seen in logs" filter (usage ledger state): only for the vendors whose rules carry a ledger identity; ANDed to the other filters on the server.
  const [logChoice, setLogChoice] = useState<LogStateChoice>("");
  const ledgerVendor = hasRuleLedger(usageVendor);
  const logState = ledgerVendor ? logStateRequest(logChoice) : "";
  useEffect(() => { if (!ledgerVendor && logChoice) setLogChoice(""); }, [ledgerVendor, logChoice]);
  const [error, setError] = useState("");
  const [errorCode, setErrorCode] = useState("");
  const [revision, setRevision] = useState(0);
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const [drawer, setDrawer] = useState<{ rule?: PolicyRule; detail?: PolicyRuleDetail; days?: number; object?: PolicyObject; loading?: boolean; error?: string; errorCode?: string; history?: boolean } | null>(null);
  const drawerRequest = useRef(0);
  // The rules on screen: the same view of them read again must not take the table or an open rule away.
  const rulesView = useRef("");
  // The Insights tab is built again after the policies are read again, but not while its drawer is open.
  const [insightsHeld, setInsightsHeld] = useState(false);
  const [insightsRevision, setInsightsRevision] = useState(revision);
  if (!insightsHeld && insightsRevision !== revision) setInsightsRevision(revision);
  const policyRequest = useRef(0);
  // Follow the address while mounted: the count links of this same screen only change the address, and Back changes it again.
  useEffect(() => {
    const follow = () => {
      const next = readInsightsAddress(), previous = address.current;
      address.current = next;
      const policyChanged = next.policy_id !== previous.policy_id;
      if (!policyChanged && next.queue === previous.queue && next.insightRule === previous.insightRule && next.insightShow === previous.insightShow && next.broadAction === previous.broadAction) return;
      if (policyChanged) { setSelected(next.policy_id); setPage(0); setCollapsed(new Set()); setDrawer(null); drawerRequest.current++; }
      setInsightsStart(parseInsightsQueue(next.queue)); setRuleKeyStart(parseInsightRuleKey(next.insightRule)); setShowStart(parseInsightsShow(next.insightShow)); setBroadActionStart(parseBroadAction(next.broadAction));
      setInsightsOpens(n => n + 1);
    };
    window.addEventListener("popstate", follow);
    window.addEventListener(URL_CHANGE_EVENT, follow);
    return () => { window.removeEventListener("popstate", follow); window.removeEventListener(URL_CHANGE_EVENT, follow); };
  }, []);
  // A package picked on the screen replaces the one the address still names, so a reload or a shared link opens what is shown.
  useEffect(() => {
    if (!selected || !address.current.policy_id || address.current.policy_id === selected) return;
    setRuleKeyStart("");
    writeAddress({ policy_id: selected, insightRule: null });
  }, [selected, writeAddress]);
  useEffect(() => {
    if (preview) return;
    let active = true;
    setError("");
    setErrorCode("");
    setLoadingTree(true);
    Promise.all([listPolicySources(), listPolicies()]).then(([admission, stored]) => {
      if (!active) return;
      setCanCancel(admission.canCancel === true);
      const policies = stored.policies ?? [];
      const admitted = admission.sources ?? [];
      // Stored snapshots stay reachable even if their source is no longer eligible for collection.
      const allSources = new Map(admitted.map(source => [source.sourceId, source]));
      policies.forEach(policy => {
        if (!allSources.has(policy.sourceId)) allSources.set(policy.sourceId, {
          sourceId: policy.sourceId, sourceName: policy.sourceName, vendor: policy.vendor,
        });
      });
      setSources([...allSources.values()]);
      // Open the first source once so its containers are visible without hunting for the toggle; later refreshes keep the user's choice.
      const [first] = allSources.keys();
      if (first !== undefined && !firstSourceOpened.current) {
        firstSourceOpened.current = true;
        setExpandedSources(current => new Set(current).add(first));
      }
      setCatalog(policies);
      setDistinctRules(stored.distinctRules);
      setTargets(stored.devices ?? []);
      setCanCollect(admission.canCollect === true);
      setEligibleSources(new Set(admitted.map(source => source.sourceId)));
      setJobs(current => admitted.flatMap(source => {
        const job = source.collection;
        const previous = current.find(item => item.sourceId === source.sourceId);
        // An object-list read is not a policy read: it is shown while it runs and never stays as the source's last one.
        if (!job) return previous && previous.mode !== "OBJECTS" ? [previous] : [];
        // Preserve a terminal poll over a stale projection of the SAME job only.
        return [{ ...(previous?.jobId === job.jobId && !isRunning(previous) && isRunning(job) ? previous : job), sourceId: source.sourceId }];
      }));
    }).catch(error => { if (active) { setErrorCode(reportPolicyLoadError("snapshots", error)); setError(policyFailureText(error, "Policy snapshots could not be loaded.")); } })
      .finally(() => { if (active) setLoadingTree(false); });
    return () => { active = false; };
  }, [preview, revision]);
  useEffect(() => {
    const timer = window.setTimeout(() => { setQuery(search); setPage(0); }, 250);
    return () => window.clearTimeout(timer);
  }, [search]);
  const visible = useMemo(() => (catalog ?? []).filter(p => !device || p.targets.some(t => t.deviceId === device)), [catalog, device]);
  // Labels filter (`?labels=`): approved labels only. It narrows the picker's tree, the Insights fleet and the object search.
  const labelRead = useApprovedLabels();
  const [labelValues, setLabelValues] = useLabelFilter();
  const pickable = visible.filter(p => passesLabelFilter(labelRead, "POLICY", p.id, labelValues));
  const fetchPolicy = (p: number, q: string, hitFilter: string, days: number) =>
    logState ? getPolicy(selected, p, q, hitFilter, days, ruleSortKey, ruleSortOrder, logState)
      : ruleSortKey ? getPolicy(selected, p, q, hitFilter, days, ruleSortKey, ruleSortOrder) : getPolicy(selected, p, q, hitFilter, days);
  useEffect(() => {
    let active = true;
    policyRequest.current++;
    const view = JSON.stringify([selected, page, query, usage, schedule, hitDays, unusedDays, ruleSortKey, ruleSortOrder, logState]);
    const again = view === rulesView.current;
    rulesView.current = view;
    if (!again) { setScrollTop(0); if (content.current) content.current.scrollTop = 0; setData(null); }
    const open = again && drawer?.rule ? drawer.detail : undefined, openDays = drawer?.days;
    if (!open) { setDrawer(null); drawerRequest.current++; }
    else {
      const mine = drawerRequest.current;
      getPolicyRule(open.metadata.id, open.rule.id, openDays).then(detail => {
        if (active && mine === drawerRequest.current) setDrawer({ rule: detail.rule, detail, days: openDays });
      }).catch(error => { if (active && mine === drawerRequest.current && (error as { status?: number }).status === 404) setDrawer(null); });
    }
    setError(""); setErrorCode("");
    const request = rulesRequest(usage, hitDays, query, schedule, unusedDays);
    if (selected) fetchPolicy(page, request.q, request.hitFilter, request.days).then(result => {
      if (!result?.metadata || !Array.isArray(result.sections)) throw new Error("Empty policy response");
      if (active) setData(result);
    })
      // A failed read of the same rules keeps what is shown, with the failure beside it; a policy that is gone takes it away.
      .catch(error => { if (active) { if ((error as { status?: number }).status === 404) setData(null); setErrorCode(reportPolicyLoadError("rules", error)); setError(policyFailureText(error, "Policy rules could not be loaded.")); } });
    return () => { active = false; };
  }, [selected, page, query, revision, usage, schedule, hitDays, unusedDays, ruleSortKey, ruleSortOrder, logState]);
  useEffect(() => () => { drawerRequest.current++; }, []);
  const scheduleMinute = Math.floor(now.getTime() / 60000);
  // Refresh derived schedule status from stored evidence; never triggers collection.
  useEffect(() => {
    if (!selected || !data) return;
    const request = policyRequest.current; let active = true;
    const usageQuery = rulesRequest(usage, hitDays, query, schedule, unusedDays);
    fetchPolicy(page, usageQuery.q, usageQuery.hitFilter, usageQuery.days).then(result => {
      if (active && request === policyRequest.current) setData(result);
    }).catch(() => { /* Retain the last stored projection on a transient read failure. */ });
    return () => { active = false; };
  }, [scheduleMinute]);
  const objects = useMemo(() => new Map((data?.objects ?? []).map(o => [o.id, o])), [data]);
  // The content pane is the one scroll container: filters scroll away while the rule toolbar and column headers stick.
  // The rule table renders only rows inside the visible part of the pane, so pass it the pane's scroll window.
  const syncRuleWindow = () => {
    const pane = content.current, table = rulebase.current;
    if (!pane || !table) return;
    setScrollTop(Math.max(0, Math.round(pane.getBoundingClientRect().top - table.getBoundingClientRect().top)));
    setViewport(pane.clientHeight);
    setStickyTop(Math.max(0, (ruleToolbar.current?.offsetHeight ?? 0) - PANE_PADDING));
  };
  const hasData = data !== null;
  useEffect(() => {
    syncRuleWindow();
    window.addEventListener("resize", syncRuleWindow);
    const toolbar = ruleToolbar.current, observer = toolbar && typeof ResizeObserver !== "undefined" ? new ResizeObserver(syncRuleWindow) : null;
    if (toolbar) observer?.observe(toolbar);
    return () => { window.removeEventListener("resize", syncRuleWindow); observer?.disconnect(); };
  }, [hasData, tab]);

  const ruleSelectionRequest = useRef(0);
  useEffect(() => { ruleSelectionRequest.current++; setSelectedRules(new Set()); }, [selected, query, revision, usage, schedule, hitDays, unusedDays, logState]);
  const selectAllRules = async (value: boolean) => {
    const request = ++ruleSelectionRequest.current;
    if (!value || !data) { setSelectedRules(new Set()); return; }
    setSelectingRules(true);
    try {
      const ids = new Set<string>();
      for (let index = 0; index * data.pageSize < data.total; index++) {
        const usageQuery = rulesRequest(usage, hitDays, query, schedule, unusedDays);
        const result = index === page ? data : await fetchPolicy(index, usageQuery.q, usageQuery.hitFilter, usageQuery.days);
        if (request !== ruleSelectionRequest.current) return;
        result.sections.forEach(section => section.rules.forEach(rule => ids.add(rule.id)));
      }
      setSelectedRules(ids);
    } catch { if (request === ruleSelectionRequest.current) setCollectionStatus("Rule selection could not be completed."); }
    finally { setSelectingRules(false); }
  };
  const openObject = async (id: string, policy = selected) => {
    const request = ++drawerRequest.current;
    setDrawer({ loading: true });
    try {
      const result = await getPolicyObject(id, policy);
      if (!result?.object) throw new Error("Invalid object response");
      if (request === drawerRequest.current) setDrawer({ object: result.object });
    }
    catch (error) { if (request === drawerRequest.current) setDrawer({ error: policyFailureText(error, "Object details could not be loaded."), errorCode: reportPolicyLoadError("object", error) }); }
  };
  // A deep link (`?screen=policy&policy_id=<id>&rule=<id>`, from Trace and Changes) opens the rule once its policy is selected.
  const [lookupRule, setLookupRule] = useState<{ policy: string; rule: string } | null>(() => {
    const params = new URLSearchParams(window.location.search);
    const policy = params.get("policy_id"), rule = params.get("rule");
    return policy && rule ? { policy, rule } : null;
  });
  const openRuleId = async (id: string, days = unusedDays, policy = selected) => {
    const request = ++drawerRequest.current; setDrawer({ loading: true });
    try {
      const detail = await getPolicyRule(policy, id, days);
      if (request === drawerRequest.current) setDrawer({ rule: detail.rule, detail, days });
    } catch (error) { if (request === drawerRequest.current) setDrawer({ error: policyFailureText(error, "Rule details could not be loaded.") }); }
  };
  useEffect(() => {
    if (lookupRule && selected === lookupRule.policy && unusedSetting.loaded) {
      void openRuleId(lookupRule.rule, unusedDays, lookupRule.policy); setLookupRule(null);
    }
  }, [lookupRule, selected, unusedSetting.loaded]);
  const toggle = (set: Set<string>, id: string) => {
    const next = new Set(set); next.has(id) ? next.delete(id) : next.add(id); return next;
  };
  const expandSource = (source: string) => setExpandedSources(current => toggle(current, source));
  // Show a policy in the tree: open its source and container (never collapse), without changing the selection.
  const reveal = (policy: PolicyMetadata) => {
    setExpandedSources(current => new Set(current).add(policy.sourceId));
    setExpandedContainers(current => new Set(current).add(JSON.stringify([policy.sourceId, policy.containerId])));
  };
  const expandContainer = (key: string) => setExpandedContainers(current => toggle(current, key));
  const selectPolicies = (ids: string[], value: boolean) => setChecked(current => {
    const next = new Set(current); ids.forEach(id => value ? next.add(id) : next.delete(id)); return next;
  });
  const selection = (policies: PolicyMetadata[], name: string) => {
    const ids = policies.map(p => p.id), count = ids.filter(id => checked.has(id)).length;
    return <Checkbox size="small" checked={ids.length > 0 && count === ids.length} indeterminate={count > 0 && count < ids.length}
      disabled={ids.length === 0} inputProps={{ "aria-label": `Select ${name}` }} onChange={(_, value) => selectPolicies(ids, value)} sx={{ p: 0.5 }} />;
  };
  const selectedPolicies = catalog.filter(policy => checked.has(policy.id));
  const treeTerm = treeSearch.trim().toLowerCase();
  // The summary follows the same device scope and tree search as the tree, so the two never disagree.
  const summaries = useMemo(() => summarizeContainers(visible.filter(p => !treeTerm
    || [p.sourceName, p.containerName, p.name].some(text => text.toLowerCase().includes(treeTerm)))), [visible, treeTerm]);
  // The container rows with display names resolved, as every container list on this screen shows them.
  const policyRows = useMemo(() => summaries.map(row => ({ ...row, containerName: displayName(row.containerName, "Policy container"), sourceName: displayName(row.sourceName, "Management server") })), [summaries]);
  // The policy container rows of the given policies only (device scope and tree search kept): the Insights fleet under a label filter.
  const rowsOfPolicies = (policyIds: ReadonlySet<string>) => summarizeContainers(visible.filter(p => policyIds.has(p.id) && (!treeTerm
    || [p.sourceName, p.containerName, p.name].some(text => text.toLowerCase().includes(treeTerm)))))
    .map(row => ({ ...row, containerName: displayName(row.containerName, "Policy container"), sourceName: displayName(row.sourceName, "Management server") }));
  const openContainer = (row: ContainerSummary) => {
    const first = catalog.find(p => p.id === row.policyIds[0]);
    if (!first) return;
    reveal(first); setSelected(first.id); setPage(0); setCollapsed(new Set());
  };
  const selectedMetadata = catalog.find(policy => policy.id === selected);
  // The header reads the rules page's metadata when it has landed (it is the newer read) and the catalog's meanwhile.
  const headerMetadata = selected ? (data?.metadata.id === selected ? data.metadata : selectedMetadata) : undefined;
  const headerFreshness = headerMetadata ? snapshotFreshness(headerMetadata.collectedAt, now, freshnessSetting.thresholds) : null;
  const inventoryNote = inventoryAgeNote(headerMetadata?.inventoryProvenance);
  const [linkedDomain] = useState(() => {
    const params = new URLSearchParams(window.location.search);
    const sourceId = params.get("source_id"), containerId = params.get("container_id");
    return sourceId && containerId ? { sourceId, containerId } : null;
  });
  const objectMetadata = selectedMetadata ?? (linkedDomain ? {
    ...linkedDomain, id: "", sourceName: "", containerName: "", name: "", vendor: "CP",
    collectedAt: "", artefactRef: "", targets: [],
  } : null);
  /** The server's rules CSV of every selected policy (the file the one-policy export writes, unfiltered), joined into one download. */
  const exportSelected = async () => {
    if (selectedPolicies.length === 0) return;
    setExporting(true); setCollectionStatus("");
    try {
      const answers = [];
      for (const policy of selectedPolicies) {
        const { blob, capped } = await downloadPolicyRules(policy.id, "", "", unusedDays, "", "", "");
        answers.push({ blob, capped, text: await readBlobText(blob) });
      }
      const joined = joinRuleFiles(answers);
      if (!joined.ok) { setCollectionStatus("The files of the selected policies have different columns and were not merged."); return; }
      const url = URL.createObjectURL(answers.length === 1 ? answers[0].blob : new Blob([joined.text], { type: "text/csv;charset=utf-8" }));
      const anchor = document.createElement("a"); anchor.href = url; anchor.download = "selected-policy-rules.csv";
      anchor.click(); URL.revokeObjectURL(url);
      setCollectionStatus(`Exported ${joined.rows} rules.${joined.capped ? " A file holds only the first 20000 rules of a policy." : ""}`);
    } catch { setCollectionStatus("Rule export is temporarily unavailable. No file was created."); }
    finally { setExporting(false); }
  };
  /** The rules the table's query and filters match, as the server's CSV file (the same matching as the list, every page, at most 20000 rules). */
  const exportRules = async () => {
    if (!selected || ruleExport.busy) return;
    setRuleExport({ busy: true, note: "" });
    try {
      const request = rulesRequest(usage, hitDays, query, schedule, unusedDays);
      const { blob, capped, cut } = await downloadPolicyRules(selected, request.q, request.hitFilter, request.days, ruleSortKey, ruleSortOrder, logState, exportContents);
      const url = URL.createObjectURL(blob), anchor = document.createElement("a");
      anchor.href = url; anchor.download = "policy-rules.csv"; anchor.click(); URL.revokeObjectURL(url);
      setRuleExport({ busy: false, note: [capped ? "The file holds the first 20000 rules; narrow the query" : "",
        cut ? "Some contents cells were too long; each says how many members it left out" : ""].filter(Boolean).join(". ") });
    } catch (failure) { setRuleExport({ busy: false, note: policyFailureText(failure, "Rules CSV could not be exported.") }); }
  };
  /** The same rules as an Excel file, with the networks behind the policy's firewalls on a second sheet. */
  const exportRulesExcel = async () => {
    if (!selected || ruleExport.busy) return;
    setRuleExport({ busy: true, note: "" });
    try {
      const request = rulesRequest(usage, hitDays, query, schedule, unusedDays);
      const { blob, capped, cut, fileName } = await downloadPolicyRulesXlsx(selected, request.q, request.hitFilter, request.days, ruleSortKey, ruleSortOrder, logState, exportContents);
      const url = URL.createObjectURL(blob), anchor = document.createElement("a");
      anchor.href = url; anchor.download = fileName || `${(data?.metadata.name ?? "policy").replace(/[^A-Za-z0-9._-]+/g, "_")}-rules.xlsx`;
      anchor.click(); URL.revokeObjectURL(url);
      setRuleExport({ busy: false, note: [capped ? "The file holds the first 20000 rules; narrow the query" : "",
        cut ? "Some cells were too long and were cut" : ""].filter(Boolean).join(". ") });
    } catch (failure) { setRuleExport({ busy: false, note: policyFailureText(failure, "Rules Excel file could not be exported.") }); }
  };
  useEffect(() => { setRuleExport({ busy: false, note: "" }); }, [selected, query, usage, schedule, hitDays, unusedDays, logState]);
  /** Every stored policy in one ZIP file, made by the server. */
  const exportAll = async () => {
    if (allExportAbort.current) return;
    const abort = allExportAbort.current = new AbortController();
    setAllExport({ busy: true, note: "Preparing the file… 0 bytes received." });
    try {
      const url = URL.createObjectURL(await downloadAllPolicies(exportContents, abort.signal,
        received => setAllExport({ busy: true, note: `Preparing the file… ${formatBytes(received)} received.` }))), anchor = document.createElement("a");
      anchor.href = url; anchor.download = "policies.zip"; anchor.click(); URL.revokeObjectURL(url);
      setAllExport({ busy: false, note: "Downloaded. index.csv in the file lists every policy, including any that could not be read." });
    } catch (failure) {
      setAllExport({ busy: false, note: abort.signal.aborted ? "Download cancelled. Nothing was saved."
        : failure instanceof TypeError ? "The download stopped before the file was complete. Nothing was saved; try again."
        : policyFailureText(failure, "The policies could not be downloaded.") });
    } finally { allExportAbort.current = null; }
  };
  const contentChoice = (label: string) => <Select native size="small" value={exportContents ? "contents" : "names"}
    onChange={event => setExportContents(event.target.value === "contents")} inputProps={{ "aria-label": label }} sx={{ fontSize: 13 }}>
    <option value="names">names</option>
    <option value="contents">names and contents</option>
  </Select>;
  const activeJobs = jobs.filter(isRunning);
  const activeJobIds = activeJobs.map(job => job.jobId).join(",");
  useEffect(() => {
    if (!activeJobIds) return;
    const ids = activeJobIds.split(",");
    let active = true, delay = 5000, timer: number | undefined;
    const poll = async () => {
      if (!active || document.hidden) return;
      try {
        const statuses = await Promise.all(ids.map(id => getPolicyCollectionStatus(id)));
        if (!active) return;
        setJobs(current => current.map(job => ({ ...job, ...(statuses.find(status => status.jobId === job.jobId) ?? {}) })));
        if (statuses.some(status => !isRunning(status))) {
          setLoadingTree(true);
          setRevision(n => n + 1);
          return;
        }
      } catch { if (active) setCollectionStatus("Collection status is temporarily unavailable."); }
      delay = Math.min(delay * 2, 30000);
      if (active && !document.hidden) timer = window.setTimeout(() => void poll(), delay);
    };
    const visibility = () => {
      window.clearTimeout(timer);
      if (!document.hidden) timer = window.setTimeout(() => void poll(), delay);
    };
    visibility();
    document.addEventListener("visibilitychange", visibility);
    return () => { active = false; window.clearTimeout(timer); document.removeEventListener("visibilitychange", visibility); };
  }, [activeJobIds]);
  const collect = async (source: string, domain = "", mode: PolicyCollectionMode = "CHANGED_ONLY") => {
    setCollecting(true); setCollectionStatus("");
    try {
      const queued = await collectPolicies(source, domain, mode);
      setJobs(current => [...current.filter(job => job.sourceId !== source), { sourceId: source, jobId: queued.jobId, state: "REQUESTED", reason: "", step: 0, total: 0 }]);
    } catch { setBulkQueue([]); setCollectionStatus("Policy collection is temporarily unavailable. The source may be busy."); }
    finally { setCollecting(false); }
  };
  const cancel = async (id: string) => {
    setCancelling(current => [...current, id]);
    try {
      const status = await cancelJob(id);
      setJobs(current => current.map(job => job.jobId === id ? { ...job, ...status } : job));
    } catch {
      setCancelling(current => current.filter(job => job !== id));
      setCollectionStatus("Job cancellation could not be requested.");
    }
  };
  const collectMenu = (source: string, name: string, domain = "") => canCollect && eligibleSources.has(source)
    ? <CollectMenu name={name} disabled={collecting || activeJobs.length > 0 || bulkQueue.length > 0} onCollect={mode => void collect(source, domain, mode)} />
    : null;
  useEffect(() => {
    if (!canCollect || collecting || loadingTree || activeJobIds || !bulkQueue.length) return;
    const [next, ...rest] = bulkQueue; setBulkQueue(rest);
    void collect(next.source, next.domain);
  }, [bulkQueue, collecting, loadingTree, activeJobIds, canCollect]);
  const collectSelected = () => {
    const scopes = new Map<string, { source: string; domain: string }>();
    selectedPolicies.filter(p => eligibleSources.has(p.sourceId)).forEach(p => {
      const domain = p.vendor === "CP" ? p.containerId : "";
      scopes.set(JSON.stringify([p.sourceId, domain]), { source: p.sourceId, domain });
    });
    setBulkQueue([...scopes.values()]);
  };
  const close = () => { drawerRequest.current++; setDrawer(null); };
  const chooseDevice = (next: string) => {
    setDevice(next); setPage(0);
    const target = catalog.find(p => !next || p.targets.some(t => t.deviceId === next));
    if (target) reveal(target);
    setSelected(target?.id ?? "");
  };
  const pickerPolicy = headerMetadata ?? selectedMetadata;
  const pickerSource = pickerPolicy ? sources.find(source => source.sourceId === pickerPolicy.sourceId) : undefined;
  const pickerRules = pickerPolicy ? ruleCountsBrief(ruleCountsOf(pickerPolicy)) : undefined;
  const pickerLabel = pickerPolicy
    ? `${vendorLabel(pickerPolicy.vendor)} ${displayName(pickerSource?.sourceName, "Management server")} › ${displayName(pickerPolicy.containerName, "Policy container")} › ${displayName(pickerPolicy.name, "Policy")} · ${pickerRules} ▾`
    : "Choose policy ▾";
  const targetChip = (vendor: string, t: PolicyTarget) => {
    const sync = syncStatusWords(vendor as PolicyMetadata["vendor"], t.syncStatus);
    return <Tooltip key={t.deviceId} title={`${t.context ? `${t.context} · ` : ""}${sync.word} · ${sync.reason}${t.serial ? ` · Serial ${t.serial}` : ""}`}>
      <Chip size="small" variant="outlined" data-sync={sync.reported ? sync.tone : "not-reported"} label={<Stack direction="row" gap={0.75} alignItems="center"><span>{displayName(t.name, "Device")}</span>
        {/* A filled dot is a claim the management server made; a hollow one marks that no claim was made (CP). */}
        <Box component="span" aria-label={sync.word} sx={{ width: 6, height: 6, borderRadius: "50%", boxSizing: "border-box",
          bgcolor: !sync.reported ? "transparent" : sync.tone === "good" ? m3.success : sync.tone === "warn" ? m3.warning : m3.outline, border: sync.reported ? undefined : `1px solid ${m3.outline}` }} /></Stack>} /></Tooltip>;
  };
  return <UnusedDaysContext.Provider value={unusedSetting}><SnapshotFreshnessContext.Provider value={freshnessSetting}><ScreenRoot screenType="list">
    {/* The height is what the shell leaves under its bars and inside the page padding, so no number is guessed here. The inner box is out of flow: a long
        list must not stretch the page. In a short window it returns to the flow and the page scrolls instead. */}
    <Box sx={{ flex: 1, minHeight: 0, position: "relative" }}>
    <Box sx={{ position: "absolute", inset: 0, display: "flex", flexDirection: "column", [SHORT_WINDOW]: { position: "static" } }}>
    <ScopeBar label="Policy scope"
      scope={<>
        <Typography variant="h2" sx={{ fontSize: 20, lineHeight: "28px", fontWeight: 500, m: 0 }}>Policy</Typography>
        <Button ref={pickerAnchor} variant="outlined" size="small" aria-haspopup="dialog" aria-expanded={pickerOpen} onClick={() => setPickerOpen(open => !open)}
          onKeyDown={event => { if (event.key === "Escape" && pickerOpen) setPickerOpen(false); }}
          sx={{ textTransform: "none", maxWidth: { xs: 280, lg: 560 }, justifyContent: "flex-start", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>
          {pickerLabel}
        </Button>
      </>}
      facts={<>
        {!headerMetadata && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{policyHeadline({ catalog, sources: sources.length, loading: loadingTree, now })}</Typography>}
        {/* The distinct rules per management server, beside the stored per-rulebase counts: the stored total adds a shared rule once per package. */}
        {!headerMetadata && !loadingTree && <Box component="section" aria-label="Distinct rules per management server" sx={{ display: "flex", flexDirection: "column" }}>
          {distinctRuleLines(distinctRules, now).map(line => <Box key={line.vendor || "all"}>
            <Typography variant="caption" component="p" sx={{ color: m3.onSurfaceVar, m: 0 }}>{line.text}</Typography>
            {line.shared && <Typography variant="caption" component="p" sx={{ color: m3.onSurfaceVar, m: 0 }}>{SHARED_RULES_SENTENCE}</Typography>}
          </Box>)}
        </Box>}
        {headerMetadata && <Box component="section" aria-label="Snapshot" sx={{ display: "contents" }}>
          {data?.policyKind === "LOCAL_FIREWALL" && <Chip size="small" label="local firewall policy" />}
          <SnapshotFreshnessChip at={headerMetadata.collectedAt} now={now} sentence={false} />
          {headerMetadata.deliveryNote && <Typography role="status" variant="caption" sx={{ color: m3.warningInk, fontWeight: 600 }}>{headerMetadata.deliveryNote}</Typography>}
          {headerFreshness && (headerFreshness.state === "stale" || headerFreshness.state === "old")
            && <Typography role="status" variant="caption" sx={{ color: freshnessColor(headerFreshness.state), fontWeight: 500 }}>{headerFreshness.reason}</Typography>}
          {headerMetadata.targets.length === 0 ? <Chip size="small" label="Unassigned" />
            : headerMetadata.targets.length <= GATEWAYS_INLINE ? headerMetadata.targets.map(t => targetChip(headerMetadata.vendor, t))
            : <Button ref={gatewayAnchor} size="small" variant="outlined" aria-haspopup="dialog" aria-expanded={gatewaysOpen} onClick={() => setGatewaysOpen(true)}
                sx={{ textTransform: "none", borderRadius: "16px" }}>{headerMetadata.targets.length} gateways</Button>}
          <Chip size="small" variant="outlined" label={data?.policyKind === "LOCAL_FIREWALL" ? "Stored local config · not runtime" : "Management intent · not runtime"}
            title={data?.policyKind === "LOCAL_FIREWALL" ? "Stored local configuration; runtime enforcement is not inferred." : "Management intent; installation and runtime enforcement are not inferred."} />
        </Box>}
        {device && <Chip size="small" label={`Device: ${displayName(targets.find(t => t.deviceId === device)?.name, "Requested device")}`}
          onDelete={() => chooseDevice("")} deleteIcon={<span aria-label="Clear device filter" role="img">×</span>} />}
        {/* Lookup is Trace > Policy rule lookup (C2/C3); this link opens it scoped to the policy open here. */}
        {selected && <Button size="small" variant="outlined" component="a" href={lookupInPolicyHref(selected)} sx={{ textTransform: "none", borderRadius: "16px" }}
          title="Opens Trace, policy rule lookup, scoped to this policy">Search in this policy</Button>}
        {/* The old fifth Changes tab is Changes and install > Policy rule revisions (step 8b); this link opens it scoped to the policy open here. */}
        {selected && <Button size="small" variant="outlined" component="a" href={policyRevisionsHref(selected)} sx={{ textTransform: "none", borderRadius: "16px" }}
          title="Opens Changes and install, policy rule revisions, scoped to this policy">Rule revisions</Button>}
        {!preview && <Tooltip title="Refresh snapshots"><IconButton aria-label="Refresh snapshots" onClick={() => setRevision(n => n + 1)}><Box component="span" aria-hidden="true" sx={{ fontSize: 26, lineHeight: 1 }}>↻</Box></IconButton></Tooltip>}
      </>} />
    {!preview && <ManagerReadsNotice />}
    {/* Said once for the whole screen, next to the other default-threshold notes: the chips and counts below use 24 h / 7 d because the stored setting could not be read. */}
    {freshnessSetting.loaded && freshnessSetting.isDefault && <Typography role="status" variant="caption" data-testid="freshness-default-note" sx={{ color: m3.onSurfaceVar, px: 1, pt: 0.5 }}>{DEFAULT_FRESHNESS_NOTE}</Typography>}
    {headerMetadata && headerMetadata.targets.length > GATEWAYS_INLINE && <Popover open={gatewaysOpen} anchorEl={gatewayAnchor.current} onClose={() => setGatewaysOpen(false)} anchorOrigin={{ vertical: "bottom", horizontal: "left" }}>
      <Stack aria-label="Assigned gateways" role="group" gap={0.75} sx={{ p: 2, maxWidth: 420 }}>
        <Typography variant="subtitle2">Assigned to · {headerMetadata.targets.length} gateways</Typography>
        {headerMetadata.targets.map(t => targetChip(headerMetadata.vendor, t))}
      </Stack>
    </Popover>}
    {/* A non-modal disclosure (not a Popover): the screen behind stays readable and reachable while the picker is open. */}
    <Popper open={pickerOpen} anchorEl={pickerAnchor.current} placement="bottom-start" sx={{ zIndex: theme => theme.zIndex.modal }}>
     <ClickAwayListener onClickAway={event => { if (!pickerAnchor.current?.contains(event.target as Node)) setPickerOpen(false); }}>
      <Paper elevation={8} onKeyDown={event => { if (event.key === "Escape") { setPickerOpen(false); pickerAnchor.current?.focus(); } }}
        sx={{ width: 420, maxWidth: "calc(100vw - 32px)", maxHeight: "calc(100vh - 140px)", overflowY: "auto", borderRadius: 3 }}>
      <Box component="nav" aria-label="Management policies" sx={{ p: 2, minWidth: 0, overflowWrap: "anywhere" }}>
        <Typography variant="subtitle2">Sources · {sources.length}</Typography>
        <FormControl size="small" fullWidth sx={{ mb: 1 }}>
          <InputLabel id="policy-device-label">Jump to device's policy</InputLabel>
          <Select labelId="policy-device-label" label="Jump to device's policy" value={device} onChange={e => chooseDevice(e.target.value)}>
            <MenuItem value="">All management policies</MenuItem>
            {targets.map(t => <MenuItem key={t.deviceId} value={t.deviceId}>{displayName(t.name, "Device")}</MenuItem>)}
            {device && !targets.some(t => t.deviceId === device) && <MenuItem value={device}>Requested device</MenuItem>}
          </Select>
        </FormControl>
        <TextField label="Search containers, policies" size="small" fullWidth value={treeSearch} onChange={e => setTreeSearch(e.target.value)}
          inputProps={{ title: "Search sources, containers and policies" }}
          sx={{ my: 1, "& .MuiInputLabel-root": { maxWidth: "calc(100% - 32px)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" } }} />
        <Box sx={{ mb: 1 }}>
          <LabelFilter read={labelRead} kind="POLICY" ids={visible.map(p => p.id)} value={labelValues} onChange={setLabelValues} />
        </Box>
        <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ mb: 1 }}>
          <Typography variant="caption">{selectedPolicies.length} policies selected</Typography>
          <SelectionMenu
            canCollect={canCollect} exporting={exporting} nothingSelected={!selectedPolicies.length}
            collectDisabled={collecting || !!activeJobIds || !!bulkQueue.length || !selectedPolicies.some(p => eligibleSources.has(p.sourceId))}
            onCollect={collectSelected} onExport={() => void exportSelected()} />
        </Stack>
        <Stack direction="row" flexWrap="wrap" alignItems="center" gap={1} sx={{ mb: 1 }}>
          <Button size="small" variant="outlined" disabled={!catalog.length || allExport.busy} onClick={() => void exportAll()}
            title="One CSV file per stored policy and an index, in one ZIP file">Download all policies</Button>
          {allExport.busy && <Button size="small" onClick={() => allExportAbort.current?.abort()}>Cancel download</Button>}
          {contentChoice("Content of all policies download")}
        </Stack>
        {allExport.note && <Typography role="status" variant="caption" display="block" sx={{ mb: 1 }}>{allExport.note}</Typography>}
        {!!bulkQueue.length && <Typography role="status" variant="caption" display="block" sx={{ mb: 1 }}>{bulkQueue.length} collection scopes waiting</Typography>}
        <Box sx={{ overflowY: "auto", maxHeight: "calc(100vh - 360px)" }}>
        {sources.map(source => {
          const policies = pickable.filter(p => p.sourceId === source.sourceId);
          // A source with nothing that passes the label filter is left out; the filter line says what it hides.
          if (labelValues.length > 0 && !policies.length) return null;
          const nodes = [...new Map(policies.map(p => [p.containerId, { containerId: p.containerId, containerName: p.containerName }])).values()];
          const term = treeTerm;
          const matches = (name: string) => name.toLowerCase().includes(term);
          const sourceMatches = matches(source.sourceName);
          const filtered = nodes.filter(node => sourceMatches || matches(node.containerName) || policies.some(p => p.containerId === node.containerId && matches(p.name)));
          if (term && !sourceMatches && !filtered.length) return null;
          const job = jobs.find(item => item.sourceId === source.sourceId) ?? source.collection;
          const outcome = job ? collectionOutcome(job) : "UNKNOWN";
          const running = job && isRunning(job);
          const dot = running ? m3.primary : outcome === "FAILED" ? m3.error : outcome === "PARTIAL" ? m3.warning : outcome === "COMPLETED" ? m3.success : m3.outline;
          return <Box key={source.sourceId} role="group" aria-label="Policy source" sx={{ mb: 1, pb: 1, borderBottom: `1px solid ${m3.outlineVar}` }}>
            <Stack direction="row" spacing={0.75} alignItems="center">
              <VendorBadge vendor={policyVendorKind(source.vendor)} />
              <Box component="span" aria-label={running ? "Collecting" : outcome === "FAILED" ? "Collection needs attention" : outcome === "PARTIAL" ? "Partial collection" : outcome === "COMPLETED" ? "Collected" : "Not collected"}
                sx={{ width: 8, height: 8, flexShrink: 0, borderRadius: "50%", bgcolor: dot }} />
              <Button aria-expanded={expandedSources.has(source.sourceId) || !!term} onClick={() => expandSource(source.sourceId)} sx={{ minWidth: 0, textAlign: "left", textTransform: "none", justifyContent: "flex-start" }}>
                <Chevron open={expandedSources.has(source.sourceId) || !!term} />{displayName(source.sourceName, "Management server")}
              </Button>
              {collectMenu(source.sourceId, displayName(source.sourceName, "Management server"))}
            </Stack>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
              {vendorLabel(source.vendor)} · {nodes.length} containers
            </Typography>
            {job && <Box sx={{ my: 0.5 }}>
              {running ? <Chip role="status" size="small" color="primary" sx={{ maxWidth: "100%", height: "auto", "& .MuiChip-label": { whiteSpace: "normal", py: 0.5 } }} label={job.mode === "OBJECTS" ? "Object lists · reading" : job.packagesTotal !== undefined ? runningLabel(job, now) : job.layer ? `Collecting · unit ${bounded(job.layer, job.layers ?? 0)}${job.layers ? `/${job.layers}` : ""}, rules fetched ${job.rulesFetched ?? 0}` : `Collecting · ${progress(job.step, job.total, false)}`} />
                : <Typography role="status" variant="caption">{sourceStatusLabel(job, now)}
                  {outcome === "FAILED" && (job.outcome === "PARTIAL" || job.reason.startsWith("PARTIAL_SNAPSHOT")) && " · partial snapshot available"}
                  </Typography>}
              {running && (job.layers ?? 0) > 0 && job.packagesTotal !== undefined && <Typography variant="caption" display="block">Current package layer {bounded(job.layer ?? 0, job.layers ?? 0)}/{job.layers}</Typography>}
              {running && collectionStalled(job, now) && <Typography role="alert" variant="caption" color="warning.main" display="block">No activity for more than twice the read timeout.</Typography>}
              {(!!job.domains?.length || outcome === "PARTIAL" || !!job.unknownParts?.length) && <CollectionDetails job={job} partial={outcome === "PARTIAL"} allowed={canCollect}
                domainName={id => displayName(catalog.find(p => p.containerId === id)?.containerName, "Policy domain")} />}
              {outcome === "FAILED" && job.reason && <FailureDetails reason={job.reason} allowed={canCollect} job={job} />}
            </Box>}
            {running && job && <Button size="small" onClick={() => setLiveJobId(job.jobId)}>Live view</Button>}
            {running && job && canCancel && <Button size="small"
              disabled={job.cancelRequested || cancelling.includes(job.jobId)} onClick={() => void cancel(job.jobId)}>
              {job.cancelRequested || cancelling.includes(job.jobId) ? "Cancel requested" : "Cancel"}
            </Button>}
            {(expandedSources.has(source.sourceId) || !!term) && nodes.length === 0
              && <Typography variant="caption" display="block">No policy containers in this snapshot.</Typography>}
            {(expandedSources.has(source.sourceId) || !!term) && filtered.map(container => {
              const key = JSON.stringify([source.sourceId, container.containerId]);
              const children = policies.filter(p => p.containerId === container.containerId);
              const count = ruleCountsBrief(sumRuleCounts(children));
              // The container's dot takes the age of its oldest policy snapshot: one stale package is enough to warn.
              const containerDot = snapshotDot(oldestCollectedAt(children), now, freshnessSetting.thresholds);
              return <Box key={key} role="group" aria-label="Policy container" sx={{ pl: 1, mt: 0.5, borderLeft: `1px solid ${m3.outlineVar}` }}>
                <Stack direction="row" alignItems="center">
                  {selection(children, displayName(container.containerName, "Policy container"))}
                  <Button aria-label={displayName(container.containerName, "Policy container")} aria-expanded={expandedContainers.has(key) || !!term} onClick={() => expandContainer(key)} sx={{ textTransform: "none", textAlign: "left", justifyContent: "flex-start", minWidth: 0 }}>
                    <Chevron open={expandedContainers.has(key) || !!term} />
                    <Box component="span" aria-label={containerDot.label} title={containerDot.title} data-freshness={containerDot.state} sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: containerDot.color, mr: 1, flexShrink: 0 }} />
                    {displayName(container.containerName, "Policy container")}
                  </Button>
                  {source.vendor === "CP" && collectMenu(source.sourceId, displayName(container.containerName, "Policy container"), container.containerId)}
                </Stack>
                <Typography variant="caption" display="block" sx={{ pl: 4 }}>{children.length} policies · {count}</Typography>
                {(expandedContainers.has(key) || !!term) && children.filter(p => !term || sourceMatches || matches(container.containerName) || matches(p.name)).map(policy => { const dot = snapshotDot(policy.collectedAt, now, freshnessSetting.thresholds); return (
                  <Box key={policy.id} sx={{ pl: 1 }}><Stack direction="row" alignItems="center">
                    {selection([policy], displayName(policy.name, "Policy"))}
                    <Button fullWidth aria-label={`Policy ${displayName(policy.name, "Policy")}`} variant="text"
                      aria-pressed={selected === policy.id} aria-current={selected === policy.id ? "page" : undefined} sx={{ justifyContent: "flex-start", textTransform: "none", bgcolor: selected === policy.id ? m3.scHigh : undefined, boxShadow: "none", minWidth: 0 }}
                      onClick={() => { setSelected(policy.id); setPage(0); setCollapsed(new Set()); setPickerOpen(false); }}>
                      <Box component="span" aria-label={dot.label} title={dot.title} data-freshness={dot.state} sx={{ width: 6, height: 6, borderRadius: "50%", bgcolor: dot.color, mr: 1, flexShrink: 0 }} />{displayName(policy.name, "Policy")}</Button>
                  </Stack><Typography variant="caption" sx={{ pl: 4 }}>{ruleCountsBrief(ruleCountsOf(policy))}</Typography>
                    {policy.deliveryNote && <Typography variant="caption" display="block" sx={{ pl: 4, color: m3.warningInk }}>{policy.deliveryNote}</Typography>}
                    <Box sx={{ pl: 4 }}><LabelChips read={labelRead} kind="POLICY" id={policy.id} /></Box></Box>); })}
              </Box>;
            })}
          </Box>;
        })}
        </Box>
      </Box>
      </Paper>
     </ClickAwayListener>
    </Popper>
    <Box sx={{ mt: 1.5, flex: 1, minHeight: 0, display: "flex", flexDirection: "column", [SHORT_WINDOW]: { flex: "none" } }}>
      <Box component="section" aria-label="Policy content" ref={content} onScroll={tab === "Rules & Containers" ? syncRuleWindow : undefined} sx={{ minWidth: 0, minHeight: 0, display: "flex", flexDirection: "column", overflowY: "auto", overflowX: "hidden", bgcolor: m3.scLowest, borderRadius: 3, p: 2, border: `1px solid ${m3.outlineVar}`, '& > :not([role="region"])': { flexShrink: 0 }, [SHORT_WINDOW]: { height: SHORT_WINDOW_PANE_PX } }}>
        {collectionStatus && <Typography role="status" sx={{ mb: 1 }}>{collectionStatus}</Typography>}
        {/* Grouped tab bar (roadmap 2.5): the group word sits above the first tab of its group behind a hairline; the
            accessible name of every tab stays its own label. */}
        {<Tabs value={tab} onChange={(_, value: PolicyTab) => { setTab(value); setDrawer(null); drawerRequest.current++; }} aria-label="Policy tabs" sx={{ mb: 2, minHeight: 56 }}>
          {POLICY_TAB_GROUPS.flatMap((g, gi) => g.tabs.map((label, ti) => <Tab key={label} value={label} aria-label={label} data-tab-group={g.group}
            sx={{ minHeight: 56, alignItems: "flex-start", pt: 0.75, ...(ti === 0 && gi > 0 ? { ml: 1.5, borderLeft: `1px solid ${m3.outlineVar}`, pl: 2 } : {}) }}
            label={<Box component="span" sx={{ display: "flex", flexDirection: "column", alignItems: "flex-start", gap: 0.25 }}>
              <Box component="span" aria-hidden="true" sx={{ fontSize: 10, fontWeight: 600, letterSpacing: "0.08em", textTransform: "uppercase", color: m3.onSurfaceVar, minHeight: 12, lineHeight: "12px" }}>{ti === 0 ? g.group : ""}</Box>
              <Box component="span">{label}</Box>
            </Box>} />))}
        </Tabs>}
        {tab === "Objects" && <>
          {/* Cross-container search (C2): find an object by name or value over every stored container, without opening one first. */}
          <PolicyObjectSearch containers={policyRows} open={openContainer} labelFilter={{ read: labelRead, value: labelValues, onChange: setLabelValues }} />
          {objectMetadata && <PolicyDomainTab
            key={`Objects:${objectMetadata.sourceId}:${objectMetadata.containerId}:${revision}`}
            tab="Objects" metadata={objectMetadata} policies={catalog} />}
          {!objectMetadata && !loadingTree && !error && <PolicyContainerPrompt tab="Objects" now={now} open={openContainer} rows={policyRows} />}
        </>}
        {tab === "Rule improvements" && (selected
          ? unusedSetting.loaded ? <PolicyRulePlan key={`${selected}:${revision}`} policy={selected} days={unusedDays} picks={planPicks} onPicks={setPlanPicks}
              openRule={(id, days) => void openRuleId(id, days)} openQueue={openRuleInQueue} />
            : <Typography role="status">Loading the plan…</Typography>
          : error ? <Box data-error-code={errorCode}><EmptyPanel title="Policy unavailable" body={error}><Button onClick={() => setRevision(n => n + 1)}>Retry</Button></EmptyPanel></Box>
          : loadingTree ? <Typography role="status">Loading policies…</Typography>
          : <PolicyContainerPrompt tab="Rule improvements" now={now} open={openContainer}
              rows={labelValues.length ? rowsOfPolicies(new Set(pickable.map(p => p.id))) : policyRows} />)}
        {tab === "Policy Insights" && (selected || loadingTree || error
          ? <PolicyInsightsTab key={`${selected}:${insightsRevision}:${insightsOpens}`} storedAt={selectedMetadata?.collectedAt} onHold={setInsightsHeld} policy={selected} initialQueue={insightsQueue} initialRuleKey={insightsRuleKey} initialShow={insightsShow} initialBroadAction={insightsBroadAction} onBroadActionChange={setInsightsBroadAction} onQueueChange={setInsightsQueue} onRuleKeyChange={setInsightsRuleKey} policyName={selectedMetadata?.name} policyIds={catalog.map(p => p.id)} openRule={(id, days) => void openRuleId(id, days)} openObject={openObject} />
          : <>
            {/* No container open: the fleet first (it was the Hygiene tab's opening view), then the containers to open. */}
            {!loadingTree && !error && <PolicyHygieneFleet rows={policyRows} now={now} allPolicyIds={catalog.map(p => p.id)} rowsOf={rowsOfPolicies}
              open={(containerId, sourceId) => { const row = policyRows.find(r => r.containerId === containerId && r.sourceId === sourceId); if (row) openContainer(row); }} />}
            <PolicyContainerPrompt tab="Insights" now={now} open={openContainer}
              rows={labelValues.length ? rowsOfPolicies(new Set(pickable.map(p => p.id))) : policyRows} />
          </>)}
        <Box role="tabpanel" aria-label="Rules & Containers" hidden={tab !== "Rules & Containers"} sx={{ display: tab === "Rules & Containers" ? "contents" : "none" }}>
        {/* Installation (C2): the old tab is a section of this one, opened on demand so its read is made only when asked for. */}
        {selected && objectMetadata && objectMetadata.vendor !== "ASA" && objectMetadata.vendor !== "FGT" && <Box component="section" aria-label="Installation" sx={{ mb: 1.5 }}>
          <Box component="button" type="button" aria-expanded={installationOpen} onClick={() => setInstallationOpen(open => !open)}
            sx={{ all: "unset", cursor: "pointer", color: m3.primary, fontSize: 13, fontWeight: 500, display: "inline-flex", alignItems: "center", gap: 0.75,
                  "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
            <Icon name={installationOpen ? "collapse" : "expand"} size={16} />Installation: where this container's packages are installed
          </Box>
          {installationOpen && <PolicyDomainTab key={`Installation:${objectMetadata.sourceId}:${objectMetadata.containerId}:${revision}`}
            tab="Installation" metadata={objectMetadata} policies={catalog} />}
        </Box>}
        {error && <Box data-error-code={errorCode}><EmptyPanel title="Policy unavailable" body={error}><Button onClick={() => setRevision(n => n + 1)}>Retry</Button></EmptyPanel></Box>}
        {loadingTree && !error && <Typography role="status">Loading policies…</Typography>}
        {!selected && !loadingTree && !error && (sources.length === 0
          ? <Box role="status" aria-label="No policy snapshot" sx={{ textAlign: "center", py: 3, color: m3.onSurfaceVar }}>
            <Icon name="rows" size={32} />
            <Typography variant="h6" sx={{ mt: 2 }}>No policy snapshot</Typography>
            <Typography variant="body2">No management policy has been collected yet.</Typography>
          </Box>
          : summaries.length > 0
            ? <ContainerSummaryTable rows={summaries} sourceCount={new Set(summaries.map(row => row.sourceId)).size} now={now} open={openContainer} />
            : <Box role="status" aria-label={treeTerm ? "No matching container" : device ? "No assigned policy snapshot" : "No collected policy"} sx={{ textAlign: "center", py: 3, color: m3.onSurfaceVar }}>
              <Icon name="rows" size={32} />
              <Typography variant="h6" sx={{ mt: 2 }}>{treeTerm ? "No stored container matches the search" : device ? "No assigned policy snapshot" : "No policy collected yet"}</Typography>
              <Typography variant="body2">{treeTerm ? "Clear the search to list every stored container." : device ? "This device has no stored policy snapshot." : "Sources are listed, but nothing has been collected from them yet."}</Typography>
            </Box>)}
            {selected && !data && !error && <Typography role="status">Loading rules…</Typography>}
            {data && inventoryNote && <Typography role="status" aria-label="Object inventory note" variant="body2" sx={{ color: m3.warningInk }}>{inventoryNote}</Typography>}
            {data && !!data.failures?.length && <Box><Chip color="warning" label={data.failures.every(isUnknownPart) ? "Complete · some parts unknown" : "Partial snapshot · incomplete"} />
                {data.failures.map(f => isUnknownPart(f)
                  ? <Box key={f.layerRef} role="status"><Typography variant="body2">{UNKNOWN_PART_SENTENCE}</Typography></Box>
                  : <Box key={f.layerRef} role="alert"><Typography variant="body2">{f.layerName || f.layerRef}{f.offset !== undefined ? ` · offset ${f.offset}` : ""}: {isMapperFailure(f.reason) ? `${failureText(f.reason)} (${f.reason})` : failureSentence(f.reason)}</Typography><FailureDetails reason={f.reason} allowed={canCollect} /></Box>)}</Box>}
            {selected && <Stack direction="row" flexWrap="wrap" gap={1} alignItems="flex-start">
              <SelectField label="Usage filter" value={usage} disabled={!!hitsNotReadName}
                helperText={hitsNotReadName ? `Hit counters are not read for ${hitsNotReadName} in this phase, so usage filters cannot match`
                  : unusedSetting.isDefault && usage === "unused90" ? DEFAULT_THRESHOLD_NOTE : undefined}
                onChange={value => { setUsage(value as UsagePreset); setPage(0); }}
                options={[
                  { value: "", label: "All usage evidence" }, { value: "unused90", label: `Unused ${unusedDaysShort(unusedDays)}` }, { value: "inactive", label: "Unused N days" },
                  // The same words as the table cell: zero counted hits say nothing about before the counters' window, so never "never".
                  { value: "never", label: "No hits recorded (0 hits)" }, { value: "recent30", label: "Hit in last 30 d" },
                ]} />
              <SelectField label="Time objects" value={schedule} disabled={!!scheduleNotReadName}
                helperText={scheduleNotReadName ? scheduleNotReadSentence(scheduleNotReadName) : schedule ? schedulePresetSentences(scheduleHorizon)[schedule] : undefined}
                onChange={value => { setSchedule(value as SchedulePreset); setPage(0); }}
                options={SCHEDULE_PRESETS.map(preset => ({ value: preset, label: schedulePresetLabels(scheduleHorizon)[preset] }))} />
              {ledgerVendor && <SelectField label={LOG_STATE_LABEL} value={logChoice} minWidth={220}
                helperText={logChoice === "NOT_SEEN_IN_COVERED_PERIOD" ? "From the uploaded logs; not proof that the rule is unused" : undefined}
                onChange={value => { setLogChoice(value as LogStateChoice); setPage(0); }}
                options={LOG_STATE_CHOICES.map(option => ({ value: option.value, label: option.label }))} />}
              {usage === "inactive" && <TextField label="Days without hits" type="number" size="small" value={hitDays} inputProps={{ min: 1, max: 36500 }} sx={{ width: 150, flex: "none" }}
                onChange={e => { const n = Number(e.target.value); if (Number.isInteger(n) && n >= 1 && n <= 36500) { setHitDays(n); setPage(0); } }} />}
              <TextField label="Rule query" size="small" value={search} sx={{ flex: "1 1 320px", minWidth: 0 }}
                placeholder="source.ip='192.0.2.10' AND service='tcp/443'"
                inputProps={{ maxLength: 1000 }} onChange={e => setSearch(e.target.value)}
                InputProps={{ endAdornment: <InputAdornment position="end"><Tooltip describeChild title={QUERY_HELP}>
                  <IconButton size="small" edge="end" aria-label="Rule query help"><Box component="span" aria-hidden sx={{ fontSize: 14, fontWeight: 700, lineHeight: 1 }}>?</Box></IconButton>
                </Tooltip></InputAdornment> }} />
            </Stack>}
            {selected && schedule && <Typography role="status" variant="caption" aria-label="Time objects filter note" sx={{ display: "block", color: m3.onSurfaceVar }}>
              Schedules evaluated as of {formatStamp(new Date(scheduleMinute * 60000).toISOString())}. {SCHEDULE_UNKNOWN_SENTENCE}</Typography>}
            {data && <>
              <Stack ref={ruleToolbar} direction="row" flexWrap="wrap" gap={1} alignItems="center"
                sx={{ position: "sticky", top: -PANE_PADDING, zIndex: 4, bgcolor: m3.scLowest, pt: `${PANE_PADDING}px`, pb: 0.5 }}>
                <Typography variant="body2" sx={{ fontWeight: 600 }}>{data.total} rules found</Typography>
                {selectedRules.size > 0 && <Typography variant="caption">{selectedRules.size} selected</Typography>}
                {query && <>{(query.match(/[a-z.]+\s*=\s*(?:'(?:\\.|[^'\\])*'|true|false)/gi) ?? [query]).map((filter, index) => <Chip key={index} size="small" label={filter} title={query} sx={{ maxWidth: 500 }} />)}<Button size="small" onClick={() => setSearch("")}>Clear</Button></>}
                <Button size="small" onClick={() => { drawerRequest.current++; setDrawer({ history: true }); }}>Policy history</Button>
                <Button size="small" disabled={!selected || data.total <= 0 || ruleExport.busy} onClick={() => void exportRules()}
                  title="Downloads every rule that matches the current query and filters (at most 20000) as a CSV file; read from the stored snapshot">Export CSV ({data.total} rules)</Button>
                <Button size="small" disabled={!selected || data.total <= 0 || ruleExport.busy} onClick={() => void exportRulesExcel()}
                  title="Downloads every rule that matches the current query and filters (at most 20000) as an Excel file with a second sheet of the networks behind the policy's firewalls; read from the stored snapshot and the latest inventory">Export Excel</Button>
                {contentChoice("CSV content")}
                {ruleExport.note && <Typography role="status" variant="caption" sx={{ color: m3.onSurfaceVar }}>{ruleExport.note}</Typography>}
                {/* The one pagination footer (post-release review 2026-10-20, N15): `1–200 of 870 rules`, the same buttons every table has. */}
                <TableFooterBar page={{ offset: page * RULE_PAGE_SIZE, size: RULE_PAGE_SIZE, total: data.total, noun: "rules", onPage: offset => setPage(Math.floor(offset / RULE_PAGE_SIZE)) }} />
              </Stack>
              {/* Not a scroll container itself: sticky headers need the pane to be the nearest scrolling ancestor. */}
              <Box role="region" aria-label="Policy rulebase" ref={rulebase} sx={{ flexShrink: 0, minWidth: 0 }}>
                <PolicyRuleTable key={data.metadata.id} sections={data.sections} collapsed={collapsed} scrollTop={scrollTop} viewportHeight={viewport} stickyTop={stickyTop}
                  metadata={data.metadata} objects={objects} openObject={openObject} openRuleId={id => void openRuleId(id)} sort={ruleSort} now={now} ledger={ruleLedger}
                  incomplete={rulesIncomplete(data.failures)}
                  openHygiene={openFinding}
                  selected={selectedRules} onSelect={id => setSelectedRules(previous => toggle(previous, id))}
                  toggle={id => setCollapsed(previous => toggle(previous, id))}
                  headerSelect={<Checkbox size="small" inputProps={{ "aria-label": "Select all" }} checked={data.total > 0 && selectedRules.size === data.total}
                    indeterminate={selectedRules.size > 0 && selectedRules.size < data.total} disabled={selectingRules || !data.total}
                    onChange={(_, value) => { void selectAllRules(value); }} />} />
                {data.total === 0 && <Typography sx={{ p: 2 }}>No matching rules.</Typography>}
                {logState && data.logFilter && <Typography role={data.logFilter.unreadable ? "alert" : "status"} variant="body2" aria-label="Seen in logs filter note"
                  sx={{ px: 1, py: 0.5, color: data.logFilter.unreadable ? m3.warningInk : m3.onSurfaceVar, fontWeight: data.logFilter.unreadable ? 600 : 400 }}>
                  {data.logFilter.unreadable ? `${LOG_FILTER_UNAVAILABLE_SENTENCE}. The table shows every rule, not narrowed by the logs.` : logFilterSentence(data.logFilter)}</Typography>}
              </Box>
            </>}
        </Box>
          </Box>
        </Box>
    </Box>
    </Box>
    <Drawer anchor="right" open={drawer !== null} onClose={close}>
      <Box role="dialog" aria-modal="true" aria-label={drawer?.rule ? "Rule details" : drawer?.history ? "Policy history" : "Object details"} sx={{ width: { xs: "90vw", sm: drawer?.rule || drawer?.history ? 960 : 520 }, p: 3, overflowWrap: "anywhere" }}>
        <Button onClick={close}>Close</Button>
        {drawer?.loading && <Typography role="status">Loading details…</Typography>}
        {drawer?.error && <Typography role="alert" data-error-code={drawer.errorCode}>{drawer.error}</Typography>}
        {drawer?.object && <ObjectDetail object={drawer.object} />}
        {drawer?.history && <RuleHistory policy={selected} />}
        {drawer?.rule && (drawer.detail || data) && <RuleDetailPanel key={drawer.rule.id} rule={drawer.rule} metadata={drawer.detail?.metadata ?? data!.metadata}
          section={drawer.detail?.section ?? data!.sections.find(section => section.rules.some(rule => rule.id === drawer.rule?.id))!}
          objects={drawer.detail ? new Map(drawer.detail.objects.map(o => [o.id, o])) : objects} openObject={id => void openObject(id, drawer.detail?.metadata.id ?? selected)} openRuleId={id => void openRuleId(id, 90, drawer.detail?.metadata.id ?? selected)}
          openHygiene={openFinding} now={now}
          incomplete={(drawer.detail?.metadata.id ?? data?.metadata.id) === data?.metadata.id && rulesIncomplete(data?.failures)}
          ledger={(drawer.detail?.metadata.id ?? data?.metadata.id) === data?.metadata.id ? ruleLedger : undefined} />}
      </Box>
    </Drawer>
    <LiveJobWindow jobId={liveJobId} title="Policy collection, live" onClose={() => setLiveJobId(null)} />
  </ScreenRoot></SnapshotFreshnessContext.Provider></UnusedDaysContext.Provider>;
}

function ObjectDetail({ object }: { object: PolicyObject }) {
  return <Box sx={{ pl: 1, borderLeft: `1px solid ${m3.outlineVar}` }}>
    <Typography variant="subtitle2">{object.name ?? "Unresolved object"}</Typography>
    <Typography variant="caption">{object.type} · {statusWord(object.status)}</Typography>
    {object.schedule && <Typography variant="body2">{scheduleLabel(object.schedule)}</Typography>}
    {(object.values ?? []).map((value, i) => <Typography key={i} variant="body2">{value}</Typography>)}
    {(object.children ?? []).map((child, i) => <Box component="details" key={`${child.id}-${i}`} sx={{ my: 1 }}>
      <Box component="summary" sx={{ cursor: "pointer" }}>{child.name ?? "Unresolved object"} · {child.status}</Box><ObjectDetail object={child} />
    </Box>)}
  </Box>;
}
export function PolicyPreview() { return <PolicyScreen preview />; }
