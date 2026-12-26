import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Box, Button, Checkbox, Chip, Drawer, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import {
  approvePolicyProposal,
  clonePolicyProposal,
  createPolicyProposal,
  downloadPolicyInsights,
  getPolicyInsights,
  getStoredPolicyProposal,
  listPolicyProposals,
  proposeAndApprovePolicyProposal,
  rejectPolicyProposal,
  responsesAreMasked,
  submitPolicyProposal,
  updatePolicyProposal,
  withdrawPolicyProposal,
  type InsightGrade,
  type InsightType,
  type PolicyInsight,
  type PolicyInsightCounts,
  type PolicyInsightNotEvaluable,
  type PolicyInsightsPage,
  type PolicyPanObjects,
  type StoredProposalDetail,
  type StoredProposalHeader,
} from "../../auth/adminApi";
import { downloadText } from "../../ui-kit/csv";
import { PolicyReportButtons } from "./PolicyReportButtons";
import type { PolicyReportTarget } from "./policyReportRun";
import { BasketDrawerPanel, ChangeListPanel, CpUnusedCaveatNotice, InsightDetail, UsageGapsNote, type BasketProposalMeta } from "./PolicyInsightDetail";
import { atLeast, insightSeed, loadInsightPages, mergedInsights, missingInsightPages, readWhenNotBusy, serverTypeCount, typesLoaded, type InsightSeed } from "./insightPages";
import { PolicyProposalPanel, PolicySubsetProposalPreview } from "./PolicyProposalPanel";
import { PolicyCleanupRunsPanel } from "./PolicyCleanupRunsPanel";
import { OpenCleanupRunContext } from "./PolicyRuleTightening";
import { PolicyWhatIfPanel } from "./PolicyWhatIfPanel";
import { PolicyRuleOrderingPanel } from "./PolicyRuleOrderingPanel";
import { PolicyHygieneTab } from "./PolicyHygieneTab";
import { PolicyInsightTrend } from "./PolicyInsightTrend";
import { PolicyRiskyRules, UNKNOWN_RISKY_COUNTS, type RiskyCounts } from "./PolicyRiskyRules";
import { PolicyRuleDecisions, UNKNOWN_DECISION_COUNTS, type DecisionCounts } from "./PolicyRuleDecisions";
import {
  LegacyChangeListImportBanner,
  PolicySavedProposalsDrawer,
  PolicySavedProposalsList,
  ProposalDriftRefreshBanner,
  type ActiveDriftPrompt,
  type ProposalActionCallbacks,
} from "./PolicySavedProposals";
import { defaultSubsetSelection, orderedSubsetIds } from "./policyProposalModel";
import { vendorWord } from "./policyHaPairsModel";
import { policyFailureText, SnapshotFreshnessChip, snapshotFreshness, freshnessColor } from "./PolicyRuleViewer";
import { useFreshnessThresholds } from "./snapshotFreshnessSetting";
import {
  belongsToQueue, queueOfView, CHANGE_LIST_NOTICE, DIFFERING_CELL_WORDS, GRADE_EXPLAIN,
  OPTION_SHORT_LABEL, REORDER_RESULT_WORDS, TYPE_LABEL, UNUSED_DAY_PILLS, basketCsv, buildBasketItem,
  buildProposalWriteRequest, buildRecertificationCleanupCampaignHref, buildRecertificationHistoryHref,
  bulkSetBasketOption, changeItem, changeListCsv, changeListText,
  clearLegacyLocalProposals, convertLegacyLocalToBasketItems, defaultOptionForInsight, defaultSubFilter,
  deriveInvalidatedKeptRules, deriveKeptRules, disabledObservation, formatCappedItems, formatProposalFreeText,
  allInsightsTotal, expiringChipLabel, expiredQueueScheduleText, extraCardCounts, formatProposalTitle, isObjectInsight, i9HorizonDays, i9SubKind, pageHorizonDays, scheduleBoundWord, scheduleUsedByWords, SCHEDULE_EXTENSION_NOTICE, shadowedButHit, unusedObservationSentence, unusedRowSentences, recentMarkWord, insightGradeColor, insightParties, insightSuggestion,
  invalidatedKeptRecordForInsight, isLegacyChangeListMigrated,
  keptRecordForInsight, loadBasket, loadChangeList, loadSavedProposals, matchesQueueSubFilter,
  matchesReviewFilter, UNOBSERVED_COMBINATIONS_WARNING, mayAllowUnobserved, observedNarrowerEntries, observedNarrowerSummary, offeredOptionsForInsight, parseProposalDriftError, primaryRuleRef, queueCardSummaries,
  queueNotEvaluable, queueSubFilters, raiseText, recertificationBadgeMeta, recertificationOwnerHintLabel,
  removeBasketByRuleKeys, ruleKeyOf, saveBasket, saveChangeList,
  shadowSubKind, storedProposalToBasketItems, summarizeBasket, updateBasketItemReason, upsertBasketItems,
  withChange, withoutChange, broadRiskOf, broadRiskZoneWords, sortBroadByRisk,
  type ActionQueueSlug, type BasketItem, type ChangeItem, type ClientSavedProposal, type InsightsReviewFilter,
  type InsightsViewSlug, type OptionKind, type SuggestedAction,
} from "./policyInsightActions";
import { BROAD_ACTION_FILTERS, broadActionOf, filterInsightsByRule, notEvaluableSubFilter, ruleFilterEmptyWords,
  type BroadActionFilter, type InsightsShow } from "./policyInsightsDeepLink";
import { LEDGER_UNAVAILABLE, hasRuleLedger, ledgerDate, ruleLedgerWords, type LedgerTone } from "./ruleLedgerWords";
import { useRuleLedger } from "./useRuleLedger";
import { DEFAULT_THRESHOLD_NOTE, useUnusedDays, type UnusedDaysSetting } from "./unusedDaysSetting";
import { PLANE_ADMIN, useRoleAllows } from "../../app-shell/actionAccess";
import { SelectField } from "../../ui-kit/SelectField";
import { StatusPill } from "../../ui-kit/StatusPill";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { commentPreview, installOnNames, queueHitFacts } from "./policyInsightQueueColumns";
import { isZeroHit, zeroHitLastHitWords, zeroHitSentence } from "./policyZeroHitWords";
import { i13WindowLines } from "./policyInsightWindow";
import { RADIUS } from "../../theme/tokens";
import { m3 } from "../../theme/m3Theme";

export { COVER_ACTION_WORDS, INSTALL_CAVEAT, TYPE_LABEL, TYPE_SUGGESTION, raiseText } from "./policyInsightActions";

/** Policy Insights phases P1, P2 and Part R Lane R-2 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.2–§2.3): Action Queues, rule-key de-duplicated multi-select basket, warn-do-not-refuse options, and client draft proposal store. Read-only, stored evidence only; zero device contact. */
const n = (value: number) => value.toLocaleString("en-US");
/** The one empty insight list a render may fall back to (never mutated), so a dependency on it keeps its identity. */
const NO_INSIGHTS: PolicyInsight[] = [];

export const INSIGHT_TYPES: readonly InsightType[] = ["I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13", "I14"];
const OBJECT_TYPES: readonly InsightType[] = ["I11", "I12"];
/** A partly shadowed rule counts as "blocked alone" only when every I4 and every I7 is loaded. */
const MOVE_TYPES: readonly InsightType[] = ["I4", "I7"];
const queueTypes = (queue: ActionQueueSlug): InsightType[] => INSIGHT_TYPES.filter(t => belongsToQueue({ insightType: t } as PolicyInsight, queue));
export const INSIGHT_GRADES: readonly InsightGrade[] = ["PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE"];
/** Why a queue's list and the count that linked to it can differ, said once under the queue's heading. */
export const QUEUE_COUNT_NOTE = "A count in an all-packages table was stored when the package was last counted; this list is read from the current collection and opens on unreviewed rows (rows kept with a reason are under Kept), so the two can differ.";
const reasonClassWords = { LOGS: "traffic logs could decide", COLLECTION: "a new collection could decide", NOT_RESOLVABLE: "nothing in this design can decide" } as const;

export interface PackageNumbers {
  rules: number; decided: number; upToWithLogs: number; notDecidable: number;
  /** Counted shares, shown after the counts: whole percent, never a probability. Null when the package has no enabled rule. */
  decidedShare: number | null; upToShare: number | null;
  sentence: string;
}
/** The section 3.2 numbers as one sentence: counts first, the share second. "up to" because the logs figure is a ceiling known before any log exists. */
export function packageNumbers(counts: PolicyInsightCounts): PackageNumbers {
  const share = (part: number) => counts.rules > 0 ? Math.round((part / counts.rules) * 100) : null;
  const notDecidable = counts.rules - counts.upToWithLogs;
  const pct = (part: number) => { const s = share(part); return s === null ? "" : ` (${s} %)`; };
  return { rules: counts.rules, decided: counts.decided, upToWithLogs: counts.upToWithLogs, notDecidable,
    decidedShare: share(counts.decided), upToShare: share(counts.upToWithLogs),
    sentence: `${n(counts.decided)} of ${n(counts.rules)} rules decided from the policy alone${pct(counts.decided)} · up to ${n(counts.upToWithLogs)} with traffic logs${pct(counts.upToWithLogs)} · ${n(notDecidable)} not decidable by logs` };
}

const MAX_WAITING_ROWS = 10;
/** Chain scopes listed before "+N more": a chain is a handful of levels, the cap only guards a very deep hierarchy. */
export const MAX_SCOPE_ROWS = 6;
const MAX_INLINE_PEERS = 2;
const MAX_INLINE_ALL_RULES = 3;
/** The order this tab draws the queue cards in; the fleet overview keeps ACTION_QUEUE_ORDER. */
const CARD_ORDER: readonly ActionQueueSlug[] = ["broad", "expired", "disabled", "shadowed", "unused", "reorder"];

/** The scope word of a Palo Alto object row: Shared by its fixed word, a device group by its name (masked by the service in AIView), never a guessed name. */
export const scopeWord = (scope: { scopeKind?: string; scopeName?: string | null }) =>
  scope.scopeKind === "SHARED" ? "Shared" : scope.scopeName ? scope.scopeName : "an unnamed device group";

/**
 * What the Palo Alto I11 and I12 counts count (contract 4.3): the fixed sentence, the scopes the objects are defined in with
 * their own counts, "+N more" when the scope list is capped, and the age of the oldest evidence used. Server words and counts only.
 */
export function PanObjectsBlock({ panObjects }: { panObjects: PolicyPanObjects }) {
  const shown = panObjects.scopes.slice(0, MAX_SCOPE_ROWS), rest = panObjects.scopes.length - shown.length;
  const totals = panObjects.scopes.reduce((sum, s) => ({ objects: sum.objects + s.objects, indicated: sum.indicated + s.indicated, notEvaluable: sum.notEvaluable + s.notEvaluable, duplicateSets: sum.duplicateSets + s.duplicateSets }),
    { objects: 0, indicated: 0, notEvaluable: 0, duplicateSets: 0 });
  return <Box role="region" aria-label="What the object counts count" data-pan-objects sx={{ my: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
    <Typography variant="body2" sx={{ fontWeight: 600 }}>Objects counted by I11 and I12</Typography>
    <Typography variant="caption" display="block" data-pan-objects-note sx={{ color: m3.onSurfaceVar }}>{panObjects.countsNote}</Typography>
    <Typography variant="caption" display="block" data-pan-objects-totals>
      {n(totals.objects)} {totals.objects === 1 ? "object" : "objects"} defined in {n(panObjects.scopes.length)} {panObjects.scopes.length === 1 ? "scope" : "scopes"} · {n(totals.indicated)} unreferenced (I11, INDICATED)
      · {n(totals.notEvaluable)} could not be judged (I11, NOT_EVALUABLE) · {n(totals.duplicateSets)} duplicate {totals.duplicateSets === 1 ? "set" : "sets"} (I12)</Typography>
    <Box component="ul" aria-label="Objects by scope" sx={{ m: 0, mt: 0.5, pl: 2.5, display: "grid", gap: 0.25 }}>
      {shown.map(s => <Box component="li" key={s.scopeRef} data-pan-scope={s.scopeKind} sx={{ fontSize: 12 }}>
        <b>{scopeWord(s)}</b> · {n(s.objects)} {s.objects === 1 ? "object" : "objects"} defined · {n(s.referenced)} referenced · {n(s.indicated)} unreferenced
        · {n(s.notEvaluable)} not evaluable · {n(s.duplicateSets)} duplicate {s.duplicateSets === 1 ? "set" : "sets"}
        {s.collectedAt ? <> · collected {formatStamp(s.collectedAt)}</> : " · collection time UNKNOWN"}</Box>)}
      {rest > 0 && <Box component="li" data-pan-scope-more sx={{ fontSize: 12, color: m3.onSurfaceVar }}>+{n(rest)} more {rest === 1 ? "scope" : "scopes"}</Box>}
    </Box>
    {panObjects.oldestCollectedAt
      ? <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-pan-objects-age>
        <Typography variant="caption">Oldest evidence used was collected {formatStamp(panObjects.oldestCollectedAt)}:</Typography>
        <SnapshotFreshnessChip at={panObjects.oldestCollectedAt} now={new Date()} sentence={false} /></Stack>
      : <Typography variant="caption" display="block" data-pan-objects-age>Evidence age: UNKNOWN</Typography>}
  </Box>;
}

function PackageOverview({ counts, collectedAt }: { counts: PolicyInsightCounts; collectedAt: string | undefined }) {
  const p = packageNumbers(counts);
  const waitingRules = counts.waitingRules ?? [];
  const notReadable = counts.notReadable ?? counts.notDecidable.reduce((sum, b) => sum + b.rules, 0);
  const waiting = counts.waiting ?? waitingRules.reduce((sum, w) => sum + w.rules, 0);
  const shownWaiting = waitingRules.slice(0, MAX_WAITING_ROWS), restWaiting = waitingRules.slice(MAX_WAITING_ROWS);
  const restWaitingRules = restWaiting.reduce((sum, w) => sum + w.rules, 0);
  const segments = [
    { key: "decided", label: "Decided from the policy alone", value: counts.decided, color: m3.primary },
    { key: "logs", label: "Could be decided with traffic logs (upper bound)", value: counts.logResolvable, color: m3.warningInk },
    { key: "collection", label: "Could be decided with a new collection", value: counts.collectionResolvable, color: m3.outline },
    { key: "none", label: "Not decidable", value: counts.notResolvable, color: m3.error },
  ];
  return <Box role="region" aria-label="Package counts" sx={{ my: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center">
      <Typography variant="body2" sx={{ fontWeight: 600 }}>{p.sentence}</Typography>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Snapshot collected {formatStamp(collectedAt)}</Typography>
    </Stack>
    {counts.rules > 0 && <Box role="img" aria-label="Rules by what can decide them" sx={{ display: "flex", height: 18, mt: 1, borderRadius: 1, overflow: "hidden", bgcolor: m3.scLow }}>
      {segments.filter(s => s.value > 0).map(s => <Box key={s.key} title={`${s.label}: ${n(s.value)}`} data-segment={s.key} sx={{ width: `${(s.value / counts.rules) * 100}%`, bgcolor: s.color }} />)}
    </Box>}
    <Box component="ul" aria-label="What would raise this" sx={{ m: 0, mt: 1, p: 0, listStyle: "none", display: "grid", gap: 0.25 }}>
      {segments.map(s => <Box component="li" key={s.key} data-count={s.key} sx={{ fontSize: 12, display: "flex", gap: 1 }}>
        <Box component="span" sx={{ fontVariantNumeric: "tabular-nums", fontWeight: 700, minWidth: 48, textAlign: "right" }}>{n(s.value)}</Box><span>{s.label}</span></Box>)}
    </Box>
    {(notReadable > 0 || waiting > 0) && <Typography variant="caption" display="block" data-undecided-split sx={{ mt: 1, color: m3.onSurfaceVar }}>
      Undecided split: <b>{n(notReadable)}</b> {notReadable === 1 ? "rule" : "rules"} not readable · <b>{n(waiting)}</b> {waiting === 1 ? "rule" : "rules"} readable, {waiting === 1 ? "waits" : "wait"} behind an earlier rule</Typography>}
    {counts.notDecidable.length > 0 && <Box component="ul" aria-label="Not decidable by reason" sx={{ m: 0, mt: 1, p: 0, listStyle: "none", display: "grid", gap: 0.25 }}>
      {counts.notDecidable.map(b => <Box component="li" key={`${b.shadowReason}:${b.reasonClass}`} data-reason-class={b.reasonClass} sx={{ fontSize: 12 }}>
        <b>{n(b.rules)}</b> {b.rules === 1 ? "rule" : "rules"} not readable · {b.shadowReason} <Box component="span" sx={{ color: m3.onSurfaceVar }}>({reasonClassWords[b.reasonClass] ?? "UNKNOWN"})</Box></Box>)}
    </Box>}
    {shownWaiting.length > 0 && <Box component="ul" aria-label="Readable rules waiting behind an earlier rule" sx={{ m: 0, mt: 1, p: 0, listStyle: "none", display: "grid", gap: 0.25 }}>
      {shownWaiting.map(w => <Box component="li" key={`${w.blockingRuleId ?? "?"}:${w.blockingRuleNumber ?? 0}:${w.shadowReason}`} data-waiting-class={w.reasonClass} sx={{ fontSize: 12 }}>
        <b>{n(w.rules)}</b> {w.rules === 1 ? "rule" : "rules"} readable, {w.rules === 1 ? "waits" : "wait"} behind {w.blockingRuleNumber ? `rule #${w.blockingRuleNumber}` : "an earlier rule"} · {w.shadowReason} <Box component="span" sx={{ color: m3.onSurfaceVar }}>({reasonClassWords[w.reasonClass] ?? "UNKNOWN"})</Box></Box>)}
      {restWaitingRules > 0 && <Box component="li" sx={{ fontSize: 12, color: m3.onSurfaceVar }}>
        +{n(restWaitingRules)} {restWaitingRules === 1 ? "rule" : "rules"} readable, waiting behind {n(restWaiting.length)} other {restWaiting.length === 1 ? "rule" : "rules"}</Box>}
    </Box>}
    <Typography variant="caption" display="block" sx={{ mt: 1, color: m3.onSurfaceVar }}>
      Over {n(counts.rules)} enabled security rules. {n(counts.disabledRules)} disabled and {n(counts.outsideSecurityRules)} NAT rules are left out of the decided counts (disabled rules are listed under Disabled).
      "Up to" is a ceiling: it is known before any log exists. Hit counters from the manager: {n(counts.hitsCollected)} returned · {n(counts.hitsMissing)} no counter returned.</Typography>
  </Box>;
}

/** What the service could not evaluate for this package (design 3.1): one line per row, the reason in the service's own words. Server words and counts only. */
function NotEvaluableBlock({ rows }: { rows: readonly PolicyInsightNotEvaluable[] }) {
  if (rows.length === 0) return null;
  return <Box role="region" aria-label="Not evaluated for this package" data-not-evaluable sx={{ my: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
    <Typography variant="body2" sx={{ fontWeight: 600 }}>Not evaluated for this package</Typography>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>These are not results of "nothing found": the evidence needed to decide them is missing.</Typography>
    <Box component="ul" sx={{ m: 0, mt: 0.5, pl: 2.5, display: "grid", gap: 0.5 }}>
      {rows.map(r => <Box component="li" key={`${r.insightType}:${r.evidence.join("|")}`} data-not-evaluable-type={r.insightType} sx={{ fontSize: 13 }}>
        <b>{r.insightType} {TYPE_LABEL[r.insightType] ?? "UNKNOWN"}</b>: {r.evidence.join(" ")} ·{" "}
        {r.objects != null ? `${n(r.objects)} ${r.objects === 1 ? "object" : "objects"}` : r.rules === null ? "the whole package" : `${n(r.rules)} ${r.rules === 1 ? "rule" : "rules"}`} · Raise to: {raiseText(r)}</Box>)}
    </Box>
  </Box>;
}

function UnusedThresholdPills({ days, customOpen, onSelectDays, onOpenCustom }: {
  readonly days: number;
  readonly customOpen: boolean;
  readonly onSelectDays: (next: number) => void;
  readonly onOpenCustom: () => void;
}) {
  const isPreset = (UNUSED_DAY_PILLS as readonly number[]).includes(days);
  // A number that is none of the presets (the installation setting, or a typed number) gets its own selected chip.
  const extra = !isPreset && !customOpen && Number.isInteger(days) && days >= 1;
  return <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label="Unused threshold pills">
    {UNUSED_DAY_PILLS.map(preset => {
      const active = days === preset && !customOpen;
      return <Button key={preset} size="small" variant={active ? "contained" : "outlined"} aria-pressed={active}
        data-unused-pill={preset} onClick={() => onSelectDays(preset)} sx={{ minHeight: 32 }}>
        {preset} d
      </Button>;
    })}
    {extra && <Button size="small" variant="contained" aria-pressed data-unused-pill="current" sx={{ minHeight: 32 }}>
      {days} d
    </Button>}
    <Button size="small" variant={!isPreset && !extra ? "contained" : "outlined"} aria-pressed={!isPreset && !extra}
      data-unused-pill="custom" onClick={onOpenCustom} sx={{ minHeight: 32 }}>
      Custom
    </Button>
  </Stack>;
}

/** Says where the Unused number comes from, in words, and offers the way back to the installation setting. */
function UnusedThresholdSource({ days, override, setting, onReset }: {
  readonly days: number;
  readonly override: boolean;
  readonly setting: UnusedDaysSetting;
  readonly onReset: () => void;
}) {
  const text = override
    ? `This view: ${days} days (${setting.isDefault ? "the installation setting could not be read" : `installation setting: ${setting.days} days`})`
    : setting.isDefault ? DEFAULT_THRESHOLD_NOTE : `Installation setting: ${setting.days} days`;
  return <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
    <Typography role="status" variant="caption" data-unused-source sx={{ color: m3.onSurfaceVar }}>{text}</Typography>
    {override && <Button size="small" onClick={onReset} data-unused-reset>Use the installation setting</Button>}
  </Stack>;
}

/** The Unused queue's "Counter unused, seen in logs" chip: it counts only the rows of this page whose ledger answer has loaded, and says so. */
function SeenInLogsFilter({ on, state, ledgerStatus, onToggle }: {
  readonly on: boolean;
  readonly state: { readonly seenIds: ReadonlySet<string>; readonly loaded: number; readonly candidates: number; readonly ready: boolean };
  readonly ledgerStatus: "loading" | "unavailable" | "ready";
  readonly onToggle: () => void;
}) {
  const seen = state.seenIds.size;
  const partial = state.loaded < state.candidates;
  const count = ledgerStatus === "loading" ? "loading" : ledgerStatus === "unavailable" ? "unavailable" : `${partial ? "at least " : ""}${formatCount(seen)}`;
  const words = ledgerStatus !== "ready" ? "Log evidence is not read yet, so no row can be counted."
    : `${partial ? "at least " : ""}${formatCount(seen)} of the ${formatCount(state.loaded)} rows loaded${partial ? ` (${formatCount(state.candidates - state.loaded)} of this page have no ledger answer)` : ""}`;
  return <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" data-seen-in-logs-filter>
    <Button size="small" variant={on ? "contained" : "outlined"} color="warning" aria-pressed={on} disabled={ledgerStatus !== "ready"} data-subfilter="counter_unused_seen_in_logs"
      onClick={onToggle} sx={{ minHeight: 30, textTransform: "none", fontSize: 12.5 }}>
      Counter unused, seen in logs ({count})
    </Button>
    <Typography variant="caption" data-seen-in-logs-count sx={{ color: m3.onSurfaceVar }}>{words}</Typography>
  </Stack>;
}

const countWord = (count: number | string): string => typeof count === "number" ? formatCount(count) : count;

function ReviewFilterPills({ value, unreviewedCount, keptCount, totalCount, onChange }: {
  readonly value: InsightsReviewFilter;
  /** A string is a count that is not exact ("at least N", "UNKNOWN"). */
  readonly unreviewedCount: number | string;
  readonly keptCount: number | string;
  readonly totalCount: number | string;
  readonly onChange: (next: InsightsReviewFilter) => void;
}) {
  const pills: readonly { id: InsightsReviewFilter; label: string }[] = [
    { id: "unreviewed", label: `Unreviewed (${countWord(unreviewedCount)})` },
    { id: "kept", label: `Kept with reason (${countWord(keptCount)})` },
    { id: "all", label: `All (${countWord(totalCount)})` },
  ];
  return (
    <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label="Review filter">
      {pills.map(pill => {
        const active = value === pill.id;
        return (
          <Button
            key={pill.id}
            size="small"
            variant={active ? "contained" : "outlined"}
            data-review-filter={pill.id}
            aria-pressed={active}
            onClick={() => onChange(pill.id)}
            sx={{ minHeight: 28, textTransform: "none", fontSize: 12 }}
          >
            {pill.label}
          </Button>
        );
      })}
    </Stack>
  );
}

/** Which drawer is open: the detail of the highlighted insight, the legacy change list, or the multi-select basket. */
type Panel = null | "detail" | "changes" | "basket";

interface EditingDraftState {
  readonly proposalId: string;
  readonly title: string;
  readonly changeTicketRef: string;
  readonly summaryNote: string;
}

export function PolicyInsightsTab({
  policy,
  policyName,
  policyIds,
  openRule,
  openObject = () => {},
  initialQueue = "all",
  initialRuleKey = "",
  initialShow = "",
  onQueueChange,
  initialBroadAction = "all",
  onBroadActionChange,
  onRuleKeyChange,
  onEnrollCleanupCampaign,
  onOpenRecertificationHistory,
}: {
  policy: string;
  policyName?: string;
  /** Every stored policy, for the counts of the risky-rules label filter. */
  policyIds?: readonly string[];
  openRule: (id: string, days: number) => void;
  openObject?: (id: string) => void;
  /** Deep links (design 2026-11-24 section 8): the queue and the one rule the tab opens on, from the address; the tab reports changes back so the address follows. */
  initialQueue?: InsightsViewSlug;
  initialRuleKey?: string;
  initialShow?: InsightsShow;
  onQueueChange?: (queue: InsightsViewSlug) => void;
  /** The Broad scope queue's rule action filter, part of the address like the queue. */
  initialBroadAction?: BroadActionFilter;
  onBroadActionChange?: (action: BroadActionFilter) => void;
  onRuleKeyChange?: (ruleKey: string) => void;
  /** Lane R-7 seam: invoked when Rule Recertification cleanup campaign enrollment is triggered from an undecided finding. */
  onEnrollCleanupCampaign?: (args: { policyId: string; ruleId: string; findingQueue: string; insightId: string }) => void;
  /** Lane R-7 seam: invoked when an operator follows a rule's Recertification history link. */
  onOpenRecertificationHistory?: (args: { policyId: string; ruleId: string; proposalId?: string }) => void;
}) {
  const [data, setData] = useState<PolicyInsightsPage | null>(null), [error, setError] = useState("");
  const [extensionNoticeFor, setExtensionNoticeFor] = useState<string | null>(null);
  // Full unfiltered report insights across all pages for (policy, days), backing Action Queue sub-counts and cross-page Select-all.
  const [reportPageData, setReportPageData] = useState<PolicyInsightsPage | null>(null);
  const [allReportInsights, setAllReportInsights] = useState<PolicyInsight[]>([]);
  // The report's pages (insightPages.ts): the seed holds what has been read, `stoppedSeed` is one whose last run ended with pages missing.
  const [reportSeed, setReportSeed] = useState<InsightSeed | null>(null);
  const [stoppedSeed, setStoppedSeed] = useState<InsightSeed | null>(null);
  const [baseFailedKey, setBaseFailedKey] = useState("");
  const [loadAttempt, setLoadAttempt] = useState(0);

  const [activeView, setActiveViewState] = useState<InsightsViewSlug>(initialQueue);
  const [broadAction, setBroadActionState] = useState<BroadActionFilter>(initialBroadAction);
  const setActiveView = useCallback((next: InsightsViewSlug) => {
    setActiveViewState(next); onQueueChange?.(next);
    if (next !== "broad") setBroadActionState("all");
  }, [onQueueChange]);
  const [ruleFilter, setRuleFilterState] = useState(initialRuleKey);
  const setRuleFilter = useCallback((next: string) => { setRuleFilterState(next); onRuleKeyChange?.(next); }, [onRuleKeyChange]);
  const [reviewFilter, setReviewFilter] = useState<InsightsReviewFilter>("unreviewed");
  const [subFilters, setSubFilters] = useState<Record<ActionQueueSlug, string>>(() => ({
    expired: defaultSubFilter("expired"),
    disabled: defaultSubFilter("disabled"),
    shadowed: defaultSubFilter("shadowed"),
    unused: defaultSubFilter("unused"),
    broad: defaultSubFilter("broad"),
    reorder: defaultSubFilter("reorder"),
    ...(initialShow === "not_evaluable" && queueOfView(initialQueue) ? { [queueOfView(initialQueue)!]: notEvaluableSubFilter(queueOfView(initialQueue)!) } : {}),
  }));
  // Opened from a link: once the rows are there, the list the link asked for is brought into view (it sits below the overview).
  const arrival = useRef<HTMLDivElement | null>(null);
  const arrivalPending = useRef(initialQueue !== "all" || initialRuleKey !== "");
  const [queuePage, setQueuePage] = useState(0);
  // Which part of the loaded report the All insights view opens: every row, the object findings (I11, I12), or the findings that could not be evaluated.
  const [allScope, setAllScope] = useState<"" | "objects" | "ne">("");

  const [type, setType] = useState(""), [grade, setGrade] = useState("");
  // PO D3 (2026-12-09): the installation setting (read once by the Policy screen) is the starting number; a pill or a typed number
  // overrides it for this view only (null = follow the setting). The pills are PO Q-R1: 90 / 180 / 365 / Custom.
  const setting = useUnusedDays();
  const [daysOverride, setDays] = useState<number | null>(null);
  const days = daysOverride ?? setting.days;
  const [customDaysOpen, setCustomDaysOpen] = useState(false);
  const [page, setPage] = useState(0), [revision, setRevision] = useState(0);
  // Told by the one risky-rules list below, which stays mounted so that its card has counts and its own state survives a card change.
  const [riskyCounts, setRiskyCounts] = useState<RiskyCounts>(UNKNOWN_RISKY_COUNTS);
  // The same for the rule decisions view and its card.
  const [decisionCounts, setDecisionCounts] = useState<DecisionCounts>(UNKNOWN_DECISION_COUNTS);
  const freshnessThresholds = useFreshnessThresholds();

  // The highlighted row outlives the drawer: closing the detail leaves the row marked and focused.
  const [selected, setSelected] = useState<string | null>(null), [panel, setPanel] = useState<Panel>(null);
  const [changes, setChanges] = useState<ChangeItem[]>([]), [masked, setMasked] = useState<boolean | null>(null);
  const [basket, setBasket] = useState<BasketItem[]>([]);
  const [legacyClientDrafts, setLegacyClientDrafts] = useState<ClientSavedProposal[]>([]);
  const [legacyMigrated, setLegacyMigrated] = useState<boolean>(false);
  const [bulkOption, setBulkOption] = useState<string>("");
  const [savedToast, setSavedToast] = useState("");

  // Lane R-5 server-ledgered proposals, server-supplied allowed-actions booleans (`may_write`, `may_approve`), and 409 drift prompt.
  const [storedProposals, setStoredProposals] = useState<StoredProposalHeader[]>([]);
  const [proposalsNote, setProposalsNote] = useState<string>("");
  const [proposalsRecertAvailable, setProposalsRecertAvailable] = useState<boolean>(false);
  const [proposalDetailsById, setProposalDetailsById] = useState<Map<string, StoredProposalDetail>>(() => new Map());
  const [proposalsLoading, setProposalsLoading] = useState(false);
  const [proposalsError, setProposalsError] = useState("");
  const [proposalsRevision, setProposalsRevision] = useState(0);
  const [serverMayWrite, setServerMayWrite] = useState<boolean | undefined>(undefined);
  const [serverMayApprove, setServerMayApprove] = useState<boolean | undefined>(undefined);
  const [proposalBusy, setProposalBusy] = useState(false);
  const [busyProposalId, setBusyProposalId] = useState<string | null>(null);
  const [proposalActionError, setProposalActionError] = useState("");
  const [driftPrompt, setDriftPrompt] = useState<ActiveDriftPrompt | null>(null);
  const [editingDraft, setEditingDraft] = useState<EditingDraftState | null>(null);
  const [proposalsDrawerOpen, setProposalsDrawerOpen] = useState(false);
  // Cleanup runs are read only when the operator opens them.
  const [cleanupRunsOpen, setCleanupRunsOpen] = useState(false);
  /** A run to show in the cleanup runs panel; a new object each time, so the same run can be asked for again. */
  const [runRequest, setRunRequest] = useState<{ policy: string; runId: string } | null>(null);
  const [drawerProposalId, setDrawerProposalId] = useState<string | null>(null);
  const [loadingDrawerDetail, setLoadingDrawerDetail] = useState(false);
  const proposalDetailsRef = useRef<Map<string, StoredProposalDetail>>(new Map());

  // Lane R-3 interactive subset reorder & merge preview selection (stateless, pre-ticked to SAFE I7 + I5 candidates).
  const [previewMoveIds, setPreviewMoveIds] = useState<string[]>([]);
  const [previewMergeIds, setPreviewMergeIds] = useState<string[]>([]);
  const [previewAcrossSections, setPreviewAcrossSections] = useState(false);
  const previewTouchedRef = useRef(false);
  const previewPolicyKeyRef = useRef("");

  const [exporting, setExporting] = useState(false), [exportError, setExportError] = useState("");
  const rows = useRef(new Map<string, HTMLTableRowElement>()), changesButton = useRef<HTMLButtonElement | null>(null);
  const basketButton = useRef<HTMLButtonElement | null>(null);
  const returnFocus = useRef<HTMLElement | null>(null);
  const fullReportKeyRef = useRef("");

  const roleAllowsAdmin = useRoleAllows(PLANE_ADMIN);
  const fallbackCanWrite = typeof (data as { canWriteProposals?: unknown } | null)?.canWriteProposals === "boolean"
    ? Boolean((data as { canWriteProposals?: boolean }).canWriteProposals)
    : undefined;
  // Server-decided affordances ONLY (zero frontend role:* checks; NoRoleConditionalRenderingInFrontendTest):
  // rendered strictly from the server's `may_write` and `may_approve` booleans (and X-Nexus-Masked header).
  const mayWrite = masked === true
    ? false
    : serverMayWrite !== undefined
      ? serverMayWrite
      : (fallbackCanWrite !== undefined ? fallbackCanWrite : roleAllowsAdmin);
  const mayApprove = masked === true
    ? false
    : serverMayApprove === true;
  const canPropose = mayWrite || mayApprove;

  const validDays = Number.isInteger(days) && days >= 1 && days <= 36500;
  // Nothing is fetched, exported or linked with a guessed number: it waits until the setting read has finished.
  const daysUsable = validDays && setting.loaded;

  // Reset active view & report cache when switching policy packages.
  useEffect(() => {
    fullReportKeyRef.current = "";
    previewTouchedRef.current = false;
    previewPolicyKeyRef.current = "";
    proposalDetailsRef.current = new Map();
    setPreviewMoveIds([]);
    setPreviewMergeIds([]);
    setPreviewAcrossSections(false);
    setReportPageData(null);
    setAllReportInsights([]);
    setReportSeed(null);
    setStoppedSeed(null);
    setBaseFailedKey("");
    setStoredProposals([]);
    setProposalsNote("");
    setProposalsRecertAvailable(false);
    setProposalDetailsById(new Map());
    setServerMayWrite(undefined);
    setServerMayApprove(undefined);
    setProposalsError("");
    setProposalActionError("");
    setDriftPrompt(null);
    setEditingDraft(null);
    setProposalsDrawerOpen(false);
    setDrawerProposalId(null);
    setActiveViewState(initialQueue);
    setReviewFilter("unreviewed");
    setQueuePage(0);
    setPage(0);
    setSavedToast("");
  }, [policy]);

  // Primary page read (serves All insights with type/grade/page filters, and seeds the full report cache when unfiltered).
  useEffect(() => {
    let active = true;
    setData(null); setError(""); setExportError(""); setSelected(null); setPanel(null);
    if (!policy || !daysUsable) return;
    getPolicyInsights(policy, page, type, grade, days).then(result => {
      if (typeof result?.supported !== "boolean") throw new Error("Invalid insights response");
      if (result.supported && (!Array.isArray(result.insights) || !result.counts)) throw new Error("Invalid insights response");
      if (!active) return;
      const isMasked = responsesAreMasked();
      setData(result);
      setMasked(isMasked);

      const cacheKey = `${policy}:${days}:${revision}`;
      if (result.supported && type === "" && grade === "" && page === 0 && fullReportKeyRef.current !== cacheKey) {
        fullReportKeyRef.current = cacheKey;
        setReportPageData(result);
        setAllReportInsights(result.insights ?? []);
        setReportSeed(insightSeed(cacheKey, policy, days, result));
      }
    }).catch(failure => { if (active) setError(policyFailureText(failure, "Insights could not be loaded.")); });
    return () => { active = false; };
  }, [policy, page, type, grade, days, revision, daysUsable]);

  // If user jumped to a type/grade filter before page=0 unfiltered loaded for new `days`, fetch the unfiltered base report in background.
  useEffect(() => {
    const controller = new AbortController();
    const cacheKey = `${policy}:${days}:${revision}`;
    if (!policy || !daysUsable || (type === "" && grade === "" && page === 0) || fullReportKeyRef.current === cacheKey) return;
    readWhenNotBusy(() => getPolicyInsights(policy, 0, "", "", days), controller.signal).then(base => {
      if (controller.signal.aborted) return;
      if (!base?.supported || !Array.isArray(base.insights)) { setBaseFailedKey(cacheKey); return; }
      fullReportKeyRef.current = cacheKey;
      setReportPageData(base);
      setAllReportInsights(base.insights);
      setReportSeed(insightSeed(cacheKey, policy, days, base));
    }).catch(() => { if (!controller.signal.aborted) setBaseFailedKey(cacheKey); });
    return () => controller.abort();
  }, [policy, days, revision, daysUsable, type, grade, page, loadAttempt]);

  // The pages behind the first one. This run belongs to the report, not to the type / grade / page filter: it stops only when the
  // report changes (package, threshold, revision) or the tab goes away.
  const reportKey = `${policy}:${days}:${revision}`;
  useEffect(() => {
    if (!reportSeed || reportSeed.key !== reportKey || missingInsightPages(reportSeed).length === 0) return;
    const controller = new AbortController();
    setStoppedSeed(null);
    void loadInsightPages(reportSeed, next => getPolicyInsights(reportSeed.policy, next, "", "", reportSeed.days), controller.signal,
      () => setAllReportInsights(mergedInsights(reportSeed)))
      .then(() => { if (!controller.signal.aborted && missingInsightPages(reportSeed).length > 0) setStoppedSeed(reportSeed); });
    return () => controller.abort();
  }, [reportSeed, reportKey, loadAttempt]);

  const currentSeed = reportSeed?.key === reportKey ? reportSeed : null;
  const reportStatus: "complete" | "loading" | "incomplete" = currentSeed
    ? missingInsightPages(currentSeed).length === 0 ? "complete" : stoppedSeed === currentSeed ? "incomplete" : "loading"
    : baseFailedKey === reportKey ? "incomplete" : "loading";
  const loadingRemainingPages = reportStatus === "loading";
  const listPartial = reportStatus !== "complete";
  const loadRest = () => { setStoppedSeed(null); setBaseFailedKey(""); setLoadAttempt(a => a + 1); };

  useEffect(() => {
    if (policy && masked !== null) {
      setChanges(loadChangeList(policy, masked));
      setBasket(loadBasket(policy, masked));
      setLegacyClientDrafts(loadSavedProposals(policy, masked));
      setLegacyMigrated(isLegacyChangeListMigrated(policy, masked));
    }
  }, [policy, masked]);

  // Load server-ledgered proposals and server-supplied `may_write` / `may_approve` booleans once the package supports Insights.
  useEffect(() => {
    let active = true;
    if (!policy || !data?.supported) return;
    setProposalsLoading(true);
    setProposalsError("");
    listPolicyProposals(policy).then(async resp => {
      if (!active) return;
      if (typeof resp?.may_write === "boolean") setServerMayWrite(resp.may_write);
      if (typeof resp?.may_approve === "boolean") setServerMayApprove(resp.may_approve);
      if (!Array.isArray(resp?.proposals)) {
        setProposalsLoading(false);
        return;
      }
      setStoredProposals(resp.proposals);
      setProposalsNote(resp.proposalsNote ?? "");
      setProposalsRecertAvailable(Boolean(resp.recertification?.available));
      setMasked(responsesAreMasked());

      const toHydrate = resp.proposals
        .filter(p => (p.proposalState === "APPROVED" || p.proposalState === "SUBMITTED" || p.proposalState === "DRAFT")
          && !proposalDetailsRef.current.has(p.proposalId))
        .slice(0, 20);
      if (toHydrate.length > 0) {
        const fetched = await Promise.all(
          toHydrate.map(p => getStoredPolicyProposal(p.proposalId).catch(() => null)),
        );
        if (!active) return;
        const nextMap = new Map(proposalDetailsRef.current);
        for (const d of fetched) {
          if (d && typeof d.proposalId === "string" && Array.isArray(d.items)) {
            nextMap.set(d.proposalId, d);
          }
        }
        proposalDetailsRef.current = nextMap;
        setProposalDetailsById(nextMap);
      }
      setProposalsLoading(false);
    }).catch(failure => {
      if (!active) return;
      setProposalsLoading(false);
      setProposalsError(policyFailureText(failure, "Saved proposals could not be loaded."));
    });
    return () => { active = false; };
  }, [policy, data?.supported, revision, proposalsRevision]);

  // Focus goes back to where the drawer was opened from, after the drawer has let go of it.
  useEffect(() => { if (panel === null && returnFocus.current) { returnFocus.current.focus(); returnFocus.current = null; } }, [panel]);

  const storeChanges = useCallback((next: ChangeItem[]) => {
    setChanges(next);
    if (policy && masked !== null) saveChangeList(policy, masked, next);
  }, [policy, masked]);

  const storeBasket = useCallback((next: BasketItem[]) => {
    setBasket(next);
    if (policy && masked !== null) saveBasket(policy, masked, next);
  }, [policy, masked]);

  const upsertStoredProposal = useCallback((detail: StoredProposalDetail) => {
    if (typeof detail.may_write === "boolean") setServerMayWrite(detail.may_write);
    if (typeof detail.may_approve === "boolean") setServerMayApprove(detail.may_approve);
    const nextMap = new Map(proposalDetailsRef.current);
    nextMap.set(detail.proposalId, detail);
    proposalDetailsRef.current = nextMap;
    setProposalDetailsById(nextMap);
    setStoredProposals(prev => {
      const idx = prev.findIndex(p => p.proposalId === detail.proposalId);
      if (idx === -1) return [detail, ...prev];
      const copy = [...prev];
      copy[idx] = detail;
      return copy;
    });
  }, []);

  const baseData = reportPageData ?? data;
  // A stable empty list: `?? []` here made a new array on every render while the page was reloading (data null, an older
  // report still shown), and the effects below that depend on `fullInsights` then ran on every render without end.
  const fullInsights = allReportInsights.length > 0 ? allReportInsights : (data?.insights ?? NO_INSIGHTS);

  // Pre-tick proven SAFE I7 moves and I5 merges for the subset preview until the operator edits the subset.
  useEffect(() => {
    const scopeKey = `${policy}:${days}:${revision}`;
    if (previewPolicyKeyRef.current !== scopeKey) {
      previewPolicyKeyRef.current = scopeKey;
      previewTouchedRef.current = false;
    }
    if (!baseData?.supported || previewTouchedRef.current) return;
    const defaults = defaultSubsetSelection(fullInsights);
    setPreviewMoveIds(defaults.moveRuleIds);
    setPreviewMergeIds(defaults.mergeSurvivingRuleIds);
  }, [policy, days, revision, baseData?.supported, fullInsights]);

  const previewMoveIdSet = useMemo(() => new Set(previewMoveIds), [previewMoveIds]);
  const previewMergeIdSet = useMemo(() => new Set(previewMergeIds), [previewMergeIds]);

  const insightsById = useMemo(() => {
    const m = new Map<string, PolicyInsight>();
    for (const i of fullInsights) m.set(i.insightId, i);
    for (const i of data?.insights ?? []) if (!m.has(i.insightId)) m.set(i.insightId, i);
    return m;
  }, [fullInsights, data?.insights]);

  const linkedI7ByRuleId = useMemo(() => {
    const m = new Map<string, PolicyInsight>();
    for (const i of fullInsights) {
      if (i.insightType !== "I7") continue;
      const sub = primaryRuleRef(i);
      if (sub?.ruleId) m.set(sub.ruleId, i);
    }
    return m;
  }, [fullInsights]);

  const basketByRuleKey = useMemo(() => {
    const m = new Map<string, BasketItem>();
    for (const item of basket) m.set(item.ruleKey, item);
    return m;
  }, [basket]);

  const openDetail = (id: string) => { returnFocus.current = rows.current.get(id) ?? null; setSelected(id); setPanel("detail"); };
  const openChanges = () => { returnFocus.current = changesButton.current; setPanel("changes"); };
  const openBasketDrawer = () => { returnFocus.current = basketButton.current; setPanel("basket"); };
  const close = () => setPanel(null);

  const addChange = (insight: PolicyInsight, action: SuggestedAction, snapshotAt: string | undefined) =>
    storeChanges(withChange(changes, changeItem(insight, action, snapshotAt ?? data?.collectedAt)));
  const removeChange = (insightId: string) => storeChanges(withoutChange(changes, insightId));

  const chooseBasketOption = useCallback((insight: PolicyInsight, optionKind: OptionKind, snapshotAt?: string) => {
    const sub = primaryRuleRef(insight);
    const item = buildBasketItem(insight, optionKind, {
      snapshotAt: snapshotAt ?? baseData?.collectedAt ?? data?.collectedAt ?? null,
      vendor: baseData?.vendor ?? data?.vendor,
      linkedI7: sub ? linkedI7ByRuleId.get(sub.ruleId) ?? null : null,
      queue: queueOfView(activeView) ?? undefined,
    });
    storeBasket(upsertBasketItems(basket, [item]));
    setSavedToast("");
    if (sub?.ruleId && (insight.insightType === "I7" || insight.insightType === "I5")) {
      previewTouchedRef.current = true;
      const nextMoves = new Set(previewMoveIds);
      const nextMerges = new Set(previewMergeIds);
      if (insight.insightType === "I7") {
        if (optionKind === "KEEP_WITH_REASON") nextMoves.delete(sub.ruleId);
        else if (optionKind === "REORDER_RULE") nextMoves.add(sub.ruleId);
      } else if (insight.insightType === "I5") {
        if (optionKind === "KEEP_WITH_REASON") nextMerges.delete(sub.ruleId);
        else if (optionKind === "MERGE_RULES") nextMerges.add(sub.ruleId);
      }
      const ordered = orderedSubsetIds(fullInsights, nextMoves, nextMerges);
      setPreviewMoveIds(ordered.moveRuleIds);
      setPreviewMergeIds(ordered.mergeSurvivingRuleIds);
    }
  }, [basket, baseData, data, linkedI7ByRuleId, activeView, storeBasket, previewMoveIds, previewMergeIds, fullInsights]);

  const toggleReorderPreviewInsight = useCallback((insight: PolicyInsight) => {
    const sub = primaryRuleRef(insight);
    if (!sub?.ruleId) return;
    previewTouchedRef.current = true;
    const nextMoves = new Set(previewMoveIds);
    const nextMerges = new Set(previewMergeIds);
    if (insight.insightType === "I5") {
      if (nextMerges.has(sub.ruleId)) nextMerges.delete(sub.ruleId);
      else nextMerges.add(sub.ruleId);
    } else {
      if (nextMoves.has(sub.ruleId)) nextMoves.delete(sub.ruleId);
      else nextMoves.add(sub.ruleId);
    }
    const ordered = orderedSubsetIds(fullInsights, nextMoves, nextMerges);
    setPreviewMoveIds(ordered.moveRuleIds);
    setPreviewMergeIds(ordered.mergeSurvivingRuleIds);
  }, [previewMoveIds, previewMergeIds, fullInsights]);

  const applyPreviewAcceptedToBasket = useCallback((items: BasketItem[]) => {
    if (items.length === 0) return;
    storeBasket(upsertBasketItems(basket, items));
    setSavedToast("");
  }, [basket, storeBasket]);

  const toggleRowCheckbox = useCallback((insight: PolicyInsight) => {
    if (insight.rules.length === 0) return;
    const key = ruleKeyOf(insight);
    const existing = basketByRuleKey.get(key);
    if (existing) {
      storeBasket(removeBasketByRuleKeys(basket, new Set([key])));
    } else {
      const sub = primaryRuleRef(insight);
      const linked = sub ? linkedI7ByRuleId.get(sub.ruleId) ?? null : null;
      const opt = defaultOptionForInsight(insight, linked);
      chooseBasketOption(insight, opt);
    }
  }, [basket, basketByRuleKey, linkedI7ByRuleId, storeBasket, chooseBasketOption]);

  const removeRuleFromBasket = useCallback((ruleKey: string) => {
    storeBasket(removeBasketByRuleKeys(basket, new Set([ruleKey])));
  }, [basket, storeBasket]);

  const updateReason = useCallback((ruleKey: string, reason: string) => {
    storeBasket(updateBasketItemReason(basket, ruleKey, reason));
  }, [basket, storeBasket]);

  const applyBulkOption = useCallback((optValue: string) => {
    setBulkOption(optValue);
    if (!optValue) return;
    const kind = optValue as OptionKind;
    storeBasket(bulkSetBasketOption(basket, kind, insightsById, linkedI7ByRuleId, {
      snapshotAt: baseData?.collectedAt ?? data?.collectedAt ?? null,
      vendor: baseData?.vendor ?? data?.vendor,
    }));
  }, [basket, insightsById, linkedI7ByRuleId, baseData, data, storeBasket]);

  const handleProposalFailure = useCallback((
    failure: unknown,
    source: "proposal" | "basket" | "reorder",
    proposalId?: string,
  ) => {
    const drift = parseProposalDriftError(failure);
    if (drift) {
      setDriftPrompt({ ...drift, source, proposalId });
      setProposalActionError("");
      return;
    }
    setProposalActionError(policyFailureText(failure, "Proposal request could not be completed."));
  }, []);

  const ensureProposalDetail = useCallback(async (proposalId: string): Promise<StoredProposalDetail | null> => {
    const cached = proposalDetailsRef.current.get(proposalId);
    if (cached) return cached;
    setLoadingDrawerDetail(true);
    try {
      const detail = await getStoredPolicyProposal(proposalId);
      if (detail && typeof detail.proposalId === "string" && Array.isArray(detail.items)) {
        upsertStoredProposal(detail);
        return detail;
      }
      return null;
    } finally {
      setLoadingDrawerDetail(false);
    }
  }, [upsertStoredProposal]);

  const saveDraftFromItems = useCallback(async (
    itemsToSave: readonly BasketItem[],
    meta: BasketProposalMeta & { acrossSections?: boolean; preferredVerdict?: string | null; source?: "basket" | "reorder" } = {},
  ) => {
    if (itemsToSave.length === 0) return;
    setProposalActionError("");
    setDriftPrompt(null);
    const queueForDraft: ActionQueueSlug | "all" = meta.source === "reorder"
      ? "reorder"
      : (queueOfView(activeView) ?? "all");
    const built = buildProposalWriteRequest(itemsToSave, {
      title: meta.title ?? editingDraft?.title,
      changeTicketRef: meta.changeTicketRef ?? editingDraft?.changeTicketRef,
      summaryNote: meta.summaryNote ?? editingDraft?.summaryNote,
      acrossSections: meta.acrossSections ?? previewAcrossSections,
      queue: queueForDraft,
      preferredVerdict: meta.preferredVerdict,
    });
    if (!built.request) {
      setProposalActionError(built.validationError ?? "Proposal validation failed.");
      return;
    }
    setProposalBusy(true);
    try {
      const targetEditId = meta.source === "reorder" ? null : editingDraft?.proposalId ?? null;
      const saved = targetEditId
        ? await updatePolicyProposal(targetEditId, built.request)
        : await createPolicyProposal(policy, built.request);
      upsertStoredProposal(saved);
      if (meta.source !== "reorder") {
        storeBasket([]);
        setBulkOption("");
        setEditingDraft(null);
        if (panel === "basket") setPanel(null);
      }
      const titleLabel = formatProposalTitle(saved, masked === true);
      setSavedToast(`${targetEditId ? "Updated" : "Saved"} draft proposal "${titleLabel}" (${formatCount(saved.itemCount)} ${saved.itemCount === 1 ? "rule" : "rules"}).`);
    } catch (failure) {
      handleProposalFailure(failure, meta.source ?? "basket", editingDraft?.proposalId);
    } finally {
      setProposalBusy(false);
    }
  }, [activeView, editingDraft, previewAcrossSections, policy, upsertStoredProposal, storeBasket, panel, masked, handleProposalFailure]);

  /**
   * Lane R-6: the Basket Bar's report button. The basket is saved as a draft proposal first (created, or updated when a draft is
   * being edited) and the report is of that stored proposal, so it names the exact rule versions. Unlike Save draft it keeps the
   * basket and the drawer as they are: the operator is still working on it.
   */
  const prepareBasketReport = useCallback(async (): Promise<PolicyReportTarget | null> => {
    if (basket.length === 0) return null;
    setProposalActionError("");
    setDriftPrompt(null);
    const built = buildProposalWriteRequest(basket, {
      title: editingDraft?.title,
      changeTicketRef: editingDraft?.changeTicketRef,
      summaryNote: editingDraft?.summaryNote,
      acrossSections: previewAcrossSections,
      queue: queueOfView(activeView) ?? "all",
    });
    if (!built.request) {
      setProposalActionError(built.validationError ?? "Proposal validation failed.");
      return null;
    }
    setProposalBusy(true);
    try {
      const saved = editingDraft
        ? await updatePolicyProposal(editingDraft.proposalId, built.request)
        : await createPolicyProposal(policy, built.request);
      upsertStoredProposal(saved);
      setEditingDraft({
        proposalId: saved.proposalId,
        title: editingDraft?.title ?? "",
        changeTicketRef: editingDraft?.changeTicketRef ?? "",
        summaryNote: editingDraft?.summaryNote ?? "",
      });
      setSavedToast(`${editingDraft ? "Updated" : "Saved"} draft proposal "${formatProposalTitle(saved, masked === true)}" for the report (${formatCount(saved.itemCount)} ${saved.itemCount === 1 ? "rule" : "rules"}).`);
      return { kind: "proposal", proposalId: saved.proposalId, correlationId: saved.correlationId };
    } catch (failure) {
      handleProposalFailure(failure, "basket", editingDraft?.proposalId);
      return null;
    } finally {
      setProposalBusy(false);
    }
  }, [basket, editingDraft, previewAcrossSections, activeView, policy, upsertStoredProposal, masked, handleProposalFailure]);

  const submitProposalFromItems = useCallback(async (
    itemsToSave: readonly BasketItem[],
    meta: BasketProposalMeta & { acrossSections?: boolean; preferredVerdict?: string | null; source?: "basket" | "reorder" } = {},
  ) => {
    if (itemsToSave.length === 0) return;
    setProposalActionError("");
    setDriftPrompt(null);
    const queueForDraft: ActionQueueSlug | "all" = meta.source === "reorder"
      ? "reorder"
      : (queueOfView(activeView) ?? "all");
    const built = buildProposalWriteRequest(itemsToSave, {
      title: meta.title ?? editingDraft?.title,
      changeTicketRef: meta.changeTicketRef ?? editingDraft?.changeTicketRef,
      summaryNote: meta.summaryNote ?? editingDraft?.summaryNote,
      acrossSections: meta.acrossSections ?? previewAcrossSections,
      queue: queueForDraft,
      preferredVerdict: meta.preferredVerdict,
    });
    if (!built.request) {
      setProposalActionError(built.validationError ?? "Proposal validation failed.");
      return;
    }
    setProposalBusy(true);
    try {
      const targetEditId = meta.source === "reorder" ? null : editingDraft?.proposalId ?? null;
      const draft = targetEditId
        ? await updatePolicyProposal(targetEditId, built.request)
        : await createPolicyProposal(policy, built.request);
      const submitted = await submitPolicyProposal(draft.proposalId);
      upsertStoredProposal(submitted);
      if (meta.source !== "reorder") {
        storeBasket([]);
        setBulkOption("");
        setEditingDraft(null);
        if (panel === "basket") setPanel(null);
      }
      const titleLabel = formatProposalTitle(submitted, masked === true);
      setSavedToast(`Submitted proposal "${titleLabel}" for approval (${formatCount(submitted.itemCount)} ${submitted.itemCount === 1 ? "rule" : "rules"}).`);
    } catch (failure) {
      handleProposalFailure(failure, meta.source ?? "basket", editingDraft?.proposalId);
    } finally {
      setProposalBusy(false);
    }
  }, [activeView, editingDraft, previewAcrossSections, policy, upsertStoredProposal, storeBasket, panel, masked, handleProposalFailure]);

  const approveProposalFromItems = useCallback(async (
    itemsToSave: readonly BasketItem[],
    meta: BasketProposalMeta & { acrossSections?: boolean; preferredVerdict?: string | null; source?: "basket" | "reorder" } = {},
  ) => {
    if (itemsToSave.length === 0) return;
    setProposalActionError("");
    setDriftPrompt(null);
    const queueForDraft: ActionQueueSlug | "all" = meta.source === "reorder"
      ? "reorder"
      : (queueOfView(activeView) ?? "all");
    const built = buildProposalWriteRequest(itemsToSave, {
      title: meta.title ?? editingDraft?.title,
      changeTicketRef: meta.changeTicketRef ?? editingDraft?.changeTicketRef,
      summaryNote: meta.summaryNote ?? editingDraft?.summaryNote,
      acrossSections: meta.acrossSections ?? previewAcrossSections,
      queue: queueForDraft,
      preferredVerdict: meta.preferredVerdict,
    });
    if (!built.request) {
      setProposalActionError(built.validationError ?? "Proposal validation failed.");
      return;
    }
    setProposalBusy(true);
    const targetEditId = meta.source === "reorder" ? null : editingDraft?.proposalId ?? null;
    try {
      let approved: StoredProposalDetail;
      if (targetEditId) {
        const updated = await updatePolicyProposal(targetEditId, built.request);
        upsertStoredProposal(updated);
        approved = await approvePolicyProposal(updated.proposalId, updated.proposalDigest ?? "");
      } else {
        approved = await proposeAndApprovePolicyProposal(policy, built.request);
      }
      upsertStoredProposal(approved);
      if (meta.source !== "reorder") {
        storeBasket([]);
        setBulkOption("");
        setEditingDraft(null);
        if (panel === "basket") setPanel(null);
      }
      const titleLabel = formatProposalTitle(approved, masked === true);
      setSavedToast(`Approved proposal "${titleLabel}" (${formatCount(approved.itemCount)} ${approved.itemCount === 1 ? "rule" : "rules"}).`);
    } catch (failure) {
      handleProposalFailure(failure, meta.source ?? "basket", targetEditId ?? undefined);
    } finally {
      setProposalBusy(false);
    }
  }, [activeView, editingDraft, previewAcrossSections, policy, upsertStoredProposal, storeBasket, panel, masked, handleProposalFailure]);

  const handleSubmitStoredProposal = useCallback(async (proposalId: string) => {
    setProposalActionError("");
    setDriftPrompt(null);
    setBusyProposalId(proposalId);
    try {
      const submitted = await submitPolicyProposal(proposalId);
      upsertStoredProposal(submitted);
      setSavedToast(`Submitted proposal "${formatProposalTitle(submitted, masked === true)}" for approval.`);
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [upsertStoredProposal, masked, handleProposalFailure]);

  const handleApproveStoredProposal = useCallback(async (proposalId: string) => {
    setProposalActionError("");
    setDriftPrompt(null);
    setBusyProposalId(proposalId);
    try {
      const header = storedProposals.find(p => p.proposalId === proposalId);
      let digest = proposalDetailsRef.current.get(proposalId)?.proposalDigest ?? header?.proposalDigest ?? null;
      if (!digest) {
        const detail = await ensureProposalDetail(proposalId);
        digest = detail?.proposalDigest ?? null;
      }
      if (!digest) {
        setProposalActionError("Proposal digest could not be read; reload the proposal and try again.");
        return;
      }
      const approved = await approvePolicyProposal(proposalId, digest);
      upsertStoredProposal(approved);
      setSavedToast(`Approved proposal "${formatProposalTitle(approved, masked === true)}".`);
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [storedProposals, ensureProposalDetail, upsertStoredProposal, masked, handleProposalFailure]);

  const handleRejectStoredProposal = useCallback(async (proposalId: string, reason: string) => {
    setProposalActionError("");
    setDriftPrompt(null);
    setBusyProposalId(proposalId);
    try {
      const rejected = await rejectPolicyProposal(proposalId, reason);
      upsertStoredProposal(rejected);
      setSavedToast(`Rejected proposal "${formatProposalTitle(rejected, masked === true)}".`);
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [upsertStoredProposal, masked, handleProposalFailure]);

  const handleWithdrawStoredProposal = useCallback(async (proposalId: string) => {
    setProposalActionError("");
    setDriftPrompt(null);
    setBusyProposalId(proposalId);
    try {
      const withdrawn = await withdrawPolicyProposal(proposalId);
      upsertStoredProposal(withdrawn);
      if (editingDraft?.proposalId === proposalId) setEditingDraft(null);
      setSavedToast(`Withdrawn proposal "${formatProposalTitle(withdrawn, masked === true)}".`);
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [upsertStoredProposal, editingDraft?.proposalId, masked, handleProposalFailure]);

  const handleCloneStoredProposal = useCallback(async (proposalId: string) => {
    setProposalActionError("");
    setDriftPrompt(null);
    setBusyProposalId(proposalId);
    try {
      const cloned = await clonePolicyProposal(proposalId);
      upsertStoredProposal(cloned);
      const dropped = cloned.droppedItems ?? 0;
      const droppedNote = dropped > 0
        ? ` (${formatCount(dropped)} ${dropped === 1 ? "rule" : "rules"} no longer in the latest snapshot dropped)`
        : "";
      setSavedToast(`Cloned to new draft "${formatProposalTitle(cloned, masked === true)}"${droppedNote}.`);
      if (proposalsDrawerOpen && drawerProposalId === proposalId) {
        setDrawerProposalId(cloned.proposalId);
      }
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [upsertStoredProposal, masked, proposalsDrawerOpen, drawerProposalId, handleProposalFailure]);

  const handleEditStoredInBasket = useCallback(async (proposalId: string) => {
    setProposalActionError("");
    setBusyProposalId(proposalId);
    try {
      const detail = await ensureProposalDetail(proposalId);
      if (!detail) return;
      const items = storedProposalToBasketItems(detail, fullInsights, baseData?.vendor ?? data?.vendor);
      storeBasket(items);
      setEditingDraft({
        proposalId: detail.proposalId,
        title: detail.proposalTitle === "reason present" ? "" : detail.proposalTitle,
        changeTicketRef: detail.changeTicketRef === "reference present" ? "" : (detail.changeTicketRef ?? ""),
        summaryNote: detail.summaryNote === "reason present" ? "" : (detail.summaryNote ?? ""),
      });
      setProposalsDrawerOpen(false);
      setPanel("basket");
    } catch (failure) {
      handleProposalFailure(failure, "proposal", proposalId);
    } finally {
      setBusyProposalId(null);
    }
  }, [ensureProposalDetail, fullInsights, baseData?.vendor, data?.vendor, storeBasket, handleProposalFailure]);

  const handleInspectStoredProposal = useCallback((proposalId: string) => {
    setDrawerProposalId(proposalId);
    setProposalsDrawerOpen(true);
    void ensureProposalDetail(proposalId);
  }, [ensureProposalDetail]);

  const handleRefreshDrifted = useCallback(async () => {
    if (!driftPrompt) return;
    setProposalBusy(true);
    setProposalActionError("");
    const targetId = driftPrompt.proposalId;
    const driftCode = driftPrompt.code;
    try {
      setRevision(r => r + 1);
      if (targetId && mayWrite) {
        if (driftCode === "PROPOSAL_CHANGED_DURING_APPROVAL") {
          const fresh = await getStoredPolicyProposal(targetId);
          upsertStoredProposal(fresh);
          setDriftPrompt(null);
          setSavedToast("Reloaded the latest proposal digest; review and approve when ready.");
        } else {
          const cloned = await clonePolicyProposal(targetId);
          upsertStoredProposal(cloned);
          setDriftPrompt(null);
          if (drawerProposalId === targetId) setDrawerProposalId(cloned.proposalId);
          const dropped = cloned.droppedItems ?? 0;
          const droppedNote = dropped > 0
            ? ` (${formatCount(dropped)} ${dropped === 1 ? "rule" : "rules"} absent from the latest snapshot dropped)`
            : "";
          setSavedToast(`Refreshed draft "${formatProposalTitle(cloned, masked === true)}" against the latest snapshot${droppedNote}.`);
        }
      } else if (targetId) {
        const fresh = await getStoredPolicyProposal(targetId);
        upsertStoredProposal(fresh);
        setDriftPrompt(null);
        setSavedToast("Reloaded proposal against the latest stored state.");
      } else {
        storeBasket(basket.map(item => ({ ...item, expectedRuleHash: null, expectedObjectsHash: null })));
        setDriftPrompt(null);
        setSavedToast("Refreshed insights against the latest snapshot; review your selection and try again.");
      }
    } catch (failure) {
      setProposalActionError(policyFailureText(failure, "Draft refresh against the latest snapshot failed."));
    } finally {
      setProposalBusy(false);
    }
  }, [driftPrompt, mayWrite, upsertStoredProposal, drawerProposalId, masked, storeBasket, basket]);

  const handleImportAndClearLegacy = useCallback(async () => {
    if (!policy || masked === null) return;
    // The import clears the browser list and skips rules it finds no row for, so it needs every row.
    if (listPartial) { setProposalActionError("Not every finding is loaded yet, so the change list was not imported. It is still in this browser."); return; }
    setProposalActionError("");
    setProposalBusy(true);
    try {
      const converted = convertLegacyLocalToBasketItems(changes, legacyClientDrafts, fullInsights, {
        snapshotAt: baseData?.collectedAt ?? data?.collectedAt ?? null,
        vendor: baseData?.vendor ?? data?.vendor,
      });
      if (converted.items.length === 0) {
        clearLegacyLocalProposals(policy, masked);
        setChanges([]);
        setLegacyClientDrafts([]);
        setLegacyMigrated(true);
        setSavedToast(`Cleared legacy browser change list (0 matching security rules in the current snapshot; ${formatCount(converted.skippedCount)} non-rule or absent items skipped).`);
        if (panel === "changes") setPanel(null);
        return;
      }
      const built = buildProposalWriteRequest(converted.items, {
        title: `Imported browser change list (${converted.items.length} ${converted.items.length === 1 ? "rule" : "rules"})`,
        queue: "all",
      });
      if (!built.request) {
        setProposalActionError(built.validationError ?? "Legacy change list could not be imported.");
        return;
      }
      const created = await createPolicyProposal(policy, built.request);
      upsertStoredProposal(created);
      clearLegacyLocalProposals(policy, masked);
      setChanges([]);
      setLegacyClientDrafts([]);
      setLegacyMigrated(true);
      if (panel === "changes") setPanel(null);
      const skipSuffix = converted.skippedCount > 0
        ? ` (${formatCount(converted.skippedCount)} non-rule or absent ${converted.skippedCount === 1 ? "item" : "items"} skipped)`
        : "";
      setSavedToast(`Imported ${formatCount(created.itemCount)} ${created.itemCount === 1 ? "rule" : "rules"} into server draft "${formatProposalTitle(created, masked === true)}" and cleared browser storage${skipSuffix}.`);
    } catch (failure) {
      handleProposalFailure(failure, "basket");
    } finally {
      setProposalBusy(false);
    }
  }, [policy, masked, changes, legacyClientDrafts, fullInsights, baseData, data, panel, upsertStoredProposal, handleProposalFailure, listPartial]);

  const handleClearLegacyOnly = useCallback(() => {
    if (!policy || masked === null) return;
    clearLegacyLocalProposals(policy, masked);
    setChanges([]);
    setLegacyClientDrafts([]);
    setLegacyMigrated(true);
    setSavedToast("Cleared legacy browser change list.");
  }, [policy, masked]);

  const exportList = (kind: "txt" | "csv") => {
    const at = new Date(), name = `policy-change-list-${at.toISOString().slice(0, 16).replace(/[:T]/g, "-")}Z.${kind}`;
    if (kind === "csv") downloadText(name, changeListCsv(changes));
    else downloadText(name, changeListText(changes, { packageName: policyName, masked: masked === true, exportedAt: at }), "text/plain;charset=utf-8");
  };

  const exportBasketFile = (itemsToExport: readonly BasketItem[]) => {
    const at = new Date(), name = `policy-proposal-basket-${at.toISOString().slice(0, 16).replace(/[:T]/g, "-")}Z.csv`;
    downloadText(name, basketCsv(itemsToExport, masked === true));
  };

  const exportInsightsCsv = async () => {
    setExporting(true); setExportError("");
    try {
      const blob = await downloadPolicyInsights(policy, type, grade, days);
      const url = URL.createObjectURL(blob), a = document.createElement("a");
      a.href = url; a.download = "policy-insights.csv"; a.click(); URL.revokeObjectURL(url);
    } catch (failure) { setExportError(policyFailureText(failure, "Insights CSV could not be exported.")); }
    finally { setExporting(false); }
  };

  const selectDaysPreset = (nextDays: number) => {
    setCustomDaysOpen(false);
    setDays(nextDays);
    setPage(0);
    setQueuePage(0);
  };

  const resetToSetting = () => {
    setCustomDaysOpen(false);
    setDays(null);
    setPage(0);
    setQueuePage(0);
  };

  const cards = useMemo(() => queueCardSummaries(fullInsights, baseData, days), [fullInsights, baseData, days]);
  const extraCounts = useMemo(() => extraCardCounts(fullInsights), [fullInsights]);
  // One partition of the loaded rows: the six queue cards, the Objects card and the Not evaluated card. The All insights total is their sum.
  const allTotal = useMemo(() => allInsightsTotal(cards, extraCounts), [cards, extraCounts]);
  const allNeSummary = useMemo(() => queueNotEvaluable("all", fullInsights, baseData), [fullInsights, baseData]);

  // The chip names the rule as the loaded rows name it (already masked); a rule with no insight has no row to name it.
  const ruleFilterName = useMemo(() => {
    if (ruleFilter === "") return "";
    for (const insight of fullInsights) {
      const found = insight.rules.find(rule => rule.ruleId === ruleFilter) ?? (ruleKeyOf(insight) === ruleFilter ? primaryRuleRef(insight) : null);
      if (found) return found.name ? `${found.number} · ${found.name}` : `${found.number}`;
    }
    return "(selected from a link)";
  }, [ruleFilter, fullInsights]);
  const activeQueueSlug = queueOfView(activeView);
  const activeQueueCard = activeQueueSlug ? cards.find(c => c.slug === activeQueueSlug) ?? null : null;
  const activeSubFilter = activeQueueSlug ? subFilters[activeQueueSlug] : "";
  const activeSubFilterOptions = useMemo(
    () => activeQueueSlug ? queueSubFilters(activeQueueSlug, fullInsights, baseData) : [],
    [activeQueueSlug, fullInsights, baseData],
  );
  const activeSubFilterMeta = activeSubFilterOptions.find(o => o.id === activeSubFilter) ?? activeSubFilterOptions[0];

  // While pages are missing a number counted from rows is exact only when every finding of its types is here (the server sends its
  // own count per type over the whole package); otherwise it is the server's number or a lower bound. Rows of an older report count for nothing.
  const complete = (types: readonly InsightType[]) => !listPartial || (currentSeed !== null && typesLoaded(fullInsights, data?.byType, types));
  const queueComplete = activeQueueSlug === null || complete(queueTypes(activeQueueSlug));
  const loadedOnly = (count: number) => atLeast(currentSeed ? count : 0);
  // With no finding left unevaluated anywhere, a card's rows are exactly the findings of its types.
  const fromServer = (types: readonly InsightType[]) => data?.byGrade?.NOT_EVALUABLE === 0 ? serverTypeCount(data.byType, types) : null;
  const countOrBound = (types: readonly InsightType[], count: number): string => {
    if (complete(types)) return formatCount(count);
    const server = fromServer(types);
    return server !== null ? formatCount(server) : loadedOnly(count);
  };

  const keptIndex = useMemo(
    () => deriveKeptRules(storedProposals, proposalDetailsById),
    [storedProposals, proposalDetailsById],
  );
  const invalidatedKeptIndex = useMemo(
    () => deriveInvalidatedKeptRules(storedProposals, proposalDetailsById),
    [storedProposals, proposalDetailsById],
  );
  const recertificationAvailable = Boolean(
    baseData?.recertification?.available
    || data?.recertification?.available
    || proposalsRecertAvailable
    || onEnrollCleanupCampaign
    || onOpenRecertificationHistory,
  );

  // Cross-page matching insights for the active queue + sub-filter across the FULL cached report (not just page 0).
  const baseMatchingQueueInsights = useMemo(() => {
    if (!activeQueueSlug) return [];
    // The read-only timed inventory (bounded, open-ended) rides beside the findings, never inside the report list.
    const pool = activeQueueSlug === "expired" && (activeSubFilter === "bounded" || activeSubFilter === "open_ended")
      ? (baseData?.timedInventory ?? NO_INSIGHTS) : fullInsights;
    const matching = filterInsightsByRule(pool.filter(i => matchesQueueSubFilter(i, activeQueueSlug, activeSubFilter, baseData?.collectedAt ?? null)), ruleFilter);
    return activeQueueSlug === "broad" ? sortBroadByRisk(matching) : matching;
  }, [activeQueueSlug, fullInsights, activeSubFilter, baseData?.collectedAt, baseData?.timedInventory, ruleFilter]);

  const unreviewedQueueCount = useMemo(
    () => baseMatchingQueueInsights.filter(i => matchesReviewFilter(i, "unreviewed", keptIndex)).length,
    [baseMatchingQueueInsights, keptIndex],
  );
  const keptQueueCount = useMemo(
    () => baseMatchingQueueInsights.filter(i => matchesReviewFilter(i, "kept", keptIndex)).length,
    [baseMatchingQueueInsights, keptIndex],
  );

  const reviewMatchingInsights = useMemo(
    () => baseMatchingQueueInsights.filter(i => matchesReviewFilter(i, reviewFilter, keptIndex)),
    [baseMatchingQueueInsights, reviewFilter, keptIndex],
  );
  // The Broad scope action filter narrows last, so its All is exactly the list without it and the other three add up to it.
  const matchingQueueInsights = useMemo(
    () => activeQueueSlug === "broad" && broadAction !== "all"
      ? reviewMatchingInsights.filter(i => broadActionOf(i) === broadAction) : reviewMatchingInsights,
    [reviewMatchingInsights, activeQueueSlug, broadAction],
  );

  const keptAllInsights = useMemo(
    () => fullInsights.filter(i =>
      (type === "" || i.insightType === type)
      && (grade === "" || i.evidenceGrade === grade)
      && matchesReviewFilter(i, "kept", keptIndex),
    ),
    [fullInsights, type, grade, keptIndex],
  );
  const scopedAllRows = useMemo(() => {
    if (allScope === "") return null;
    return fullInsights.filter(i => (allScope === "objects" ? isObjectInsight(i) && i.evidenceGrade !== "NOT_EVALUABLE" : i.evidenceGrade === "NOT_EVALUABLE")
      && (type === "" || i.insightType === type) && (grade === "" || i.evidenceGrade === grade));
  }, [allScope, fullInsights, type, grade]);
  const totalMatchingAllFilter = scopedAllRows ? scopedAllRows.length : (data?.total ?? fullInsights.length);
  const keptAllCount = scopedAllRows ? scopedAllRows.filter(i => matchesReviewFilter(i, "kept", keptIndex)).length : keptAllInsights.length;
  const unreviewedAllCount = Math.max(0, totalMatchingAllFilter - keptAllCount);
  const keptRulesExist = keptIndex.byRuleId.size > 0 || keptIndex.byRuleKey.size > 0;
  // These views are cut from the loaded rows; the others are the service's own filtered page.
  const allViewFromRows = scopedAllRows !== null || ruleFilter !== "" || reviewFilter === "kept";
  const displayedAllInsights = useMemo(() => {
    if (scopedAllRows) {
      const size = data?.pageSize ?? 200;
      return filterInsightsByRule(scopedAllRows, ruleFilter).filter(i => matchesReviewFilter(i, reviewFilter, keptIndex)).slice(page * size, (page + 1) * size);
    }
    // One rule: the rows of the whole loaded report that are about it (the page is not a rule's boundary), by the review filter.
    if (ruleFilter !== "") return filterInsightsByRule(fullInsights, ruleFilter).filter(i => type === "" || i.insightType === type).filter(i => grade === "" || i.evidenceGrade === grade).filter(i => matchesReviewFilter(i, reviewFilter, keptIndex));
    if (reviewFilter === "kept") return keptAllInsights;
    const pageRows = data?.insights ?? [];
    if (reviewFilter === "all" || keptIndex.byRuleId.size === 0 && keptIndex.byRuleKey.size === 0) return pageRows;
    return pageRows.filter(i => matchesReviewFilter(i, "unreviewed", keptIndex));
  }, [reviewFilter, keptAllInsights, data?.insights, data?.pageSize, keptIndex, ruleFilter, fullInsights, type, grade, scopedAllRows, page]);

  const proposalCallbacks: ProposalActionCallbacks = useMemo(() => ({
    mayWrite,
    mayApprove,
    masked: masked === true,
    busyProposalId,
    recertificationAvailable,
    onOpenRecertificationHistory,
    onSubmit: id => void handleSubmitStoredProposal(id),
    onApprove: id => void handleApproveStoredProposal(id),
    onReject: (id, reason) => void handleRejectStoredProposal(id, reason),
    onWithdraw: id => void handleWithdrawStoredProposal(id),
    onClone: id => void handleCloneStoredProposal(id),
    onEditInBasket: id => void handleEditStoredInBasket(id),
    onInspect: handleInspectStoredProposal,
    onExportCsv: detail => exportBasketFile(storedProposalToBasketItems(detail, fullInsights, detail.vendor)),
  }), [
    mayWrite, mayApprove, masked, busyProposalId, recertificationAvailable, onOpenRecertificationHistory,
    handleSubmitStoredProposal, handleApproveStoredProposal,
    handleRejectStoredProposal, handleWithdrawStoredProposal, handleCloneStoredProposal, handleEditStoredInBasket,
    handleInspectStoredProposal, fullInsights,
  ]);

  const selectableQueueInsights = useMemo(
    () => matchingQueueInsights.filter(i => i.rules.length > 0),
    [matchingQueueInsights],
  );

  const isReorderQueue = activeQueueSlug === "reorder";

  const isPreviewRowChecked = useCallback((insight: PolicyInsight): boolean => {
    const sub = primaryRuleRef(insight);
    if (!sub?.ruleId) return false;
    return insight.insightType === "I5" ? previewMergeIdSet.has(sub.ruleId) : previewMoveIdSet.has(sub.ruleId);
  }, [previewMergeIdSet, previewMoveIdSet]);

  const unpromotedI4Insights = useMemo(() => {
    return fullInsights.filter(i => {
      if (i.insightType !== "I4" || i.evidenceGrade !== "PROVEN") return false;
      const sub = primaryRuleRef(i);
      return Boolean(sub?.ruleId && !linkedI7ByRuleId.has(sub.ruleId));
    });
  }, [fullInsights, linkedI7ByRuleId]);

  const selectedMatchingCount = useMemo(() => {
    if (isReorderQueue) {
      let count = 0;
      for (const i of selectableQueueInsights) {
        if (isPreviewRowChecked(i)) count++;
      }
      return count;
    }
    const seenKeys = new Set<string>();
    let count = 0;
    for (const i of selectableQueueInsights) {
      const k = ruleKeyOf(i);
      if (seenKeys.has(k)) continue;
      seenKeys.add(k);
      if (basketByRuleKey.has(k)) count++;
    }
    return count;
  }, [isReorderQueue, selectableQueueInsights, isPreviewRowChecked, basketByRuleKey]);

  const uniqueSelectableQueueCount = useMemo(() => {
    if (isReorderQueue) return selectableQueueInsights.length;
    const s = new Set<string>();
    for (const i of selectableQueueInsights) s.add(ruleKeyOf(i));
    return s.size;
  }, [isReorderQueue, selectableQueueInsights]);

  const allMatchingSelected = uniqueSelectableQueueCount > 0 && selectedMatchingCount === uniqueSelectableQueueCount;
  const someMatchingSelected = selectedMatchingCount > 0 && !allMatchingSelected;

  const toggleSelectAllInQueue = () => {
    if (selectableQueueInsights.length === 0) return;
    if (isReorderQueue) {
      previewTouchedRef.current = true;
      const nextMoves = new Set(previewMoveIds);
      const nextMerges = new Set(previewMergeIds);
      for (const insight of selectableQueueInsights) {
        const sub = primaryRuleRef(insight);
        if (!sub?.ruleId) continue;
        if (insight.insightType === "I5") {
          if (allMatchingSelected) nextMerges.delete(sub.ruleId);
          else nextMerges.add(sub.ruleId);
        } else {
          if (allMatchingSelected) nextMoves.delete(sub.ruleId);
          else nextMoves.add(sub.ruleId);
        }
      }
      const ordered = orderedSubsetIds(fullInsights, nextMoves, nextMerges);
      setPreviewMoveIds(ordered.moveRuleIds);
      setPreviewMergeIds(ordered.mergeSurvivingRuleIds);
      return;
    }
    if (allMatchingSelected) {
      const keys = new Set(selectableQueueInsights.map(ruleKeyOf));
      storeBasket(removeBasketByRuleKeys(basket, keys));
    } else {
      const snapshotAt = baseData?.collectedAt ?? data?.collectedAt ?? null;
      const vendor = baseData?.vendor ?? data?.vendor;
      const incoming = selectableQueueInsights.map(insight => {
        const sub = primaryRuleRef(insight);
        const linked = sub ? linkedI7ByRuleId.get(sub.ruleId) ?? null : null;
        const opt = defaultOptionForInsight(insight, linked);
        return buildBasketItem(insight, opt, {
          snapshotAt,
          vendor,
          linkedI7: linked,
          queue: activeQueueSlug ?? "all",
        });
      });
      storeBasket(upsertBasketItems(basket, incoming));
      setSavedToast("");
    }
  };

  const effectivePageSize = data?.pageSize ?? 200;
  const pagedQueueRows = useMemo(
    () => matchingQueueInsights.slice(queuePage * effectivePageSize, (queuePage + 1) * effectivePageSize),
    [matchingQueueInsights, queuePage, effectivePageSize],
  );

  // The Unused queue's log evidence (Part R section 2.2 row 4): the usage ledger's facts for the rules of the visible page, read
  // with the same bulk call the rule table uses. Only for vendors with a ledger identity; no other vendor makes a request.
  const ledgerVendor = hasRuleLedger(baseData?.vendor ?? data?.vendor);
  const ledgerRuleIds = useMemo(() => {
    if (activeQueueSlug !== "unused" || !ledgerVendor) return [] as string[];
    const ids = new Set<string>();
    for (const row of pagedQueueRows) { const ruleId = row.insightType === "I10" ? primaryRuleRef(row)?.ruleId : undefined; if (ruleId) ids.add(ruleId); }
    return [...ids];
  }, [activeQueueSlug, ledgerVendor, pagedQueueRows]);
  const unusedLedger = useRuleLedger(policy, ledgerRuleIds);
  const counterUnusedRows = useMemo(
    () => pagedQueueRows.filter(row => row.insightType === "I10" && row.evidenceGrade !== "NOT_EVALUABLE" && primaryRuleRef(row)),
    [pagedQueueRows],
  );
  const seenCounterUnused = useMemo(() => {
    const entries = unusedLedger.status === "ready" ? unusedLedger.entries : null;
    const seenIds = new Set<string>();
    let loaded = 0;
    for (const row of counterUnusedRows) {
      const entry = entries?.get(primaryRuleRef(row)!.ruleId);
      if (!entry) continue;
      loaded += 1;
      if (entry.state === "SEEN") seenIds.add(row.insightId);
    }
    return { seenIds, loaded, candidates: counterUnusedRows.length, ready: unusedLedger.status === "ready" };
  }, [counterUnusedRows, unusedLedger]);
  // The filter belongs to the page it was set on: another page is another set of loaded rows.
  const [seenFilterPage, setSeenFilterPage] = useState<number | null>(null);
  const seenFilterOn = seenFilterPage === queuePage && seenCounterUnused.ready;
  const displayedQueueRows = useMemo(
    () => seenFilterOn ? pagedQueueRows.filter(row => seenCounterUnused.seenIds.has(row.insightId)) : pagedQueueRows,
    [seenFilterOn, pagedQueueRows, seenCounterUnused],
  );

  const basketSummary = useMemo(() => summarizeBasket(basket), [basket]);
  const basketReplaceNotices = useMemo(() => basket.filter(b => b.replaceNotice).map(b => b.replaceNotice!), [basket]);
  const cappedReplaceNotices = useMemo(() => formatCappedItems(basketReplaceNotices, 2), [basketReplaceNotices]);

  // A type with a null rule count was not evaluated for the whole package: its chip says so instead of a number.
  const notEvaluable = data?.notEvaluable ?? [];
  const wholePackage = new Set(notEvaluable.filter(r => r.rules === null && r.objects == null).map(r => r.insightType));

  if (!policy) return <Typography role="status">Select a stored policy to view insights.</Typography>;

  const renderInlineControls = (insight: PolicyInsight) => {
    const opts = offeredOptionsForInsight(insight);
    if (!canPropose || opts.length === 0) return <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>—</Typography>;
    const key = ruleKeyOf(insight);
    const entry = basketByRuleKey.get(key);
    const sub = primaryRuleRef(insight);
    const ruleLabel = sub ? `#${sub.number || "?"} ${sub.name}` : insight.insightId;
    return <Box onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()} sx={{ display: "flex", flexDirection: "column", gap: 0.5 }}>
      <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap">
        {opts.map(opt => {
          const chosen = entry?.optionKind === opt;
          return <Button key={opt} size="small" variant={chosen ? "contained" : "outlined"}
            data-inline-option={opt} aria-pressed={chosen}
            aria-label={`${OPTION_SHORT_LABEL[opt]} ${ruleLabel}`}
            onClick={() => chooseBasketOption(insight, opt)}
            sx={{ minWidth: 0, px: 1, py: 0.25, fontSize: 12, textTransform: "none" }}>
            {OPTION_SHORT_LABEL[opt]}
          </Button>;
        })}
      </Stack>
      {entry && <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap">
        {(entry.effect === "Behaviour may change" || entry.effect === "Verdict-safe, inspection changes") && (
          <Box component="span" data-warn-badge title={entry.warningText || entry.caveat}>
            <StatusPill dense tone="warn" word={entry.effect} />
          </Box>
        )}
        {entry.effect === "No behaviour change" && <StatusPill dense tone="neutral" word="No behaviour change" />}
        {entry.effect === "Retention note" && <StatusPill dense tone="neutral" word="Retention note" />}
        {entry.replaceNotice && <Box component="span" data-replace-badge
          sx={{ fontSize: 11, fontWeight: 600, color: m3.onPrimaryContainer, bgcolor: m3.primaryContainer, px: 0.75, py: 0.15, borderRadius: `${RADIUS.pill}px` }}>
          {entry.replaceNotice}
        </Box>}
      </Stack>}
      {entry?.optionKind === "KEEP_WITH_REASON" && (
        <TextField size="small" placeholder="Retention reason" aria-label={`Retention reason for ${ruleLabel}`}
          value={entry.decisionReason} onChange={e => updateReason(entry.ruleKey, e.target.value)}
          sx={{ maxWidth: 260, "& .MuiInputBase-input": { py: 0.5, fontSize: 12 } }} />
      )}
      {recertificationAvailable && sub?.ruleId && !entry && !keptRecordForInsight(insight, keptIndex) && (
        <Box
          component="a"
          data-recertification-campaign-hook={sub.ruleId}
          href={buildRecertificationCleanupCampaignHref(policy, sub.ruleId, activeQueueSlug ?? undefined)}
          onClick={e => {
            if (onEnrollCleanupCampaign) {
              e.preventDefault();
              onEnrollCleanupCampaign({
                policyId: policy,
                ruleId: sub.ruleId,
                findingQueue: activeQueueSlug ?? "all",
                insightId: insight.insightId,
              });
            }
          }}
          sx={{ fontSize: 11.5, color: m3.primary, width: "fit-content" }}
        >
          Enrol in cleanup campaign
        </Box>
      )}
    </Box>;
  };

  const renderPeerList = (peers: readonly { id: string; number: number; name: string }[], extraMore = 0) => {
    if (peers.length === 0) return <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>—</Typography>;
    const capped = formatCappedItems(peers, MAX_INLINE_PEERS, extraMore);
    return <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.5, alignItems: "center" }}>
      {capped.shown.map((p, idx) => <Box key={`${p.id}-${idx}`} component="span" sx={{ whiteSpace: "nowrap", fontWeight: 500, fontSize: 12.5 }}>
        #{p.number > 0 ? p.number : "?"} {p.name}{idx < capped.shown.length - 1 ? "," : ""}
      </Box>)}
      {capped.moreLabel && <Box component="span" data-more-count sx={{ fontSize: 12, color: m3.onSurfaceVar, whiteSpace: "nowrap" }}>{capped.moreLabel}</Box>}
    </Box>;
  };

  const renderRuleBadgesAndSeam = (insight: PolicyInsight) => {
    const sub = primaryRuleRef(insight);
    const keptRec = keptRecordForInsight(insight, keptIndex);
    const invalidatedKept = keptRec ? null : invalidatedKeptRecordForInsight(insight, invalidatedKeptIndex);
    const recertBadge = insight.recertificationBadge ?? null;
    const recertMeta = recertBadge ? recertificationBadgeMeta(recertBadge.recertificationState) : null;
    const ownerHint = recertificationOwnerHintLabel(recertBadge);

    if (!keptRec && !invalidatedKept && !recertBadge) return null;

    return (
      <Stack gap={0.25} sx={{ mt: 0.25 }}>
        {keptRec && (
          <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap" data-kept-rule-badge>
            <StatusPill dense tone="neutral" word="Kept with reason" />
            {keptRec.decisionReason && (
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {formatProposalFreeText(keptRec.decisionReason, masked === true)}
              </Typography>
            )}
            {recertificationAvailable && sub?.ruleId && (
              <Box
                component="a"
                data-recertification-history-link={sub.ruleId}
                href={buildRecertificationHistoryHref(policy, sub.ruleId)}
                onClick={e => {
                  e.stopPropagation();
                  if (onOpenRecertificationHistory) {
                    e.preventDefault();
                    onOpenRecertificationHistory({
                      policyId: policy,
                      ruleId: sub.ruleId,
                      proposalId: keptRec.proposalId,
                    });
                  }
                }}
                sx={{ fontSize: 11.5, color: m3.primary }}
              >
                Recertification history
              </Box>
            )}
          </Stack>
        )}
        {invalidatedKept && (
          <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap" data-kept-invalidated-badge>
            <StatusPill dense tone="warn" word="Kept (invalidated)" />
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
              Rule or object hash changed; resurfaced for review
            </Typography>
            {recertificationAvailable && sub?.ruleId && (
              <Box
                component="a"
                data-recertification-history-link={sub.ruleId}
                href={buildRecertificationHistoryHref(policy, sub.ruleId)}
                onClick={e => {
                  e.stopPropagation();
                  if (onOpenRecertificationHistory) {
                    e.preventDefault();
                    onOpenRecertificationHistory({
                      policyId: policy,
                      ruleId: sub.ruleId,
                      proposalId: invalidatedKept.proposalId,
                    });
                  }
                }}
                sx={{ fontSize: 11.5, color: m3.primary }}
              >
                Recertification history
              </Box>
            )}
          </Stack>
        )}
        {recertBadge && recertMeta && (
          <Stack direction="row" gap={0.5} alignItems="center" flexWrap="wrap">
            <Box component="span" data-recertification-badge={recertBadge.recertificationState}>
              <StatusPill dense tone={recertMeta.tone} word={recertMeta.word} />
            </Box>
            {ownerHint && (
              <Typography variant="caption" data-recertification-owner-hint sx={{ color: m3.onSurfaceVar }}>
                {ownerHint}
              </Typography>
            )}
          </Stack>
        )}
      </Stack>
    );
  };

  const renderRuleIdentity = (insight: PolicyInsight) => {
    const sub = primaryRuleRef(insight);
    if (!sub) return <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>UNKNOWN</Typography>;
    return (
      <Box sx={{ display: "flex", flexDirection: "column", gap: 0.25 }}>
        <Box component="span" sx={{ whiteSpace: "nowrap", fontWeight: 600 }}>#{sub.number > 0 ? sub.number : "?"} {sub.name}</Box>
        {renderRuleBadgesAndSeam(insight)}
      </Box>
    );
  };

  const renderSectionCell = (insight: PolicyInsight) => {
    const sec = typeof insight.counter?.sectionName === "string" && insight.counter.sectionName ? insight.counter.sectionName
      : typeof insight.counter?.layerName === "string" && insight.counter.layerName ? insight.counter.layerName : null;
    return <Typography variant="body2" sx={{ whiteSpace: "nowrap", color: sec ? m3.onSurface : m3.onSurfaceVar }}>
      {sec ?? (insight.insightScope === "domain" ? "Domain scope" : "Package layer")}
    </Typography>;
  };

  /**
   * The log evidence of one Unused row, next to (never merged with) the counters: the usage ledger's closed state word and its last
   * day seen or covered days, worded by `ruleLedgerWords` unchanged. A counter-unused rule the logs saw carries the warn pill; the
   * pill is information for the reviewer and never changes the grade, the selection or the proposal options.
   */
  const renderLedgerCell = (insight: PolicyInsight) => {
    const sub = primaryRuleRef(insight);
    const words = sub ? ruleLedgerWords(unusedLedger, sub.ruleId) : ruleLedgerWords(LEDGER_UNAVAILABLE, "");
    const flagged = seenCounterUnused.seenIds.has(insight.insightId);
    const entry = flagged && sub && unusedLedger.status === "ready" ? unusedLedger.entries.get(sub.ruleId) : undefined;
    const toneColor = (tone: LedgerTone) => tone === "warn" ? m3.warningInk : tone === "seen" ? m3.onSurface : m3.neutralInk;
    return <Box title={words.detail} data-ledger-state={words.kind} sx={{ minWidth: 0 }}>
      <Typography variant="body2" data-field="ledgerHead" sx={{ fontWeight: words.tone === "seen" ? 500 : 600, color: toneColor(words.tone) }}>{words.head}</Typography>
      {!!words.sub && <Typography variant="caption" display="block" data-field="ledgerSub" sx={{ color: m3.onSurfaceVar }}>{words.sub}</Typography>}
      {flagged && <Box sx={{ mt: 0.5 }}><StatusPill dense tone="warn" word="Seen in logs" suffix={`last seen ${ledgerDate(entry?.lastSeen)}`} fact="counter-unused-seen-in-logs"
        title="The counters say unused, but an uploaded log saw traffic for this rule. Information for the reviewer: the grade and the proposal options are unchanged." /></Box>}
    </Box>;
  };

  /** Hit count and last hit exactly as the manager reported them, with the source and collection time (design section 9 item 2). */
  /** Flow 9a: the risk rank, its closed reasons with points, and the Zone Matrix evidence behind it (never a percentage). */
  const renderBroadRisk = (insight: PolicyInsight): ReactNode => {
    const risk = broadRiskOf(insight);
    if (!risk) return null;
    const shown = risk.reasons.filter(r => r.points > 0 || r.code.startsWith("HITS_"));
    return (
      <Box data-broad-risk data-broad-risk-rank={risk.rank} sx={{ mt: 0.5 }}>
        <Typography variant="caption" data-broad-risk-summary sx={{ display: "block", fontWeight: 600 }}>
          Risk rank {formatCount(risk.rank)} of {formatCount(risk.of)} broad rules · {formatCount(risk.points)} points (a fixed reason table, not a percentage)
        </Typography>
        <Stack direction="row" gap={0.5} flexWrap="wrap" sx={{ my: 0.25 }}>
          {shown.map((r, index) => (
            <Chip key={`${r.code}-${index}`} size="small" variant="outlined" data-broad-risk-reason={r.code}
              label={r.points > 0 ? `${r.word} +${formatCount(r.points)}` : r.word} />
          ))}
        </Stack>
        <Typography variant="caption" data-broad-risk-zone sx={{ display: "block", color: m3.onSurfaceVar }}>{broadRiskZoneWords(risk)}</Typography>
        {risk.serviceState === "NOT_READABLE" && (
          <Typography variant="caption" data-broad-risk-service sx={{ display: "block", color: m3.onSurfaceVar }}>
            High-risk services: the service cell could not be read, so none is claimed or ruled out.
          </Typography>
        )}
      </Box>
    );
  };

  const renderHitCells = (insight: PolicyInsight): ReactNode => {
    const f = queueHitFacts(insight.counter, data?.oldestFirstHit);
    return <TableCell data-field="queueHits">
      <Typography variant="body2" data-hits-returned={f.returned ? "yes" : "no"}>
        {f.returned ? `Hits: ${f.hits} · Last hit: ${f.lastHit}` : f.hits}
      </Typography>
      {f.zeroHit && <Typography variant="caption" display="block" data-field="zeroHit" sx={{ color: m3.onSurfaceVar }}>{f.zeroHit}</Typography>}
      <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{f.source} · collected {f.collected}</Typography>
    </TableCell>;
  };

  const renderInstallOnCell = (insight: PolicyInsight): ReactNode => {
    const names = installOnNames(insight.counter);
    const capped = formatCappedItems(names, 3);
    return <TableCell data-field="queueInstallOn">
      <Typography variant="body2">{capped.shown.join(", ")}
        {capped.moreLabel && <Box component="span" data-more-count sx={{ ml: 0.5, color: m3.onSurfaceVar }}>{capped.moreLabel}</Box>}
      </Typography>
    </TableCell>;
  };

  const renderCommentCell = (insight: PolicyInsight): ReactNode => {
    const preview = commentPreview(insight.counter);
    return <TableCell data-field="queueComment">
      {preview.short === null
        ? <Typography variant="body2" sx={{ color: m3.onSurfaceVar }} title="The rule carries no comment">—</Typography>
        : <Typography variant="body2" title={preview.full ?? undefined}>{preview.short}</Typography>}
    </TableCell>;
  };

  const renderQueueRowCells = (insight: PolicyInsight, queue: ActionQueueSlug): ReactNode => {
    const c = insight.counter ?? {};
    switch (queue) {
      case "expired": {
        const sk = i9SubKind(insight);
        const sched = expiredQueueScheduleText(insight, data?.schedulesAsOf ?? baseData?.schedulesAsOf);
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>{renderSectionCell(insight)}</TableCell>
          <TableCell data-field="queueScheduleState">
            <Typography variant="body2">{sched?.text ?? (insight.evidence.join(" ") || "Schedule finding")}</Typography>
            {sched?.zone && (
              <Typography variant="caption" display="block" data-field="queueScheduleZone" sx={{ color: m3.onSurfaceVar }}>{sched.zone}</Typography>
            )}
            {sched && <Typography variant="caption" display="block" data-field="queueScheduleEvaluated" sx={{ color: m3.onSurfaceVar }}>{sched.evaluated}</Typography>}
          </TableCell>
          {renderHitCells(insight)}
          {renderInstallOnCell(insight)}
          <TableCell>
            {sk === "SCHEDULE_UNKNOWN"
              ? <StatusPill dense tone="unknown" word="Not evaluated" />
              : <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={sk === "BOUNDED" ? "Bounded · read-only" : sk === "OPEN_ENDED_RECURRING" ? "Open-ended · read-only" : sk === "EXPIRING_14D" ? expiringChipLabel(i9HorizonDays(insight) ?? pageHorizonDays([], data)) : "Expired · PROVEN"} />}
            {scheduleBoundWord(insight) && <Typography variant="caption" display="block" data-field="queueScheduleBound" sx={{ color: m3.onSurfaceVar }}>{scheduleBoundWord(insight)}</Typography>}
            {scheduleUsedByWords(insight) && <Typography variant="caption" display="block" data-field="queueScheduleUsedBy" sx={{ color: m3.onSurfaceVar }}>{scheduleUsedByWords(insight)}</Typography>}
            {sk !== "SCHEDULE_UNKNOWN" && (
              <Button size="small" variant="text" data-field="requestExtension" onClick={() => setExtensionNoticeFor(insight.insightId)}>Request extension</Button>
            )}
            {extensionNoticeFor === insight.insightId && <Typography role="status" variant="caption" display="block" data-field="extensionNotice">{SCHEDULE_EXTENSION_NOTICE}</Typography>}
          </TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "disabled": {
        const obs = disabledObservation(insight, baseData?.collectedAt ?? data?.collectedAt);
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>{renderSectionCell(insight)}</TableCell>
          <TableCell>
            <Typography variant="body2">{obs.kind === "UNKNOWN" ? <StatusPill dense tone="unknown" word="UNKNOWN" suffix="history not joined" /> : obs.label}</Typography>
          </TableCell>
          <TableCell>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{obs.actorName ? `${obs.actorName} · ${obs.attribution}` : obs.attribution}</Typography>
          </TableCell>
          {renderCommentCell(insight)}
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "shadowed": {
        const sk = shadowSubKind(insight);
        const parties = insightParties(insight);
        const peers = insight.insightType === "I4" ? parties.overlapping : parties.coverings;
        const extraMore = insight.insightType === "I4" ? Number(c.moreOverlapping ?? 0) : 0;
        const sub = primaryRuleRef(insight);
        const linked = sub ? linkedI7ByRuleId.get(sub.ruleId) ?? null : null;
        const i7Status = insight.insightType !== "I4" ? "—"
          : linked?.evidenceGrade === "PROVEN"
            ? (linked.counter?.reorderResult === "SAFE" ? "I7: No behaviour change" : "I7: Verdict-safe, inspection changes")
            : linked?.evidenceGrade === "NOT_EVALUABLE" ? "I7: Not proven (budget)"
            : typeof c.linkedReorderSafety === "string" ? `I7: ${c.linkedReorderSafety}` : "I7: No proven safe promote";
        const kindWord = sk === "REDUNDANT" ? "Redundant" : sk === "CONFLICT" ? "Conflict" : sk === "PARTIAL" ? "Partly shadowed" : "Not evaluated";
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>
            <StatusPill dense tone={sk === "NOT_EVALUABLE" ? "unknown" : sk === "CONFLICT" ? "warn" : "neutral"} word={kindWord} />
            {shadowedButHit(insight) === true && (
              <Typography variant="caption" display="block" data-field="shadowedButHit" sx={{ color: m3.onSurfaceVar }}>
                Shadowed but hit: the counter shows hits ({typeof c.hits === "number" ? formatCount(c.hits) : "count not returned"}); it may predate the shadow. Held for review.
              </Typography>
            )}
          </TableCell>
          <TableCell>{renderPeerList(peers, extraMore)}</TableCell>
          <TableCell><Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{i7Status}</Typography></TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "unused": {
        // The values and dates exactly as the manager returned them; a missing last-hit date is said plainly, never filled in.
        const hits = typeof c.hits === "number" ? formatCount(c.hits) : "no hit count returned";
        const zero = isZeroHit(c.hits, c.lastHit);
        const lastHit = typeof c.lastHit === "string" && c.lastHit ? formatStamp(c.lastHit) : zero ? zeroHitLastHitWords(data?.oldestFirstHit) : "no last-hit date returned";
        const collected = typeof c.hitsCollectedAt === "string" && c.hitsCollectedAt ? formatStamp(c.hitsCollectedAt) : "collection time not recorded";
        const sourceWord = c.hitSource === "mds" ? "Management server counter" : c.hitSource === "device" ? "Firewall counters, summed over the targets" : "Source not recorded";
        const sub = primaryRuleRef(insight);
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>
            <Typography variant="body2">Hits: {hits} · Last hit: {lastHit}</Typography>
            {zero && <Typography variant="caption" display="block" data-field="zeroHit" sx={{ color: m3.onSurfaceVar }}>{zeroHitSentence(data?.oldestFirstHit)}</Typography>}
            {unusedRowSentences(insight).map(sentence => <Typography key={sentence} variant="caption" display="block" data-field="unusedBasis"
              sx={{ color: m3.onSurfaceVar }}>{sentence}</Typography>)}
            {typeof c.createdAt === "string" && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>Rule created {formatStamp(c.createdAt)}</Typography>}
            {typeof c.modifiedAt === "string" && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>Rule last changed {formatStamp(c.modifiedAt)}</Typography>}
            {typeof c.referenceAt === "string" && <Typography variant="caption" display="block" data-field="referenceAt" sx={{ color: m3.onSurfaceVar }}>
              Reference date: {c.referenceKind === "ADDED" ? "added" : "changed"} {formatStamp(c.referenceAt)}{c.referenceOrEarlier === true ? " or earlier" : ""}
            </Typography>}
            {recentMarkWord(c) && <Box sx={{ mt: 0.5 }}><StatusPill dense tone="warn" word={recentMarkWord(c)!} fact="unused-recent-rule" /></Box>}
          </TableCell>
          <TableCell>
            <Typography variant="caption" display="block">{sourceWord}</Typography>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Collected {collected}</Typography>
          </TableCell>
          {ledgerVendor && <TableCell>{renderLedgerCell(insight)}</TableCell>}
          <TableCell onClick={e => e.stopPropagation()}>
            <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap">
              <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} />
              {sub && <Box component="a" href={`?screen=rule_usage&policy_id=${encodeURIComponent(policy)}&rule=${encodeURIComponent(sub.ruleId)}`}
                sx={{ fontSize: 12, color: m3.primary }}>Rule usage</Box>}
            </Stack>
          </TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "broad": {
        const sub = primaryRuleRef(insight);
        const reasonsCapped = formatCappedItems(insight.evidence, 2);
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell data-field="queueAction"><Chip size="small" variant="outlined" label={insight.action ?? "UNKNOWN"} /></TableCell>
          <TableCell>
            {insight.insightType === "I6" ? (
              <>
                <Typography variant="body2">
                  Score {typeof c.permissivenessScore === "number" ? formatCount(c.permissivenessScore) : "UNKNOWN"} ({String(c.permissivenessLevel ?? "High")}): {reasonsCapped.shown.join(", ")}
                  {reasonsCapped.moreLabel && <Box component="span" data-more-count sx={{ ml: 0.5, color: m3.onSurfaceVar }}>{reasonsCapped.moreLabel}</Box>}
                </Typography>
                {renderBroadRisk(insight)}
              </>
            ) : insight.insightType === "I14" ? (
              <Box data-observed-narrower>
                <Typography variant="body2">Observed narrower (I14) · {observedNarrowerSummary(insight)}</Typography>
                {mayAllowUnobserved(insight) && <Typography variant="caption" data-unobserved-warning sx={{ display: "block", color: m3.warningInk, fontWeight: 600 }}>⚠ {UNOBSERVED_COMBINATIONS_WARNING}</Typography>}
                {observedNarrowerEntries(insight).map(group => {
                  const capped = formatCappedItems(group.items, 5);
                  return <Typography key={group.dimension} variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
                    {group.dimension}: {capped.shown.join(", ")}{capped.moreLabel && <Box component="span" data-more-count sx={{ ml: 0.5 }}>{capped.moreLabel}</Box>}
                  </Typography>;
                })}
              </Box>
            ) : (
              <Box data-unused-member>
                <Typography variant="body2">
                  Unused cell member (I13){typeof c.notSeenCoveredDays === "number" && typeof c.coveredDays === "number"
                    ? ` · not seen ${formatCount(c.notSeenCoveredDays)} of ${formatCount(c.coveredDays)} covered log days` : ""}
                </Typography>
                {i13WindowLines(insight.counter).map((line, index) => (
                  <Typography key={index} variant="caption" data-unused-member-line sx={{ display: "block", color: m3.onSurfaceVar }}>{line}</Typography>
                ))}
              </Box>
            )}
          </TableCell>
          {insight.insightType === "I6" ? renderHitCells(insight)
            : <TableCell data-field="queueHits"><Typography variant="body2" sx={{ color: m3.onSurfaceVar }} title="Hit counters are read for the rule of a broad-rule finding only">—</Typography></TableCell>}
          <TableCell onClick={e => e.stopPropagation()}>
            <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap">
              <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} />
              {sub && <Box component="a" href={`?screen=rule_usage&policy_id=${encodeURIComponent(policy)}&rule=${encodeURIComponent(sub.ruleId)}`}
                sx={{ fontSize: 12, color: m3.primary }}>Rule object usage</Box>}
            </Stack>
          </TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "reorder": {
        const parties = insightParties(insight);
        const isMerge = insight.insightType === "I5";
        const effectWord = insight.evidenceGrade !== "PROVEN" ? "Not proven (budget)"
          : isMerge ? "No behaviour change"
          : (REORDER_RESULT_WORDS[String(c.reorderResult ?? "")] ?? "Verdict-safe, inspection changes");
        const crossedCapped = formatCappedItems(parties.crossed, MAX_INLINE_PEERS, Number(c.moreCrossed ?? 0));
        return <>
          <TableCell>
            {isMerge ? (
              <Typography variant="body2" sx={{ whiteSpace: "nowrap" }}>
                <b>#{parties.subject?.number || "?"} {parties.subject?.name}</b> ← merge <b>#{parties.merged?.number || "?"} {parties.merged?.name}</b>
              </Typography>
            ) : (
              <Typography variant="body2" sx={{ whiteSpace: "nowrap" }}>
                <b>#{parties.subject?.number || "?"} {parties.subject?.name}</b> → above <b>#{parties.above?.number || "?"} {parties.above?.name}</b>
              </Typography>
            )}
            {renderRuleBadgesAndSeam(insight)}
          </TableCell>
          <TableCell>
            {isMerge ? (
              <Typography variant="body2">Differs in: {DIFFERING_CELL_WORDS[String(c.differingCell ?? "")] ?? "UNKNOWN"}</Typography>
            ) : (
              <Typography variant="body2">
                {formatCount(Number(c.crossedRules ?? parties.crossed.length))} crossed
                {crossedCapped.shown.length > 0 && ` (${crossedCapped.shown.map(p => `#${p.number || "?"}`).join(", ")}${crossedCapped.moreLabel ? ` ${crossedCapped.moreLabel}` : ""})`}
              </Typography>
            )}
          </TableCell>
          <TableCell>
            <StatusPill dense tone={insight.evidenceGrade === "NOT_EVALUABLE" ? "unknown" : effectWord === "No behaviour change" ? "neutral" : "warn"} word={effectWord} />
          </TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
    }
  };

  const queueTableHeaders = (queue: ActionQueueSlug): string[] => {
    const base = (() => {
      switch (queue) {
        case "expired": return ["Rule", "Layer / section", "Schedule & evidence", "Hits & last hit, as the manager reports them", "Install-on", "Status"];
        case "disabled": return ["Rule", "Layer / section", "Observed disabled since", "Last modifier", "Comment"];
        case "shadowed": return ["Rule", "Sub-kind", "Covering / overlapping", "Reorder status"];
        case "unused": return ["Rule", "Hits & last hit, as the manager reports them", "Source & collection time", ...(ledgerVendor ? ["Seen in logs (usage ledger)"] : []), "Grade & usage"];
        case "broad": return ["Rule", "Action", "Breadth / member evidence", "Hits & last hit, as the manager reports them", "Grade & usage"];
        case "reorder": return ["Candidate & target", "Proof / differing cell", "Effect"];
      }
    })();
    return [...(canPropose ? ["Select"] : []), ...base, ...(canPropose ? ["Options"] : [])];
  };

  const selectedDetailInsight = selected ? insightsById.get(selected) : undefined;
  const selectedDetailRuleKey = selectedDetailInsight ? ruleKeyOf(selectedDetailInsight) : null;
  const selectedDetailSub = selectedDetailInsight ? primaryRuleRef(selectedDetailInsight) : null;

  useEffect(() => {
    if (!arrivalPending.current || !data || !arrival.current) return;
    arrivalPending.current = false;
    arrival.current.scrollIntoView?.({ block: "start" });
  });

  // The next step of a rule to disable: its rows in the queue that holds its finding.
  const openRuleInQueue = (queue: ActionQueueSlug, ruleId: string) => {
    setRuleFilter(ruleId); setActiveView(queue); setAllScope(""); setQueuePage(0); setPage(0);
    arrivalPending.current = true;
  };
  /** Views that are not made of findings: the finding tools above the list do not belong to them. */
  const ownView = activeView === "risky" || activeView === "decisions";

  // The age of the oldest object evidence, said above the cards; the block it belongs to is in the closed section below.
  const objectAge = data?.panObjects?.oldestCollectedAt ? snapshotFreshness(data.panObjects.oldestCollectedAt, new Date(), freshnessThresholds) : null;
  const objectAgeWarning = objectAge && (objectAge.state === "stale" || objectAge.state === "old") ? objectAge : null;
  // The risky-rules list outlives a reload of the insight page: the report already read says the vendor is covered.
  const riskyListShown = baseData?.supported === true && data?.supported !== false;

  return <Box role="tabpanel" aria-label="Insights">
    {data && !data.supported
      ? <Typography variant="body2" data-insights-intro="not-evaluated">Insights are not evaluated for {vendorWord(data.vendor)} policies in this phase. Nothing below is a result of nothing found.</Typography>
      : <Typography variant="body2" data-insights-intro="short">Findings read from the stored policy. Nothing is changed on a firewall.</Typography>}
    {error && <Box role="alert">{error}<Button onClick={() => setRevision(r => r + 1)}>Retry insights</Button></Box>}
    {!data && !error && validDays && <Typography role="status">Loading insights…</Typography>}
    {data && !data.supported && <Typography role="status" data-insights-supported="false" sx={{ my: 2 }}>
      Insights are available for Check Point and Palo Alto packages in this phase; this package's vendor is not covered, so the Insights catalogue shows nothing; this is not a result of "nothing found". The findings below are the stored-policy findings for this vendor, from the one engine that covers it.</Typography>}
    {data && !data.supported && <PolicyRiskyRules policy={policy} policyIds={policyIds} days={validDays ? days : setting.days} openRule={openRule} />}
    {data && !data.supported && <Box ref={arrival}><PolicyHygieneTab policy={policy} vendor={data.vendor} openRule={openRule} openObject={openObject} initialClass={activeQueueSlug ?? ""} /></Box>}
    {data && data.supported && data.counts && <>
      {reportStatus === "incomplete" && <Box role="alert" data-insights-incomplete sx={{ my: 2, p: 1.5, border: `1px solid ${m3.error}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="body2" sx={{ flex: 1, minWidth: 260 }}>
            {currentSeed ? `Only ${formatCount(mergedInsights(currentSeed).length)} of ${formatCount(currentSeed.total)} findings are loaded` : "The full list of findings could not be loaded"}, so the counts are not complete.
            Selections, the reorder preview and the basket cover the loaded findings only.
          </Typography>
          <Button size="small" variant="contained" data-load-rest onClick={loadRest}>Load the rest</Button>
        </Stack>
      </Box>}

      {data.complete === false && <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-insights-snapshot-incomplete sx={{ my: 2 }}>
        <Chip size="small" color="warning" label="Snapshot incomplete" />
        <Typography variant="body2">Some parts of this policy were not collected; rules that depend on them cannot be decided.</Typography>
      </Stack>}

      {objectAgeWarning && <Typography role="status" variant="body2" data-insights-stale sx={{ my: 1, color: freshnessColor(objectAgeWarning.state), fontWeight: 500 }}>
        Object counts: {objectAgeWarning.reason}
      </Typography>}

      {/* Part R (§2.2): Six one-click Action Queue cards + All insights + Saved proposals */}
      <Box role="region" aria-label="Action queues" data-action-queues
        sx={{ my: 2, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(168px, 1fr))", gap: 1 }}>
        <Box component="button" type="button" data-queue-card="decisions" aria-pressed={activeView === "decisions"}
          onClick={() => { setActiveView("decisions"); setAllScope(""); setQueuePage(0); }}
          sx={{
            textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
            border: `1px solid ${activeView === "decisions" ? m3.primary : m3.outlineVar}`,
            bgcolor: activeView === "decisions" ? m3.primaryContainer : m3.scLowest,
            color: m3.onSurface,
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}>
          <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: activeView === "decisions" ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
            Rule decisions
          </Typography>
          {decisionCounts.state === "UNAVAILABLE" ? <Typography variant="body2">Not available yet</Typography>
            : decisionCounts.state === "UNSUPPORTED" ? <Typography variant="body2">Not evaluated for this vendor</Typography>
              : <>
                {decisionCounts.disable === null
                  ? <StatusPill dense tone="unknown" word="UNKNOWN" />
                  : <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>{formatCount(decisionCounts.disable)} disable</Typography>}
                <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
                  {decisionCounts.narrow === null ? "UNKNOWN" : formatCount(decisionCounts.narrow)} narrow · {decisionCounts.wait === null ? "UNKNOWN" : formatCount(decisionCounts.wait)} wait
                </Typography>
              </>}
        </Box>

        <Box component="button" type="button" data-queue-card="all" aria-pressed={activeView === "all"}
          onClick={() => { setActiveView("all"); setAllScope(""); setPage(0); setQueuePage(0); }}
          sx={{
            textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
            border: `1px solid ${activeView === "all" && allScope === "" ? m3.primary : m3.outlineVar}`,
            bgcolor: activeView === "all" && allScope === "" ? m3.primaryContainer : m3.scLowest,
            color: m3.onSurface,
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}>
          <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: activeView === "all" && allScope === "" ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
            All insights
          </Typography>
          <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }} data-all-insights-total>
            {!listPartial ? formatCount(allTotal)
              : data.byType ? formatCount(serverTypeCount(data.byType, INSIGHT_TYPES) ?? 0)
                : currentSeed ? formatCount(currentSeed.total) : "UNKNOWN"}
          </Typography>
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
            every finding
          </Typography>
        </Box>

        <Box component="button" type="button" data-queue-card="risky" aria-pressed={activeView === "risky"}
          onClick={() => { setActiveView("risky"); setAllScope(""); setQueuePage(0); }}
          sx={{
            textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
            border: `1px solid ${activeView === "risky" ? m3.primary : m3.outlineVar}`,
            bgcolor: activeView === "risky" ? m3.primaryContainer : m3.scLowest,
            color: m3.onSurface,
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}>
          <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: activeView === "risky" ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
            Risky rules
          </Typography>
          {riskyCounts.broad === null
            ? <StatusPill dense tone="unknown" word="UNKNOWN" />
            : <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>{formatCount(riskyCounts.broad)} broad</Typography>}
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
            {riskyCounts.anySource === null ? "UNKNOWN" : formatCount(riskyCounts.anySource)} any source · by risk mark
          </Typography>
        </Box>

        {CARD_ORDER.map(slug => {
          const card = cards.find(c => c.slug === slug)!;
          const isActive = activeView === slug;
          // The "no counter returned" breakdown of the Unused card comes from the service's counts, not from rows.
          const breakdownKnown = complete(queueTypes(slug)) || (slug === "unused" && card.count === null);
          return <Box key={slug} component="button" type="button" data-queue-card={slug} aria-pressed={isActive}
            onClick={() => { setActiveView(slug); setAllScope(""); setQueuePage(0); }}
            sx={{
              textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
              border: `1px solid ${isActive ? m3.primary : m3.outlineVar}`,
              bgcolor: isActive ? m3.primaryContainer : m3.scLowest,
              color: m3.onSurface,
              "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
            }}>
            <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: isActive ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
              {card.title}
            </Typography>
            <Stack direction="row" gap={0.75} alignItems="baseline" flexWrap="wrap">
              {card.count === null
                ? <StatusPill dense tone="unknown" word="UNKNOWN" />
                : <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>{countOrBound(queueTypes(slug), card.count)}</Typography>}
              {card.countBadge && <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>{card.countBadge}</Typography>}
            </Stack>
            <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
              {breakdownKnown ? card.breakdown : "breakdown not complete"}
            </Typography>
          </Box>;
        })}

        {([
          { slug: "objects", title: "Objects", value: extraCounts.objects, note: "unused and duplicate objects (I11, I12)" },
          { slug: "ne", title: "Not evaluated", value: extraCounts.notEvaluable, note: "findings the evidence could not decide" },
        ] as const).map(extraCard => {
          const isActive = activeView === "all" && allScope === extraCard.slug;
          return <Box key={extraCard.slug} component="button" type="button" data-queue-card={extraCard.slug === "ne" ? "not-evaluated" : extraCard.slug} aria-pressed={isActive}
            onClick={() => { setActiveView("all"); setAllScope(extraCard.slug); setPage(0); setQueuePage(0); }}
            sx={{
              textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
              border: `1px solid ${isActive ? m3.primary : m3.outlineVar}`,
              bgcolor: isActive ? m3.primaryContainer : m3.scLowest,
              color: m3.onSurface,
              "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
            }}>
            <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: isActive ? m3.onPrimaryContainer : m3.onSurfaceVar }}>{extraCard.title}</Typography>
            <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>{extraCard.slug === "objects" ? countOrBound(OBJECT_TYPES, extraCard.value)
              : !listPartial ? formatCount(extraCard.value) : data.byGrade ? formatCount(data.byGrade.NOT_EVALUABLE ?? 0) : loadedOnly(extraCard.value)}</Typography>
            <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{extraCard.note}</Typography>
          </Box>;
        })}

        <Box component="button" type="button" data-queue-card="proposals" aria-pressed={activeView === "proposals"}
          onClick={() => setActiveView("proposals")}
          sx={{
            textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
            border: `1px solid ${activeView === "proposals" ? m3.primary : m3.outlineVar}`,
            bgcolor: activeView === "proposals" ? m3.primaryContainer : m3.scLowest,
            color: m3.onSurface,
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}>
          <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: activeView === "proposals" ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
            Saved proposals
          </Typography>
          <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }} data-saved-proposals-count>
            {formatCount(storedProposals.length)}
          </Typography>
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
            {storedProposals.length === 0
              ? "0 stored proposals"
              : (() => {
                const approvedList = storedProposals.filter(p => p.proposalState === "APPROVED");
                const openCount = storedProposals.filter(p => p.proposalState === "SUBMITTED" || p.proposalState === "DRAFT").length;
                const observedDone = approvedList.filter(p => p.observationState === "OBSERVED_COMPLETE").length;
                const staleCount = approvedList.filter(p => p.observationState === "STALE_SNAPSHOT").length;
                const obsTail = approvedList.length > 0 && (observedDone > 0 || staleCount > 0)
                  ? ` (${formatCount(observedDone)} observed${staleCount > 0 ? `, ${formatCount(staleCount)} stale` : ""})`
                  : "";
                return `${formatCount(approvedList.length)} approved${obsTail} · ${formatCount(openCount)} open`;
              })()}
          </Typography>
        </Box>
      </Box>

      {ruleFilter !== "" && !ownView && <Stack direction="row" gap={1} alignItems="center" sx={{ mb: 1 }} data-rule-filter>
        <Chip size="small" color="primary" label={`Rule ${ruleFilterName}`} title="The insights below are only the ones about this rule. Remove the filter to see the whole package."
          onDelete={() => { setRuleFilter(""); setQueuePage(0); setPage(0); }} />
      </Stack>}

      {!ownView && <Stack direction="row" gap={1} alignItems="center" justifyContent="flex-end" flexWrap="wrap" sx={{ mb: 1 }}>
        <Button size="small" variant="outlined" data-toggle-cleanup-runs aria-expanded={cleanupRunsOpen} onClick={() => { setRunRequest(null); setCleanupRunsOpen((open) => !open); }}>
          Cleanup runs
        </Button>
        <Button
          size="small"
          variant="outlined"
          data-open-saved-proposals-drawer
          onClick={() => { setDrawerProposalId(null); setProposalsDrawerOpen(true); }}
        >
          Saved proposals drawer ({formatCount(storedProposals.length)})
        </Button>
      </Stack>}

      {cleanupRunsOpen && !ownView && <PolicyCleanupRunsPanel policyId={policy} openRun={runRequest?.policy === policy ? runRequest : null} />}

      {mayWrite && !legacyMigrated && (changes.length > 0 || legacyClientDrafts.length > 0) && (
        <LegacyChangeListImportBanner
          changeCount={changes.length}
          clientDraftCount={legacyClientDrafts.length}
          busy={proposalBusy}
          onImportAndClear={() => void handleImportAndClearLegacy()}
          onClearOnly={handleClearLegacyOnly}
        />
      )}

      {driftPrompt && (
        <ProposalDriftRefreshBanner
          drift={driftPrompt}
          busy={proposalBusy}
          onRefresh={() => void handleRefreshDrifted()}
          onDismiss={() => setDriftPrompt(null)}
        />
      )}

      {proposalActionError && (
        <Box role="alert" data-proposal-action-error sx={{ mb: 1.5, p: 1.25, border: `1px solid ${m3.error}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" sx={{ color: m3.error, flex: 1 }}>{proposalActionError}</Typography>
            <Button size="small" onClick={() => setProposalActionError("")}>Dismiss</Button>
          </Stack>
        </Box>
      )}

      {savedToast && <Box role="status" data-saved-proposal-toast sx={{ mb: 1.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="body2">{savedToast}</Typography>
          <Button size="small" onClick={() => setActiveView("proposals")}>Open saved proposals ({formatCount(storedProposals.length)})</Button>
        </Stack>
      </Box>}

      {activeView === "proposals" && (
        <PolicySavedProposalsList
          proposals={storedProposals}
          proposalsNote={proposalsNote}
          detailsById={proposalDetailsById}
          loading={proposalsLoading}
          error={proposalsError}
          onRetry={() => setProposalsRevision(r => r + 1)}
          callbacks={proposalCallbacks}
        />
      )}

      {activeQueueSlug && activeQueueCard && <>
        {/* Every queue header prints what its count counts, snapshot evidence age, and its NOT_EVALUABLE count and reason. */}
        <Box ref={arrival} role="region" aria-label="Active queue summary" data-queue-header={activeQueueSlug}
          sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" sx={{ fontWeight: 600 }}>{activeQueueCard.title}: {queueComplete ? activeQueueCard.whatItCounts : "not every finding of this queue is loaded, so its numbers are not complete"}</Typography>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar, ml: "auto" }}>
              Evidence: snapshot collected {formatStamp(baseData?.collectedAt ?? data.collectedAt)}
            </Typography>
          </Stack>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 0.75 }} data-queue-not-evaluable>
            {(activeQueueCard.notEvaluable.wholePackage || (activeQueueCard.notEvaluable.count ?? 0) > 0) && (
              <StatusPill dense tone="unknown" word="Not evaluated" count={queueComplete || activeQueueSlug === "unused" ? activeQueueCard.notEvaluable.count ?? undefined : undefined} />
            )}
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{queueComplete || activeQueueSlug === "unused" ? activeQueueCard.notEvaluable.text : "NOT_EVALUABLE: not counted until every finding of this queue is loaded"}</Typography>
          </Stack>
          <Typography variant="caption" data-queue-count-note sx={{ display: "block", mt: 0.5, color: m3.onSurfaceVar }}>{QUEUE_COUNT_NOTE}</Typography>
          {activeSubFilter === notEvaluableSubFilter(activeQueueSlug) && queueComplete && (activeQueueCard.notEvaluable.count ?? 0) > baseMatchingQueueInsights.length &&
            <Typography variant="caption" data-not-evaluable-rows-note sx={{ display: "block", mt: 0.5, color: m3.onSurfaceVar }}>
              {formatCount(baseMatchingQueueInsights.length)} of the {formatCount(activeQueueCard.notEvaluable.count ?? 0)} not-evaluable items are rows below; the analysis reports the rest as totals, without a row per rule.
            </Typography>}

          {activeQueueSlug === "unused" && <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>Unused threshold:</Typography>
            <UnusedThresholdPills days={days} customOpen={customDaysOpen}
              onSelectDays={selectDaysPreset} onOpenCustom={() => setCustomDaysOpen(true)} />
            <UnusedThresholdSource days={days} override={daysOverride !== null} setting={setting} onReset={resetToSetting} />
            {(customDaysOpen || !(UNUSED_DAY_PILLS as readonly number[]).includes(days)) && (
              <TextField size="small" type="number" label="Unused threshold (days)" value={days}
                error={!validDays} helperText={!validDays ? "Enter 1–36500 whole days" : undefined}
                onChange={e => { setDays(Number(e.target.value)); setPage(0); setQueuePage(0); }}
                inputProps={{ min: 1, max: 36500 }} sx={{ width: 190 }} />
            )}
          </Stack>}
          {activeQueueSlug === "unused" && (baseData?.vendor ?? data.vendor) === "CP" && <CpUnusedCaveatNotice />}

          {/* 1-click sub-filter chips + Review state filter (Unreviewed default vs Kept with reason (M)) */}
          <Stack direction="row" gap={1.5} alignItems="center" justifyContent="space-between" flexWrap="wrap" sx={{ mt: 1 }}>
            <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label="Queue sub-filters">
              {activeSubFilterOptions.map(opt => {
                const selectedSub = opt.id === activeSubFilter;
                // Counts the service sends itself (no counter returned, the timed inventory) do not depend on the list's pages.
                const serverOwn = currentSeed !== null && (opt.id === "hits_missing" || opt.id === "bounded" || opt.id === "open_ended");
                return <Button key={opt.id} size="small" variant={selectedSub ? "contained" : "outlined"}
                  data-subfilter={opt.id} aria-pressed={selectedSub}
                  onClick={() => { setSubFilters(prev => ({ ...prev, [activeQueueSlug]: opt.id })); setQueuePage(0); onQueueChange?.(activeQueueSlug); }}
                  sx={{ minHeight: 30, textTransform: "none", fontSize: 12.5 }}>
                  {opt.label} · {opt.count === null ? "UNKNOWN" : queueComplete || serverOwn ? formatCount(opt.count) : loadedOnly(opt.count)}
                </Button>;
              })}
              {activeQueueSlug === "unused" && ledgerVendor && <SeenInLogsFilter
                on={seenFilterOn} state={seenCounterUnused} ledgerStatus={unusedLedger.status}
                onToggle={() => setSeenFilterPage(seenFilterPage === queuePage ? null : queuePage)} />}
            </Stack>
            <ReviewFilterPills
              value={reviewFilter}
              unreviewedCount={queueComplete ? unreviewedQueueCount : loadedOnly(unreviewedQueueCount)}
              keptCount={queueComplete ? keptQueueCount : keptRulesExist ? loadedOnly(keptQueueCount) : 0}
              totalCount={queueComplete ? baseMatchingQueueInsights.length : loadedOnly(baseMatchingQueueInsights.length)}
              onChange={next => { setReviewFilter(next); setQueuePage(0); }}
            />
          </Stack>

          {activeQueueSlug === "broad" && <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label="Rule action filter" sx={{ mt: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>Rule action:</Typography>
            {BROAD_ACTION_FILTERS.map(f => {
              const count = f.id === "all" ? reviewMatchingInsights.length : reviewMatchingInsights.filter(i => broadActionOf(i) === f.id).length;
              return <Button key={f.id} size="small" variant={broadAction === f.id ? "contained" : "outlined"}
                data-broad-action={f.id} aria-pressed={broadAction === f.id}
                onClick={() => { setBroadActionState(f.id); setQueuePage(0); onBroadActionChange?.(f.id); }}
                sx={{ minHeight: 30, textTransform: "none", fontSize: 12.5 }}>
                {f.label} · {queueComplete ? formatCount(count) : "UNKNOWN"}
              </Button>;
            })}
          </Stack>}

          {/* One-click POL-01 report of this queue as the stored snapshot has it (Lane R-6): PDF, CSV and Excel. */}
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }} data-queue-report-toolbar>
            <Typography variant="caption" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>
              Report of this queue{activeQueueSlug === "broad" && broadAction !== "all" ? `, rule action ${BROAD_ACTION_FILTERS.find(f => f.id === broadAction)!.label}` : ""}:
            </Typography>
            <PolicyReportButtons scope={activeQueueSlug} label={`Report of the ${activeQueueSlug} queue`}
              target={daysUsable ? { kind: "queue", policyId: policy, queue: activeQueueSlug, unusedDays: days,
                ...(activeQueueSlug === "broad" && broadAction !== "all" ? { findingAction: broadAction.toUpperCase() as "ALLOW" | "DENY" | "OTHER" } : {}) } : null} />
          </Stack>

          {/* Cross-page "Select all N matching in queue" over full cached report */}
          {canPropose && selectableQueueInsights.length > 0 && (
            <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1, pt: 1, borderTop: `1px solid ${m3.outlineVar}` }}>
              <Checkbox size="small" checked={allMatchingSelected} indeterminate={someMatchingSelected}
                onChange={toggleSelectAllInQueue}
                inputProps={{ "aria-label": `Select all ${formatCount(selectableQueueInsights.length)} matching in queue` }} />
              <Button size="small" variant="text" data-select-all-queue onClick={toggleSelectAllInQueue} sx={{ textTransform: "none", fontWeight: 600, px: 0.5 }}>
                {allMatchingSelected
                  ? `Deselect all ${formatCount(selectableQueueInsights.length)} ${reportStatus === "incomplete" && !queueComplete ? "loaded " : ""}${activeSubFilterMeta?.whatItCounts ?? "matching rules"} in queue`
                  : `Select all ${formatCount(selectableQueueInsights.length)} ${reportStatus === "incomplete" && !queueComplete ? "loaded " : ""}${activeSubFilterMeta?.whatItCounts ?? "matching rules"} in queue`}
              </Button>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {loadingRemainingPages
                  ? "Loading remaining report pages…"
                  : !queueComplete
                    ? "Selects loaded findings only; the list is not complete"
                    : selectableQueueInsights.length > pagedQueueRows.length
                    ? `Selects across all ${formatCount(Math.ceil(matchingQueueInsights.length / effectivePageSize))} pages of the cached report (${formatCount(pagedQueueRows.length)} shown on this page)`
                    : `Full cached report (${formatCount(selectedMatchingCount)} of ${formatCount(uniqueSelectableQueueCount)} unique rules selected)`}
              </Typography>
            </Stack>
          )}
        </Box>

        {activeQueueSlug === "unused" && unusedObservationSentence(baseData) && (
          <Box role="status" data-unused-observation sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
            <Typography variant="body2">{unusedObservationSentence(baseData)}</Typography>
          </Box>
        )}
        {activeQueueSlug === "unused" && activeSubFilter === "hits_missing" && (
          <Box role="status" data-unused-hits-missing sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
            <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <StatusPill dense tone="unknown" word="Not evaluated" count={activeSubFilterMeta?.count ?? 0} />
              <Typography variant="body2">
                {formatCount(activeSubFilterMeta?.count ?? 0)} enabled security {(activeSubFilterMeta?.count ?? 0) === 1 ? "rule has" : "rules have"} no counter from the manager: no counter returned. {(activeSubFilterMeta?.count ?? 0) === 1 ? "It is" : "They are"} never counted as unused.
                {activeQueueCard.notEvaluable.reasons.length > 0 ? ` Reason: ${activeQueueCard.notEvaluable.reasons.join(" · ")}` : ""}
              </Typography>
            </Stack>
          </Box>
        )}

        {loadingRemainingPages && <Typography role="status" data-queue-loading sx={{ my: 2 }}>Loading the rest of the report… this list is not complete yet.</Typography>}
        {matchingQueueInsights.length === 0 && reportStatus === "incomplete" && !queueComplete && <Typography role="status" data-list-partial-empty sx={{ my: 2 }}>No loaded finding matches this queue and sub-filter. The list is not complete.</Typography>}
        {matchingQueueInsights.length === 0 && !loadingRemainingPages && (reportStatus === "complete" || queueComplete) && !(activeQueueSlug === "unused" && activeSubFilter === "hits_missing") && (
          <Typography role="status" data-rule-filter-empty={ruleFilter !== "" ? "true" : undefined} sx={{ my: 2 }}>{ruleFilter !== "" ? ruleFilterEmptyWords(data.complete) : "No insight matches this queue and sub-filter."}</Typography>
        )}

        {seenFilterOn && displayedQueueRows.length === 0 && <Typography role="status" data-seen-filter-empty sx={{ my: 2 }}>No loaded row is counter unused and seen in logs.</Typography>}
        {displayedQueueRows.length > 0 && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy insights">
          <TableHead><TableRow>{queueTableHeaders(activeQueueSlug).map(h => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead>
          <TableBody>{displayedQueueRows.map(insight => {
            const key = ruleKeyOf(insight);
            const inBasket = basketByRuleKey.has(key);
            const sub = primaryRuleRef(insight);
            const rowChecked = isReorderQueue ? isPreviewRowChecked(insight) : inBasket;
            return <TableRow key={insight.insightId} hover selected={selected === insight.insightId || rowChecked}
              tabIndex={0} data-insight-id={insight.insightId}
              ref={(el: HTMLTableRowElement | null) => { if (el) rows.current.set(insight.insightId, el); else rows.current.delete(insight.insightId); }}
              onClick={() => openDetail(insight.insightId)}
              onKeyDown={e => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDetail(insight.insightId); } }}
              sx={{ cursor: "pointer", "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: "-2px" } }}>
              {canPropose && <TableCell onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()} sx={{ width: 44 }}>
                {insight.rules.length > 0 && <Checkbox size="small" checked={rowChecked}
                  onChange={() => isReorderQueue ? toggleReorderPreviewInsight(insight) : toggleRowCheckbox(insight)}
                  inputProps={{
                    "aria-label": isReorderQueue && insight.insightType === "I5"
                      ? `Select merge #${sub?.number || "?"} ${sub?.name ?? insight.insightId}`
                      : `Select rule #${sub?.number || "?"} ${sub?.name ?? insight.insightId}`,
                  }} />}
              </TableCell>}
              {renderQueueRowCells(insight, activeQueueSlug)}
            </TableRow>;
          })}</TableBody>
        </Table></Box>}

        {matchingQueueInsights.length > 0 && <Stack direction="row" alignItems="center" sx={{ mt: 1 }}>
          <Button disabled={queuePage === 0} onClick={() => setQueuePage(p => p - 1)}>Previous insights page</Button>
          <Typography variant="caption">{queueComplete ? n(matchingQueueInsights.length) : loadedOnly(matchingQueueInsights.length)} matching insights in queue · Page {queuePage + 1} of {Math.max(1, Math.ceil(matchingQueueInsights.length / effectivePageSize))}</Typography>
          <Button disabled={(queuePage + 1) * effectivePageSize >= matchingQueueInsights.length} onClick={() => setQueuePage(p => p + 1)}>Next insights page</Button>
        </Stack>}

        {activeQueueSlug === "reorder" && <>
          {canPropose && unpromotedI4Insights.length > 0 && complete(MOVE_TYPES) && (
            <Box role="region" aria-label="Additional partial-shadow move candidates" data-unpromoted-i4-candidates
              sx={{ mt: 1.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
              <Typography variant="caption" display="block" sx={{ fontWeight: 600 }}>
                Additional partly shadowed rules ({formatCount(unpromotedI4Insights.length)}) — blocked alone in stored order, re-evaluated when ticked after earlier moves or across sections:
              </Typography>
              <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 0.5 }}>
                {unpromotedI4Insights.slice(0, 25).map(i4 => {
                  const sub = primaryRuleRef(i4);
                  if (!sub) return null;
                  const checked = previewMoveIdSet.has(sub.ruleId);
                  return <Box key={i4.insightId} component="label" sx={{ display: "inline-flex", alignItems: "center", fontSize: 12, cursor: "pointer" }}>
                    <Checkbox size="small" checked={checked} onChange={() => toggleReorderPreviewInsight(i4)}
                      inputProps={{ "aria-label": `Include partly shadowed rule #${sub.number || "?"} ${sub.name}` }} />
                    <span>#{sub.number || "?"} {sub.name}</span>
                  </Box>;
                })}
                {unpromotedI4Insights.length > 25 && (
                  <Typography variant="caption" data-more-count sx={{ color: m3.onSurfaceVar, alignSelf: "center" }}>
                    +{formatCount(unpromotedI4Insights.length - 25)} more
                  </Typography>
                )}
              </Stack>
            </Box>
          )}
          <PolicySubsetProposalPreview
            policy={policy}
            vendor={baseData?.vendor ?? data.vendor}
            days={days}
            moveRuleIds={previewMoveIds}
            mergeSurvivingRuleIds={previewMergeIds}
            acrossSections={previewAcrossSections}
            onAcrossSectionsChange={next => {
              previewTouchedRef.current = true;
              setPreviewAcrossSections(next);
            }}
            canPropose={mayWrite}
            mayApprove={mayApprove}
            busy={proposalBusy}
            onApplyAcceptedToBasket={applyPreviewAcceptedToBasket}
            onSaveReorderDraft={(items, across, verdict) => void saveDraftFromItems(items, { acrossSections: across, preferredVerdict: verdict, source: "reorder" })}
            onSubmitReorderProposal={(items, across, verdict) => void submitProposalFromItems(items, { acrossSections: across, preferredVerdict: verdict, source: "reorder" })}
            onApproveReorderProposal={(items, across, verdict) => void approveProposalFromItems(items, { acrossSections: across, preferredVerdict: verdict, source: "reorder" })}
            safeReorderCounts={baseData?.safeReorder ?? data.safeReorder}
            mergeCounts={baseData?.merge ?? data.merge}
          />
        </>}
      </>}

      {activeView === "all" && <>
        <Box ref={arrival} role="region" aria-label="All insights summary" data-queue-header="all"
          sx={{ mb: 1.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" justifyContent="space-between" flexWrap="wrap">
            <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-queue-not-evaluable>
              {(allNeSummary.wholePackage || (allNeSummary.count ?? 0) > 0) && (
                <StatusPill dense tone="unknown" word="Not evaluated" count={allNeSummary.count ?? undefined} />
              )}
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{allNeSummary.text}</Typography>
            </Stack>
            <ReviewFilterPills
              value={reviewFilter}
              unreviewedCount={!listPartial ? unreviewedAllCount : scopedAllRows ? loadedOnly(unreviewedAllCount) : keptRulesExist ? "UNKNOWN" : unreviewedAllCount}
              keptCount={!listPartial ? keptAllCount : keptRulesExist ? loadedOnly(keptAllCount) : 0}
              totalCount={listPartial && scopedAllRows ? loadedOnly(totalMatchingAllFilter) : totalMatchingAllFilter}
              onChange={setReviewFilter}
            />
          </Stack>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }} data-queue-report-toolbar>
            <Typography variant="caption" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>Report of every insight:</Typography>
            <PolicyReportButtons scope="all" label="Report of every insight"
              target={daysUsable ? { kind: "queue", policyId: policy, queue: "all", unusedDays: days } : null} />
          </Stack>
        </Box>

        <Stack direction="row" gap={1} flexWrap="wrap" sx={{ my: 2 }} aria-label="Insights by type">
          {INSIGHT_TYPES.map(t => <Chip key={t} label={`${t} ${TYPE_LABEL[t]}: ${wholePackage.has(t) ? "not evaluated" : data.byType?.[t] ?? 0}`} title={wholePackage.has(t) ? "Not evaluated for this package; see the list below. This is not a count of zero." : undefined} color={type === t ? "primary" : "default"} onClick={() => { setType(type === t ? "" : t); setPage(0); }} />)}
        </Stack>
        <Stack direction="row" gap={2} flexWrap="wrap" alignItems="flex-start" sx={{ mb: 2 }}>
          <TextField select size="small" label="Insight type" value={type} onChange={e => { setType(e.target.value); setPage(0); }} sx={{ minWidth: 260 }}>
            <MenuItem value="">All types</MenuItem>{INSIGHT_TYPES.map(t => <MenuItem key={t} value={t}>{t} · {TYPE_LABEL[t]}</MenuItem>)}
          </TextField>
          <TextField select size="small" label="Grade" value={grade} onChange={e => { setGrade(e.target.value); setPage(0); }} sx={{ minWidth: 190 }}>
            <MenuItem value="">All grades</MenuItem>{INSIGHT_GRADES.map(g => <MenuItem key={g} value={g}>{g} ({data.byGrade?.[g] ?? 0})</MenuItem>)}
          </TextField>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <UnusedThresholdPills days={days} customOpen={customDaysOpen}
              onSelectDays={selectDaysPreset} onOpenCustom={() => setCustomDaysOpen(true)} />
            <UnusedThresholdSource days={days} override={daysOverride !== null} setting={setting} onReset={resetToSetting} />
            <TextField size="small" type="number" label="Unused threshold (days)" value={days} error={!validDays} helperText={!validDays ? "Enter 1–36500 whole days" : undefined}
              onChange={e => { setDays(Number(e.target.value)); setPage(0); setQueuePage(0); }} inputProps={{ min: 1, max: 36500 }} sx={{ width: 185 }} />
          </Stack>
          {canPropose && <Button ref={changesButton} variant="outlined" onClick={openChanges} sx={{ ml: "auto", height: 40, gap: 1 }}
            aria-label={`Change list, ${changes.length} planned ${changes.length === 1 ? "change" : "changes"}`} title="Planned changes for this package. Nothing is sent to the firewall.">
            Change list<Box component="span" data-change-count sx={{ minWidth: 22, px: 0.75, borderRadius: 999, fontSize: 12, fontWeight: 700, lineHeight: "22px", textAlign: "center",
              bgcolor: changes.length ? m3.primary : m3.scHigh, color: changes.length ? m3.onPrimary : m3.onSurfaceVar }}>{changes.length}</Box></Button>}
        </Stack>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mb: 1 }}>
          <Button variant="outlined" size="small" disabled={exporting || !daysUsable} onClick={() => void exportInsightsCsv()}
            title="Every insight that matches the type and grade filter, not only this page. Free text is left out; the file carries the same names this list shows.">
            {exporting ? "Exporting…" : "Export CSV"}</Button>
          {exportError && <Typography role="alert" variant="body2" data-export-error sx={{ color: m3.error }}>{exportError}</Typography>}
        </Stack>
        {displayedAllInsights.length === 0 && listPartial && allViewFromRows && <Typography role="status" data-list-partial-empty>No loaded finding matches these filters. The list is not complete.</Typography>}
        {displayedAllInsights.length === 0 && !(listPartial && allViewFromRows) && <Typography role="status" data-rule-filter-empty={ruleFilter !== "" ? "true" : undefined}>{ruleFilter !== "" ? ruleFilterEmptyWords(data.complete) : "No insight matches these filters."}</Typography>}
        {displayedAllInsights.length > 0 && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy insights">
          <TableHead><TableRow>{[
            ...(canPropose ? ["Select"] : []),
            "Type", "Rules / objects", "Suggestion", "Grade", "Raise to",
            ...(canPropose ? ["Options", "Change list"] : []),
          ].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
          <TableBody>{displayedAllInsights.map(insight => {
            const planned = changes.find(c => c.insightId === insight.insightId);
            const key = ruleKeyOf(insight);
            const inBasket = basketByRuleKey.has(key);
            const sub = primaryRuleRef(insight);
            const extraRules = insight.insightType === "I4" ? Number(insight.counter?.moreOverlapping ?? 0)
              : insight.insightType === "I7" ? Number(insight.counter?.moreCrossed ?? 0) : 0;
            const cappedRules = formatCappedItems(insight.rules, MAX_INLINE_ALL_RULES, extraRules);
            return <TableRow key={insight.insightId} hover selected={selected === insight.insightId}
              tabIndex={0} data-insight-id={insight.insightId} ref={(el: HTMLTableRowElement | null) => { if (el) rows.current.set(insight.insightId, el); else rows.current.delete(insight.insightId); }}
              onClick={() => openDetail(insight.insightId)}
              onKeyDown={e => { if (e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); openDetail(insight.insightId); } }}
              sx={{ cursor: "pointer", "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: "-2px" } }}>
              {canPropose && <TableCell onClick={e => e.stopPropagation()} onKeyDown={e => e.stopPropagation()} sx={{ width: 44 }}>
                {insight.rules.length > 0 && <Checkbox size="small" checked={inBasket}
                  onChange={() => toggleRowCheckbox(insight)}
                  inputProps={{ "aria-label": `Select rule #${sub?.number || "?"} ${sub?.name ?? insight.insightId}` }} />}
              </TableCell>}
              {/* The whole row opens the detail (click, Enter, Space); the button names the action for assistive technology and is not a second tab stop. */}
              <TableCell><Button size="small" tabIndex={-1} aria-label={`Open ${insight.insightType} detail`}>{insight.insightType} · {TYPE_LABEL[insight.insightType] ?? "UNKNOWN"}</Button></TableCell>
              <TableCell>{insight.rules.length > 0
                ? <>{cappedRules.shown.map(r => `#${r.number || "?"} ${r.name}`).join(" · ")}{cappedRules.moreLabel ? <Box component="span" data-more-count sx={{ ml: 0.75, fontSize: 12, color: m3.onSurfaceVar }}>{cappedRules.moreLabel}</Box> : null}
                  {renderRuleBadgesAndSeam(insight)}</>
                : <>{typeof insight.counter?.scopeKind === "string"
                  ? `${insight.objectIds.length} ${insight.objectIds.length === 1 ? "object" : "objects"} defined in ${scopeWord({ scopeKind: insight.counter.scopeKind, scopeName: typeof insight.counter.scopeName === "string" ? insight.counter.scopeName : null })}`
                  : `${insight.objectIds.length} ${insight.objectIds.length === 1 ? "object" : "objects"} (${insight.insightScope === "domain" ? "domain-wide" : "package"})`}
                  <UsageGapsNote insight={insight} /></>}</TableCell>
              <TableCell>{insightSuggestion(insight)}</TableCell>
              <TableCell><Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} title={GRADE_EXPLAIN[insight.evidenceGrade]} /></TableCell>
              <TableCell><Typography variant="caption">{raiseText(insight)}</Typography></TableCell>
              {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
              {canPropose && <TableCell>{planned ? <Chip size="small" variant="outlined" color="primary" label={planned.label} title={planned.plan} /> : <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>—</Typography>}</TableCell>}
            </TableRow>;
          })}</TableBody>
        </Table></Box>}
        <Stack direction="row" alignItems="center"><Button disabled={page === 0} onClick={() => setPage(p => p - 1)}>Previous insights page</Button>
          <Typography variant="caption">{scopedAllRows && listPartial ? loadedOnly(scopedAllRows.length) : n(scopedAllRows ? scopedAllRows.length : data.total ?? 0)} matching insights · Page {page + 1}</Typography>
          <Button disabled={(page + 1) * (data.pageSize ?? 200) >= (scopedAllRows ? scopedAllRows.length : data.total ?? 0)} onClick={() => setPage(p => p + 1)}>Next insights page</Button></Stack>
        <PolicyWhatIfPanel policy={policy} />
        <PolicyRuleOrderingPanel key={policy} policy={policy} />
        <PolicyProposalPanel policy={policy} days={days} />
      </>}

    </>}

    {riskyListShown && <div ref={activeView === "decisions" ? arrival : undefined} data-decisions-view hidden={activeView !== "decisions"}>
      <PolicyRuleDecisions key={policy} policy={policy} days={validDays ? days : setting.days} openRule={openRule} openQueue={openRuleInQueue} onCounts={setDecisionCounts} />
    </div>}

    {riskyListShown && <div ref={activeView === "risky" ? arrival : undefined} data-risky-view hidden={activeView !== "risky"}>
      <PolicyRiskyRules policy={policy} policyIds={policyIds} days={validDays ? days : setting.days} openRule={openRule} onCounts={setRiskyCounts} />
    </div>}

    {data && data.supported && data.counts && <>
      <Box component="details" data-insights-explanations sx={{ my: 2 }}>
        <Box component="summary" sx={{ cursor: "pointer", fontSize: 14, fontWeight: 600, "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } }}>
          How these results were calculated
        </Box>
        <Typography variant="body2" sx={{ mt: 1 }}>Insights read the stored policy and the hit counters the management server returned, shown as it returned them (value, last-hit date, collection time). Each insight carries an evidence grade, never a percentage: <b>PROVEN</b> follows from the policy, <b>SUPPORTED</b> adds dated runtime evidence, <b>INDICATED</b> is a lower bound with no report behind it, <b>NOT_EVALUABLE</b> could not be read. One screen, one count per finding: every card of findings counts the rows it opens, and All insights is every finding. Risky rules is counted apart, list by list. No device is contacted.</Typography>
        <PackageOverview counts={data.counts} collectedAt={data.collectedAt} />
        <PolicyInsightTrend policy={policy} />
        {data.unionCover && <Typography variant="caption" display="block" aria-label="Union cover analysis" sx={{ color: m3.onSurfaceVar }}>
          I3 union cover: {n(data.unionCover.evaluated)} rules checked against the earlier rules of their layer · {n(data.unionCover.covered)} covered
          · {n(data.unionCover.notProven)} not proven (work budget){data.unionCover.notEvaluable.length > 0
            ? ` · not evaluated: ${data.unionCover.notEvaluable.map(r => `${n(r.rules)} ${r.unionReason}`).join(", ")}` : ""}</Typography>}
        {data.partialShadow && <Typography variant="caption" display="block" aria-label="Partial shadow analysis" sx={{ color: m3.onSurfaceVar }}>
          I4 partial shadow: {n(data.partialShadow.evaluated)} rules checked against the earlier rules of their layer · {n(data.partialShadow.partial)} partly shadowed, same action
          · {n(data.partialShadow.differentAction)} overlap an earlier rule with another action (counted, no insight) · {n(data.partialShadow.notProven)} not proven (work budget){data.partialShadow.notEvaluable.length > 0
            ? ` · not evaluated: ${data.partialShadow.notEvaluable.map(r => `${n(r.rules)} ${r.partialReason}`).join(", ")}` : ""}</Typography>}
        {data.merge && <Typography variant="caption" display="block" aria-label="Merge analysis" sx={{ color: m3.onSurfaceVar }}>
          I5 merge (adjacent rules): {n(data.merge.evaluated)} adjacent pairs checked · {n(data.merge.candidates)} merge candidates
          · {n(data.merge.alreadyShadowed)} already shadowed · {n(data.merge.differsInSeveralCells)} differ in two or more cells
          · {n(data.merge.differentEffect)} differ in effect or log setting · {n(data.merge.differentInstallOn)} differ in install-on
          · {n(data.merge.anchorBlocked)} blocked by an anchor (counted, no insight)
          · {n(data.merge.notProven)} not proven (work budget){data.merge.notEvaluable.length > 0
            ? ` · not evaluated: ${data.merge.notEvaluable.map(r => `${n(r.rules)} ${r.mergeReason}`).join(", ")}` : ""}</Typography>}
        {data.safeReorder && <Typography variant="caption" display="block" aria-label="Reorder analysis" sx={{ color: m3.onSurfaceVar }}>
          I7 reorder (promote): {n(data.safeReorder.evaluated)} promote moves checked (one per I4 rule) · {n(data.safeReorder.safe)} no behaviour change
          · {n(data.safeReorder.safeInspectionChanges)} verdict-safe, inspection changes · {n(data.safeReorder.unsafeDifferentEffect)} cross a rule with another verdict
          · {n(data.safeReorder.anchorBlocked)} blocked by an anchor · {n(data.safeReorder.crossesSection)} would leave their section (counted, no insight)
          · {n(data.safeReorder.notProven)} not proven (work budget){data.safeReorder.notEvaluable.length > 0
            ? ` · not evaluated: ${data.safeReorder.notEvaluable.map(r => `${n(r.rules)} ${r.reorderReason}`).join(", ")}` : ""}</Typography>}
        <NotEvaluableBlock rows={notEvaluable} />
        {data.panObjects && <PanObjectsBlock panObjects={data.panObjects} />}
      </Box>

      {/* Sticky Basket Bar (§2.3–§2.4, Lane R-5): connected to R-4 proposal ledger endpoints; Lane R-6 adds the one-click POL-01 report buttons. */}
      {canPropose && basket.length > 0 && (
        <Box role="region" aria-label="Sticky basket bar" data-basket-bar
          sx={{
            position: "sticky", bottom: 0, zIndex: 10, mt: 2, p: 1.5,
            border: `1px solid ${m3.primary}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest,
          }}>
          <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap">
            <Box sx={{ flex: 1, minWidth: 260 }}>
              <Typography variant="body2" sx={{ fontWeight: 600 }} data-basket-summary>
                {formatCount(basketSummary.total)} {basketSummary.total === 1 ? "rule" : "rules"} in basket ({formatCount(basketSummary.byOption.DISABLE_RULE)} Disable · {formatCount(basketSummary.byOption.DELETE_RULE)} Delete · {formatCount(basketSummary.byOption.REORDER_RULE)} Reorder · {formatCount(basketSummary.byOption.MERGE_RULES)} Merge · {formatCount(basketSummary.byOption.KEEP_WITH_REASON)} Keep)
                {" · "}{formatCount(basketSummary.provenNoChange)} PROVEN no-change · {formatCount(basketSummary.behaviourMayChange)} Behaviour may change
                {basketSummary.verdictSafeInspection > 0 ? ` · ${formatCount(basketSummary.verdictSafeInspection)} Verdict-safe, inspection changes` : ""}
                {basketSummary.retentionNote > 0 ? ` · ${formatCount(basketSummary.retentionNote)} Retention note` : ""}
              </Typography>
              <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
                Evidence: snapshot collected {formatStamp(baseData?.collectedAt ?? data.collectedAt)}
                {editingDraft ? ` · Editing draft "${editingDraft.title || editingDraft.proposalId.slice(0, 8)}"` : ""}
                {" · "}{CHANGE_LIST_NOTICE}
              </Typography>
              {cappedReplaceNotices.shown.length > 0 && (
                <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" sx={{ mt: 0.5 }} data-basket-replace-notices>
                  {cappedReplaceNotices.shown.map((notice, idx) => (
                    <Box key={`${notice}-${idx}`} component="span" data-replace-badge
                      sx={{ fontSize: 11.5, fontWeight: 600, color: m3.onPrimaryContainer, bgcolor: m3.primaryContainer, px: 0.75, py: 0.15, borderRadius: `${RADIUS.pill}px` }}>
                      {notice}
                    </Box>
                  ))}
                  {cappedReplaceNotices.moreLabel && <Typography variant="caption" data-more-count sx={{ color: m3.onSurfaceVar }}>{cappedReplaceNotices.moreLabel}</Typography>}
                </Stack>
              )}
            </Box>
            <SelectField label="Bulk set option" value={bulkOption} minWidth={170} onChange={applyBulkOption}
              options={[
                { value: "", label: "Choose bulk option…" },
                { value: "DISABLE_RULE", label: "Set all Disable" },
                { value: "DELETE_RULE", label: "Set all Delete" },
                { value: "REORDER_RULE", label: "Set all Reorder" },
                { value: "KEEP_WITH_REASON", label: "Set all Keep" },
              ]} />
            <Button ref={basketButton} size="small" variant="outlined" onClick={openBasketDrawer}>
              Review basket ({formatCount(basketSummary.total)})
            </Button>
            <PolicyReportButtons scope="basket" label="Report of the basket" prepare={prepareBasketReport} />
            {mayWrite && (
              <Button
                size="small"
                variant="outlined"
                data-save-draft-proposal
                disabled={proposalBusy}
                onClick={() => void saveDraftFromItems(basket)}
              >
                {editingDraft ? `Update draft (${formatCount(basketSummary.total)})` : `Save draft (${formatCount(basketSummary.total)})`}
              </Button>
            )}
            {mayWrite && (
              <Button
                size="small"
                variant={mayApprove ? "outlined" : "contained"}
                data-submit-proposal
                disabled={proposalBusy}
                onClick={() => void submitProposalFromItems(basket)}
              >
                Submit ({formatCount(basketSummary.total)})
              </Button>
            )}
            {mayApprove && (
              <Button
                size="small"
                variant="contained"
                data-approve-proposal
                disabled={proposalBusy}
                onClick={() => void approveProposalFromItems(basket)}
              >
                {proposalBusy ? "Approving…" : `Approve proposal (${formatCount(basketSummary.total)})`}
              </Button>
            )}
            <Button size="small" disabled={proposalBusy} onClick={() => { storeBasket([]); setBulkOption(""); setEditingDraft(null); }}>
              Clear basket
            </Button>
          </Stack>
        </Box>
      )}

      <PolicySavedProposalsDrawer
        open={proposalsDrawerOpen}
        onClose={() => setProposalsDrawerOpen(false)}
        proposals={storedProposals}
        detailsById={proposalDetailsById}
        selectedProposalId={drawerProposalId}
        onSelectProposal={id => {
          setDrawerProposalId(id);
          if (id) void ensureProposalDetail(id);
        }}
        loadingDetail={loadingDrawerDetail}
        callbacks={proposalCallbacks}
      />

      {/* Esc and the backdrop close through onClose; focus is handed back by the effect above, so the drawer does not restore it itself. */}
      <Drawer anchor="right" open={panel !== null} onClose={close} ModalProps={{ disableRestoreFocus: true }}
        PaperProps={{ sx: { width: { xs: "100%", md: 860 }, maxWidth: "100vw", bgcolor: m3.surface } }}>
        <Box role="dialog" aria-modal="true"
          aria-label={panel === "changes" ? "Change list" : panel === "basket" ? "Proposal basket" : "Insight detail"}
          sx={{ p: { xs: 2, md: 3 }, overflowWrap: "anywhere" }}>
          <OpenCleanupRunContext.Provider value={runId => { returnFocus.current = null; close(); setRunRequest({ policy, runId }); setCleanupRunsOpen(true); }}>
          {panel === "detail" && selected && <InsightDetail key={selected} policy={policy} vendor={data.vendor} insightId={selected} days={days} openRule={openRule} openObject={openObject}
            planned={changes.find(c => c.insightId === selected)} changeCount={changes.length} addChange={addChange} removeChange={removeChange}
            showChanges={() => setPanel("changes")} close={close}
            basketItem={selectedDetailRuleKey ? basketByRuleKey.get(selectedDetailRuleKey) : undefined}
            linkedI7={selectedDetailSub ? linkedI7ByRuleId.get(selectedDetailSub.ruleId) ?? null : null}
            canPropose={canPropose}
            onChooseBasketOption={chooseBasketOption}
            onUpdateBasketReason={updateReason}
            onClearBasketRule={removeRuleFromBasket} />}
          </OpenCleanupRunContext.Provider>
          {panel === "changes" && <ChangeListPanel items={changes} remove={removeChange} exportText={() => exportList("txt")} exportCsv={() => exportList("csv")}
            onImportAndClear={mayWrite ? () => void handleImportAndClearLegacy() : undefined} importBusy={proposalBusy}
            back={selected && returnFocus.current !== changesButton.current ? () => setPanel("detail") : undefined} close={close} />}
          {panel === "basket" && <BasketDrawerPanel items={basket}
            mayWrite={mayWrite}
            mayApprove={mayApprove}
            editingProposalTitle={editingDraft ? (editingDraft.title || editingDraft.proposalId.slice(0, 8)) : null}
            onDetachEdit={() => setEditingDraft(null)}
            initialTitle={editingDraft?.title ?? ""}
            initialTicketRef={editingDraft?.changeTicketRef ?? ""}
            initialSummaryNote={editingDraft?.summaryNote ?? ""}
            busy={proposalBusy}
            validationError={proposalActionError}
            onUpdateReason={updateReason}
            onRemoveRule={removeRuleFromBasket}
            onSaveDraft={(title, meta) => void saveDraftFromItems(basket, { title, ...meta })}
            onSubmitProposal={meta => void submitProposalFromItems(basket, meta)}
            onApproveProposal={meta => void approveProposalFromItems(basket, meta)}
            onExportCsv={() => exportBasketFile(basket)}
            onClearAll={() => { storeBasket([]); setBulkOption(""); setEditingDraft(null); }}
            close={close} />}
        </Box>
      </Drawer>
    </>}
  </Box>;
}
