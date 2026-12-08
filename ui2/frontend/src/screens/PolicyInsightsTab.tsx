import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { Box, Button, Checkbox, Chip, Drawer, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { downloadPolicyInsights, getPolicyInsights, responsesAreMasked, type InsightGrade, type InsightType, type PolicyInsight, type PolicyInsightCounts, type PolicyInsightNotEvaluable, type PolicyInsightsPage, type PolicyPanObjects } from "../auth/adminApi";
import { downloadText } from "./DeviceShared";
import { BasketDrawerPanel, ChangeListPanel, InsightDetail } from "./PolicyInsightDetail";
import { PolicyProposalPanel, PolicySubsetProposalPreview } from "./PolicyProposalPanel";
import { defaultSubsetSelection, orderedSubsetIds } from "./policyProposalModel";
import { vendorWord } from "./policyHaPairsModel";
import { policyFailureText, SnapshotFreshnessChip } from "./PolicyRuleViewer";
import {
  ACTION_QUEUE_ORDER, CHANGE_LIST_NOTICE, DEFAULT_UNUSED_DAYS, DIFFERING_CELL_WORDS, GRADE_EXPLAIN,
  OPTION_SHORT_LABEL, REORDER_RESULT_WORDS, TYPE_LABEL, UNUSED_DAY_PILLS, basketCsv, buildBasketItem, bulkSetBasketOption,
  changeItem, changeListCsv, changeListText, createClientDraftProposal, defaultOptionForInsight, defaultSubFilter,
  disabledObservation, formatCappedItems, i9SubKind, insightGradeColor, insightParties, insightSuggestion, loadBasket,
  loadChangeList, loadSavedProposals, matchesQueueSubFilter, offeredOptionsForInsight, primaryRuleRef,
  queueCardSummaries, queueNotEvaluable, queueSubFilters, raiseText, removeBasketByRuleKeys, ruleKeyOf,
  saveBasket, saveChangeList, saveSavedProposals, shadowSubKind, summarizeBasket, updateBasketItemReason,
  upsertBasketItems, withChange, withoutChange,
  type ActionQueueSlug, type BasketItem, type ChangeItem, type ClientSavedProposal, type InsightsViewSlug,
  type OptionKind, type SuggestedAction,
} from "./policyInsightActions";
import { PLANE_ADMIN, useRoleAllows } from "../ui-kit/actionAccess";
import { SelectField } from "../ui-kit/SelectField";
import { StatusPill } from "../ui-kit/StatusPill";
import { formatCount } from "../ui-kit/format";
import { formatStamp } from "../ui-kit/time";
import { RADIUS } from "../theme/tokens";
import { m3 } from "../theme/m3Theme";

export { COVER_ACTION_WORDS, INSTALL_CAVEAT, TYPE_LABEL, TYPE_SUGGESTION, raiseText } from "./policyInsightActions";

/** Policy Insights phases P1, P2 and Part R Lane R-2 (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.2–§2.3): Action Queues, rule-key de-duplicated multi-select basket, warn-do-not-refuse options, and client draft proposal store. Read-only, stored evidence only; zero device contact. */
const n = (value: number) => value.toLocaleString("en-US");
export const INSIGHT_TYPES: readonly InsightType[] = ["I1", "I2", "I3", "I4", "I5", "I6", "I7", "I8", "I9", "I10", "I11", "I12", "I13"];
export const INSIGHT_GRADES: readonly InsightGrade[] = ["PROVEN", "SUPPORTED", "INDICATED", "NOT_ESTABLISHED", "NOT_EVALUABLE"];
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
const MAX_PROPOSAL_PREVIEW_ITEMS = 10;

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
        <SnapshotFreshnessChip at={panObjects.oldestCollectedAt} now={new Date()} /></Stack>
      : <Typography variant="caption" display="block" data-pan-objects-age>Evidence age: UNKNOWN</Typography>}
  </Box>;
}

function PackageOverview({ counts, complete, collectedAt }: { counts: PolicyInsightCounts; complete: boolean | undefined; collectedAt: string | undefined }) {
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
      {complete === false && <Chip size="small" color="warning" label="Snapshot incomplete" title="Some parts of this policy were not collected; rules that depend on them cannot be decided." />}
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
      Over {n(counts.rules)} enabled security rules. {n(counts.disabledRules)} disabled and {n(counts.outsideSecurityRules)} NAT rules are left out; the Hygiene tab counts all of them.
      "Up to" is a ceiling: it is known before any log exists. Hit counters: {n(counts.hitsCollected)} stored · {n(counts.hitsMissing)} not collected.</Typography>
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
  const isPreset = (UNUSED_DAY_PILLS as readonly number[]).includes(days) && !customOpen;
  return <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" role="group" aria-label="Unused threshold pills">
    {UNUSED_DAY_PILLS.map(preset => {
      const active = days === preset && !customOpen;
      return <Button key={preset} size="small" variant={active ? "contained" : "outlined"} aria-pressed={active}
        data-unused-pill={preset} onClick={() => onSelectDays(preset)} sx={{ minHeight: 32 }}>
        {preset} d
      </Button>;
    })}
    <Button size="small" variant={!isPreset ? "contained" : "outlined"} aria-pressed={!isPreset}
      data-unused-pill="custom" onClick={onOpenCustom} sx={{ minHeight: 32 }}>
      Custom
    </Button>
  </Stack>;
}

function SavedProposalsView({ proposals, canPropose, masked, onLoadToBasket, onExportCsv, onDelete }: {
  readonly proposals: readonly ClientSavedProposal[];
  readonly canPropose: boolean;
  readonly masked: boolean;
  readonly onLoadToBasket: (proposal: ClientSavedProposal) => void;
  readonly onExportCsv: (proposal: ClientSavedProposal) => void;
  readonly onDelete: (proposalId: string) => void;
}) {
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  return <Box role="region" aria-label="Saved proposals" data-saved-proposals sx={{ my: 1.5 }}>
    <Box sx={{ p: 1.5, mb: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>
        Saved draft proposals · {formatCount(proposals.length)} {proposals.length === 1 ? "draft" : "drafts"}
      </Typography>
      <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
        Stored in this browser for this package until server-side proposal persistence and approval land (Lanes R-4/R-5). {CHANGE_LIST_NOTICE}
      </Typography>
    </Box>
    {proposals.length === 0 && <Typography role="status" sx={{ color: m3.onSurfaceVar, py: 2 }}>
      No saved draft proposals for this package. Select rules in an Action Queue and save a draft proposal.
    </Typography>}
    <Stack gap={1.5}>
      {proposals.map(proposal => {
        const sum = summarizeBasket(proposal.items);
        const isExpanded = Boolean(expanded[proposal.proposalId]);
        const capped = formatCappedItems(proposal.items, isExpanded ? proposal.items.length : MAX_PROPOSAL_PREVIEW_ITEMS);
        return <Box key={proposal.proposalId} data-saved-proposal={proposal.proposalId}
          sx={{ p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography variant="subtitle2" sx={{ mr: "auto" }}>{proposal.title}</Typography>
            <StatusPill dense tone="neutral" word="Draft" />
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
              Snapshot collected {formatStamp(proposal.snapshotAt)} · Saved {formatStamp(proposal.updatedAt)}
            </Typography>
          </Stack>
          <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
            {formatCount(sum.total)} {sum.total === 1 ? "rule" : "rules"} ({formatCount(sum.byOption.DISABLE_RULE)} Disable · {formatCount(sum.byOption.DELETE_RULE)} Delete · {formatCount(sum.byOption.REORDER_RULE)} Reorder · {formatCount(sum.byOption.MERGE_RULES)} Merge · {formatCount(sum.byOption.KEEP_WITH_REASON)} Keep)
            {" · "}{formatCount(sum.provenNoChange)} PROVEN no-change · {formatCount(sum.behaviourMayChange)} Behaviour may change
            {sum.verdictSafeInspection > 0 ? ` · ${formatCount(sum.verdictSafeInspection)} Verdict-safe, inspection changes` : ""}
          </Typography>
          <Box component="ul" sx={{ m: 0, mt: 1, pl: 2.5, display: "grid", gap: 0.25 }}>
            {capped.shown.map(item => <Box component="li" key={item.ruleKey} sx={{ fontSize: 12 }}>
              <Box component="span" sx={{ fontWeight: 600, whiteSpace: "nowrap" }}>#{item.ruleNumber > 0 ? item.ruleNumber : "?"} {item.ruleName}</Box>
              {" · "}{OPTION_SHORT_LABEL[item.optionKind]} · {item.effect}
              {item.replaceNotice ? ` · (${item.replaceNotice})` : ""}
              {!masked && item.decisionReason ? ` · Reason: ${item.decisionReason}` : masked && item.decisionReason ? " · Withheld in masked view" : ""}
            </Box>)}
            {capped.moreLabel && <Box component="li" data-proposal-more sx={{ fontSize: 12, color: m3.onSurfaceVar }}>
              {capped.moreLabel}{" "}
              <Button size="small" onClick={() => setExpanded(prev => ({ ...prev, [proposal.proposalId]: true }))}>Show all</Button>
            </Box>}
          </Box>
          <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1 }}>
            {canPropose && <Button size="small" variant="outlined" onClick={() => onLoadToBasket(proposal)}>Load into basket</Button>}
            <Button size="small" variant="outlined" onClick={() => onExportCsv(proposal)}>Export CSV</Button>
            {canPropose && <Button size="small" onClick={() => onDelete(proposal.proposalId)}>Delete draft</Button>}
          </Stack>
        </Box>;
      })}
    </Stack>
  </Box>;
}

/** Which drawer is open: the detail of the highlighted insight, the legacy change list, or the multi-select basket. */
type Panel = null | "detail" | "changes" | "basket";

export function PolicyInsightsTab({ policy, policyName, openRule, openObject = () => {} }: { policy: string; policyName?: string;
  openRule: (id: string, days: number) => void; openObject?: (id: string) => void }) {
  const [data, setData] = useState<PolicyInsightsPage | null>(null), [error, setError] = useState("");
  // Full unfiltered report insights across all pages for (policy, days), backing Action Queue sub-counts and cross-page Select-all.
  const [reportPageData, setReportPageData] = useState<PolicyInsightsPage | null>(null);
  const [allReportInsights, setAllReportInsights] = useState<PolicyInsight[]>([]);
  const [loadingRemainingPages, setLoadingRemainingPages] = useState(false);

  const [activeView, setActiveView] = useState<InsightsViewSlug>("all");
  const [subFilters, setSubFilters] = useState<Record<ActionQueueSlug, string>>({
    expired: defaultSubFilter("expired"),
    disabled: defaultSubFilter("disabled"),
    shadowed: defaultSubFilter("shadowed"),
    unused: defaultSubFilter("unused"),
    broad: defaultSubFilter("broad"),
    reorder: defaultSubFilter("reorder"),
  });
  const [queuePage, setQueuePage] = useState(0);

  const [type, setType] = useState(""), [grade, setGrade] = useState("");
  // PO Q-R1: Unused queue defaults to 180 days, with one-click pills 90 / 180 / 365 / Custom.
  const [days, setDays] = useState(DEFAULT_UNUSED_DAYS);
  const [customDaysOpen, setCustomDaysOpen] = useState(false);
  const [page, setPage] = useState(0), [revision, setRevision] = useState(0);

  // The highlighted row outlives the drawer: closing the detail leaves the row marked and focused.
  const [selected, setSelected] = useState<string | null>(null), [panel, setPanel] = useState<Panel>(null);
  const [changes, setChanges] = useState<ChangeItem[]>([]), [masked, setMasked] = useState<boolean | null>(null);
  const [basket, setBasket] = useState<BasketItem[]>([]);
  const [savedProposals, setSavedProposals] = useState<ClientSavedProposal[]>([]);
  const [bulkOption, setBulkOption] = useState<string>("");
  const [savedToast, setSavedToast] = useState("");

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
  const serverCanWrite = typeof (data as { canWriteProposals?: unknown } | null)?.canWriteProposals === "boolean"
    ? Boolean((data as { canWriteProposals?: boolean }).canWriteProposals)
    : undefined;
  // Server-driven affordance only (zero frontend role:* checks; NoRoleConditionalRenderingInFrontendTest):
  // masked (aiview X-Nexus-Masked header) or non-admin session plane hides write/approve basket controls.
  const canPropose = serverCanWrite !== undefined ? serverCanWrite : (roleAllowsAdmin && masked !== true);

  const validDays = Number.isInteger(days) && days >= 1 && days <= 36500;

  // Reset active view & report cache when switching policy packages.
  useEffect(() => {
    fullReportKeyRef.current = "";
    previewTouchedRef.current = false;
    previewPolicyKeyRef.current = "";
    setPreviewMoveIds([]);
    setPreviewMergeIds([]);
    setPreviewAcrossSections(false);
    setReportPageData(null);
    setAllReportInsights([]);
    setActiveView("all");
    setQueuePage(0);
    setPage(0);
    setSavedToast("");
  }, [policy]);

  // Primary page read (serves All insights with type/grade/page filters, and seeds the full report cache when unfiltered).
  useEffect(() => {
    let active = true;
    setData(null); setError(""); setExportError(""); setSelected(null); setPanel(null);
    if (!policy || !validDays) return;
    getPolicyInsights(policy, page, type, grade, days).then(async result => {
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
        const firstRows = result.insights ?? [];
        const totalRows = result.total ?? firstRows.length;
        const pSize = result.pageSize ?? 200;
        if (totalRows <= firstRows.length || pSize <= 0) {
          setAllReportInsights(firstRows);
          setLoadingRemainingPages(false);
        } else {
          setAllReportInsights(firstRows);
          setLoadingRemainingPages(true);
          const totalPages = Math.ceil(totalRows / pSize);
          try {
            const restPages = await Promise.all(
              Array.from({ length: totalPages - 1 }, (_, i) => getPolicyInsights(policy, i + 1, "", "", days)),
            );
            if (!active) return;
            const seen = new Set<string>();
            const merged: PolicyInsight[] = [];
            for (const row of [firstRows, ...restPages.map(r => r.insights ?? [])].flat()) {
              if (!seen.has(row.insightId)) {
                seen.add(row.insightId);
                merged.push(row);
              }
            }
            setAllReportInsights(merged);
          } catch {
            // Keep first page if a background page read fails; user still sees loaded rows and can retry.
          } finally {
            if (active) setLoadingRemainingPages(false);
          }
        }
      }
    }).catch(failure => { if (active) setError(policyFailureText(failure, "Insights could not be loaded.")); });
    return () => { active = false; };
  }, [policy, page, type, grade, days, revision, validDays]);

  // If user jumped to a type/grade filter before page=0 unfiltered loaded for new `days`, fetch the unfiltered base report in background.
  useEffect(() => {
    let active = true;
    const cacheKey = `${policy}:${days}:${revision}`;
    if (!policy || !validDays || (type === "" && grade === "" && page === 0) || fullReportKeyRef.current === cacheKey) return;
    getPolicyInsights(policy, 0, "", "", days).then(async base => {
      if (!active || !base?.supported || !Array.isArray(base.insights)) return;
      fullReportKeyRef.current = cacheKey;
      setReportPageData(base);
      const firstRows = base.insights;
      const totalRows = base.total ?? firstRows.length;
      const pSize = base.pageSize ?? 200;
      if (totalRows <= firstRows.length || pSize <= 0) {
        setAllReportInsights(firstRows);
        return;
      }
      setLoadingRemainingPages(true);
      try {
        const totalPages = Math.ceil(totalRows / pSize);
        const restPages = await Promise.all(
          Array.from({ length: totalPages - 1 }, (_, i) => getPolicyInsights(policy, i + 1, "", "", days)),
        );
        if (!active) return;
        const seen = new Set<string>();
        const merged: PolicyInsight[] = [];
        for (const row of [firstRows, ...restPages.map(r => r.insights ?? [])].flat()) {
          if (!seen.has(row.insightId)) { seen.add(row.insightId); merged.push(row); }
        }
        setAllReportInsights(merged);
      } finally {
        if (active) setLoadingRemainingPages(false);
      }
    }).catch(() => {});
    return () => { active = false; };
  }, [policy, days, revision, validDays, type, grade, page]);

  useEffect(() => {
    if (policy && masked !== null) {
      setChanges(loadChangeList(policy, masked));
      setBasket(loadBasket(policy, masked));
      setSavedProposals(loadSavedProposals(policy, masked));
    }
  }, [policy, masked]);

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

  const storeProposals = useCallback((next: ClientSavedProposal[]) => {
    setSavedProposals(next);
    if (policy && masked !== null) saveSavedProposals(policy, masked, next);
  }, [policy, masked]);

  const baseData = reportPageData ?? data;
  const fullInsights = allReportInsights.length > 0 ? allReportInsights : (data?.insights ?? []);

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
      queue: activeView !== "all" && activeView !== "proposals" ? activeView : undefined,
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

  const saveDraftFromBasket = useCallback((customTitle?: string) => {
    if (basket.length === 0) return;
    const queueForDraft: ActionQueueSlug | "all" = activeView !== "all" && activeView !== "proposals" ? activeView : "all";
    const draft = createClientDraftProposal(policy, basket, {
      title: customTitle,
      queue: queueForDraft,
      snapshotAt: baseData?.collectedAt ?? data?.collectedAt ?? null,
      snapshotComplete: baseData?.complete ?? data?.complete ?? null,
      seq: savedProposals.length + 1,
    });
    storeProposals([draft, ...savedProposals]);
    storeBasket([]);
    setBulkOption("");
    setSavedToast(`Saved draft proposal "${draft.title}" (${formatCount(draft.items.length)} ${draft.items.length === 1 ? "rule" : "rules"}).`);
    if (panel === "basket") setPanel(null);
  }, [basket, activeView, policy, baseData, data, savedProposals, storeProposals, storeBasket, panel]);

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

  const cards = useMemo(() => queueCardSummaries(fullInsights, baseData, days), [fullInsights, baseData, days]);
  const allNeSummary = useMemo(() => queueNotEvaluable("all", fullInsights, baseData), [fullInsights, baseData]);

  const activeQueueSlug: ActionQueueSlug | null = activeView !== "all" && activeView !== "proposals" ? activeView : null;
  const activeQueueCard = activeQueueSlug ? cards.find(c => c.slug === activeQueueSlug) ?? null : null;
  const activeSubFilter = activeQueueSlug ? subFilters[activeQueueSlug] : "";
  const activeSubFilterOptions = useMemo(
    () => activeQueueSlug ? queueSubFilters(activeQueueSlug, fullInsights, baseData) : [],
    [activeQueueSlug, fullInsights, baseData],
  );
  const activeSubFilterMeta = activeSubFilterOptions.find(o => o.id === activeSubFilter) ?? activeSubFilterOptions[0];

  // Cross-page matching insights for the active queue + sub-filter across the FULL cached report (not just page 0).
  const matchingQueueInsights = useMemo(() => {
    if (!activeQueueSlug) return [];
    return fullInsights.filter(i => matchesQueueSubFilter(i, activeQueueSlug, activeSubFilter, baseData?.collectedAt ?? null));
  }, [activeQueueSlug, fullInsights, activeSubFilter, baseData?.collectedAt]);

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

  const renderRuleIdentity = (insight: PolicyInsight) => {
    const sub = primaryRuleRef(insight);
    if (!sub) return <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>UNKNOWN</Typography>;
    return <Box component="span" sx={{ whiteSpace: "nowrap", fontWeight: 600 }}>#{sub.number > 0 ? sub.number : "?"} {sub.name}</Box>;
  };

  const renderSectionCell = (insight: PolicyInsight) => {
    const sec = typeof insight.counter?.sectionName === "string" && insight.counter.sectionName ? insight.counter.sectionName
      : typeof insight.counter?.layerName === "string" && insight.counter.layerName ? insight.counter.layerName : null;
    return <Typography variant="body2" sx={{ whiteSpace: "nowrap", color: sec ? m3.onSurface : m3.onSurfaceVar }}>
      {sec ?? (insight.insightScope === "domain" ? "Domain scope" : "Package layer")}
    </Typography>;
  };

  const renderQueueRowCells = (insight: PolicyInsight, queue: ActionQueueSlug): ReactNode => {
    const c = insight.counter ?? {};
    switch (queue) {
      case "expired": {
        const sk = i9SubKind(insight);
        const schedName = typeof c.scheduleName === "string" ? c.scheduleName : null;
        const schedEnd = typeof c.scheduleEnd === "string" ? formatStamp(c.scheduleEnd) : null;
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>{renderSectionCell(insight)}</TableCell>
          <TableCell>
            <Typography variant="body2">
              {schedName ? `${schedName} · ` : ""}{schedEnd ? `Ended ${schedEnd} · ` : ""}{insight.evidence.join(" ") || "Schedule finding"}
            </Typography>
            {data?.vendor === "CP" && sk !== "SCHEDULE_UNKNOWN" && (
              <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>Includes Check Point 26 h timezone buffer</Typography>
            )}
          </TableCell>
          <TableCell>
            {sk === "SCHEDULE_UNKNOWN"
              ? <StatusPill dense tone="unknown" word="Not evaluated" />
              : <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={sk === "EXPIRING_14D" ? "Expiring ≤ 14 d · PROVEN" : "Expired · PROVEN"} />}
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
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{obs.attribution === "UNKNOWN" ? "UNKNOWN" : obs.attribution}</Typography>
          </TableCell>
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
          </TableCell>
          <TableCell>{renderPeerList(peers, extraMore)}</TableCell>
          <TableCell><Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{i7Status}</Typography></TableCell>
          {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
        </>;
      }
      case "unused": {
        const hits = typeof c.hits === "number" ? formatCount(c.hits) : "UNKNOWN";
        const lastHit = typeof c.lastHit === "string" && c.lastHit ? formatStamp(c.lastHit) : "None recorded";
        const collected = typeof c.hitsCollectedAt === "string" && c.hitsCollectedAt ? formatStamp(c.hitsCollectedAt) : "UNKNOWN";
        const winText = c.windowKnown === true && typeof c.windowDays === "number" ? `Measured ${formatCount(c.windowDays)} d` : "Window unknown";
        const sub = primaryRuleRef(insight);
        const coveredDays = typeof c.coveredDays === "number" ? `${formatCount(c.coveredDays)} log d` : null;
        return <>
          <TableCell>{renderRuleIdentity(insight)}</TableCell>
          <TableCell>
            <Typography variant="body2">Hits: {hits} · Last: {lastHit}</Typography>
          </TableCell>
          <TableCell>
            <Typography variant="caption" display="block">Collected {collected}</Typography>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{winText}</Typography>
          </TableCell>
          <TableCell onClick={e => e.stopPropagation()}>
            <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap">
              <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} />
              {coveredDays && <Typography variant="caption">{coveredDays}</Typography>}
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
          <TableCell>
            {insight.insightType === "I6" ? (
              <Typography variant="body2">
                Score {typeof c.permissivenessScore === "number" ? formatCount(c.permissivenessScore) : "UNKNOWN"} ({String(c.permissivenessLevel ?? "High")}): {reasonsCapped.shown.join(", ")}
                {reasonsCapped.moreLabel && <Box component="span" data-more-count sx={{ ml: 0.5, color: m3.onSurfaceVar }}>{reasonsCapped.moreLabel}</Box>}
              </Typography>
            ) : (
              <Typography variant="body2">
                Unused cell member (I13){typeof c.notSeenCoveredDays === "number" && typeof c.coveredDays === "number"
                  ? ` · not seen ${formatCount(c.notSeenCoveredDays)} of ${formatCount(c.coveredDays)} covered log days` : ""}
              </Typography>
            )}
          </TableCell>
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
        case "expired": return ["Rule", "Layer / section", "Schedule & evidence", "Status"];
        case "disabled": return ["Rule", "Layer / section", "Observed disabled since", "Last modifier"];
        case "shadowed": return ["Rule", "Sub-kind", "Covering / overlapping", "Reorder status"];
        case "unused": return ["Rule", "Hits & last hit", "Counter age & window", "Grade & usage"];
        case "broad": return ["Rule", "Breadth / member evidence", "Grade & usage"];
        case "reorder": return ["Candidate & target", "Proof / differing cell", "Effect"];
      }
    })();
    return [...(canPropose ? ["Select"] : []), ...base, ...(canPropose ? ["Options"] : [])];
  };

  const selectedDetailInsight = selected ? insightsById.get(selected) : undefined;
  const selectedDetailRuleKey = selectedDetailInsight ? ruleKeyOf(selectedDetailInsight) : null;
  const selectedDetailSub = selectedDetailInsight ? primaryRuleRef(selectedDetailInsight) : null;

  return <Box role="tabpanel" aria-label="Insights">
    {data && !data.supported
      ? <Typography variant="body2" data-insights-intro="not-evaluated">Insights are not evaluated for {vendorWord(data.vendor)} policies in this phase. Nothing below is a result of nothing found.</Typography>
      : <Typography variant="body2">Insights read the stored policy and its stored hit counters. Each one carries an evidence grade, never a percentage: <b>PROVEN</b> follows from the policy, <b>SUPPORTED</b> adds dated runtime evidence, <b>INDICATED</b> rests on evidence whose window is unknown, <b>NOT_EVALUABLE</b> could not be read. No device is contacted.</Typography>}
    {error && <Box role="alert">{error}<Button onClick={() => setRevision(r => r + 1)}>Retry insights</Button></Box>}
    {!data && !error && validDays && <Typography role="status">Loading insights…</Typography>}
    {data && !data.supported && <Typography role="status" data-insights-supported="false" sx={{ my: 2 }}>
      Insights are available for Check Point and Palo Alto packages in this phase; this package's vendor is not covered, so there is nothing to show; this is not a result of "nothing found".</Typography>}
    {data && data.supported && data.counts && <>
      <PackageOverview counts={data.counts} complete={data.complete} collectedAt={data.collectedAt} />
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

      {/* Part R (§2.2): Six one-click Action Queue cards + All insights + Saved proposals */}
      <Box role="region" aria-label="Action queues" data-action-queues
        sx={{ my: 2, display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(168px, 1fr))", gap: 1 }}>
        <Box component="button" type="button" data-queue-card="all" aria-pressed={activeView === "all"}
          onClick={() => { setActiveView("all"); setQueuePage(0); }}
          sx={{
            textAlign: "left", p: 1.25, borderRadius: `${RADIUS.card}px`, cursor: "pointer", minHeight: 72,
            border: `1px solid ${activeView === "all" ? m3.primary : m3.outlineVar}`,
            bgcolor: activeView === "all" ? m3.primaryContainer : m3.scLowest,
            color: m3.onSurface,
            "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 },
          }}>
          <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: activeView === "all" ? m3.onPrimaryContainer : m3.onSurfaceVar }}>
            All insights
          </Typography>
          <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>
            {formatCount(baseData?.total ?? fullInsights.length)}
          </Typography>
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
            {(allNeSummary.count ?? 0) > 0 || allNeSummary.wholePackage
              ? `+${allNeSummary.count === null ? "whole pkg" : formatCount(allNeSummary.count)} not evaluable`
              : "0 not evaluable"}
          </Typography>
        </Box>

        {ACTION_QUEUE_ORDER.map(slug => {
          const card = cards.find(c => c.slug === slug)!;
          const isActive = activeView === slug;
          return <Box key={slug} component="button" type="button" data-queue-card={slug} aria-pressed={isActive}
            onClick={() => { setActiveView(slug); setQueuePage(0); }}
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
                : <Typography sx={{ fontSize: 18, fontWeight: 700, fontVariantNumeric: "tabular-nums", lineHeight: "24px" }}>{formatCount(card.count)}</Typography>}
              {card.countBadge && <Typography variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>{card.countBadge}</Typography>}
            </Stack>
            <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
              {card.breakdown}
            </Typography>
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
            {formatCount(savedProposals.length)}
          </Typography>
          <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
            Client drafts (R-2)
          </Typography>
        </Box>
      </Box>

      {savedToast && <Box role="status" data-saved-proposal-toast sx={{ mb: 1.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="body2">{savedToast}</Typography>
          <Button size="small" onClick={() => setActiveView("proposals")}>Open saved proposals ({formatCount(savedProposals.length)})</Button>
        </Stack>
      </Box>}

      {activeView === "proposals" && (
        <SavedProposalsView
          proposals={savedProposals}
          canPropose={canPropose}
          masked={masked === true}
          onLoadToBasket={proposal => { storeBasket(proposal.items); setActiveView(proposal.findingQueue === "all" ? "all" : proposal.findingQueue); }}
          onExportCsv={proposal => exportBasketFile(proposal.items)}
          onDelete={proposalId => storeProposals(savedProposals.filter(p => p.proposalId !== proposalId))}
        />
      )}

      {activeQueueSlug && activeQueueCard && <>
        {/* Every queue header prints what its count counts, snapshot evidence age, and its NOT_EVALUABLE count and reason. */}
        <Box role="region" aria-label="Active queue summary" data-queue-header={activeQueueSlug}
          sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
            <Typography variant="body2" sx={{ fontWeight: 600 }}>{activeQueueCard.title}: {activeQueueCard.whatItCounts}</Typography>
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar, ml: "auto" }}>
              Evidence: snapshot collected {formatStamp(baseData?.collectedAt ?? data.collectedAt)}
            </Typography>
          </Stack>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 0.75 }} data-queue-not-evaluable>
            {(activeQueueCard.notEvaluable.wholePackage || (activeQueueCard.notEvaluable.count ?? 0) > 0) && (
              <StatusPill dense tone="unknown" word="Not evaluated" count={activeQueueCard.notEvaluable.count ?? undefined} />
            )}
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{activeQueueCard.notEvaluable.text}</Typography>
          </Stack>

          {activeQueueSlug === "unused" && <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }}>
            <Typography variant="caption" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>Unused threshold:</Typography>
            <UnusedThresholdPills days={days} customOpen={customDaysOpen}
              onSelectDays={selectDaysPreset} onOpenCustom={() => setCustomDaysOpen(true)} />
            {(customDaysOpen || !(UNUSED_DAY_PILLS as readonly number[]).includes(days)) && (
              <TextField size="small" type="number" label="Unused threshold (days)" value={days}
                error={!validDays} helperText={!validDays ? "Enter 1–36500 whole days" : undefined}
                onChange={e => { setDays(Number(e.target.value)); setPage(0); setQueuePage(0); }}
                inputProps={{ min: 1, max: 36500 }} sx={{ width: 190 }} />
            )}
          </Stack>}

          {/* 1-click sub-filter chips */}
          <Stack direction="row" gap={0.75} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }} role="group" aria-label="Queue sub-filters">
            {activeSubFilterOptions.map(opt => {
              const selectedSub = opt.id === activeSubFilter;
              return <Button key={opt.id} size="small" variant={selectedSub ? "contained" : "outlined"}
                data-subfilter={opt.id} aria-pressed={selectedSub}
                onClick={() => { setSubFilters(prev => ({ ...prev, [activeQueueSlug]: opt.id })); setQueuePage(0); }}
                sx={{ minHeight: 30, textTransform: "none", fontSize: 12.5 }}>
                {opt.label} · {opt.count === null ? "UNKNOWN" : formatCount(opt.count)}
              </Button>;
            })}
          </Stack>

          {/* Cross-page "Select all N matching in queue" over full cached report */}
          {canPropose && selectableQueueInsights.length > 0 && (
            <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1, pt: 1, borderTop: `1px solid ${m3.outlineVar}` }}>
              <Checkbox size="small" checked={allMatchingSelected} indeterminate={someMatchingSelected}
                onChange={toggleSelectAllInQueue}
                inputProps={{ "aria-label": `Select all ${formatCount(selectableQueueInsights.length)} matching in queue` }} />
              <Button size="small" variant="text" data-select-all-queue onClick={toggleSelectAllInQueue} sx={{ textTransform: "none", fontWeight: 600, px: 0.5 }}>
                {allMatchingSelected
                  ? `Deselect all ${formatCount(selectableQueueInsights.length)} ${activeSubFilterMeta?.whatItCounts ?? "matching rules"} in queue`
                  : `Select all ${formatCount(selectableQueueInsights.length)} ${activeSubFilterMeta?.whatItCounts ?? "matching rules"} in queue`}
              </Button>
              <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
                {loadingRemainingPages
                  ? "Loading remaining report pages…"
                  : selectableQueueInsights.length > pagedQueueRows.length
                    ? `Selects across all ${formatCount(Math.ceil(matchingQueueInsights.length / effectivePageSize))} pages of the cached report (${formatCount(pagedQueueRows.length)} shown on this page)`
                    : `Full cached report (${formatCount(selectedMatchingCount)} of ${formatCount(uniqueSelectableQueueCount)} unique rules selected)`}
              </Typography>
            </Stack>
          )}
        </Box>

        {activeQueueSlug === "unused" && activeSubFilter === "hits_missing" && (
          <Box role="status" data-unused-hits-missing sx={{ mb: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
            <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
              <StatusPill dense tone="unknown" word="Not evaluated" count={activeSubFilterMeta?.count ?? 0} />
              <Typography variant="body2">
                {formatCount(activeSubFilterMeta?.count ?? 0)} enabled security {(activeSubFilterMeta?.count ?? 0) === 1 ? "rule lacks" : "rules lack"} complete hit-counter evidence and are never counted as unused.
                {activeQueueCard.notEvaluable.reasons.length > 0 ? ` Reason: ${activeQueueCard.notEvaluable.reasons.join(" · ")}` : ""}
              </Typography>
            </Stack>
          </Box>
        )}

        {matchingQueueInsights.length === 0 && !(activeQueueSlug === "unused" && activeSubFilter === "hits_missing") && (
          <Typography role="status" sx={{ my: 2 }}>No insight matches this queue and sub-filter.</Typography>
        )}

        {pagedQueueRows.length > 0 && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy insights">
          <TableHead><TableRow>{queueTableHeaders(activeQueueSlug).map(h => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead>
          <TableBody>{pagedQueueRows.map(insight => {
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
          <Typography variant="caption">{n(matchingQueueInsights.length)} matching insights in queue · Page {queuePage + 1} of {Math.max(1, Math.ceil(matchingQueueInsights.length / effectivePageSize))}</Typography>
          <Button disabled={(queuePage + 1) * effectivePageSize >= matchingQueueInsights.length} onClick={() => setQueuePage(p => p + 1)}>Next insights page</Button>
        </Stack>}

        {activeQueueSlug === "reorder" && <>
          {canPropose && unpromotedI4Insights.length > 0 && (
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
            canPropose={canPropose}
            onApplyAcceptedToBasket={applyPreviewAcceptedToBasket}
            safeReorderCounts={baseData?.safeReorder ?? data.safeReorder}
            mergeCounts={baseData?.merge ?? data.merge}
          />
        </>}
      </>}

      {activeView === "all" && <>
        <Box role="region" aria-label="All insights summary" data-queue-header="all"
          sx={{ mb: 1.5, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-queue-not-evaluable>
            {(allNeSummary.wholePackage || (allNeSummary.count ?? 0) > 0) && (
              <StatusPill dense tone="unknown" word="Not evaluated" count={allNeSummary.count ?? undefined} />
            )}
            <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{allNeSummary.text}</Typography>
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
            <TextField size="small" type="number" label="Unused threshold (days)" value={days} error={!validDays} helperText={!validDays ? "Enter 1–36500 whole days" : undefined}
              onChange={e => { setDays(Number(e.target.value)); setPage(0); setQueuePage(0); }} inputProps={{ min: 1, max: 36500 }} sx={{ width: 185 }} />
          </Stack>
          {canPropose && <Button ref={changesButton} variant="outlined" onClick={openChanges} sx={{ ml: "auto", height: 40, gap: 1 }}
            aria-label={`Change list, ${changes.length} planned ${changes.length === 1 ? "change" : "changes"}`} title="Planned changes for this package. Nothing is sent to the firewall.">
            Change list<Box component="span" data-change-count sx={{ minWidth: 22, px: 0.75, borderRadius: 999, fontSize: 12, fontWeight: 700, lineHeight: "22px", textAlign: "center",
              bgcolor: changes.length ? m3.primary : m3.scHigh, color: changes.length ? m3.onPrimary : m3.onSurfaceVar }}>{changes.length}</Box></Button>}
        </Stack>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mb: 1 }}>
          <Button variant="outlined" size="small" disabled={exporting || !validDays} onClick={() => void exportInsightsCsv()}
            title="Every insight that matches the type and grade filter, not only this page. Free text is left out; the file carries the same names this list shows.">
            {exporting ? "Exporting…" : "Export CSV"}</Button>
          {exportError && <Typography role="alert" variant="body2" data-export-error sx={{ color: m3.error }}>{exportError}</Typography>}
        </Stack>
        {data.total === 0 && <Typography role="status">No insight matches these filters.</Typography>}
        {(data.total ?? 0) > 0 && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy insights">
          <TableHead><TableRow>{[
            ...(canPropose ? ["Select"] : []),
            "Type", "Rules / objects", "Suggestion", "Grade", "Raise to",
            ...(canPropose ? ["Options", "Change list"] : []),
          ].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
          <TableBody>{data.insights!.map(insight => {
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
                ? <>{cappedRules.shown.map(r => `#${r.number || "?"} ${r.name}`).join(" · ")}{cappedRules.moreLabel ? <Box component="span" data-more-count sx={{ ml: 0.75, fontSize: 12, color: m3.onSurfaceVar }}>{cappedRules.moreLabel}</Box> : null}</>
                : typeof insight.counter?.scopeKind === "string"
                  ? `${insight.objectIds.length} ${insight.objectIds.length === 1 ? "object" : "objects"} defined in ${scopeWord({ scopeKind: insight.counter.scopeKind, scopeName: typeof insight.counter.scopeName === "string" ? insight.counter.scopeName : null })}`
                  : `${insight.objectIds.length} ${insight.objectIds.length === 1 ? "object" : "objects"} (${insight.insightScope === "domain" ? "domain-wide" : "package"})`}</TableCell>
              <TableCell>{insightSuggestion(insight)}</TableCell>
              <TableCell><Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} title={GRADE_EXPLAIN[insight.evidenceGrade]} /></TableCell>
              <TableCell><Typography variant="caption">{raiseText(insight)}</Typography></TableCell>
              {canPropose && <TableCell>{renderInlineControls(insight)}</TableCell>}
              {canPropose && <TableCell>{planned ? <Chip size="small" variant="outlined" color="primary" label={planned.label} title={planned.plan} /> : <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>—</Typography>}</TableCell>}
            </TableRow>;
          })}</TableBody>
        </Table></Box>}
        <Stack direction="row" alignItems="center"><Button disabled={page === 0} onClick={() => setPage(p => p - 1)}>Previous insights page</Button>
          <Typography variant="caption">{n(data.total ?? 0)} matching insights · Page {page + 1}</Typography>
          <Button disabled={(page + 1) * (data.pageSize ?? 200) >= (data.total ?? 0)} onClick={() => setPage(p => p + 1)}>Next insights page</Button></Stack>
        <PolicyProposalPanel policy={policy} days={days} />
      </>}

      {/* Sticky Basket Bar (§2.3): backed by upgraded client store; zero Report buttons in R-2 (reserved for R-6). */}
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
                Evidence: snapshot collected {formatStamp(baseData?.collectedAt ?? data.collectedAt)} · Client draft store (server approval ledger lands in R-4/R-5; {CHANGE_LIST_NOTICE})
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
            <Button size="small" variant="contained" data-save-draft-proposal onClick={() => saveDraftFromBasket()}>
              Save draft proposal ({formatCount(basketSummary.total)})
            </Button>
            <Button size="small" onClick={() => { storeBasket([]); setBulkOption(""); }}>Clear basket</Button>
          </Stack>
        </Box>
      )}

      {/* Esc and the backdrop close through onClose; focus is handed back by the effect above, so the drawer does not restore it itself. */}
      <Drawer anchor="right" open={panel !== null} onClose={close} ModalProps={{ disableRestoreFocus: true }}
        PaperProps={{ sx: { width: { xs: "100%", md: 860 }, maxWidth: "100vw", bgcolor: m3.surface } }}>
        <Box role="dialog" aria-modal="true"
          aria-label={panel === "changes" ? "Change list" : panel === "basket" ? "Proposal basket" : "Insight detail"}
          sx={{ p: { xs: 2, md: 3 }, overflowWrap: "anywhere" }}>
          {panel === "detail" && selected && <InsightDetail key={selected} policy={policy} vendor={data.vendor} insightId={selected} days={days} openRule={openRule} openObject={openObject}
            planned={changes.find(c => c.insightId === selected)} changeCount={changes.length} addChange={addChange} removeChange={removeChange}
            showChanges={() => setPanel("changes")} close={close}
            basketItem={selectedDetailRuleKey ? basketByRuleKey.get(selectedDetailRuleKey) : undefined}
            linkedI7={selectedDetailSub ? linkedI7ByRuleId.get(selectedDetailSub.ruleId) ?? null : null}
            canPropose={canPropose}
            onChooseBasketOption={chooseBasketOption}
            onUpdateBasketReason={updateReason}
            onClearBasketRule={removeRuleFromBasket} />}
          {panel === "changes" && <ChangeListPanel items={changes} remove={removeChange} exportText={() => exportList("txt")} exportCsv={() => exportList("csv")}
            back={selected && returnFocus.current !== changesButton.current ? () => setPanel("detail") : undefined} close={close} />}
          {panel === "basket" && <BasketDrawerPanel items={basket} onUpdateReason={updateReason} onRemoveRule={removeRuleFromBasket}
            onSaveDraft={saveDraftFromBasket} onExportCsv={() => exportBasketFile(basket)} onClearAll={() => { storeBasket([]); setBulkOption(""); }} close={close} />}
        </Box>
      </Drawer>
    </>}
  </Box>;
}
