import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Alert, Box, Button, Chip, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { getPolicyInsight, type InsightChangeTrace, type InsightChangeTraceRule, type InsightCrossedProof, type InsightRuleRef, type InsightType, type PolicyInsight, type PolicyInsightDetail, type PolicyObject, type PolicyRule } from "../../auth/adminApi";
import { CellEntries, ObjectChip, actionWord, policyFailureText, scheduleLabel } from "./PolicyRuleViewer";
import { isZeroHit, zeroHitLastHitWords, zeroHitSentence } from "./policyZeroHitWords";
import { CHANGE_LIST_NOTICE, COVER_ACTION_WORDS, CP_UNUSED_CAVEAT_SENTENCES, CROSSED_REASON_WORDS, DIFFERING_CELL_WORDS, GRADE_EXPLAIN, INSTALL_CAVEAT, OPTION_SHORT_LABEL, OVERLAP_NOT_COMPUTED, OVERLAP_SCOPE_NOTE, REORDER_CAVEAT, REORDER_RESULT_WORDS, UNOBSERVED_COMBINATIONS_WARNING, buildBasketItem, coverReasons,
  i9ScheduleStateWords, i9SubKind, insightGradeColor, insightHeadline, insightSuggestion, insightTypeLabel, isNarrowedInsight, mayAllowUnobserved, mergeCaveat, offeredOptionsForInsight, overlapRegionText, overlapRows, profileNote, raiseText, suggestedActions, summarizeBasket,
  type BasketItem, type ChangeItem, type OptionKind, type SuggestedAction } from "./policyInsightActions";
import { StatusPill } from "../../ui-kit/StatusPill";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { RADIUS } from "../../theme/tokens";
import { m3 } from "../../theme/m3Theme";
import { ruleLabel, ruleLabelText } from "./ruleLabel";
import { ActorBadge } from "./changeProvenance";
import { PolicyMergePreview } from "./PolicyMergePreview";
import { PolicyRuleTightening } from "./PolicyRuleTightening";
import { policyRevisionsHref } from "../../app-shell/legacyRoutes";

/**
 * Policy Insights detail panel (PO 2026-11-25): what the insight says in one sentence, the involved rules side by side
 * with the cells the verdict rests on, and the suggested changes. A suggested change is only ever added to the
 * package's change list; nothing here contacts a device.
 */
type Cover = "holds" | "differs";
const SHADOW_COVER: Readonly<Record<string, Cover>> = { position: "holds", source: "holds", destination: "holds", service: "holds", installOn: "holds", action: "holds" };
/** The comparison rows the insight's verdict rests on, by type. I10 rests on counters, which have their own block. */
function coverFields(insight: PolicyInsight): Readonly<Record<string, Cover>> {
  switch (insight.insightType) {
    case "I1": return SHADOW_COVER;
    case "I2": return { ...SHADOW_COVER, action: "differs" };
    case "I3": {
      if (insight.evidenceGrade === "NOT_EVALUABLE") return {};
      const coverAction = String(insight.counter?.coverAction ?? "");
      return coverAction === "DIFFERENT" || coverAction === "INLINE_LAYER" ? { ...SHADOW_COVER, action: "differs" } : SHADOW_COVER;
    }
    case "I4": return insight.evidenceGrade === "NOT_EVALUABLE" ? {} : SHADOW_COVER;
    // I5: every compared row holds except the single cell in which the two adjacent rules differ.
    case "I5": {
      if (insight.evidenceGrade === "NOT_EVALUABLE") return {};
      const cell = String(insight.counter?.differingCell ?? "");
      const row = cell === "application" ? "service" : cell;
      return { ...SHADOW_COVER, log: "holds", ...(row ? { [row]: "differs" as Cover } : {}) };
    }
    // I7: the cells the move's proof rests on; the track / log row differs in the inspection-change variant.
    case "I7": return insight.evidenceGrade === "NOT_EVALUABLE" ? {} : { ...SHADOW_COVER, log: insight.counter?.reorderResult === "SAFE" ? "holds" : "differs" };
    case "I8": return { enabled: "holds" };
    case "I9": return { schedule: "holds" };
    default: return {};
  }
}
const ROLE_TAG: Readonly<Record<InsightType, string>> = {
  I1: "Never reached", I2: "Never reached", I3: "Never reached", I4: "Partly shadowed", I5: "Top-most member", I6: "Broad rule", I7: "Promoted",
  I8: "Disabled", I9: "Time-limited", I10: "No recent hits", I11: "", I12: "", I13: "Used rule", I14: "Broad rule",
};
/** The reasons the unused-object (I11) judgement is a lower bound, copied from the Objects tab block "Where-used evidence gaps"; an I11 row that carries none says so (never silence). Other types render nothing. */
export function UsageGapsNote({ insight }: { insight: Pick<PolicyInsight, "insightType" | "counter"> }) {
  if (insight.insightType !== "I11") return null;
  const raw: unknown = insight.counter?.usageReasons;
  const reasons = Array.isArray(raw) ? raw.filter((r): r is string => typeof r === "string" && r !== "") : [];
  return <Box role="note" aria-label="Where-used evidence gaps" data-usage-gaps>
    {(reasons.length ? reasons : ["Where-used evidence is incomplete."]).map(r => <Typography key={r} variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>• {r}</Typography>)}
  </Box>;
}

const sectionTitle = { fontSize: 10.5, fontWeight: 700, letterSpacing: "0.08em", textTransform: "uppercase", color: m3.onSurfaceVar, display: "block", mt: 2.5, mb: 0.75 } as const;
const plain = (text: string) => <Typography variant="body2" component="span">{text}</Typography>;

const EARLIER_ROLES: ReadonlySet<InsightRuleRef["insightRole"]> = new Set(["covering", "overlapping", "promoteAbove", "crossed"]);
const roleRank = (role: InsightRuleRef["insightRole"]) => EARLIER_ROLES.has(role) ? 0 : 1;
const roleLabel = (insight: PolicyInsight, role: InsightRuleRef["insightRole"]) => {
  if (role === "covering") return "Decides first";
  if (role === "overlapping") return "Overlapping earlier rule";
  if (role === "promoteAbove") return "Decides first today";
  if (role === "crossed") return "Crossed rule";
  if (insight.evidenceGrade === "NOT_EVALUABLE" && (insight.insightType === "I3" || insight.insightType === "I4" || insight.insightType === "I5" || insight.insightType === "I7")) return "Not proven";
  if (isNarrowedInsight(insight)) return role === "merged" ? "Wider rule" : "Narrow rule";
  if (role === "merged") return "Second member";
  return ROLE_TAG[insight.insightType] || "Rule";
};

/** The I9 state of the schedule in words: Ended / Expiring / UNKNOWN, the end date with its zone caveat, and the day it was evaluated. */
function ScheduleStateLine({ insight, evaluatedAt }: { insight: PolicyInsight; evaluatedAt: string | null | undefined }) {
  const words = i9ScheduleStateWords(insight, evaluatedAt);
  if (!words) return null;
  return <Box data-testid="i9-schedule-state">
    <Typography variant="body2" sx={{ fontWeight: 700 }}>{words.state}</Typography>
    {words.end && <Typography variant="body2">{i9SubKind(insight) === "EXPIRED" ? "Ended" : "Ends"} {words.end}{words.zone ? ` (${words.zone})` : ""}</Typography>}
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{words.evaluated}</Typography>
  </Box>;
}

function RuleComparison({ insight, detail, vendor, days, openRule, openObject }: { insight: PolicyInsight; detail: PolicyInsightDetail; vendor?: string; days: number;
  openRule: (id: string, days: number) => void; openObject: (id: string) => void }) {
  const objects = useMemo(() => new Map<string, PolicyObject>((detail.ruleObjects ?? []).map(o => [o.id, o])), [detail.ruleObjects]);
  // Covering / overlapping rules come first, in policy order, followed by the subject rule.
  const columns = [...insight.rules].sort((a, b) => roleRank(a.insightRole) - roleRank(b.insightRole))
    .map(ref => ({ ref, rule: detail.rules.find(r => r.id === ref.ruleId) }));
  const cover = coverFields(insight);
  const refs = (values: string[] | undefined) => !values?.length ? plain("Not stored")
    : <Box sx={{ display: "flex", flexWrap: "wrap", gap: "4px" }}>{values.map((v, i) => objects.has(v)
      ? <ObjectChip key={`${v}-${i}`} id={v} objects={objects} openObject={openObject} maxWidth={220} /> : <Box key={`${v}-${i}`} component="span" sx={{ fontSize: 12 }}>{v}</Box>)}</Box>;
  const rows: { key: string; label: string; render: (rule: PolicyRule) => ReactNode }[] = [
    { key: "position", label: "Position", render: r => plain(r.number > 0 ? `#${r.number}` : "UNKNOWN") },
    { key: "name", label: "Name", render: r => plain(ruleLabelText(r.name, r.comment) || "—") },
    { key: "source", label: "Source", render: r => <CellEntries cell={r.source} objects={objects} openObject={openObject} /> },
    { key: "destination", label: "Destination", render: r => <CellEntries cell={r.destination} objects={objects} openObject={openObject} /> },
    { key: "service", label: "Service / application", render: r => <><CellEntries cell={r.service} objects={objects} openObject={openObject} />
      {r.application.refs.length > 0 && <Box sx={{ mt: 0.5 }}><CellEntries cell={r.application} objects={objects} openObject={openObject} /></Box>}</> },
    { key: "action", label: "Action", render: r => plain(actionWord(r.action)) },
    { key: "log", label: "Track / log", render: r => plain(r.log || "UNKNOWN") },
    { key: "enabled", label: "Enabled", render: r => plain(r.enabled === false ? "Disabled" : r.enabled === true ? "Enabled" : "UNKNOWN") },
    ...(insight.insightType === "I9" ? [{ key: "scheduleState", label: "Schedule state", render: () => <ScheduleStateLine insight={insight} evaluatedAt={detail.schedulesAsOf} /> }] : []),
    ...(insight.insightType === "I9" ? [{ key: "schedule", label: "Schedule", render: (r: PolicyRule) => r.schedules?.length
      ? <>{r.schedules.map((s, i) => <Typography key={i} variant="body2">{scheduleLabel(s)}</Typography>)}</> : plain(`Time status: ${r.timeStatus ?? "unknown"}`) }] : []),
    { key: "installOn", label: "Install on", render: r => refs(r.extras?.["install-on"]) },
    { key: "comment", label: "Comments", render: r => plain(r.comment || "—") },
  ];
  const fill = (kind: Cover | undefined) => kind === "holds" ? m3.primaryContainer : kind === "differs" ? m3.warningContainer : undefined;
  const reasons = coverReasons(insight, detail, vendor);
  const moreOverlapping = insight.insightType === "I4" ? Number(insight.counter?.moreOverlapping ?? 0) : 0;
  const moreCrossed = insight.insightType === "I7" ? Number(insight.counter?.moreCrossed ?? 0) : 0;
  return <>
    <Typography component="h3" sx={sectionTitle}>{columns.length > 1 ? "Rules side by side" : "Rule"}</Typography>
    <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Rule comparison" sx={{ tableLayout: "fixed", minWidth: columns.length > 1 ? Math.max(560, 132 + columns.length * 210) : 0 }}>
      <TableHead><TableRow>
        <TableCell sx={{ width: 132 }} />
        {columns.map(({ ref, rule }) => {
          const earlier = ref.insightRole === "covering" || ref.insightRole === "overlapping";
          // A merge or reorder is never shown in a green state: its rules carry the neutral container.
          const reorder = insight.insightType === "I5" || insight.insightType === "I7";
          return <TableCell key={ref.ruleId} data-role={ref.insightRole} sx={{ verticalAlign: "bottom" }}>
            <Chip size="small" data-role-tag={ref.insightRole} label={roleLabel(insight, ref.insightRole)}
              sx={{ fontWeight: 700, bgcolor: reorder ? m3.primaryContainer : earlier ? m3.successContainer : m3.warningContainer,
                color: reorder ? m3.onPrimaryContainer : earlier ? m3.onSuccessContainer : m3.onWarningContainer }} />
            <Button size="small" onClick={() => openRule(ref.ruleId, days)} title="Open this rule" sx={{ display: "block", textAlign: "left", px: 0, textTransform: "none", overflowWrap: "anywhere" }}>
              {ruleLabel(rule?.number ?? ref.number, rule?.name ?? ref.name, rule?.comment, { hash: true })}</Button>
          </TableCell>;
        })}
      </TableRow></TableHead>
      <TableBody>{rows.map(row => <TableRow key={row.key}>
        <TableCell component="th" scope="row" sx={{ color: m3.onSurfaceVar, fontSize: 12, verticalAlign: "top" }}>{row.label}</TableCell>
        {columns.map(({ ref, rule }) => <TableCell key={ref.ruleId} data-field={row.key} data-role={ref.insightRole} data-cover={cover[row.key]}
          sx={{ verticalAlign: "top", overflowWrap: "anywhere", bgcolor: fill(cover[row.key]) }}>{rule ? row.render(rule) : plain("UNKNOWN")}</TableCell>)}
      </TableRow>)}</TableBody>
    </Table></Box>
    {moreOverlapping > 0 && <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
      Showing {columns.filter(c => c.ref.insightRole === "overlapping").length} of {String(insight.counter?.overlappingRules ?? "?")} overlapping earlier rules (+{moreOverlapping} more not listed).</Typography>}
    {moreCrossed > 0 && <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
      Showing {columns.filter(c => c.ref.insightRole === "crossed").length} of {String(insight.counter?.crossedRules ?? "?")} crossed rules (+{moreCrossed} more not listed).</Typography>}
    {Object.keys(cover).length > 0 && <Typography variant="caption" display="block" sx={{ mt: 0.75, color: m3.onSurfaceVar }}>
      <Box component="span" aria-hidden sx={{ display: "inline-block", width: 10, height: 10, mr: 0.5, borderRadius: "2px", bgcolor: m3.primaryContainer, border: `1px solid ${m3.outlineVar}` }} />
      Highlighted cells are the ones this insight rests on.</Typography>}
    {reasons.length > 0 && <Box component="ul" aria-label="Why the cover holds" sx={{ m: 0, mt: 0.5, pl: 2.5 }}>
      {reasons.map(reason => <li key={reason}><Typography variant="body2">{reason}</Typography></li>)}</Box>}
  </>;
}

function ActionCard({ action, insight, chosen, add }: { action: SuggestedAction; insight: PolicyInsight; chosen: boolean; add: () => void }) {
  const proven = insight.evidenceGrade === "PROVEN";
  return <Box component="li" data-action={action.kind} data-strong={action.strong} sx={{ border: `1px solid ${chosen ? m3.primary : m3.outlineVar}`, borderRadius: 2, p: 1.25, bgcolor: m3.scLowest }}>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Button size="small" variant={action.strong && proven ? "contained" : "outlined"} color={action.strong && !proven ? "warning" : "primary"} aria-pressed={chosen} onClick={add}
        title="Adds this change to the change list. Nothing is sent to the firewall.">{chosen ? "✓ " : ""}{action.label}</Button>
      <Typography variant="caption" data-action-effect sx={{ color: m3.onSurfaceVar }}>{action.effect}</Typography>
      {chosen && <Typography variant="caption" sx={{ color: m3.primary, fontWeight: 700 }}>In the change list</Typography>}
    </Stack>
    <Typography variant="body2" sx={{ mt: 0.75 }}>{action.plan}</Typography>
    {action.caveat && <Typography variant="caption" display="block" data-action-caveat sx={{ mt: 0.5, color: m3.warningInk }}>{action.caveat}</Typography>}
    {action.warning && <Typography variant="caption" display="block" data-action-warning sx={{ mt: 0.5, color: m3.warningInk, fontWeight: 600 }}>⚠ {action.warning}</Typography>}
  </Box>;
}

/** The non-dismissible Check Point unused-rule notice (queue and I10 detail); the caller shows it for Check Point only. */
export function CpUnusedCaveatNotice() {
  return <Box role="note" data-cp-unused-caveat sx={{ mt: 1, px: 1.25, py: 0.75, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLow }}>
    {CP_UNUSED_CAVEAT_SENTENCES.map(sentence => <Typography key={sentence} variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{sentence}</Typography>)}
  </Box>;
}

export interface InsightDetailProps {
  policy: string; insightId: string; days: number;
  /** The package's vendor from the list response; it picks the vendor words of the client-composed sentences. */
  vendor?: string;
  openRule: (id: string, days: number) => void; openObject: (id: string) => void;
  /** The planned change of this insight, if any; choosing another action replaces it. */
  planned: ChangeItem | undefined; changeCount: number;
  addChange: (insight: PolicyInsight, action: SuggestedAction, snapshotAt: string | undefined) => void; removeChange: (insightId: string) => void;
  showChanges: () => void; close: () => void;
  /** Part R (Lane R-2): active de-duplicated basket entry for this insight's primary rule key, if any. */
  basketItem?: BasketItem;
  linkedI7?: PolicyInsight | null;
  canPropose?: boolean;
  onChooseBasketOption?: (insight: PolicyInsight, optionKind: OptionKind, snapshotAt: string | undefined) => void;
  onUpdateBasketReason?: (ruleKey: string, reason: string) => void;
  onClearBasketRule?: (ruleKey: string) => void;
  /** When the stored policy was last collected. */
  storedAt?: string;
}
export function InsightDetail({ policy, vendor, insightId, days, openRule, openObject, planned, changeCount, addChange, removeChange, showChanges, close,
  basketItem, linkedI7, canPropose = true, onChooseBasketOption, onUpdateBasketReason, onClearBasketRule, storedAt }: InsightDetailProps) {
  const [detail, setDetail] = useState<PolicyInsightDetail | null>(null), [error, setError] = useState("");
  useEffect(() => {
    let active = true;
    getPolicyInsight(policy, insightId, days).then(result => {
      if (!result?.insight || !Array.isArray(result.rules) || !Array.isArray(result.objects)) throw new Error("Invalid insight response");
      if (active) setDetail(result);
    }).catch(failure => { if (active) setError(policyFailureText(failure, "Insight detail could not be loaded.")); });
    return () => { active = false; };
  }, [policy, insightId, days]);
  // The policy was read again while this detail is open: read it again in place. Gone from the new policy, it goes; any other
  // failure keeps what is shown.
  const readAt = detail?.collectedAt;
  useEffect(() => {
    if (!(Date.parse(storedAt ?? "") > Date.parse(readAt ?? ""))) return;
    let active = true;
    getPolicyInsight(policy, insightId, days).then(result => {
      if (active && result?.insight && Array.isArray(result.rules) && Array.isArray(result.objects)) setDetail(result);
    }).catch(failure => { if (active && (failure as { status?: number }).status === 404) setError(policyFailureText(failure, "Insight detail could not be loaded.")); });
    return () => { active = false; };
  }, [storedAt]);
  const header = (title: string, chip?: ReactNode) => <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
    <Typography component="h2" variant="h6" sx={{ mr: "auto" }}>{title}</Typography>{chip}
    {canPropose && <Button size="small" variant="outlined" onClick={showChanges} aria-label={`Change list, ${changeCount} planned ${changeCount === 1 ? "change" : "changes"}`}>Change list · {changeCount}</Button>}
    <Button size="small" onClick={close}>Close detail</Button>
  </Stack>;
  if (error) return <>{header("Insight")}<Typography role="alert" sx={{ mt: 2 }}>{error}</Typography></>;
  if (!detail) return <>{header("Insight")}<Typography role="status" sx={{ mt: 2 }}>Loading insight detail…</Typography></>;
  const insight = detail.insight, counter = insight.counter ?? {};
  const actions = suggestedActions(insight, detail, vendor);
  const basketOptions = canPropose && onChooseBasketOption ? offeredOptionsForInsight(insight) : [];
  return <>
    {header(`${insight.insightType} · ${insightTypeLabel(insight)}`,
      <Chip size="small" color={insightGradeColor(insight.insightType, insight.evidenceGrade)} label={insight.evidenceGrade} title={GRADE_EXPLAIN[insight.evidenceGrade]} />)}
    <Typography data-insight-headline sx={{ mt: 1.5, fontSize: 15, fontWeight: 600, lineHeight: 1.45 }}>{insightHeadline(insight, detail, vendor)}</Typography>
    <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>{insight.evidenceGrade}: {GRADE_EXPLAIN[insight.evidenceGrade] ?? "UNKNOWN"} Raise to: {raiseText(insight)}.</Typography>
    <UsageGapsNote insight={insight} />
    {mayAllowUnobserved(insight) && <Alert severity="warning" data-unobserved-warning sx={{ mt: 1 }}>{UNOBSERVED_COMBINATIONS_WARNING}</Alert>}
    {insight.insightCaveats.includes("INSTALL_STATE_NOT_VERIFIED") && <Typography role="note" variant="caption" display="block" sx={{ mt: 0.5, color: m3.warningInk }}>{INSTALL_CAVEAT}</Typography>}

    {insight.rules.length > 0 && <RuleComparison insight={insight} detail={detail} vendor={vendor} days={days} openRule={openRule} openObject={openObject} />}
    {detail.objects.length > 0 && <>
      <Typography component="h3" sx={sectionTitle}>Objects (domain-wide)</Typography>
      <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Objects involved">
        <TableHead><TableRow>{["Name", "Type", "Values", "Used by rules", "Used by groups"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
        <TableBody>{detail.objects.map(o => <TableRow key={o.uid}>
          <TableCell>{o.name}</TableCell><TableCell>{o.type}</TableCell><TableCell sx={{ overflowWrap: "anywhere" }}>{o.values?.length ? o.values.join(", ") : "—"}</TableCell>
          <TableCell>{o.ruleCount ?? "UNKNOWN"}</TableCell><TableCell>{o.groupCount ?? "UNKNOWN"}</TableCell></TableRow>)}</TableBody>
      </Table></Box>
    </>}

    {basketOptions.length > 0 && onChooseBasketOption && <Box aria-label="Proposal basket options" sx={{ mt: 2, p: 1.25, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
      <Typography component="h3" sx={{ ...sectionTitle, mt: 0 }}>Proposal basket decision</Typography>
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        {basketOptions.map(opt => {
          const preview = buildBasketItem(insight, opt, { snapshotAt: detail.collectedAt, vendor, linkedI7 });
          const active = basketItem?.optionKind === opt;
          return <Button key={opt} size="small" data-basket-option={opt} variant={active ? "contained" : "outlined"} aria-pressed={active}
            onClick={() => onChooseBasketOption(insight, opt, detail.collectedAt)}
            title={`${preview.plan} (${preview.effect})`}>
            {active ? "✓ " : ""}{OPTION_SHORT_LABEL[opt]}
          </Button>;
        })}
        {basketItem && onClearBasketRule && <Button size="small" onClick={() => onClearBasketRule(basketItem.ruleKey)}>Clear from basket</Button>}
      </Stack>
      {basketItem && <Box sx={{ mt: 1 }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <StatusPill dense tone={basketItem.effect === "Behaviour may change" || basketItem.effect === "Verdict-safe, inspection changes" ? "warn" : "neutral"} word={basketItem.effect} />
          {basketItem.replaceNotice && <Box component="span" data-replace-badge sx={{ fontSize: 12, fontWeight: 600, color: m3.onPrimaryContainer, bgcolor: m3.primaryContainer, px: 1, py: 0.25, borderRadius: `${RADIUS.pill}px` }}>
            {basketItem.replaceNotice}</Box>}
        </Stack>
        <Typography variant="body2" sx={{ mt: 0.5 }}>{basketItem.plan}</Typography>
        {basketItem.warningText && <Typography variant="caption" display="block" data-basket-warning sx={{ mt: 0.25, color: m3.warningInk, fontWeight: 600 }}>⚠ {basketItem.warningText}</Typography>}
        {basketItem.optionKind === "KEEP_WITH_REASON" && onUpdateBasketReason && <TextField size="small" fullWidth sx={{ mt: 1 }}
          label="Retention justification" placeholder="Business reason (e.g. seasonal window or DR standby)"
          value={basketItem.decisionReason} onChange={e => onUpdateBasketReason(basketItem.ruleKey, e.target.value)} />}
      </Box>}
    </Box>}

    {canPropose && <>
      <Typography component="h3" sx={sectionTitle}>Suggested actions</Typography>
      {actions.length === 0 && <Typography variant="body2" data-insight-suggestion>{insightSuggestion(insight)}</Typography>}
      <Box component="ul" aria-label="Suggested actions" sx={{ m: 0, p: 0, listStyle: "none", display: "grid", gap: 1 }}>
        {actions.map(action => <ActionCard key={action.kind} action={action} insight={insight} chosen={planned?.kind === action.kind}
          add={() => addChange(insight, action, detail.collectedAt)} />)}
      </Box>
      {!isNarrowedInsight(insight) && <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }}>
        <Typography variant="caption" data-change-notice sx={{ color: m3.onSurfaceVar }}>Each button adds the change to this package's change list. {CHANGE_LIST_NOTICE}</Typography>
        {planned && <Button size="small" onClick={() => removeChange(insight.insightId)}>Remove from list</Button>}
      </Stack>}
    </>}
    {!canPropose && actions.length === 0 && <Typography variant="body2" data-insight-suggestion sx={{ mt: 1.5 }}>{insightSuggestion(insight)}</Typography>}

    <Typography component="h3" sx={sectionTitle}>Evidence</Typography>
    <Box component="ul" aria-label="Insight evidence" sx={{ m: 0, pl: 2.5 }}>
      {/* The zero-hit sentence of an unused rule is said once, with its counter below. */}
      {/* The unobserved-combinations warning is said once, in the alert above. */}
      {insight.evidence.filter(e => e !== UNOBSERVED_COMBINATIONS_WARNING
        && !(insight.insightType === "I10" && isZeroHit(counter.hits, counter.lastHit) && e === zeroHitSentence(detail.oldestFirstHit)))
        .map(e => <li key={e}><Typography variant="body2">{e}</Typography></li>)}
      {insight.evidence.length === 0 && <li><Typography variant="body2">Derived from the stored object inventory and where-used counts.</Typography></li>}
    </Box>
    {insight.insightType === "I10" && vendor === "CP" && <CpUnusedCaveatNotice />}
    {insight.insightType === "I10" && <Box aria-label="Counter evidence" sx={{ mt: 1 }}>
      <Typography variant="body2">Hits: {counter.hits ?? "no hit count returned"} · First hit: {counter.firstHit ? formatStamp(counter.firstHit as string) : "no date returned"} · Last hit: {counter.lastHit ? formatStamp(counter.lastHit as string) : isZeroHit(counter.hits, counter.lastHit) ? zeroHitLastHitWords(detail.oldestFirstHit) : "no date returned"}</Typography>
      {isZeroHit(counter.hits, counter.lastHit) && <Typography variant="body2" data-field="zeroHit">{zeroHitSentence(detail.oldestFirstHit)}</Typography>}
      <Typography variant="body2">Source: {counter.hitSource === "mds" ? "management server" : counter.hitSource === "device" ? "firewalls (summed over every target)" : "not recorded"} · Collected: {counter.hitsCollectedAt ? formatStamp(counter.hitsCollectedAt as string) : "not recorded"}</Typography>
      {typeof counter.createdAt === "string" && <Typography variant="body2">Rule created on the firewalls: {formatStamp(counter.createdAt as string)}</Typography>}
      {typeof counter.modifiedAt === "string" && <Typography variant="body2">Rule last changed: {formatStamp(counter.modifiedAt as string)}</Typography>}
      <Typography variant="body2">Values and dates are exactly as the management server returned them. A rule is unused when its last hit is older than {typeof counter.thresholdDays === "number" ? `${counter.thresholdDays} days` : "the window"}, or when no hit is recorded and a date or Overwatch's watch days show the rule is that old.</Typography>
    </Box>}
    {insight.insightType === "I3" && <Box aria-label="Union cover evidence" sx={{ mt: 1 }}>
      {typeof counter.coveringRules === "number" && <Typography variant="body2">Covered together by {counter.coveringRules} earlier rules of the same layer. {COVER_ACTION_WORDS[String(counter.coverAction)] ?? "Action relation UNKNOWN."}</Typography>}
      {counter.unionReason !== undefined && <Typography variant="body2">Not proven: {String(counter.unionReason)}. The rule may or may not be covered; nothing is claimed.</Typography>}
    </Box>}
    {insight.insightType === "I4" && <Box aria-label="Partial shadow evidence" sx={{ mt: 1 }}>
      {typeof counter.overlappingRules === "number" && <Typography variant="body2">Part of this rule's match is decided by earlier rules with the same action; its zero or low counter can be explained by them.
        {" "}Overlapping earlier rules: {counter.overlappingRules}{Number(counter.moreOverlapping) > 0 ? ` (+${counter.moreOverlapping} more not listed)` : ""}.</Typography>}
      {counter.partialReason !== undefined && <Typography variant="body2">Not proven: {String(counter.partialReason)}. The rule may or may not overlap earlier rules; nothing is claimed.</Typography>}
      {typeof counter.overlappingRules === "number" && <OverlapRegion insight={insight} detail={detail} />}
    </Box>}
    {insight.insightType === "I6" && typeof counter.permissivenessScore === "number" && <Typography variant="body2" aria-label="Permissiveness evidence" sx={{ mt: 1 }}>
      Stored permissiveness: {String(counter.permissivenessLevel ?? "UNKNOWN")}, score {counter.permissivenessScore}. The reasons above are the ones the Hygiene view shows.</Typography>}
    {insight.insightType === "I6" && insight.evidenceGrade !== "NOT_EVALUABLE" && insight.rules.length === 1 && <PolicyRuleTightening key={insight.rules[0].ruleId} policy={policy} vendor={vendor} ruleId={insight.rules[0].ruleId}
      storedAt={storedAt ?? detail.collectedAt}
      ruleName={ruleLabel(insight.rules[0].number, insight.rules[0].name, undefined, { hash: true })} />}
    {insight.insightType === "I5" && <MergeEvidence insight={insight} vendor={vendor} />}
    {insight.insightType === "I5" && vendor === "CP" && counter.mergeResult === "MERGE_CANDIDATE"
      && <PolicyMergePreview key={insight.insightId} policy={policy} insightId={insight.insightId} collectedAt={detail.collectedAt} />}
    {insight.insightType === "I7" && <ReorderEvidence insight={insight} detail={detail} />}
    <InsightChangeTraceBlock trace={detail.changeTrace} refs={insight.rules} rules={detail.rules} policy={policy} />
  </>;
}

/** The one sentence under the change trace: what the list is, and that it does not prove a cause (AGENTS.md evidence laws). */
export const CHANGE_TRACE_NOTE = "This is the newest recorded change to each rule. Changes to objects, to other rules and to rule order are not part of this list, so it does not prove what caused the finding.";
export const CHANGE_TRACE_TITLE = "Last recorded change of the rules involved";
const CHANGE_TYPE_WORD: Readonly<Record<string, string>> = { added: "Added", modified: "Modified", removed: "Removed" };
/** A stored instant as a UTC time, written with its zone; the stored value is only formatted, never compared with the clock. */
const utcTime = (iso: string | null | undefined) => {
  const at = iso ? new Date(iso) : null;
  return at && !Number.isNaN(at.getTime()) ? `${at.toISOString().slice(0, 16).replace("T", " ")} UTC` : "UNKNOWN";
};
const utcDay = (iso: string | null | undefined) => {
  const at = iso ? new Date(iso) : null;
  return at && !Number.isNaN(at.getTime()) ? at.toISOString().slice(0, 10) : "an unknown date";
};
/** What one rule's trace row says, in words. */
export function changeTraceWords(entry: InsightChangeTraceRule): string {
  switch (entry.ruleTraceState) {
    case "CHANGE_RECORDED": {
      const basis = entry.changedAtBasis === "VENDOR_STAMP" ? "as recorded by the vendor" : "first seen by a collection";
      const fields = entry.changedFields?.length ? `fields: ${entry.changedFields.join(", ")}` : "no field names stored";
      return `${CHANGE_TYPE_WORD[entry.changeType ?? ""] ?? "Changed"} at ${utcTime(entry.changedAt)} (${basis}); ${fields}.`;
    }
    case "NO_CHANGE_SINCE_FIRST_COLLECTION": return `No change recorded since the first collection on ${utcDay(entry.firstCollectionAt)}.`;
    case "NO_HISTORY": return "No history stored.";
    case "ID_NOT_COMPARABLE": return "Cannot be compared for this vendor.";
    default: return "Could not be read.";
  }
}
/**
 * Policy Insights S9: the newest recorded change of each rule the insight names, from the stored rule history. It never says a
 * change caused the finding: objects, other rules and rule order are outside this history. Rendered only when the service sent it.
 */
export function InsightChangeTraceBlock({ trace, refs, rules, policy }: { trace: InsightChangeTrace | undefined; refs: readonly InsightRuleRef[]; rules: readonly PolicyRule[]; policy: string }) {
  if (!trace) return null;
  const label = (id: string) => {
    const ref = refs.find(r => r.ruleId === id), rule = rules.find(r => r.id === id);
    return ruleLabel(rule?.number ?? ref?.number, rule?.name ?? ref?.name, rule?.comment, { hash: true });
  };
  const unread = trace.traceState !== "READ";
  return <Box data-change-trace aria-label={CHANGE_TRACE_TITLE}>
    <Typography component="h3" sx={sectionTitle}>{CHANGE_TRACE_TITLE}</Typography>
    {unread && <Typography role="status" variant="body2" data-change-trace-state="UNKNOWN">The rule history could not be read, so nothing is said about earlier changes.</Typography>}
    {!unread && <Box component="ul" aria-label="Last recorded change per rule" sx={{ m: 0, p: 0, listStyle: "none", display: "grid", gap: 0.75 }}>
      {trace.rules.map(entry => <Box component="li" key={entry.ruleId} data-trace-rule={entry.ruleId} data-trace-state={entry.ruleTraceState}>
        <Typography variant="body2" sx={{ fontWeight: 600, overflowWrap: "anywhere" }}>{label(entry.ruleId)}</Typography>
        <Typography variant="body2">{changeTraceWords(entry)}</Typography>
        {entry.ruleTraceState === "CHANGE_RECORDED" && <Box sx={{ mt: 0.25 }}><ActorBadge name={entry.actorName} state={entry.attributionState} reason={entry.actorReason} /></Box>}
      </Box>)}
    </Box>}
    {!unread && trace.moreRules > 0 && <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>+{formatCount(trace.moreRules)} more {trace.moreRules === 1 ? "rule" : "rules"} not listed.</Typography>}
    <Typography variant="caption" display="block" data-change-trace-note sx={{ mt: 0.75, color: m3.onSurfaceVar }}>{CHANGE_TRACE_NOTE}</Typography>
    <Button size="small" component="a" href={policyRevisionsHref(policy)} sx={{ mt: 0.5, px: 0, textTransform: "none" }}>
      Open this policy's rule revisions (all rules, no rule filter)</Button>
  </Box>;
}

/** I4: per listed overlapping rule, in which cells it covers all of the rule's match, part of it, or could not be judged. Words only. */
function OverlapRegion({ insight, detail }: { insight: PolicyInsight; detail: PolicyInsightDetail }) {
  const rows = overlapRows(insight.counter);
  if (rows.length === 0) return <Typography variant="body2" data-overlap-region="absent" sx={{ mt: 0.5 }}>{OVERLAP_NOT_COMPUTED}</Typography>;
  const label = (id: string) => {
    const rule = detail.rules.find(r => r.id === id), ref = insight.rules.find(r => r.ruleId === id);
    const number = rule?.number ?? ref?.number ?? 0;
    return ruleLabel(number, rule?.name ?? ref?.name, rule?.comment, { hash: true });
  };
  return <Box data-overlap-region="present" sx={{ mt: 0.5 }}>
    <Box component="ul" aria-label="Overlap region" sx={{ m: 0, pl: 2.5 }}>
      {rows.map(row => <li key={row.ruleId} data-overlap-rule={row.ruleId}><Typography variant="body2">{label(row.ruleId)}: {overlapRegionText(row)}.</Typography></li>)}
    </Box>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{OVERLAP_SCOPE_NOTE}</Typography>
  </Box>;
}

/** I5: the differing cell name, the profile caveat and the fixed merge notice. */
function MergeEvidence({ insight, vendor }: { insight: PolicyInsight; vendor?: string }) {
  const counter = insight.counter ?? {};
  const cellLabel = DIFFERING_CELL_WORDS[String(counter.differingCell ?? "")] ?? "UNKNOWN";
  if (isNarrowedInsight(insight)) {
    return <Box aria-label="Narrowed pair evidence" sx={{ mt: 1 }}>
      <Typography variant="body2" data-differing-cell={String(counter.differingCell ?? "")} sx={{ fontWeight: 600 }}>
        Differing cell: {cellLabel}. The first rule lies entirely inside the second there; a merge would match what the second rule alone matches, so no merged rule is offered. Proven for stored management intent ({profileNote(vendor)}).</Typography>
    </Box>;
  }
  return <Box aria-label="Merge evidence" sx={{ mt: 1 }}>
    {counter.mergeReason !== undefined && <Typography variant="body2">Not proven: {String(counter.mergeReason)}. Whether these two adjacent rules can be merged is not proven; nothing is claimed.</Typography>}
    {counter.mergeResult === "MERGE_CANDIDATE" && <Typography variant="body2" data-differing-cell={String(counter.differingCell ?? "")} sx={{ fontWeight: 600 }}>
      Differing cell: {cellLabel} (the merged cell is the union). No behaviour change for the verdict and the log setting of stored management intent ({profileNote(vendor)}).</Typography>}
    <Typography role="note" variant="caption" display="block" sx={{ mt: 0.5, color: m3.warningInk }}>{mergeCaveat(vendor)}</Typography>
  </Box>;
}

/** I7: the move's proof as data -- the result in its fixed words, the symbolic check, and why each crossed rule is harmless. */
function ReorderEvidence({ insight, detail }: { insight: PolicyInsight; detail: PolicyInsightDetail }) {
  const counter = insight.counter ?? {};
  // The proof list is the one counter entry that is not a scalar; the service sends it under a closed vocabulary.
  const raw: unknown = (counter as Record<string, unknown>).crossedProof;
  const proof = Array.isArray(raw) ? raw as InsightCrossedProof[] : [];
  const position = (id: string) => {
    const rule = detail.rules.find(r => r.id === id), ref = insight.rules.find(r => r.ruleId === id);
    const number = rule?.number ?? ref?.number ?? 0;
    return number > 0 ? `#${number}` : "#?";
  };
  const roleOf = (id: string) => insight.rules.find(r => r.ruleId === id)?.insightRole;
  return <Box aria-label="Reorder evidence" sx={{ mt: 1 }}>
    {counter.reorderReason !== undefined && <Typography variant="body2">Not proven: {String(counter.reorderReason)}. The move may or may not change a verdict; nothing is claimed.</Typography>}
    {counter.reorderResult !== undefined && <>
      <Typography variant="body2" data-reorder-result={String(counter.reorderResult)} sx={{ fontWeight: 600 }}>
        {REORDER_RESULT_WORDS[String(counter.reorderResult)] ?? "UNKNOWN"}.{" "}
        {counter.equivalence === "EQUIVALENT"
          ? "Symbolic check: every packet whose deciding rule changes keeps its action, profile and log setting."
          : `Symbolic check: changes in ${String(counter.changedBoxes ?? "?")} regions decided today by ${String(counter.changedRules ?? "?")} rules with another profile or log setting (regions not listed).`}</Typography>
      <Typography variant="body2">Rules deciding part of this rule's match today: {String(counter.decidingRules ?? "?")}.
        {" "}Crossed rules: {String(counter.crossedRules ?? 0)}{Number(counter.moreCrossed) > 0 ? ` (+${counter.moreCrossed} more not listed)` : ""}.</Typography>
      {proof.length > 0 && <Box component="ul" aria-label="Move proof" sx={{ m: 0, mt: 0.5, pl: 2.5 }}>
        {proof.map(p => <li key={p.ruleId} data-crossed-reason={p.crossedReason}><Typography variant="body2">
          {position(p.ruleId)}{roleOf(p.ruleId) === "promoteAbove" ? " (decides first today)" : ""}: {CROSSED_REASON_WORDS[p.crossedReason] ?? "UNKNOWN"}
          {p.inspectionChanges ? "; another profile or log setting" : ""}.</Typography></li>)}
      </Box>}
    </>}
    <Typography role="note" variant="caption" display="block" sx={{ mt: 0.5, color: m3.warningInk }}>{REORDER_CAVEAT}</Typography>
  </Box>;
}

/** The package's planned changes in plain words. The list lives in this browser only; export is a file the user carries into their change window. */
export function ChangeListPanel({ items, remove, exportText, exportCsv, onImportAndClear, importBusy = false, back, close }: { items: readonly ChangeItem[]; remove: (insightId: string) => void;
  exportText: () => void; exportCsv: () => void; onImportAndClear?: () => void; importBusy?: boolean; back?: () => void; close: () => void }) {
  return <>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Typography component="h2" variant="h6" sx={{ mr: "auto" }}>Change list · {items.length}</Typography>
      {back && <Button size="small" onClick={back}>Back to insight</Button>}
      <Button size="small" onClick={close}>Close change list</Button>
    </Stack>
    <Typography role="note" data-change-notice sx={{ mt: 1.5, p: 1.25, borderRadius: 2, bgcolor: m3.primaryContainer, color: m3.onPrimaryContainer, fontWeight: 600, fontSize: 14 }}>{CHANGE_LIST_NOTICE}</Typography>
    <Typography variant="caption" display="block" sx={{ mt: 0.75, color: m3.onSurfaceVar }}>
      This list is kept in this browser for this package. Rule numbers are positions in the snapshot named on each change; check them against the current policy.</Typography>
    <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1.5 }}>
      <Button size="small" variant="contained" disabled={items.length === 0} onClick={exportText}>Export change list (text)</Button>
      <Button size="small" variant="outlined" disabled={items.length === 0} onClick={exportCsv}>Export change list (CSV)</Button>
      {onImportAndClear && items.length > 0 && (
        <Button size="small" variant="outlined" data-changelist-import-clear disabled={importBusy} onClick={onImportAndClear}>
          {importBusy ? "Importing…" : "Import to server draft & clear"}
        </Button>
      )}
    </Stack>
    {items.length === 0 && <Typography role="status" sx={{ mt: 2 }}>No planned changes. Open an insight and choose a suggested action.</Typography>}
    <Box component="ol" aria-label="Planned changes" sx={{ m: 0, mt: 1.5, p: 0, listStyle: "none", display: "grid", gap: 1 }}>
      {items.map((item, index) => <Box component="li" key={item.insightId} data-change={item.kind} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.25, bgcolor: m3.scLowest }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="subtitle2" sx={{ mr: "auto" }}>{index + 1}. {item.label}</Typography>
          <Chip size="small" label={`${item.insightType} · ${item.evidenceGrade}`} color={insightGradeColor(item.insightType, item.evidenceGrade)} />
          <Button size="small" aria-label={`Remove from list: ${item.label}, change ${index + 1}`} onClick={() => remove(item.insightId)}>Remove from list</Button>
        </Stack>
        <Typography variant="body2" sx={{ mt: 0.5 }}>{item.plan}</Typography>
        <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>{item.effect} · Snapshot collected {formatStamp(item.snapshotAt)}</Typography>
        {item.caveat && <Typography variant="caption" display="block" sx={{ mt: 0.25, color: m3.warningInk }}>{item.caveat}</Typography>}
        {item.warning && <Typography variant="caption" display="block" sx={{ mt: 0.25, color: m3.warningInk, fontWeight: 600 }}>⚠ {item.warning}</Typography>}
      </Box>)}
    </Box>
  </>;
}

export interface BasketProposalMeta {
  readonly title?: string;
  readonly changeTicketRef?: string;
  readonly summaryNote?: string;
}

/** Part R (Lanes R-2/R-5): Detailed drawer view of the multi-select, rule-key de-duplicated proposal basket connected to server proposals. */
export function BasketDrawerPanel({
  items,
  mayWrite = true,
  mayApprove = false,
  editingProposalTitle = null,
  onDetachEdit,
  initialTitle = "",
  initialTicketRef = "",
  initialSummaryNote = "",
  busy = false,
  validationError = "",
  onUpdateReason,
  onRemoveRule,
  onSaveDraft,
  onSubmitProposal,
  onApproveProposal,
  onExportCsv,
  onClearAll,
  close,
}: {
  readonly items: readonly BasketItem[];
  readonly mayWrite?: boolean;
  readonly mayApprove?: boolean;
  readonly editingProposalTitle?: string | null;
  readonly onDetachEdit?: () => void;
  readonly initialTitle?: string;
  readonly initialTicketRef?: string;
  readonly initialSummaryNote?: string;
  readonly busy?: boolean;
  readonly validationError?: string;
  readonly onUpdateReason: (ruleKey: string, reason: string) => void;
  readonly onRemoveRule: (ruleKey: string) => void;
  readonly onSaveDraft: (title?: string, meta?: BasketProposalMeta) => void;
  readonly onSubmitProposal?: (meta: BasketProposalMeta) => void;
  readonly onApproveProposal?: (meta: BasketProposalMeta) => void;
  readonly onExportCsv: () => void;
  readonly onClearAll: () => void;
  readonly close: () => void;
}) {
  const [draftTitle, setDraftTitle] = useState(initialTitle);
  const [ticketRef, setTicketRef] = useState(initialTicketRef);
  const [summaryNote, setSummaryNote] = useState(initialSummaryNote);
  useEffect(() => { setDraftTitle(initialTitle); }, [initialTitle]);
  useEffect(() => { setTicketRef(initialTicketRef); }, [initialTicketRef]);
  useEffect(() => { setSummaryNote(initialSummaryNote); }, [initialSummaryNote]);

  const summary = summarizeBasket(items);
  const meta: BasketProposalMeta = { title: draftTitle, changeTicketRef: ticketRef, summaryNote };

  return <>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Typography component="h2" variant="h6" sx={{ mr: "auto" }}>Proposal basket · {formatCount(items.length)} {items.length === 1 ? "rule" : "rules"}</Typography>
      <Button size="small" onClick={close}>Close basket</Button>
    </Stack>
    <Typography variant="body2" sx={{ mt: 1, color: m3.onSurfaceVar }}>
      De-duplicated by opaque rule key (1 entry per rule). Version-pinned to stored rule and object hashes when saved or approved. {CHANGE_LIST_NOTICE}
    </Typography>
    {editingProposalTitle && (
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 0.75 }}>
        <StatusPill dense tone="neutral" word={`Editing draft: ${editingProposalTitle}`} />
        {onDetachEdit && <Button size="small" onClick={onDetachEdit}>Save as new draft instead</Button>}
      </Stack>
    )}
    <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>
      {formatCount(summary.byOption.DISABLE_RULE)} Disable · {formatCount(summary.byOption.DELETE_RULE)} Delete · {formatCount(summary.byOption.REORDER_RULE)} Reorder · {formatCount(summary.byOption.MERGE_RULES)} Merge · {formatCount(summary.byOption.KEEP_WITH_REASON)} Keep
      {" · "}{formatCount(summary.provenNoChange)} PROVEN no-change · {formatCount(summary.behaviourMayChange + summary.verdictSafeInspection)} Behaviour or inspection may change
    </Typography>
    {validationError && (
      <Typography role="alert" variant="body2" sx={{ mt: 1, color: m3.error }}>
        {validationError}
      </Typography>
    )}
    {items.length > 0 && <>
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1.5 }}>
        <TextField size="small" label="Proposal title (optional)" value={draftTitle} onChange={e => setDraftTitle(e.target.value)} sx={{ minWidth: 240, flex: 1 }} />
        <TextField size="small" label="Change ticket ref (optional)" value={ticketRef} onChange={e => setTicketRef(e.target.value)} sx={{ minWidth: 180 }} />
      </Stack>
      <TextField size="small" fullWidth label="Summary note (optional)" value={summaryNote} onChange={e => setSummaryNote(e.target.value)} sx={{ mt: 1 }} />
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1.25 }}>
        {mayApprove && onApproveProposal && (
          <Button size="small" variant="contained" data-drawer-approve-proposal disabled={busy} onClick={() => onApproveProposal(meta)}>
            {busy ? "Working…" : `Approve proposal (${formatCount(items.length)})`}
          </Button>
        )}
        {mayWrite && onSubmitProposal && (
          <Button
            size="small"
            variant={mayApprove && onApproveProposal ? "outlined" : "contained"}
            data-drawer-submit-proposal
            disabled={busy}
            onClick={() => onSubmitProposal(meta)}
          >
            Submit for approval ({formatCount(items.length)})
          </Button>
        )}
        {mayWrite && (
          <Button
            size="small"
            variant={(mayApprove && onApproveProposal) || onSubmitProposal ? "outlined" : "contained"}
            data-drawer-save-draft
            disabled={busy}
            onClick={() => onSaveDraft(draftTitle, meta)}
          >
            {editingProposalTitle ? `Update draft (${formatCount(items.length)})` : `Save draft proposal (${formatCount(items.length)})`}
          </Button>
        )}
        <Button size="small" variant="outlined" onClick={onExportCsv}>Export basket (CSV)</Button>
        <Button size="small" disabled={busy} onClick={onClearAll}>Clear basket</Button>
      </Stack>
    </>}
    {items.length === 0 && <Typography role="status" sx={{ mt: 2 }}>Basket is empty. Select rules in an Action Queue to build a proposal.</Typography>}
    <Box component="ol" aria-label="Basket items" sx={{ m: 0, mt: 1.5, p: 0, listStyle: "none", display: "grid", gap: 1 }}>
      {items.map((item, idx) => <Box component="li" key={item.ruleKey} data-basket-item={item.ruleKey}
        sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, p: 1.25, bgcolor: m3.scLowest }}>
        <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="subtitle2" sx={{ mr: "auto", whiteSpace: "nowrap" }}>
            {idx + 1}. #{item.ruleNumber > 0 ? item.ruleNumber : "?"} {item.ruleName} · {OPTION_SHORT_LABEL[item.optionKind]}
          </Typography>
          <StatusPill dense tone={item.effect === "Behaviour may change" || item.effect === "Verdict-safe, inspection changes" ? "warn" : "neutral"} word={item.effect} />
          <Chip size="small" label={`${item.insightType} · ${item.evidenceGrade}`} color={insightGradeColor(item.insightType, item.evidenceGrade)} />
          <Button size="small" aria-label={`Remove rule #${item.ruleNumber || "?"} ${item.ruleName} from basket`} onClick={() => onRemoveRule(item.ruleKey)}>Clear</Button>
        </Stack>
        {item.replaceNotice && <Typography variant="caption" display="block" data-replace-badge sx={{ mt: 0.5, fontWeight: 600, color: m3.onPrimaryContainer, bgcolor: m3.primaryContainer, px: 1, py: 0.25, borderRadius: `${RADIUS.pill}px`, width: "fit-content" }}>
          {item.replaceNotice}</Typography>}
        <Typography variant="body2" sx={{ mt: 0.5 }}>{item.plan}</Typography>
        <Typography variant="caption" display="block" sx={{ mt: 0.25, color: m3.onSurfaceVar }}>
          Snapshot collected {formatStamp(item.snapshotAt)}
        </Typography>
        {item.caveat && <Typography variant="caption" display="block" sx={{ mt: 0.25, color: m3.warningInk }}>{item.caveat}</Typography>}
        {item.warningText && <Typography variant="caption" display="block" data-warn-badge sx={{ mt: 0.25, color: m3.warningInk, fontWeight: 600 }}>⚠ {item.warningText}</Typography>}
        {item.optionKind === "KEEP_WITH_REASON" && <TextField size="small" fullWidth sx={{ mt: 1 }}
          label={`Retention reason for #${item.ruleNumber || "?"} ${item.ruleName}`}
          value={item.decisionReason} onChange={e => onUpdateReason(item.ruleKey, e.target.value)} />}
      </Box>)}
    </Box>
  </>;
}
