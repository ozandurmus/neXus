import { useCallback, useEffect, useRef, useState } from "react";
import { Accordion, AccordionDetails, AccordionSummary, Box, Button, Checkbox, Chip, FormControlLabel, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import { getPolicyProposal, previewPolicyProposal, responsesAreMasked, type PolicyInsightsPage, type PolicyProposalResponse, type ProposalSectionOrder } from "../../auth/adminApi";
import { policyFailureText } from "./PolicyRuleViewer";
import { CHANGE_LIST_NOTICE, INSTALL_CAVEAT, loadChangeList, saveChangeList, withChange, type BasketItem, type ChangeItem } from "./policyInsightActions";
import {
  ACROSS_LABEL, ACROSS_MODE_ON, ACROSS_NOT_OFFERED, ACROSS_NOTE, ADD_LABEL, CROSSING_HEADING, INCOMPLETE_TEXT, LOAD_FAILED_TEXT,
  MAX_PREVIEW_SUBJECTS, MERGE_BUDGET_WARNING, PAN_CAVEAT, SHOW_LABEL, VENDOR_CP, VENDOR_PAN, acrossMode, crossedCount,
  crossedReasonWord, crossedRefs, crossesSection, crossingStepCount, equivalenceWord, hasMergePass, mergeCountsLine,
  mergeEmptySentence, mergeRefusalItems, mergeResultWord, mergeSentence, mergedAwayIds, moreCrossedNote, namesById, orderRows,
  proposalBasketItems, proposalChangeItems, proposalCountsLine, proposalHeadline, refusalItems, resultWord, scopeCaption,
  scopeHeading, stepSentence, unsupportedText,
} from "./policyProposalModel";
import { MergeShapeView } from "./MergeShapeView";
import { PolicyConsolidationGroups } from "./PolicyConsolidationGroups";
import { StatusPill } from "../../ui-kit/StatusPill";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { RADIUS } from "../../theme/tokens";
import { m3 } from "../../theme/m3Theme";

/** Reorder proposal (design section 8 items 4 and 6): read-only, requested only when the user clicks, words only. */
const MAX_ROWS = 50;

function OrderView({ section, names, merged, index, total, vendor }: { section: ProposalSectionOrder; names: ReadonlyMap<string, string>; merged: ReadonlySet<string>; index: number; total: number; vendor: string | null | undefined }) {
  const rows = orderRows(section, names, merged);
  const column = (title: string, list: typeof rows.before) => <Box sx={{ flex: 1, minWidth: 0 }}>
    <Typography variant="caption" sx={{ fontWeight: 700 }}>{title}</Typography>
    <Box component="ol" aria-label={`${title} order`} sx={{ m: 0, p: 0, listStyle: "none" }}>
      {list.map(r => <Box component="li" key={r.ruleId} data-moved={r.moved || undefined} data-struck={r.struck || undefined}
        sx={{ fontSize: 12, textDecoration: r.struck ? "line-through" : "none", fontWeight: r.moved ? 700 : 400 }}>
        {r.position}. {r.label}{r.moved && " (moved)"}{r.struck && " (merged away)"}{r.outOfWindow && " (pushed out of the window; position UNKNOWN)"}{r.enteredWindow && " (came in from outside the window)"}</Box>)}
    </Box>
  </Box>;
  return <Box data-section={section.sectionId} sx={{ my: 1 }}>
    <Typography variant="subtitle2" component="h4" data-scope-heading>{scopeHeading(index, total)}</Typography>
    <Typography variant="caption" display="block" data-scope-caption sx={{ color: m3.onSurfaceVar }}>{scopeCaption(vendor)}</Typography>
    <Stack direction="row" gap={2}>{column("Before", rows.before)}{column("After", rows.after)}</Stack>
    {rows.more && <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{rows.more}</Typography>}
  </Box>;
}

function Result({
  resp,
  policy,
  masked,
  canPropose = true,
  mayApprove = false,
  busy = false,
  onApplyAcceptedToBasket,
  onSaveReorderDraft,
  onSubmitReorderProposal,
  onApproveReorderProposal,
}: {
  resp: PolicyProposalResponse;
  policy: string;
  masked: boolean;
  canPropose?: boolean;
  mayApprove?: boolean;
  busy?: boolean;
  onApplyAcceptedToBasket?: (items: BasketItem[]) => void;
  onSaveReorderDraft?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
  onSubmitReorderProposal?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
  onApproveReorderProposal?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
}) {
  const [added, setAdded] = useState(false);
  const [basketApplied, setBasketApplied] = useState(false);
  const steps = resp.steps ?? [], merges = resp.merges ?? [], order = resp.order ?? [];
  const names = namesById(resp);
  const items = proposalChangeItems(resp, resp.collectedAt);
  const basketItems = proposalBasketItems(resp, resp.collectedAt, resp.vendor);
  const addAll = () => {
    let list: ChangeItem[] = loadChangeList(policy, masked);
    for (const item of items) list = withChange(list, item);
    saveChangeList(policy, masked, list);
    setAdded(true);
  };
  const applyBasket = () => {
    if (!onApplyAcceptedToBasket || basketItems.length === 0) return;
    onApplyAcceptedToBasket(basketItems);
    setBasketApplied(true);
  };
  if (!resp.supported) return <Typography role="status" data-proposal-supported="false">{unsupportedText(resp.vendor)}</Typography>;
  const across = acrossMode(resp), crossing = crossingStepCount(resp);
  const refusals = refusalItems(resp.refused, resp.vendor, across);
  const mergeRefusals = mergeRefusalItems(resp.mergesRefused, resp.vendor), mergeEmpty = mergeEmptySentence(resp);
  return <Box>
    {resp.complete === false && <Typography role="status" color="warning.main">{INCOMPLETE_TEXT}</Typography>}
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Typography variant="subtitle2" data-proposal-headline>{proposalHeadline(resp)}</Typography>
      {resp.truncated === true && (
        <Box component="span" data-proposal-truncated>
          <StatusPill dense tone="warn" word={resp.notTriedNote || `+${formatCount(resp.notTried ?? 0)} more not tried`} />
        </Box>
      )}
    </Stack>
    {crossing > 0 && <Typography variant="subtitle2" component="p" data-proposal-crossing>{CROSSING_HEADING}</Typography>}
    {across && <Typography variant="caption" display="block" data-proposal-mode sx={{ color: m3.onSurfaceVar }}>{ACROSS_MODE_ON}</Typography>}
    {resp.inspectionChanges ? <Chip size="small" color="warning" label="inspection changes" sx={{ mr: 1 }} /> : null}
    <Typography variant="body2" data-proposal-counts>{proposalCountsLine(resp)}</Typography>
    {refusals.length > 0 && <Box component="ul" aria-label="Refused moves by reason" sx={{ m: 0, pl: 2.5, fontSize: 12 }}>
      {refusals.map(r => <li key={r.word}>{r.count} {r.count === 1 ? "move" : "moves"} refused: {r.text}</li>)}</Box>}
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, my: 1 }}>
      {resp.caveat} {INSTALL_CAVEAT} Each step is proven after the earlier steps.
      {resp.collectedAt ? ` Evidence: snapshot collected ${formatStamp(resp.collectedAt)}.` : ""}
    </Typography>
    {resp.vendor === VENDOR_PAN && <Typography variant="caption" display="block" data-pan-caveat sx={{ color: m3.onSurfaceVar, mb: 1 }}>{PAN_CAVEAT}</Typography>}
    {steps.length > 0 && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Proposed moves">
      <TableHead><TableRow>{["Step", "Change", "Result", "Equivalence", "Crossed rules"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
      <TableBody>{steps.slice(0, MAX_ROWS).map((s, i) => {
        const proofs = crossedRefs(s);
        const moreCrossed = moreCrossedNote(s);
        return <TableRow key={i} data-step={i + 1} data-crosses-section={crossesSection(s) || undefined}>
          <TableCell>{i + 1}</TableCell>
          <TableCell>{stepSentence(s)}</TableCell>
          <TableCell>{resultWord(s.result, resp.vendor, across)}{s.inspectionChanges && <Chip size="small" color="warning" label="inspection changes" sx={{ ml: 1 }} />}</TableCell>
          <TableCell>{equivalenceWord(s.equivalence)}</TableCell>
          <TableCell>{s.accepted ? <>
            {crossedCount(s)} crossed
            {proofs.length > 0 && <Box component="ul" data-step-crossed-proof sx={{ m: 0, pl: 2, fontSize: 12 }}>{proofs.map((c, j) => {
              const reasonText = crossedReasonWord(c);
              return <li key={j}>rule {c.ruleNumber || "?"} {c.ruleName}{reasonText ? ` · ${reasonText}` : ""}</li>;
            })}{moreCrossed && <li data-more-count>{moreCrossed}</li>}</Box>}</> : "—"}</TableCell>
        </TableRow>;
      })}</TableBody>
    </Table>{steps.length > MAX_ROWS && <Typography variant="caption">+{steps.length - MAX_ROWS} more steps</Typography>}</Box>}
    {merges.length > 0 && <Box sx={{ overflowX: "auto", mt: 1 }}><Table size="small" aria-label="Proposed merges">
      <TableHead><TableRow>{["Merge", "Change", "Result", "Equivalence"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
      <TableBody>{merges.slice(0, MAX_ROWS).map((m, i) => <TableRow key={i} data-merge={i + 1}>
        <TableCell>{i + 1}</TableCell><TableCell>{mergeSentence(m)}{m.accepted && <Box sx={{ mt: 0.5 }}><MergeShapeView shape={m.shape} /></Box>}</TableCell>
        <TableCell>{m.accepted ? "Accepted" : mergeResultWord(m.result, resp.vendor)}</TableCell><TableCell>{equivalenceWord(m.equivalence)}</TableCell>
      </TableRow>)}</TableBody>
    </Table>{(resp.mergesNote || merges.length > MAX_ROWS) && <Typography variant="caption" data-merges-more>{resp.mergesNote ? `${resp.mergesNote} merges` : `+${merges.length - MAX_ROWS} more merges`}</Typography>}</Box>}
    {resp.consolidation && <PolicyConsolidationGroups consolidation={resp.consolidation} />}
    {hasMergePass(resp) && <Box data-merge-pass sx={{ mt: 1 }}>
      <Typography variant="subtitle2">Merge pass</Typography>
      <Typography variant="body2" data-merge-counts>{mergeCountsLine(resp)}</Typography>
      {mergeRefusals.length > 0 && <Box component="ul" aria-label="Refused merges by reason" sx={{ m: 0, pl: 2.5, fontSize: 12 }}>
        {mergeRefusals.map(r => <li key={r.word}>{r.count} {r.count === 1 ? "pair" : "pairs"} refused: {r.text}</li>)}</Box>}
      {resp.mergesBudgetStopped === true && <Typography role="status" color="warning.main" data-merge-budget-stopped>{MERGE_BUDGET_WARNING}</Typography>}
      {mergeEmpty && <Typography variant="body2" role="status" data-merge-empty>{mergeEmpty}</Typography>}
    </Box>}
    {order.slice(0, MAX_ROWS).map((o, i) => <OrderView key={o.sectionId} section={o} names={names} merged={mergedAwayIds(resp)} index={i} total={order.length} vendor={resp.vendor} />)}
    {order.length > MAX_ROWS && <Typography variant="caption">+{order.length - MAX_ROWS} more sections</Typography>}
    {(canPropose || mayApprove) && <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ mt: 1 }}>
      {mayApprove && onApproveReorderProposal && (
        <Button
          variant="contained"
          size="small"
          data-approve-reorder-proposal
          disabled={basketItems.length === 0 || busy}
          onClick={() => onApproveReorderProposal(basketItems, across, resp.packageVerdict)}
        >
          Approve reorder proposal ({formatCount(basketItems.length)})
        </Button>
      )}
      {canPropose && onSubmitReorderProposal && (
        <Button
          variant={mayApprove && onApproveReorderProposal ? "outlined" : "contained"}
          size="small"
          data-submit-reorder-proposal
          disabled={basketItems.length === 0 || busy}
          onClick={() => onSubmitReorderProposal(basketItems, across, resp.packageVerdict)}
        >
          Submit reorder proposal ({formatCount(basketItems.length)})
        </Button>
      )}
      {canPropose && onSaveReorderDraft && (
        <Button
          variant="outlined"
          size="small"
          data-save-reorder-draft
          disabled={basketItems.length === 0 || busy}
          onClick={() => onSaveReorderDraft(basketItems, across, resp.packageVerdict)}
        >
          Save reorder draft ({formatCount(basketItems.length)})
        </Button>
      )}
      {canPropose && onApplyAcceptedToBasket && (
        <Button
          variant={onSaveReorderDraft || onSubmitReorderProposal || (mayApprove && onApproveReorderProposal) ? "outlined" : "contained"}
          size="small"
          data-apply-preview-to-basket
          disabled={basketItems.length === 0 || busy}
          onClick={applyBasket}
        >
          Add accepted preview to basket ({formatCount(basketItems.length)})
        </Button>
      )}
      {canPropose && <Button variant="outlined" size="small" disabled={items.length === 0 || busy} onClick={addAll}>{ADD_LABEL}</Button>}
    </Stack>}
    {basketApplied && <Typography role="status" variant="caption" display="block" data-preview-basket-applied sx={{ mt: 0.5 }}>
      Added {formatCount(basketItems.length)} accepted {basketItems.length === 1 ? "item" : "items"} to the proposal basket. {CHANGE_LIST_NOTICE}
    </Typography>}
    {added && <Typography role="status" variant="caption" display="block" data-proposal-added>{CHANGE_LIST_NOTICE}</Typography>}
  </Box>;
}

/** The operator's choice for one proposal (Q9): a checkbox for a Check Point package, one sentence saying why not for another supported vendor. */
function CrossingChoice({ vendor, checked, disabled, onChange }: { vendor: string; checked: boolean; disabled: boolean; onChange: (next: boolean) => void }) {
  if (vendor === VENDOR_CP) return <Box data-across-choice sx={{ my: 1 }}>
    <FormControlLabel control={<Checkbox size="small" checked={checked} disabled={disabled} onChange={e => onChange(e.target.checked)} />} label={ACROSS_LABEL} />
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{ACROSS_NOTE}</Typography>
  </Box>;
  if (vendor === VENDOR_PAN) return <Typography variant="caption" display="block" data-across-not-offered sx={{ color: m3.onSurfaceVar, my: 1 }}>{ACROSS_NOT_OFFERED}</Typography>;
  return null;
}

export function PolicyProposalPanel({ policy, days = 90 }: { policy: string; days?: number }) {
  const [state, setState] = useState<{ kind: "idle" } | { kind: "pending" } | { kind: "error"; text: string } | { kind: "done"; resp: PolicyProposalResponse; masked: boolean }>({ kind: "idle" });
  // The operator's choice, unchecked by default; the vendor is known once an answer came (the first one is always the default mode).
  const [across, setAcross] = useState(false);
  const [vendor, setVendor] = useState<string | null>(null);
  const run = useRef(0);
  useEffect(() => { run.current++; setState({ kind: "idle" }); setAcross(false); setVendor(null); }, [policy, days]);
  const load = (acrossSections = false) => {
    const mine = ++run.current;
    setState({ kind: "pending" });
    getPolicyProposal(policy, days, acrossSections).then(resp => {
      if (typeof resp?.supported !== "boolean") throw new Error("Invalid proposal response");
      if (mine === run.current) { setVendor(resp.vendor ?? null); setState({ kind: "done", resp, masked: responsesAreMasked() }); }
    }).catch(failure => { if (mine === run.current) setState({ kind: "error", text: policyFailureText(failure, LOAD_FAILED_TEXT) }); });
  };
  return <Accordion disableGutters variant="outlined" sx={{ my: 2 }} TransitionProps={{ unmountOnExit: true }}>
    <AccordionSummary aria-label="Reorder proposal"><Typography variant="subtitle2">Reorder proposal</Typography></AccordionSummary>
    <AccordionDetails>
      <Typography variant="caption" display="block" sx={{ mb: 1 }}>Read-only. It can take several seconds on a large package, so it runs only when you ask.</Typography>
      <Button variant="contained" size="small" onClick={() => { setAcross(false); load(false); }} disabled={state.kind === "pending"}>{SHOW_LABEL}</Button>
      {vendor && state.kind !== "idle" && <CrossingChoice vendor={vendor} checked={across} disabled={state.kind === "pending"} onChange={next => { setAcross(next); load(next); }} />}
      {state.kind === "pending" && <Typography role="status">Computing the reorder proposal…</Typography>}
      {state.kind === "error" && <Box role="alert">{state.text}</Box>}
      {state.kind === "done" && <Result key={`${state.resp.collectedAt ?? "r"}:${state.resp.acrossSections === true}`} resp={state.resp} policy={policy} masked={state.masked} canPropose={!state.masked} />}
    </AccordionDetails>
  </Accordion>;
}

export interface PolicySubsetProposalPreviewProps {
  readonly policy: string;
  readonly vendor?: string | null;
  readonly days: number;
  readonly moveRuleIds: readonly string[];
  readonly mergeSurvivingRuleIds: readonly string[];
  readonly acrossSections: boolean;
  readonly onAcrossSectionsChange: (next: boolean) => void;
  readonly canPropose: boolean;
  readonly mayApprove?: boolean;
  readonly busy?: boolean;
  readonly onApplyAcceptedToBasket?: (items: BasketItem[]) => void;
  readonly onSaveReorderDraft?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
  readonly onSubmitReorderProposal?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
  readonly onApproveReorderProposal?: (items: BasketItem[], acrossSections: boolean, packageVerdict?: string | null) => void;
  readonly safeReorderCounts?: PolicyInsightsPage["safeReorder"];
  readonly mergeCounts?: PolicyInsightsPage["merge"];
}

/**
 * Interactive subset reorder and merge preview (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md §2.3 item 2, §4.1 rows R-3/R-5):
 * stateless live `POST /api/v2/policy/policies/{id}/proposals/preview` recomputing `packageVerdict`, `label`, per-step proofs
 * and Before/After windows whenever the operator ticks or unticks moves, merges or Check Point `acrossSections`.
 */
export function PolicySubsetProposalPreview({
  policy,
  vendor,
  days,
  moveRuleIds,
  mergeSurvivingRuleIds,
  acrossSections,
  onAcrossSectionsChange,
  canPropose,
  mayApprove = false,
  busy = false,
  onApplyAcceptedToBasket,
  onSaveReorderDraft,
  onSubmitReorderProposal,
  onApproveReorderProposal,
  safeReorderCounts,
  mergeCounts,
}: PolicySubsetProposalPreviewProps) {
  const [state, setState] = useState<
    | { kind: "idle" }
    | { kind: "pending" }
    | { kind: "error"; text: string }
    | { kind: "done"; resp: PolicyProposalResponse; masked: boolean }
  >({ kind: "idle" });
  const run = useRef(0);
  const moveKey = moveRuleIds.join("\u0000");
  const mergeKey = mergeSurvivingRuleIds.join("\u0000");

  const runPreview = useCallback(() => {
    if (!policy || !Number.isInteger(days) || days < 1 || days > 36500) return;
    const mine = ++run.current;
    setState({ kind: "pending" });
    previewPolicyProposal(policy, {
      moveRuleIds: [...moveRuleIds],
      mergeSurvivingRuleIds: [...mergeSurvivingRuleIds],
      acrossSections,
      days,
    }).then(resp => {
      if (mine !== run.current) return;
      if (typeof resp?.supported !== "boolean") throw new Error("Invalid proposal preview response");
      if (resp.supported && typeof resp.packageVerdict !== "string") {
        setState({ kind: "idle" });
        return;
      }
      setState({ kind: "done", resp, masked: responsesAreMasked() });
    }).catch(failure => {
      if (mine === run.current) setState({ kind: "error", text: policyFailureText(failure, LOAD_FAILED_TEXT) });
    });
  }, [policy, days, acrossSections, moveKey, mergeKey]);

  useEffect(() => {
    runPreview();
    return () => { run.current++; };
  }, [runPreview]);

  const effectiveVendor = (state.kind === "done" ? state.resp.vendor : null) ?? vendor ?? null;
  const overCapCount = Math.max(0, moveRuleIds.length - MAX_PREVIEW_SUBJECTS);
  const blockedParts: string[] = [];
  if (safeReorderCounts) {
    if (safeReorderCounts.unsafeDifferentEffect > 0) blockedParts.push(`${formatCount(safeReorderCounts.unsafeDifferentEffect)} cross another verdict`);
    if (safeReorderCounts.anchorBlocked > 0) blockedParts.push(`${formatCount(safeReorderCounts.anchorBlocked)} anchor blocked`);
    if (safeReorderCounts.crossesSection > 0) blockedParts.push(`${formatCount(safeReorderCounts.crossesSection)} cross section`);
  }
  if (mergeCounts && mergeCounts.anchorBlocked > 0) {
    blockedParts.push(`${formatCount(mergeCounts.anchorBlocked)} merge pairs anchor blocked`);
  }

  return <Box role="region" aria-label="Stacked subset preview" data-subset-preview
    sx={{ my: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Typography variant="subtitle2" sx={{ mr: "auto" }}>Live stacked Before / After preview</Typography>
      <Typography variant="caption" data-subset-selection-counts sx={{ color: m3.onSurfaceVar }}>
        {formatCount(moveRuleIds.length)} {moveRuleIds.length === 1 ? "move" : "moves"} ticked · {formatCount(mergeSurvivingRuleIds.length)} {mergeSurvivingRuleIds.length === 1 ? "merge" : "merges"} ticked
        {overCapCount > 0 ? ` · capped at ${formatCount(MAX_PREVIEW_SUBJECTS)} (+${formatCount(overCapCount)} more not tried)` : ""}
      </Typography>
      <Button size="small" variant="outlined" onClick={runPreview} disabled={state.kind === "pending"}>
        Recompute preview
      </Button>
    </Stack>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mt: 0.25 }}>
      Stateless preview over the exact ticked subset: unticking an earlier move recomputes later move proofs, merges, and Before / After section order. Stores nothing and contacts no device.
    </Typography>
    {blockedParts.length > 0 && (
      <Typography variant="caption" display="block" data-reorder-blocked-summary sx={{ color: m3.onSurfaceVar, mt: 0.5 }}>
        Stored-order blocked summary: {blockedParts.join(" · ")}
      </Typography>
    )}
    {effectiveVendor && (
      <CrossingChoice
        vendor={effectiveVendor}
        checked={acrossSections}
        disabled={state.kind === "pending" || !canPropose}
        onChange={onAcrossSectionsChange}
      />
    )}
    {state.kind === "pending" && <Typography role="status" data-subset-preview-pending sx={{ my: 1 }}>Recomputing stacked subset preview…</Typography>}
    {state.kind === "error" && <Box role="alert" sx={{ my: 1 }}>{state.text}</Box>}
    {state.kind === "done" && (
      <Result
        key={`${state.resp.collectedAt ?? "r"}:${state.resp.acrossSections === true}:${moveKey}:${mergeKey}`}
        resp={state.resp}
        policy={policy}
        masked={state.masked}
        canPropose={canPropose && !state.masked}
        mayApprove={mayApprove && !state.masked}
        busy={busy}
        onApplyAcceptedToBasket={onApplyAcceptedToBasket}
        onSaveReorderDraft={onSaveReorderDraft}
        onSubmitReorderProposal={onSubmitReorderProposal}
        onApproveReorderProposal={onApproveReorderProposal}
      />
    )}
  </Box>;
}
