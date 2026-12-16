import { useState } from "react";
import { Box, Chip, Stack, TextField, Typography } from "@mui/material";
import type { InvestigationCoveragePolicy, InvestigationHypotheses, InvestigationRow, PolicyInvestigationResponse } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { relativeAge } from "../../ui-kit/time";
import { failureText } from "./policyCollectionFailureWords";
import {
  COLLECTION_WORDS, HYPOTHESIS_CELL_WORDS, HYPOTHESIS_KIND_WORDS, HYPOTHESIS_REASON_WORDS, VENDOR_LIMIT_WORDS, cellLabel, countWord, gradeWord, zonedStamp,
} from "./policyChangeInvestigationModel";

/** At most this many actor values are listed before "+N more" (the server caps the picker at 200 values). */
const PICKER_CAP = 60;
const countLine = (counts: Record<string, number> | undefined, word: (key: string) => string = key => key) =>
  Object.entries(counts ?? {}).map(([key, n]) => `${word(key)} ${n}`).join(" · ");

/** The actor picker (contract 5.3): the attributed actors of this scope and range; ambiguous candidate names are never values. Free text narrows the list only. */
export function InvestigationActorPicker({ values, more, selected, onChange }: {
  values: readonly string[]; more: number; selected: readonly string[]; onChange: (actors: string[]) => void;
}) {
  const [query, setQuery] = useState("");
  const needle = query.trim().toLowerCase();
  const shown = values.filter(v => !needle || v.toLowerCase().includes(needle));
  const toggle = (actor: string) => onChange(selected.includes(actor) ? selected.filter(a => a !== actor) : [...selected, actor]);
  return <Box component="section" aria-label="Actor picker" sx={{ my: 1 }}>
    <Typography variant="subtitle2" component="h3">Actors seen in this scope and range</Typography>
    <Typography variant="caption" display="block">Matched administrators, submitted-pending administrators and last modifiers. Ambiguous candidates are never listed here; each value is exact and values are never merged.</Typography>
    {values.length === 0 && <Typography variant="body2" role="status">No attributed actor appears in this scope and range (this does not mean nobody changed anything).</Typography>}
    {values.length > 0 && <TextField size="small" label="Narrow the actor list" value={query} onChange={e => setQuery(e.target.value)} sx={{ my: 0.5 }} />}
    <Stack direction="row" gap={0.5} flexWrap="wrap" aria-label="Actor values">
      {shown.slice(0, PICKER_CAP).map(actor => <Chip key={actor} size="small" label={actor} clickable aria-pressed={selected.includes(actor)}
        color={selected.includes(actor) ? "primary" : "default"} variant={selected.includes(actor) ? "filled" : "outlined"} onClick={() => toggle(actor)} />)}
    </Stack>
    {(shown.length > PICKER_CAP || more > 0) && <Typography variant="caption" display="block" data-picker-more>
      +{Math.max(0, shown.length - PICKER_CAP) + more} more actors not listed{more > 0 ? ` (${more} beyond the server's list cap)` : ""}</Typography>}
    {selected.length > 0 && <Typography variant="caption" display="block">Selected exactly: {selected.join(" · ")}</Typography>}
  </Box>;
}

/** Section 5.2: beside an actor filter, the rows of the same scope and range that are NOT attributed to anyone, by grade, so an absent row does not read as completeness. */
export function InvestigationCoverageLine({ line }: { line: NonNullable<PolicyInvestigationResponse["coverageLine"]> }) {
  const grades = countLine(line.byGrade, key => gradeWord(key).label);
  const reasons = countLine(line.unknownByReason);
  return <Box component="section" aria-label="Rows not attributed" role="note" sx={{ my: 1, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 1 }}>
    <Typography variant="body2" sx={{ fontWeight: 500 }}>
      Beside the actor filter ({line.selectedActors} selected {line.selectedActors === 1 ? "actor" : "actors"}): {line.notAttributedInScope} rule {line.notAttributedInScope === 1 ? "revision" : "revisions"} in this scope and range are not attributed to anyone.</Typography>
    {grades && <Typography variant="caption" display="block">By grade: {grades}</Typography>}
    {reasons && <Typography variant="caption" display="block">Unknown, by reason: {reasons}</Typography>}
  </Box>;
}

function PolicyCoverage({ policy, now }: { policy: InvestigationCoveragePolicy; now: Date }) {
  const unsupported = policy.status === "UNSUPPORTED";
  return <Box component="li" data-coverage-status={policy.status} sx={{ mb: 1.5 }}>
    <Typography variant="body2" component="div" sx={{ fontWeight: 500 }}>{policy.policyName ?? "UNKNOWN policy"} · {policy.vendor ?? "UNKNOWN vendor"} · <Chip size="small" variant="outlined" label={policy.status} /></Typography>
    {unsupported
      ? <Typography variant="caption" display="block">UNSUPPORTED: this kind of policy has no stored change history, so nothing can be said about its changes. This is not evidence that nothing changed.</Typography>
      : <>
        <Typography variant="caption" display="block">History starts {zonedStamp(policy.historyStartLocal ?? policy.historyStart)}; changes before it are {policy.beforeHistoryStart ?? "NOT_RECORDED"}.</Typography>
        <Typography variant="caption" display="block" title={policy.lastSnapshotAt ?? undefined}>
          Last snapshot {relativeAge(policy.lastSnapshotAt, now)} ({zonedStamp(policy.lastSnapshotAtLocal ?? policy.lastSnapshotAt)}) ·{" "}
          {policy.snapshotRuleComplete === true ? "rule-complete" : policy.snapshotRuleComplete === false ? "rule gaps recorded" : "rule completeness UNKNOWN"}</Typography>
        {(policy.failureReasons ?? []).length > 0 && <Typography variant="caption" display="block">Collection failure reasons: {(policy.failureReasons ?? []).map(code => `${code} (${failureText(code)})`).join("; ")}</Typography>}
        <Typography variant="caption" display="block">{policy.historyCapture === "CAPTURING" ? "History is being captured." : policy.historyCapture === "HISTORY_NOT_CAPTURED"
          ? `HISTORY_NOT_CAPTURED since ${zonedStamp(policy.historyNotCapturedSince)}: changes since then are not recorded.` : `History capture: ${policy.historyCapture ?? "UNKNOWN"}`}</Typography>
        <Typography variant="caption" display="block">Incomplete runs of the container in the range: {policy.incompleteRunsInRange ?? "UNKNOWN"} · {COLLECTION_WORDS[policy.collection ?? ""] ?? policy.collection ?? "UNKNOWN"}</Typography>
        <Typography variant="caption" display="block">Skipped captures and ambiguous keys: {policy.skipsAndAmbiguousKeys ?? "UNKNOWN"} (not retained in this slice).</Typography>
      </>}
    {(policy.vendorLimits ?? []).map(limit => <Typography key={limit} variant="caption" display="block" data-vendor-limit={limit}>{VENDOR_LIMIT_WORDS[limit] ?? limit}</Typography>)}
  </Box>;
}

/** The coverage panel (contract section 11): per policy what was read, how old, what was not captured, and what each count counts. */
export function InvestigationCoveragePanel({ coverage, now }: { coverage: PolicyInvestigationResponse["coverage"]; now: Date }) {
  const counts = Object.entries(coverage.counts ?? {});
  const budget = coverage.budget ?? {};
  return <Box component="section" aria-label="Coverage" sx={{ my: 2 }}>
    <Typography variant="subtitle1" component="h3">Coverage</Typography>
    <Box component="ul" aria-label="Coverage by policy" sx={{ m: 0, pl: 2.5 }}>{coverage.policies.map(p => <PolicyCoverage key={p.policyId} policy={p} now={now} />)}</Box>
    {counts.length > 0 && <Box component="ul" aria-label="Rows hidden or flagged" sx={{ m: 0, pl: 2.5 }}>
      {counts.map(([key, n]) => <li key={key}><Typography variant="caption" data-count={key}>{n} {countWord(key)}</Typography></li>)}</Box>}
    {Object.keys(budget).length > 0 && <Typography variant="caption" display="block">Run limits: {budget.maxPolicies} policies, {budget.maxSpanDays} days, {budget.maxChains} rule chains replayed (used {budget.chainsEvaluated ?? "UNKNOWN"}).</Typography>}
  </Box>;
}

function ruleOf(rows: readonly InvestigationRow[], id: string | number): string {
  const row = rows.find(r => String(r.revisionId) === String(id));
  return row ? `${row.ruleName ?? row.ruleKey ?? "UNKNOWN rule"} (${row.changeType})` : `revision ${id} (not in the listed rows)`;
}

/**
 * The related-changes panel (contract section 12): a hypothesis at the level of references, never attribution and never a traffic delta.
 * It is drawn only when the response carries the key, never merges or removes a row, and picks none of several competing hypotheses.
 */
export function InvestigationHypothesesPanel({ hypotheses, rows, now }: { hypotheses: InvestigationHypotheses; rows: readonly InvestigationRow[]; now: Date }) {
  const counts = hypotheses.counts;
  const policyName = (id: string | null | undefined) => rows.find(r => r.policyId === id)?.policyName ?? "UNKNOWN policy";
  return <Box component="section" aria-label="Related changes" sx={{ my: 2 }}>
    <Typography variant="subtitle1" component="h3">Related changes (hypotheses)</Typography>
    <Typography variant="body2" data-hypothesis-label sx={{ fontWeight: 500 }}>{hypotheses.label}</Typography>
    {hypotheses.status !== "EVALUATED" && <Typography variant="body2" role="status" data-hypothesis-status={hypotheses.status}>
      NOT EVALUATED{hypotheses.status === "NOT_EVALUATED_BUDGET" ? `: more than 200 candidate rows in one batch (${counts?.candidateRows ?? "UNKNOWN"} read), so no hypothesis was formed.` : `: ${hypotheses.status}`}</Typography>}
    {counts && <Typography variant="caption" display="block">
      {counts.candidateRows ?? "UNKNOWN"} candidate rows · {counts.hypotheses ?? "UNKNOWN"} split or merge hypotheses · {counts.notEvaluable ?? "UNKNOWN"} candidates not evaluable</Typography>}
    {hypotheses.status === "EVALUATED" && hypotheses.items.length === 0 && <Typography variant="body2" role="status">No split or merge hypothesis was formed. This is not evidence that none exists.</Typography>}
    <Box component="ul" aria-label="Hypotheses" sx={{ m: 0, pl: 2.5 }}>
      {hypotheses.items.map((item, index) => <Box component="li" key={index} data-hypothesis-kind={item.kind} sx={{ mb: 1.5 }}>
        <Typography variant="body2" component="div" sx={{ fontWeight: 500 }}>
          {HYPOTHESIS_KIND_WORDS[item.kind] ?? item.kind}{item.confidence ? ` · confidence ${item.confidence}` : ""} · {policyName(item.policyId)} · batch observed {relativeAge(item.batchObservedAt, now)}</Typography>
        <Typography variant="caption" display="block">{item.kind === "MERGE" ? "Merged from" : "From"}: {(item.fromRevisionIds ?? []).map(id => ruleOf(rows, id)).join("; ") || "UNKNOWN"}</Typography>
        <Typography variant="caption" display="block">{item.kind === "SPLIT" ? "Into" : "To"}: {(item.toRevisionIds ?? []).map(id => ruleOf(rows, id)).join("; ") || "UNKNOWN"}</Typography>
        {item.kind === "NOT_EVALUABLE" && <Typography variant="caption" display="block" data-hypothesis-reason={item.reason ?? undefined}>
          NOT_EVALUABLE{item.reason ? `: ${HYPOTHESIS_REASON_WORDS[item.reason] ?? item.reason}` : ": reason UNKNOWN"}</Typography>}
        {(item.cells ?? []).length > 0 && <Typography variant="caption" display="block">
          {(item.cells ?? []).map(c => `${cellLabel(c.cell)}: ${HYPOTHESIS_CELL_WORDS[c.state] ?? c.state}`).join(" · ")}</Typography>}
        {(item.competingHypotheses ?? 0) > 1 && <Typography variant="caption" display="block">competing hypotheses: {item.competingHypotheses} (all are listed; none is picked)</Typography>}
        {item.nameDerivedIdentity && <Typography variant="caption" display="block">object identity is name-derived</Typography>}
      </Box>)}
    </Box>
  </Box>;
}
