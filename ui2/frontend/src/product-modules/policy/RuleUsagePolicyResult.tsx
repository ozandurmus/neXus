import { useCallback, useMemo, useState, type ReactNode } from "react";
import { Alert, Box, Button, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";

import type { OfflineAnalysisResult, OfflineRule, RuleObjectDimension } from "../../auth/adminApi";
import { DataTable, sortColumnsOf, type DataColumn } from "../../ui-kit/DataTable";
import { DetailDrawer, useDrawerItem } from "../../ui-kit/DetailDrawer";
import { FilterToolbar, type ToolbarFilter } from "../../ui-kit/FilterToolbar";
import { useTableSort } from "../../ui-kit/tableSort";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { downloadText } from "../../ui-kit/csv";
import { csvText } from "./offlineCsv";
import { SnapshotFreshnessChip } from "./PolicyRuleViewer";
import { DimensionTree, NOT_SEEN_WORDING, NarrowingSuggestion, RULE_USAGE_DIMENSIONS, StateLegend, treeOrder } from "./RuleUsageResult";
import { countText, counted, flowReasonWords, objectReasonLines, objectReasonsCellText, shareText } from "./ruleUsageWords";
import { ruleLabel, ruleLabelText } from "./ruleLabel";

/**
 * The whole-policy result of Rule object usage (ledger amendment sections 8 and 13, PO 2026-11-30). The operator's
 * question is "in each rule, which objects carried traffic and which never did, over the uploaded period?", so the
 * screen is: what the file held and how much of it reached a rule, one row per rule with its object counts per cell,
 * and one rule's objects in a drawer. Every number is read from the stored aggregates: nothing is matched, unmasked or
 * recounted in the browser, so a masked role sees masked names and addresses here and in the export. The times are
 * what the uploaded log says ("seen in logs", D14); a device hit counter is another kind of evidence and is not shown here.
 */

const PAGE = 50;
const TOP_REASONS = 5;
const NO_TRAFFIC = "No traffic in this sample";

/** One time as the screen writes it; a value that is not a time is shown as received. */
const stamp = (value: string | null | undefined) => {
  const text = (value ?? "").trim();
  if (!text) return "";
  return Number.isNaN(new Date(text).getTime()) ? text : formatStamp(text);
};

/** The object counts of one rule cell. A count the analysis does not hold is null, never zero. */
export interface CellSummary {
  readonly used: number | null; readonly notSeen: number | null; readonly notAuditable: number | null; readonly unknown: number | null;
  /** True when the counts come from a capped list and are lower bounds. */
  readonly atLeast: boolean;
  /** Why counts are missing or partial, in words; empty when they are complete. */
  readonly why: string;
}
const NO_RULE_COLUMN = "The log had no rule column, so only the members never seen are known for this rule.";

export function cellSummary(rule: OfflineRule, dimension: RuleObjectDimension): CellSummary {
  const exact = rule.objectStatesByCell?.find((cell) => cell.dimension === dimension);
  if (exact) return { used: exact.used, notSeen: exact.notSeen, notAuditable: exact.notAuditable, unknown: exact.unknown, atLeast: false, why: "" };
  if (Array.isArray(rule.objectUsage)) {
    const of = (state: string) => rule.objectUsage!.filter((e) => e.dimension === dimension && e.state === state).length;
    const atLeast = rule.objectUsageTruncated === true;
    return { used: of("USED"), notSeen: of("NOT_SEEN"), notAuditable: of("NOT_AUDITABLE"), unknown: of("UNKNOWN"), atLeast,
      why: atLeast ? "This analysis keeps a short list of the rule's objects, so these counts are lower bounds." : "" };
  }
  if (rule.memberStatus === "RESOLVED") {
    return { used: null, notSeen: (rule.unseenMembers ?? []).filter((m) => m.dimension === dimension).length, notAuditable: null, unknown: null, atLeast: false, why: NO_RULE_COLUMN };
  }
  return { used: null, notSeen: null, notAuditable: null, unknown: null, atLeast: false,
    why: rule.lookupReason ? `The rule's objects could not be evaluated. ${flowReasonWords(rule.lookupReason)}` : "The rule's objects could not be evaluated." };
}

/** A cell as one line: `3 used · 2 not seen · 1 unknown`. */
export function cellText(cell: CellSummary): string {
  if (cell.used === null && cell.notSeen === null && cell.unknown === null && cell.notAuditable === null) return "Not known";
  const more = cell.atLeast ? "+" : "";
  const parts: string[] = [];
  if (cell.used !== null) parts.push(`${countText(cell.used)}${more} used`);
  if (cell.notSeen !== null) parts.push(`${countText(cell.notSeen)}${more} not seen`);
  if ((cell.unknown ?? 0) > 0) parts.push(`${countText(cell.unknown)}${more} unknown`);
  if ((cell.notAuditable ?? 0) > 0) parts.push(`${countText(cell.notAuditable)}${more} not auditable`);
  return parts.join(" · ");
}

export interface PolicyRuleRow {
  readonly rule: OfflineRule;
  readonly cells: Readonly<Record<RuleObjectDimension, CellSummary>>;
  /** Objects never seen, over the three cells; null when no cell holds the count. */
  readonly notSeen: number | null;
  readonly hint: string;
}
/** Where the rule could be narrowed: the cells that hold objects never seen in the period. */
export function narrowingHint(cells: Readonly<Record<RuleObjectDimension, CellSummary>>): string {
  const found = RULE_USAGE_DIMENSIONS.filter((d) => (cells[d.id].notSeen ?? 0) > 0)
    .map((d) => `${d.label.toLowerCase()} (${countText(cells[d.id].notSeen)}${cells[d.id].atLeast ? "+" : ""} not seen)`);
  return found.length ? `Review ${found.join(", ")}` : "";
}
export function policyRuleRow(rule: OfflineRule): PolicyRuleRow {
  const cells = { source: cellSummary(rule, "source"), destination: cellSummary(rule, "destination"), service: cellSummary(rule, "service") };
  const counts = [cells.source.notSeen, cells.destination.notSeen, cells.service.notSeen].filter((n): n is number => n !== null);
  return { rule, cells, notSeen: counts.length ? counts.reduce((sum, n) => sum + n, 0) : null, hint: narrowingHint(cells) };
}

/**
 * The rule table as CSV: one line per rule, with traffic first, from the stored aggregates only; an unknown count is an empty cell.
 * "Unknown objects by reason" (all of the rule's unknown objects, ROU-4, the screen's own words) and "Snapshot collected"
 * sit just before "Note", so every column that was there before keeps its index and a reader by header name is unaffected;
 * only "Note" moves right by two.
 */
export function policyRulesCsv(result: OfflineAnalysisResult, policyName = ""): string {
  const head = ["Policy", "Period start", "Period end", "Rule number", "Rule name", "Section", "Action", "Traffic", "Flows", "First seen in logs", "Last seen in logs"];
  for (const d of RULE_USAGE_DIMENSIONS) head.push(`${d.label} used`, `${d.label} not seen`, `${d.label} unknown`, `${d.label} not auditable`);
  head.push("Counts are lower bounds", "Rows attributed differently from the lookup engine", "Narrowing hint", "Unknown objects by reason", "Snapshot collected", "Note");
  const rows: string[][] = [head];
  const cell = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? String(value) : "";
  for (const rule of result.rules ?? []) {
    const row = policyRuleRow(rule);
    const line = [policyName, result.periodStart || "UNKNOWN", result.periodEnd || "UNKNOWN", cell(rule.number), rule.name ?? "", rule.sectionName ?? "", rule.action ?? "",
      rule.flowCount > 0 ? "Traffic seen" : NO_TRAFFIC, cell(rule.flowCount), rule.firstTime ?? "", rule.lastTime ?? ""];
    for (const d of RULE_USAGE_DIMENSIONS) { const c = row.cells[d.id]; line.push(cell(c.used), cell(c.notSeen), cell(c.unknown), cell(c.notAuditable)); }
    line.push(RULE_USAGE_DIMENSIONS.some((d) => row.cells[d.id].atLeast) ? "yes" : "", cell(rule.attributionChangedRows), row.hint,
      objectReasonsCellText(objectReasonLines(rule.objectUnknownReasons)), result.collectedAt || "UNKNOWN", (row.notSeen ?? 0) > 0 ? NOT_SEEN_WORDING : "");
    rows.push(line);
  }
  return csvText(rows);
}

function Fact({ label, value, fact, note }: { readonly label: string; readonly value: ReactNode; readonly fact: string; readonly note?: string }) {
  return <Box data-fact={fact} sx={{ minWidth: 150 }}>
    <Typography component="dt" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{label}</Typography>
    <Typography component="dd" sx={{ m: 0, fontVariantNumeric: "tabular-nums" }}>{value}</Typography>
    {note ? <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{note}</Typography> : null}
  </Box>;
}
const withShare = (part: number, whole: number) => { const share = shareText(part, whole); return share ? `${countText(part)} (${share})` : countText(part); };

/** What the file held and how much of it reached a rule: each number once, each reason once. */
function ResultHeader({ result, policyName }: { readonly result: OfflineAnalysisResult; readonly policyName: string }) {
  const flows = result.flowCount ?? 0, attributed = result.attributedFlows ?? 0;
  const unattributed = Math.max(0, flows - attributed);
  const byLog = typeof result.attributedByLogRule === "number" ? Math.min(result.attributedByLogRule, attributed) : null;
  const reasons = [...(result.unknownStats ?? [])].filter((s) => (s.count ?? 0) > 0).sort((a, b) => b.count - a.count);
  const invalid = [...(result.parseStats ?? [])].filter((s) => (s.count ?? 0) > 0).sort((a, b) => b.count - a.count);
  const limits = (result.policyLimitations ?? []).map((l) => l.statReason).filter(Boolean);
  const from = stamp(result.periodStart), to = stamp(result.periodEnd);
  return <Box data-result-header>
    <Typography variant="h6" component="h2">{policyName ? `${policyName} · every rule` : "Every rule of the policy"}</Typography>
    <Typography data-fact="period">{from || to ? `Period covered by the file: ${from || "UNKNOWN"} – ${to || "UNKNOWN"}` : "Period covered by the file: UNKNOWN, the file carries no time column."}</Typography>
    <Stack component="dl" direction="row" flexWrap="wrap" gap={3} aria-label="What the file held" sx={{ my: 2 }}>
      <Fact fact="rows-read" label="Rows read" value={countText(result.rowCount)} />
      <Fact fact="flows" label="Flows in readable rows" value={countText(result.flowCount)} />
      <Fact fact="attributed" label="Attributed to a rule" value={withShare(attributed, flows)} />
      {byLog !== null && <Fact fact="by-log" label="By the rule id in the log" value={withShare(byLog, flows)} />}
      {byLog !== null && <Fact fact="by-engine" label="By the lookup engine" value={withShare(attributed - byLog, flows)} />}
      <Fact fact="unattributed" label="Not attributed" value={withShare(unattributed, flows)} />
      <Fact fact="invalid" label="Rows that could not be read" value={countText(result.invalidRows)} />
    </Stack>
    {reasons.length > 0 && <Box data-fact="unattributed-reasons" sx={{ mb: 1 }}>
      <Typography variant="subtitle2" component="h3">Why flows were not attributed, most frequent first</Typography>
      {reasons.slice(0, TOP_REASONS).map((s) => <Typography key={s.statReason} variant="body2" data-reason={s.statReason}>{flowReasonWords(s.statReason)} {counted(s.count, "flow")}.</Typography>)}
      {reasons.length > TOP_REASONS && <Box component="details"><Box component="summary" sx={{ cursor: "pointer" }}>{counted(reasons.length - TOP_REASONS, "more reason")}</Box>
        {reasons.slice(TOP_REASONS).map((s) => <Typography key={s.statReason} variant="body2" data-reason={s.statReason}>{flowReasonWords(s.statReason)} {counted(s.count, "flow")}.</Typography>)}</Box>}
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>One flow can carry more than one reason, so these counts are not added up.</Typography>
    </Box>}
    {limits.length > 0 && <Box data-fact="policy-limits" sx={{ mb: 1 }}>
      <Typography variant="subtitle2" component="h3">True for all {countText(result.policyLimitedFlows)} flows the lookup engine evaluated</Typography>
      {limits.map((reason) => <Typography key={reason} variant="body2" data-reason={reason}>{flowReasonWords(reason)}</Typography>)}
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>Said once here, not repeated for every rule. Where the log names the rule, the flow is attributed by that rule id all the same.</Typography>
    </Box>}
    {invalid.length > 0 && <Box component="details" data-fact="invalid-reasons" sx={{ mb: 1 }}>
      <Box component="summary" sx={{ cursor: "pointer" }}>Why rows could not be read</Box>
      {invalid.map((s) => <Typography key={s.statReason} variant="body2" data-reason={s.statReason}>{flowReasonWords(s.statReason)} {counted(s.count, "row")}.</Typography>)}
    </Box>}
    <Alert severity="info" data-wording="not-seen" sx={{ my: 1 }}>{NOT_SEEN_WORDING}</Alert>
    {/* The stored snapshot the sample was matched against: its age bounds how far the attribution can be trusted. */}
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" data-evaluated-snapshot="true">
      <Typography>Evaluated against snapshot collected {result.collectedAt ? formatStamp(result.collectedAt) : "UNKNOWN"}</Typography>
      <SnapshotFreshnessChip at={result.collectedAt} now={new Date()} />
    </Stack>
    <Box component="details" data-fact="about" sx={{ my: 1 }}>
      <Box component="summary" sx={{ cursor: "pointer" }}>More about this analysis</Box>
      <Typography variant="body2">Uploaded {stamp(result.createdAt) || "UNKNOWN"} · {result.uploader} · {result.fileName}</Typography>
      {result.attributionNote && <Typography variant="body2">{result.attributionNote}</Typography>}
      {result.limitations && <Typography variant="body2">{result.limitations}</Typography>}
      {result.caution && <Typography variant="body2">{result.caution}</Typography>}
      {result.comparisonEnabled && <Typography variant="body2" data-fact="comparison">Rule id in the log against the lookup engine: {countText(result.agreementCount)} flows agree · {countText(result.disagreementCount)} disagree · {countText(result.comparisonUnknownCount)} could not be compared. {result.comparisonNote}</Typography>}
      {(result.verdictStats ?? []).length > 0 && <Typography variant="body2" data-fact="verdicts">What the lookup engine said: {result.verdictStats.map((s) => `${flowReasonWords(s.statReason).replace(/\.$/, "")}: ${counted(s.count, "flow")}`).join(" · ")}.</Typography>}
    </Box>
  </Box>;
}

/** One rule's objects, cell by cell, with what the analysis knows about the rule's traffic. */
function RuleDetail({ row, result }: { readonly row: PolicyRuleRow; readonly result: OfflineAnalysisResult }) {
  const [show, setShow] = useState<"all" | "notSeen">("all");
  const { rule } = row;
  const usage = Array.isArray(rule.objectUsage) ? rule.objectUsage : null;
  const total = rule.objectStates ? rule.objectStates.used + rule.objectStates.notSeen + rule.objectStates.notAuditable + rule.objectStates.unknown : null;
  const ruleReasons = (rule.unknownStats ?? []).filter((s) => (s.count ?? 0) > 0);
  const objectReasons = objectReasonLines(rule.objectUnknownReasons);
  const unseen = rule.unseenMembers ?? [];
  return <Box data-rule-detail={rule.ruleId}>
    <Typography data-fact="rule-header">Section {rule.sectionName || "UNKNOWN"} · Action {rule.action || "UNKNOWN"}</Typography>
    <Stack component="dl" direction="row" flexWrap="wrap" gap={3} aria-label="This rule in the uploaded period" sx={{ my: 2 }}>
      <Fact fact="rule-flows" label="Flows attributed to this rule" value={countText(rule.flowCount)} />
      <Fact fact="rule-first" label="First seen in logs" value={stamp(rule.firstTime) || "–"} />
      <Fact fact="rule-last" label="Last seen in logs" value={stamp(rule.lastTime) || "–"} />
      {typeof rule.attributionChangedRows === "number" && <Fact fact="rule-changed" label="Rows the log attributed differently" value={countText(rule.attributionChangedRows)}
        note="Rows the rule gained or lost because the log named the rule, against what the lookup engine alone would say." />}
    </Stack>
    {rule.flowCount === 0 && <Typography data-fact="no-traffic">{NO_TRAFFIC}. That does not establish an unused rule: the export covers only what was logged in that period.</Typography>}
    {ruleReasons.length > 0 && <Box data-fact="rule-reasons" sx={{ mb: 1 }}>
      <Typography variant="subtitle2" component="h3">Flows of this rule the lookup engine could not decide on its own</Typography>
      {ruleReasons.map((s) => <Typography key={s.statReason} variant="body2" data-reason={s.statReason}>{flowReasonWords(s.statReason)} {counted(s.count, "flow")}.</Typography>)}
    </Box>}
    <Typography variant="subtitle1" component="h3" sx={{ mt: 2 }}>Objects of the rule</Typography>
    {objectReasons.length > 0 && <Box data-fact="object-unknown-reasons" sx={{ mb: 1 }}>
      <Typography variant="subtitle2" component="h4">Objects of this rule that are unknown, by reason (all of them, not only the list below)</Typography>
      {objectReasons.map((s) => <Typography key={s.reason} variant="body2" data-object-reason={s.reason}>{s.words} {counted(s.count, "object")}.</Typography>)}
    </Box>}
    <StateLegend />
    {usage ? <>
      <ToggleButtonGroup exclusive size="small" value={show} aria-label="Objects shown" onChange={(_e, value: "all" | "notSeen" | null) => { if (value) setShow(value); }}>
        <ToggleButton value="notSeen">Not seen only</ToggleButton>
        <ToggleButton value="all">All</ToggleButton>
      </ToggleButtonGroup>
      {rule.objectUsageTruncated && <Typography variant="body2" role="note" data-fact="truncated" sx={{ mt: 1 }}>
        This list holds {countText(usage.length)} of the rule's {total === null ? "" : `${countText(total)} `}objects, the ones not seen first. The counts on each cell cover all of them. For the complete tree, run a One rule analysis of this rule.</Typography>}
      {RULE_USAGE_DIMENSIONS.map((d) => <DimensionTree key={d.id} label={d.label} notSeenOnly={show === "notSeen"} summary={cellText(row.cells[d.id])}
        entries={treeOrder(usage.filter((e) => e.dimension === d.id))} />)}
    </> : <Box data-fact="members-only">
      <Typography variant="body2">{rule.memberStatus === "RESOLVED" ? NO_RULE_COLUMN : row.cells.source.why}</Typography>
      {rule.memberStatus === "RESOLVED" && (unseen.length === 0 ? <Typography>No member of this rule is marked not seen.</Typography>
        : RULE_USAGE_DIMENSIONS.map((d) => { const members = unseen.filter((m) => m.dimension === d.id); return members.length ? <Box key={d.id} data-dimension={d.id} sx={{ my: 1 }}>
          <Typography variant="subtitle2">{d.label} · {counted(members.length, "member")} not seen</Typography>
          {members.map((m) => <Typography key={m.memberId} variant="body2">{m.name || m.memberId}</Typography>)}</Box> : null; }))}
    </Box>}
    <NarrowingSuggestion rule={rule} />
    {(rule.topObserved ?? []).length > 0 && <Box component="details" sx={{ mt: 1 }}><Box component="summary" sx={{ cursor: "pointer" }}>Most frequent observed values (up to 50)</Box>
      {rule.topObserved.map((value, i) => <Typography key={i} variant="body2">{value.observedSource ? `Source ${value.observedSource}` : value.observedDestination ? `Destination ${value.observedDestination}` : `Service ${value.observedService ?? ""}`}: {counted(value.count, "flow")}</Typography>)}</Box>}
    {(result.limitations || result.caution) && <Typography variant="body2" sx={{ mt: 1, color: m3.onSurfaceVar }}>{[result.limitations, result.caution].filter(Boolean).join(" ")}</Typography>}
  </Box>;
}

const matches = (rule: OfflineRule, term: string) => !term || [String(rule.number ?? ""), rule.name ?? "", rule.sectionName ?? ""].some((text) => text.toLowerCase().includes(term));

export function RuleUsagePolicyResult({ result, policyName = "", openRule, onDelete, onExportAll, busy = false }: {
  readonly result: OfflineAnalysisResult; readonly policyName?: string; readonly openRule: (id: string) => void;
  /** Present only for a role that may delete the stored analysis. */
  readonly onDelete?: () => void;
  /** Every stored figure of the analysis as a flat list, for a reader who wants more than the rule table. */
  readonly onExportAll?: () => void; readonly busy?: boolean;
}) {
  const [search, setSearch] = useState(""), [shown, setShown] = useState<"all" | "notSeen">("all");
  const [offset, setOffset] = useState(0), [idleOffset, setIdleOffset] = useState(0);
  const { id: open, open: setOpen, close: closeDetail } = useDrawerItem("usage_rule");
  const all = useMemo(() => (result.rules ?? []).map(policyRuleRow), [result.rules]);
  const term = search.trim().toLowerCase();
  const found = useMemo(() => all.filter((row) => matches(row.rule, term)), [all, term]);
  const active = useMemo(() => found.filter((row) => row.rule.flowCount > 0 && (shown === "all" || (row.notSeen ?? 0) > 0)), [found, shown]);
  const idle = useMemo(() => found.filter((row) => !(row.rule.flowCount > 0)), [found]);
  const ruleButton = useCallback((row: PolicyRuleRow) => <Box component="button" type="button" aria-label={`Objects of rule ${row.rule.number} ${ruleLabelText(row.rule.name)}`.trim()}
    onClick={(e: { stopPropagation: () => void }) => { e.stopPropagation(); setOpen(row.rule.ruleId); }}
    sx={{ border: 0, background: "none", p: 0, font: "inherit", color: m3.primary, cursor: "pointer", textAlign: "left", maxWidth: "100%", overflow: "hidden", textOverflow: "ellipsis" }}>{ruleLabelText(row.rule.name)}</Box>, []);
  const columns = useMemo<DataColumn<PolicyRuleRow>[]>(() => [
    { key: "number", header: "No.", width: 56, align: "right", render: (row) => row.rule.number, sort: { value: (row) => row.rule.number, kind: "number" } },
    { key: "name", header: "Rule", width: 190, render: ruleButton, title: (row) => ruleLabel(row.rule.number, row.rule.name), sort: { value: (row) => row.rule.name } },
    { key: "flows", header: "Flows", width: 84, align: "right", render: (row) => countText(row.rule.flowCount), sort: { value: (row) => row.rule.flowCount, kind: "number", firstDirection: "desc" } },
    { key: "first", header: "First seen in logs", width: 150, render: (row) => stamp(row.rule.firstTime) || "–", sort: { value: (row) => row.rule.firstTime, kind: "time" } },
    { key: "last", header: "Last seen in logs", width: 150, render: (row) => stamp(row.rule.lastTime) || "–", sort: { value: (row) => row.rule.lastTime, kind: "time", firstDirection: "desc" } },
    ...RULE_USAGE_DIMENSIONS.map((d): DataColumn<PolicyRuleRow> => ({
      key: d.id, header: `${d.label} objects`, width: 180,
      render: (row) => <Box component="span" data-cell={d.id} data-not-seen={row.cells[d.id].notSeen ?? ""}>{cellText(row.cells[d.id])}</Box>,
      title: (row) => [cellText(row.cells[d.id]), row.cells[d.id].why].filter(Boolean).join(". "),
      sort: { value: (row) => row.cells[d.id].notSeen, kind: "number", firstDirection: "desc", words: { asc: "fewest not seen first", desc: "most not seen first" } },
    })),
    // Every column has a width: on a narrow window the table scrolls sideways inside its own frame and no column collapses.
    { key: "hint", header: "Narrowing hint", width: 220, wrap: true, render: (row) => row.hint ? <Box component="span" data-cell="hint">{row.hint}</Box> : "",
      title: (row) => row.hint ? `${row.hint}. ${NOT_SEEN_WORDING}` : undefined },
  ], [ruleButton]);
  const idleColumns = useMemo<DataColumn<PolicyRuleRow>[]>(() => [
    { key: "number", header: "No.", width: 64, align: "right", render: (row) => row.rule.number, sort: { value: (row) => row.rule.number, kind: "number" } },
    { key: "name", header: "Rule", render: ruleButton, title: (row) => ruleLabel(row.rule.number, row.rule.name), sort: { value: (row) => row.rule.name } },
    { key: "section", header: "Section", width: 240, render: (row) => row.rule.sectionName || "UNKNOWN", sort: { value: (row) => row.rule.sectionName } },
    { key: "action", header: "Action", width: 120, render: (row) => row.rule.action || "UNKNOWN", sort: { value: (row) => row.rule.action } },
  ], [ruleButton]);
  const sortColumns = useMemo(() => sortColumnsOf(columns), [columns]);
  const idleSortColumns = useMemo(() => sortColumnsOf(idleColumns), [idleColumns]);
  const toFirst = useCallback(() => setOffset(0), []);
  const idleToFirst = useCallback(() => setIdleOffset(0), []);
  const sort = useTableSort(sortColumns, { onChange: toFirst });
  const idleSort = useTableSort(idleSortColumns, { onChange: idleToFirst });
  const ordered = useMemo(() => sort.apply(active), [sort, active]);
  const idleOrdered = useMemo(() => idleSort.apply(idle), [idleSort, idle]);
  const at = Math.min(offset, Math.max(0, Math.floor((ordered.length - 1) / PAGE) * PAGE));
  const idleAt = Math.min(idleOffset, Math.max(0, Math.floor((idleOrdered.length - 1) / PAGE) * PAGE));
  const applySearch = useCallback((value: string) => { setSearch(value); setOffset(0); setIdleOffset(0); }, []);
  const toolbarFilters = useMemo<ToolbarFilter[]>(() => [{
    id: "shown", label: "Show", kind: "chips", value: shown, defaultValue: "all",
    options: [{ value: "all", label: "All with traffic" }, { value: "notSeen", label: "With objects not seen" }],
    onChange: (value) => { setShown(value === "notSeen" ? "notSeen" : "all"); setOffset(0); },
  }], [shown]);
  const detail = open ? all.find((row) => row.rule.ruleId === open) ?? null : null;
  const withTraffic = all.filter((row) => row.rule.flowCount > 0).length;
  const withNotSeen = all.filter((row) => row.rule.flowCount > 0 && (row.notSeen ?? 0) > 0).length;
  return <Box role="region" aria-label="Whole policy result" data-result-mode="WHOLE_POLICY">
    <ResultHeader result={result} policyName={policyName} />
    <FilterToolbar ariaLabel="Rule filters" search={{ label: "Search rules", placeholder: "Number, name or section", value: search, onChange: applySearch }} filters={toolbarFilters}
      onClearAll={() => { applySearch(""); setShown("all"); setOffset(0); }}
      trailing={<>
        <Button onClick={() => downloadText("rule-object-usage-rules.csv", `\ufeff${policyRulesCsv(result, policyName)}`)} disabled={all.length === 0}>Export rule table CSV</Button>
        {onExportAll && <Button onClick={onExportAll}>Export every figure CSV</Button>}
        {onDelete && <Button disabled={busy} color="error" onClick={onDelete}>Delete stored analysis</Button>}
      </>} />
    <Typography variant="body2" data-fact="rule-counts" sx={{ mb: 1 }}>
      {counted(withTraffic, "rule")} carried traffic in this period, {countText(withNotSeen)} of them with objects that were never seen. {counted(all.length - withTraffic, "rule")} carried none. Choose a rule to see its objects.
    </Typography>
    <DataTable ariaLabel="Rules with traffic" testId="rule-usage-rules" columns={columns} rows={ordered.slice(at, at + PAGE)} rowKey={(row) => row.rule.ruleId} sort={sort}
      onRowClick={(row) => setOpen(row.rule.ruleId)} selectedKey={open}
      emptyText={withTraffic === 0 ? "No rule of this policy carried traffic in the uploaded period." : "No rule matches the search and the filter."}
      page={{ offset: at, size: PAGE, total: ordered.length, onPage: setOffset, noun: "rules" }} />
    <Box component="details" data-no-traffic sx={{ mt: 2 }}>
      <Box component="summary" sx={{ cursor: "pointer", fontWeight: 600 }}>{NO_TRAFFIC} · {counted(idle.length, "rule")}</Box>
      <Typography variant="body2" sx={{ my: 1 }}>These rules were attributed no flow in the uploaded period. That does not establish an unused rule: the export covers only what was logged in that period.</Typography>
      <DataTable ariaLabel="Rules with no traffic in this sample" testId="rule-usage-idle" columns={idleColumns} rows={idleOrdered.slice(idleAt, idleAt + PAGE)} rowKey={(row) => row.rule.ruleId} sort={idleSort}
        onRowClick={(row) => setOpen(row.rule.ruleId)} selectedKey={open} emptyText={term ? "No rule without traffic matches the search." : "Every rule of this policy carried traffic in the uploaded period."}
        page={{ offset: idleAt, size: PAGE, total: idleOrdered.length, onPage: setIdleOffset, noun: "rules" }} />
    </Box>
    <DetailDrawer open={detail !== null} onClose={closeDetail} width="triage" title={detail ? `Rule ${ruleLabel(detail.rule.number, detail.rule.name)}` : ""}
      actions={detail ? <Button size="small" onClick={() => openRule(detail.rule.ruleId)}>Open rule in Policy</Button> : undefined}>
      {detail && <RuleDetail key={detail.rule.ruleId} row={detail} result={result} />}
    </DetailDrawer>
  </Box>;
}
