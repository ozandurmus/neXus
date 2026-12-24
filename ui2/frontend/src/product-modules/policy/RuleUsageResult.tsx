import { useMemo, useState, type ReactNode } from "react";
import { INSIGHTS_FOR_THIS_RULE, insightsLink } from "./policyInsightsDeepLink";
import { Alert, Box, Button, Stack, Table, TableBody, TableCell, TableHead, TableRow, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";

import type { OfflineAnalysisResult, OfflineRule, RuleObjectDimension, RuleObjectUsage } from "../../auth/adminApi";
import { StatusPill } from "../../ui-kit/StatusPill";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { csvText } from "./offlineCsv";
import { STATE_ORDER, flowReasonWords, objectReasonWords, stateWords } from "./ruleUsageWords";
import { SnapshotFreshnessChip } from "./PolicyRuleViewer";
import { ruleLabel, ruleLabelParts } from "./ruleLabel";

/**
 * The one-rule result of Rule object usage (RULE_OBJECT_USAGE_CONTRACT.md, section 5). The operator's question is "which
 * of this rule's objects carried traffic, and which never did?", so the screen is the rule, what the file covered, and
 * the rule's three cells as trees with one state per object. Everything here is read from the stored aggregates: no
 * value is unmasked, matched or recounted in the browser.
 */

/** The fixed wording of the contract, shown on every result and carried by every exported "not seen" row. */
export const NOT_SEEN_WORDING = "Not seen in the uploaded period. This is not proof that the object is unused: the export covers only what was logged in that period.";

export const RULE_USAGE_DIMENSIONS: readonly { readonly id: RuleObjectDimension; readonly label: string }[] = [
  { id: "source", label: "Source" }, { id: "destination", label: "Destination" }, { id: "service", label: "Service" },
];

const pillOf = stateWords;
/** A state that is a judgement about traffic; the other two say why no judgement was possible. */
const judged = (state: string) => state === "USED" || state === "NOT_SEEN";
/** NOT_AUDITABLE and UNKNOWN always say why (ROU-3); a missing reason is said, never left blank. */
export const usageReason = (entry: RuleObjectUsage) => judged(entry.state) ? "" : (entry.reason?.trim() || "No reason was given by the server.");
/** The same reason as the screen says it, in a sentence; the export keeps the server's own phrase. */
export const usageReasonWords = (entry: RuleObjectUsage) => judged(entry.state) ? "" : objectReasonWords(entry.reason);

/** Every state with the one line that explains it; shown beside every object list. */
export function StateLegend() {
  return <Box component="dl" aria-label="What the states mean" data-state-legend sx={{ m: 0, my: 1, display: "grid", gridTemplateColumns: "max-content 1fr", columnGap: 1.5, rowGap: 0.5, alignItems: "center" }}>
    {STATE_ORDER.map((state) => {
      const words = stateWords(state);
      return <Box key={state} sx={{ display: "contents" }} data-legend={state}>
        <Box component="dt"><StatusPill dense tone={words.tone} word={words.word} /></Box>
        <Typography component="dd" variant="body2" sx={{ m: 0, color: m3.onSurfaceVar }}>{words.explain}</Typography>
      </Box>;
    })}
  </Box>;
}

/**
 * A list that is not in tree order (the capped list of a whole-policy rule is ordered by state) put back into tree order
 * by its parent links, depth recounted from what the list holds. A member whose group is not in the list starts at the
 * left edge and keeps its parent link, so the tree can say it sits inside a group.
 */
export function treeOrder(entries: readonly RuleObjectUsage[]): RuleObjectUsage[] {
  const out: RuleObjectUsage[] = [];
  const placed = new Set<number>();
  const ids = new Set(entries.map((e) => e.objectId));
  const visit = (index: number, depth: number, path: ReadonlySet<string>) => {
    placed.add(index);
    const entry = entries[index];
    out.push({ ...entry, depth });
    if (path.has(entry.objectId)) return;
    const below = new Set(path).add(entry.objectId);
    const seen = new Set<string>();
    entries.forEach((child, at) => {
      // One instance of a group takes one instance of each member; a second instance of the group takes the next.
      if (placed.has(at) || child.parentId !== entry.objectId || seen.has(child.objectId)) return;
      seen.add(child.objectId);
      visit(at, depth + 1, below);
    });
  };
  entries.forEach((entry, index) => { if (!placed.has(index) && (!entry.parentId || !ids.has(entry.parentId))) visit(index, 0, new Set()); });
  entries.forEach((_entry, index) => { if (!placed.has(index)) visit(index, 0, new Set()); });
  return out;
}

/** Both values or none: one without the other is treated as absent, and only a USED entry can carry them. */
const seenTimes = (entry: RuleObjectUsage): { readonly first: string; readonly last: string } | null => {
  const first = typeof entry.firstSeen === "string" ? entry.firstSeen.trim() : "";
  const last = typeof entry.lastSeen === "string" ? entry.lastSeen.trim() : "";
  return entry.state === "USED" && first && last ? { first, last } : null;
};
/** One time as the screen shows it: UTC through the shared helper, or as received with UNKNOWN when it is not a time. */
const seenStamp = (value: string) => Number.isNaN(new Date(value).getTime()) ? `${value} UNKNOWN` : formatStamp(value);
/** The "Seen" cell: what the file says, never the period bounds, never a blank. */
export function seenText(entry: RuleObjectUsage): string {
  if (entry.state !== "USED") return "-";
  const times = seenTimes(entry);
  return times ? `${seenStamp(times.first)} -> ${seenStamp(times.last)}` : "no time in the file";
}

const number = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? value.toLocaleString("en-US") : "UNKNOWN";
const ROW_STEP = 200;

/** The sentence the "Logging coverage" column always holds: the screen's own words, because no export proves coverage. */
export const LOGGING_COVERAGE_UNKNOWN = "UNKNOWN: the export does not say";
/** A count for a CSV cell: a plain number, or UNKNOWN where the screen prints UNKNOWN. */
const csvCount = (value: number | null | undefined) => typeof value === "number" && Number.isFinite(value) ? String(value) : "UNKNOWN";

/**
 * The object list as CSV: one line per object or member, in tree order, from the stored aggregates only. The rule summary
 * the screen prints (contract section 5) is repeated on every line, because a flat file has no header block; a rule with no
 * object lines still writes one line, with the object cells and State empty, so the summary is never lost. The set-aside
 * count the lookup engine would give this rule is an empty cell when the analysis does not hold it (the screen prints nothing
 * then); every other summary count is UNKNOWN when absent, as on the screen.
 */
export function ruleUsageCsv(result: OfflineAnalysisResult): string {
  const rule = result.rules[0];
  const rows: string[][] = [["Rule number", "Rule name", "Period start", "Period end", "Dimension", "Object", "Object id", "Parent id", "Depth", "State", "Flows", "First seen", "Last seen", "Reason", "Note",
    "Rows read", "Flows attributed to this rule", "Rows set aside for other rules", "Set aside rows the lookup engine would give this rule", "Unknown flows", "Invalid rows", "Snapshot collected", "Logging coverage"]];
  if (!rule) return csvText(rows);
  const unknownFlows = (result.unknownStats ?? []).reduce((sum, stat) => sum + (stat.count ?? 0), 0);
  const summary = [csvCount(result.rowCount), csvCount(rule.flowCount), csvCount(result.otherRuleRows),
    typeof result.otherRuleRowsEngineThisRule === "number" && Number.isFinite(result.otherRuleRowsEngineThisRule) ? String(result.otherRuleRowsEngineThisRule) : "",
    String(unknownFlows), csvCount(result.invalidRows), result.collectedAt || "UNKNOWN", LOGGING_COVERAGE_UNKNOWN];
  const head = [String(rule.number ?? ""), rule.name ?? "", result.periodStart || "UNKNOWN", result.periodEnd || "UNKNOWN"];
  const usage = rule.objectUsage ?? [];
  if (usage.length === 0) rows.push([...head, ...Array<string>(11).fill(""), ...summary]);
  for (const entry of usage) {
    const times = seenTimes(entry);
    rows.push([...head, entry.dimension, entry.name ?? "", entry.objectId ?? "",
      entry.parentId ?? "", String(entry.depth ?? 0), entry.state, judged(entry.state) ? String(entry.flowCount ?? 0) : "", times?.first ?? "", times?.last ?? "", usageReason(entry), entry.state === "NOT_SEEN" ? NOT_SEEN_WORDING : "", ...summary]);
  }
  return csvText(rows);
}

interface TreeRow { readonly entry: RuleObjectUsage; readonly index: number; readonly ancestors: readonly number[]; readonly hasChildren: boolean; readonly holdsNotSeen: boolean }

/** The server's list is already in tree order; depth alone gives each row its ancestors, so a repeated object stays unambiguous. */
function treeOf(entries: readonly RuleObjectUsage[]): TreeRow[] {
  const stack: number[] = [];
  const rows = entries.map((entry, index) => {
    const depth = Math.max(0, entry.depth ?? 0);
    while (stack.length > 0 && Math.max(0, entries[stack[stack.length - 1]].depth ?? 0) >= depth) stack.pop();
    const ancestors = [...stack];
    stack.push(index);
    return { entry, index, ancestors, hasChildren: false, holdsNotSeen: entry.state === "NOT_SEEN" };
  });
  for (const row of rows) {
    for (const ancestor of row.ancestors) {
      rows[ancestor] = { ...rows[ancestor], hasChildren: true, holdsNotSeen: rows[ancestor].holdsNotSeen || row.entry.state === "NOT_SEEN" };
    }
  }
  return rows;
}

const distinct = (entries: readonly RuleObjectUsage[], test: (entry: RuleObjectUsage) => boolean) => new Set(entries.filter(test).map((e) => e.objectId)).size;

function Count({ label, value, fact }: { readonly label: string; readonly value: ReactNode; readonly fact: string }) {
  return <Box data-fact={fact} sx={{ minWidth: 150 }}>
    <Typography component="dt" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>{label}</Typography>
    <Typography component="dd" sx={{ m: 0, fontVariantNumeric: "tabular-nums" }}>{value}</Typography>
  </Box>;
}

export function DimensionTree({ label, entries, notSeenOnly, summary }: {
  readonly label: string; readonly entries: readonly RuleObjectUsage[]; readonly notSeenOnly: boolean;
  /** The line after the label when the caller holds better counts than the list (a capped list). */
  readonly summary?: string;
}) {
  const rows = useMemo(() => treeOf(entries), [entries]);
  const [closed, setClosed] = useState<ReadonlySet<number>>(new Set());
  const [limit, setLimit] = useState(ROW_STEP);
  const notSeen = distinct(entries, (e) => e.state === "NOT_SEEN");
  const visible = rows.filter((row) => (!notSeenOnly || row.holdsNotSeen) && !row.ancestors.some((a) => closed.has(a)));
  const toggle = (index: number) => setClosed((current) => { const next = new Set(current); if (!next.delete(index)) next.add(index); return next; });
  return <Box component="details" open data-dimension={label.toLowerCase()} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, my: 1 }}>
    <Box component="summary" sx={{ px: 2, py: 1, cursor: "pointer", fontWeight: 600 }}>
      {label} · {summary ?? `${entries.length === 1 ? "1 object" : `${number(entries.length)} objects`} · ${number(notSeen)} not seen`}
    </Box>
    {entries.length === 0 ? <Typography sx={{ px: 2, pb: 1.5 }}>The analysis lists no {label.toLowerCase()} object for this rule.</Typography>
      : visible.length === 0 ? <Typography sx={{ px: 2, pb: 1.5 }}>No {label.toLowerCase()} object is marked not seen.</Typography>
      : <Box sx={{ overflowX: "auto" }}>
        <Table size="small" aria-label={`${label} objects`}>
          <TableHead><TableRow><TableCell>Object</TableCell><TableCell>State</TableCell><TableCell align="right">Flows</TableCell><TableCell>Seen</TableCell><TableCell>Why</TableCell></TableRow></TableHead>
          <TableBody>
            {visible.slice(0, limit).map(({ entry, index, hasChildren, holdsNotSeen }) => {
              const pill = pillOf(entry.state);
              const open = !closed.has(index);
              // Under "Not seen only" a group that is itself used stays as the path to its unseen member, quietly.
              const context = notSeenOnly && entry.state !== "NOT_SEEN" && holdsNotSeen;
              return <TableRow key={index} data-state={entry.state} data-object={entry.objectId} sx={{ opacity: context ? 0.7 : 1 }}>
                <TableCell sx={{ pl: 2 + Math.min(Math.max(0, entry.depth ?? 0), 12) * 2.5 }}>
                  <Stack direction="row" alignItems="center" gap={0.5}>
                    {hasChildren
                      ? <Box component="button" type="button" aria-expanded={open} aria-label={`${open ? "Collapse" : "Expand"} ${entry.name}`} onClick={() => toggle(index)}
                          sx={{ border: 0, background: "none", cursor: "pointer", width: 20, p: 0, color: "inherit", font: "inherit" }}>{open ? "▾" : "▸"}</Box>
                      : <Box component="span" sx={{ width: 20 }} />}
                    <Box component="span" sx={{ overflowWrap: "anywhere" }}>{entry.name || entry.objectId}</Box>
                    {(entry.depth ?? 0) === 0 && entry.parentId ? <Box component="span" data-in-group sx={{ color: m3.onSurfaceVar, fontSize: "0.75rem" }}>· member of a group</Box> : null}
                  </Stack>
                </TableCell>
                <TableCell><StatusPill dense tone={pill.tone} word={pill.word} /></TableCell>
                <TableCell align="right" sx={{ fontVariantNumeric: "tabular-nums" }}>{judged(entry.state) ? number(entry.flowCount ?? 0) : "—"}</TableCell>
                <TableCell data-cell="seen" sx={{ fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>{seenText(entry)}</TableCell>
                <TableCell data-cell="why">{usageReasonWords(entry)}</TableCell>
              </TableRow>;
            })}
          </TableBody>
        </Table>
        {visible.length > limit && <Button onClick={() => setLimit((n) => n + ROW_STEP)}>Show {Math.min(ROW_STEP, visible.length - limit)} more of {number(visible.length - limit)}</Button>}
      </Box>}
  </Box>;
}

/** The warning of a suggestion whose separate lists are not proven to open observed combinations only. */
export const UNOBSERVED_LISTS_WARNING = "Warning: one rule made from these lists may also allow combinations of source, destination and service that were never seen in the logs. The lists do not say which of them were used together.";
/** An analysis stored before the flag existed warns too. */
export const listsMayAllowUnobserved = (narrowing: OfflineRule["narrowing"] | undefined): boolean =>
  narrowing?.memberStatus === "RESOLVED" && narrowing.mayAllowUnobserved !== false;

/** Today's narrowing suggestion for one rule; the whole-policy view and the one-rule tightening summary both show it. */
export function NarrowingSuggestion({ rule }: { readonly rule: OfflineRule }) {
  const narrowing = rule.narrowing ?? {};
  if (!narrowing.memberStatus) return null;
  return <><Typography variant="subtitle2">Narrowing suggestion</Typography>{narrowing.memberStatus === "UNKNOWN" ? <Typography>UNKNOWN: {narrowing.suggestionNote}</Typography> : <>
    <Table size="small" aria-label={`Narrowing for rule ${rule.number}`}><TableHead><TableRow><TableCell>Observed sources</TableCell><TableCell>Observed destinations</TableCell><TableCell>Observed services</TableCell></TableRow></TableHead><TableBody><TableRow>
      <TableCell>{narrowing.observedSource?.join(", ")}</TableCell><TableCell>{narrowing.observedDestination?.join(", ")}</TableCell><TableCell>{narrowing.observedService?.join(", ")}</TableCell>
    </TableRow></TableBody></Table>
    <Typography>Coverage: {narrowing.coveragePercent}% of {narrowing.coveredFlows} attributed flows. Preserve the existing action, zones, application and placement constraints.</Typography>
    {listsMayAllowUnobserved(narrowing) && <Alert severity="warning">{UNOBSERVED_LISTS_WARNING}</Alert>}
    <Typography>{narrowing.caution}</Typography>
  </>}</>;
}

export function RuleUsageResult({ result, openRule, onExport, onDelete, busy = false }: {
  readonly result: OfflineAnalysisResult; readonly openRule: (id: string) => void; readonly onExport: () => void;
  /** Present only for a role that may delete the stored analysis. */
  readonly onDelete?: () => void; readonly busy?: boolean;
}) {
  const [show, setShow] = useState<"all" | "notSeen">("all");
  const rule = result.rules[0];
  const usage = rule?.objectUsage ?? [];
  const unknownFlows = (result.unknownStats ?? []).reduce((sum, stat) => sum + (stat.count ?? 0), 0);
  const notJudged = distinct(usage, (e) => !judged(e.state));
  const perDimension = RULE_USAGE_DIMENSIONS.map((d) => ({ ...d, entries: usage.filter((e) => e.dimension === d.id) }));
  const notSeenTotal = distinct(usage, (e) => e.state === "NOT_SEEN");
  if (!rule) {
    return <Alert severity="warning">This stored analysis names rule {result.ruleId || "UNKNOWN"} but holds no result for it. Nothing can be said about its objects.</Alert>;
  }
  return <Box role="region" aria-label="Rule object usage result" data-result-mode="ONE_RULE">
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="baseline">
      <Typography variant="h6" component="h2">Rule {ruleLabel(rule.number, rule.name)}</Typography>
      <Button size="small" onClick={() => openRule(rule.ruleId)}>Open rule in Policy</Button>
      {result.policyId && rule.ruleId && <Button size="small" component="a" href={insightsLink(result.policyId, { ruleKey: rule.ruleId })}>{INSIGHTS_FOR_THIS_RULE}</Button>}
    </Stack>
    <Typography data-fact="rule-header">Section {rule.sectionName || "UNKNOWN"} · Action {rule.action || "UNKNOWN"}</Typography>
    <Typography data-fact="period">Period covered by the file: {result.periodStart || "UNKNOWN"} – {result.periodEnd || "UNKNOWN"}</Typography>
    <Typography data-fact="log-coverage">Whether logging covered the whole period is UNKNOWN: the export does not say.</Typography>
    {/* The stored snapshot the sample was matched against: its age bounds how far the attribution can be trusted. */}
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" data-evaluated-snapshot="true">
      <Typography>Evaluated against snapshot collected {result.collectedAt ? formatStamp(result.collectedAt) : "UNKNOWN"}</Typography>
      <SnapshotFreshnessChip at={result.collectedAt} now={new Date()} />
    </Stack>
    <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>Uploaded {result.createdAt} · {result.uploader} · {result.fileName}</Typography>

    <Stack component="dl" direction="row" flexWrap="wrap" gap={3} aria-label="What the file held" sx={{ my: 2 }}>
      <Count fact="rows-read" label="Rows read" value={number(result.rowCount)} />
      <Count fact="attributed" label="Flows attributed to this rule" value={number(rule.flowCount)} />
      <Count fact="set-aside" label="Rows set aside for other rules" value={number(result.otherRuleRows)} />
      <Count fact="unknown" label="Unknown flows" value={number(unknownFlows)} />
      <Count fact="invalid" label="Invalid rows" value={number(result.invalidRows)} />
    </Stack>
    {/* ROU-10: only when the lookup engine would have given some of the set-aside rows to this rule. */}
    {typeof result.otherRuleRowsEngineThisRule === "number" && result.otherRuleRowsEngineThisRule > 0 && <Typography data-fact="set-aside-engine-own" variant="body2" sx={{ mb: 2 }}>
      Rows set aside for other rules, of which {number(result.otherRuleRowsEngineThisRule)} the lookup engine would give to this rule: the objects those rows could have hit read UNKNOWN, not Not seen.
    </Typography>}
    {(unknownFlows > 0 || result.invalidRows > 0) && <Box component="details" sx={{ mb: 2 }}>
      <Box component="summary" sx={{ cursor: "pointer" }}>Why rows were unknown or invalid</Box>
      {([["Unknown (flows)", result.unknownStats], ["Invalid (rows)", result.parseStats]] as const).map(([label, stats]) => <Box key={label} sx={{ mt: 1 }}>
        <Typography variant="subtitle2">{label}</Typography>
        {(stats ?? []).length ? stats.map((s) => <Typography key={s.statReason} data-reason={s.statReason}>{flowReasonWords(s.statReason)} {number(s.count)}</Typography>) : <Typography>None</Typography>}
      </Box>)}
    </Box>}
    {result.comparisonEnabled && <Typography variant="body2">Log rule identity against the lookup engine: {number(result.agreementCount)} agree · {number(result.disagreementCount)} disagree · {number(result.comparisonUnknownCount)} UNKNOWN. {result.comparisonNote}</Typography>}

    <Alert severity="info" data-wording="not-seen" sx={{ my: 2 }}>{NOT_SEEN_WORDING}</Alert>
    <StateLegend />

    <Box component="section" aria-label="Tightening summary" sx={{ my: 2 }}>
      <Typography variant="subtitle1" component="h3">Tightening summary</Typography>
      {usage.length === 0 ? <Typography>This analysis holds no object list for the rule, so no object can be called used or not seen.</Typography>
        : notSeenTotal === 0 ? <Typography>No object of this rule is marked not seen in the uploaded period.</Typography>
        : <Typography data-fact="not-seen-summary">Not seen in the uploaded period: {perDimension.map((d) => `${d.label.toLowerCase()} ${number(distinct(d.entries, (e) => e.state === "NOT_SEEN"))}`).join(" · ")}. These are the candidates to review, not a removal list.</Typography>}
      {notJudged > 0 && <Typography variant="body2" data-fact="not-judged">{notJudged === 1 ? "1 object" : `${number(notJudged)} objects`} could not be judged (not auditable or UNKNOWN); each says why under All, and none is counted as not seen.</Typography>}
      <NarrowingSuggestion rule={rule} />
    </Box>

    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mt: 2 }}>
      <ToggleButtonGroup exclusive size="small" value={show} aria-label="Objects shown" onChange={(_e, value: "all" | "notSeen" | null) => { if (value) setShow(value); }}>
        <ToggleButton value="notSeen">Not seen only</ToggleButton>
        <ToggleButton value="all">All</ToggleButton>
      </ToggleButtonGroup>
      <Button onClick={onExport} disabled={usage.length === 0}>Export object list CSV</Button>
      {onDelete && <Button disabled={busy} color="error" onClick={onDelete}>Delete stored analysis</Button>}
    </Stack>
    {perDimension.map((d) => <DimensionTree key={d.id} label={d.label} entries={d.entries} notSeenOnly={show === "notSeen"} />)}
    {(result.limitations || result.caution) && <Typography variant="body2" sx={{ mt: 1, color: m3.onSurfaceVar }}>{[result.limitations, result.caution].filter(Boolean).join(" ")}</Typography>}
  </Box>;
}
