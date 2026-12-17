import { useCallback, useEffect, useState } from "react";
import { Box, Button, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import { formatCount } from "../../ui-kit/format";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { RADIUS } from "../../theme/tokens";
import {
  TREND_QUEUES,
  getPackageTrend,
  type InsightCountsAnswer,
  type TrendCountStatus,
  type TrendPoint,
  type TrendQueue,
  type TrendSeriesBreak,
} from "./policyInsightTrendApi";

/**
 * Policy Insights S6 (docs/design/POLICY_INSIGHTS_S4_COUNT_STORAGE_CONTRACT_DRAFT_2026_12_16.md, FROZEN, section 10 "S6 -- trend of one
 * package"; design POLICY_INSIGHTS_NEXT_PHASE_DESIGN_2026_12_09.md step S6 "Are we improving"): a collapsed section of the package's
 * Insights tab showing, per card queue, how the stored count moved from collection to collection. Read-only; every number is the
 * count of insights in that queue as counted at that collection (never a live count); every time is the collection time; a count that is
 * missing is UNKNOWN with its reason, never 0; a collection that could not be counted is a labelled gap; no line crosses a gap, an
 * UNKNOWN or a change of thresholds.
 */

export const QUEUE_TITLE: Record<TrendQueue, string> = {
  expired: "Expired or expiring", disabled: "Disabled", shadowed: "Shadowed", unused: "Unused", broad: "Broad scope", reorder: "Reorder & merge",
};
const QUEUE_COUNTS: Record<TrendQueue, string> = {
  expired: "rules whose schedule has ended or ends within the horizon", disabled: "disabled rules", shadowed: "shadowed, conflicting and partly shadowed rules",
  unused: "rules unused for the threshold or with zero hits", broad: "broad-scope findings", reorder: "reorder and merge proposals",
};
const NOT_COUNTED_WORDS: Record<string, string> = {
  COLLECTION_INCOMPLETE: "the collection was incomplete, so it could not be counted",
  ENGINE_FAILED: "counting this collection failed",
};
const UNKNOWN_WORDS: Record<string, string> = {
  NOT_EVALUABLE_FOR_PACKAGE: "not evaluable for the whole package",
  NO_COUNTER_RETURNED: "no hit counter returned",
  COUNT_NOT_STORED: "count not stored",
};
const STATUS_WORDS: Record<TrendCountStatus, string> = {
  CURRENT: "The newest point is this package's current collection.",
  OLDER_COLLECTION: "The current collection of this package is not counted yet; the newest point is an earlier collection.",
  LAST_COLLECTION_INCOMPLETE: "The current collection was incomplete and could not be counted (COLLECTION_INCOMPLETE).",
  COUNT_FAILED: "Counting the current collection failed (ENGINE_FAILED).",
  NOT_COUNTED_YET: "NOT_COUNTED_YET: no collection of this package has been counted yet, so there is no trend to show.",
  NOT_COVERED: "NOT_COVERED: stored counts are kept for Check Point and Palo Alto packages only; this is not a result of nothing found.",
};

/** A point with the break to the point before it (the page boundary included: the server only sees its own page). */
export interface FlatPoint extends TrendPoint { readonly breakBefore: TrendSeriesBreak | null }

/** All loaded pages (newest page first) as one list, oldest first, every threshold change marked as a break. */
export function flattenPages(pages: readonly InsightCountsAnswer[]): FlatPoint[] {
  const out: FlatPoint[] = [];
  for (const page of [...pages].reverse()) {
    for (const point of page.trend?.points ?? []) {
      const previous: FlatPoint | undefined = out[out.length - 1];
      const derived: TrendSeriesBreak | null = previous !== undefined && (previous.unusedDays !== point.unusedDays || previous.expiringHorizonDays !== point.expiringHorizonDays)
        ? {
          breakReason: "THRESHOLDS_CHANGED",
          before: { unusedDays: previous.unusedDays, expiringHorizonDays: previous.expiringHorizonDays },
          after: { unusedDays: point.unusedDays, expiringHorizonDays: point.expiringHorizonDays },
        } : null;
      out.push({ ...point, breakBefore: point.seriesBreak ?? derived });
    }
  }
  return out;
}

export interface ChartMarker { readonly x: number; readonly kind: "gap" | "unknown" | "break"; readonly reason: string }
export interface ChartDot { readonly x: number; readonly y: number; readonly count: number; readonly at: string }
export interface QueueChart { readonly segments: readonly (readonly ChartDot[])[]; readonly markers: readonly ChartMarker[]; readonly max: number }

export const CHART = { width: 320, height: 76, padX: 12, padTop: 12, padBottom: 8 } as const;

/** The count of one queue at one point: a number, or null with the reason word (a gap or a missing count). */
function queueCell(point: TrendPoint, queue: TrendQueue): { count: number | null; reason: string } {
  if (point.countState !== "COUNTED") return { count: null, reason: point.notCountedReason ?? "NOT_COUNTED" };
  const entry = point.queues.find(q => q.findingQueue === queue);
  if (!entry || entry.count === null) return { count: null, reason: entry?.unknownReason ?? "COUNT_NOT_STORED" };
  return { count: entry.count, reason: "" };
}

/** Segments are maximal runs of consecutive counted points with no gap, no UNKNOWN and no threshold change between them. */
export function buildQueueChart(points: readonly FlatPoint[], queue: TrendQueue): QueueChart {
  const counts = points.map(p => queueCell(p, queue).count);
  const max = Math.max(1, ...counts.map(c => c ?? 0));
  const n = points.length;
  const step = n > 1 ? (CHART.width - 2 * CHART.padX) / (n - 1) : 0;
  const xOf = (i: number) => n > 1 ? CHART.padX + i * step : CHART.width / 2;
  const yOf = (count: number) => CHART.height - CHART.padBottom - (count / max) * (CHART.height - CHART.padTop - CHART.padBottom);
  const segments: ChartDot[][] = [];
  const markers: ChartMarker[] = [];
  let run: ChartDot[] | null = null;
  for (let i = 0; i < n; i++) {
    const point = points[i];
    if (point.breakBefore) {
      run = null;
      markers.push({ x: i === 0 ? xOf(0) : (xOf(i - 1) + xOf(i)) / 2, kind: "break", reason: point.breakBefore.breakReason });
    }
    const cell = queueCell(point, queue);
    if (cell.count === null) {
      run = null;
      markers.push({ x: xOf(i), kind: point.countState === "COUNTED" ? "unknown" : "gap", reason: cell.reason });
      continue;
    }
    const dot: ChartDot = { x: xOf(i), y: yOf(cell.count), count: cell.count, at: point.snapshotCollectedAt };
    if (run === null) { run = [dot]; segments.push(run); } else run.push(dot);
  }
  return { segments, markers, max };
}

const valueWord = (cell: { count: number | null; reason: string }) => cell.count === null ? `UNKNOWN (${cell.reason})` : formatCount(cell.count);

function QueueChartView({ queue, points }: { queue: TrendQueue; points: readonly FlatPoint[] }) {
  const chart = buildQueueChart(points, queue);
  const first = points[0], last = points[points.length - 1];
  const label = `${QUEUE_TITLE[queue]}, ${QUEUE_COUNTS[queue]}, as counted at each collection: first value ${valueWord(queueCell(first, queue))} as of ${formatStamp(first.snapshotCollectedAt)}, `
    + `last value ${valueWord(queueCell(last, queue))} as of ${formatStamp(last.snapshotCollectedAt)}, across ${points.length} ${points.length === 1 ? "collection" : "collections"}`
    + `${chart.markers.length > 0 ? `; ${chart.markers.length} ${chart.markers.length === 1 ? "break" : "breaks"} drawn where no count can be joined` : ""}`;
  const base = CHART.height - CHART.padBottom;
  return <Box data-trend-queue={queue} sx={{ minWidth: 0 }}>
    <Typography variant="caption" display="block" sx={{ fontWeight: 600, color: m3.onSurfaceVar }}>{QUEUE_TITLE[queue]}</Typography>
    <svg role="img" aria-label={label} viewBox={`0 0 ${CHART.width} ${CHART.height}`} width="100%" height={CHART.height} data-trend-chart={queue} style={{ display: "block" }}>
      <line x1={CHART.padX} x2={CHART.width - CHART.padX} y1={base} y2={base} stroke={m3.outlineVar} strokeWidth={1} />
      <text x={2} y={CHART.padTop - 2} fontSize={8} fill={m3.onSurfaceVar}>{`max ${formatCount(chart.max)}`}</text>
      {chart.markers.map((m, i) => <g key={`m${i}`} data-trend-marker={m.kind} data-trend-reason={m.reason}>
        <line x1={m.x} x2={m.x} y1={CHART.padTop} y2={base} stroke={m.kind === "break" ? m3.warningInk : m3.outline} strokeWidth={1} strokeDasharray="3 3" />
        <text transform={`translate(${m.x - 2} ${base - 2}) rotate(-90)`} fontSize={7} fill={m.kind === "break" ? m3.warningInk : m3.onSurfaceVar}>{m.reason}</text>
      </g>)}
      {chart.segments.map((segment, i) => <g key={`s${i}`} data-trend-segment>
        {segment.length > 1 && <polyline points={segment.map(d => `${d.x},${d.y}`).join(" ")} fill="none" stroke={m3.primary} strokeWidth={1.5} />}
        {segment.map(d => <circle key={d.at} cx={d.x} cy={d.y} r={2.5} fill={m3.primary}><title>{`${formatCount(d.count)} as counted at the collection of ${formatStamp(d.at)}`}</title></circle>)}
      </g>)}
    </svg>
  </Box>;
}

const thresholdWords = (t: { unusedDays: number; expiringHorizonDays: number }) => `unused after ${t.unusedDays} d · expiring within ${t.expiringHorizonDays} d`;

function PointRows({ point }: { point: FlatPoint }) {
  const cells = TREND_QUEUES.map(queue => ({ queue, cell: queueCell(point, queue) }));
  return <>
    {point.breakBefore && <TableRow data-trend-break={point.breakBefore.breakReason}>
      <TableCell colSpan={2 + TREND_QUEUES.length} sx={{ color: m3.warningInk, fontSize: 12 }}>
        New series from here: {point.breakBefore.breakReason} — the counting thresholds changed from ({thresholdWords(point.breakBefore.before)}) to ({thresholdWords(point.breakBefore.after)}).
        Older collections cannot be recounted, and no line is drawn across this break.
      </TableCell>
    </TableRow>}
    <TableRow data-trend-point={point.snapshotCollectedAt} data-trend-state={point.countState}>
      <TableCell sx={{ whiteSpace: "nowrap" }}>as of {formatStamp(point.snapshotCollectedAt)}</TableCell>
      <TableCell sx={{ fontSize: 12 }}>
        {thresholdWords(point)}
        {!point.underCurrentSettings && <Typography component="span" variant="caption" display="block" sx={{ color: m3.warningInk }}>not the current thresholds</Typography>}
        {point.countedUnderOtherThresholds.length > 0 && <Typography component="span" variant="caption" display="block" data-trend-other-thresholds sx={{ color: m3.onSurfaceVar }}>
          counted under other thresholds: {point.countedUnderOtherThresholds.map(o => `${thresholdWords(o)}${o.countState === "NOT_COUNTED" ? ` (NOT_COUNTED, ${o.notCountedReason ?? "UNKNOWN"})` : ""}`).join(" | ")}
        </Typography>}
      </TableCell>
      {point.countState !== "COUNTED"
        ? <TableCell colSpan={TREND_QUEUES.length} data-trend-gap={point.notCountedReason ?? "NOT_COUNTED"} sx={{ color: m3.onSurfaceVar, fontSize: 12 }}>
          NOT_COUNTED · {point.notCountedReason ?? "UNKNOWN"}: {NOT_COUNTED_WORDS[point.notCountedReason ?? ""] ?? "this collection could not be counted"}. No count is shown for it; it is not zero.
        </TableCell>
        : cells.map(({ queue, cell }) => <TableCell key={queue} align="right" data-trend-cell={queue} sx={{ fontVariantNumeric: "tabular-nums" }}>
          {cell.count === null
            ? <Box component="span" data-trend-unknown={cell.reason} title={UNKNOWN_WORDS[cell.reason] ?? cell.reason}>
              <b>UNKNOWN</b><Typography component="span" variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{UNKNOWN_WORDS[cell.reason] ?? cell.reason}</Typography>
            </Box>
            : formatCount(cell.count)}
        </TableCell>)}
    </TableRow>
  </>;
}

/** The "+N earlier" label: the number of earlier collections the server found, "or more" when it stopped counting. */
export const earlierLabel = (collections: number, capped: boolean) => `+${formatCount(collections)}${capped ? " or more" : ""} earlier`;

/** The trend section of one package's Insights tab (collapsed; loads the stored counts when first opened). */
export function PolicyInsightTrend({ policy }: { policy: string }) {
  const [open, setOpen] = useState(false);
  const [pages, setPages] = useState<InsightCountsAnswer[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [revision, setRevision] = useState(0);

  useEffect(() => { setPages([]); setError(""); }, [policy]);
  useEffect(() => {
    if (!open || pages.length > 0) return;
    let active = true;
    setLoading(true); setError("");
    getPackageTrend(policy).then(answer => { if (active) setPages([answer]); })
      .catch(() => { if (active) setError("The trend could not be loaded. Nothing is shown in its place; this is not a result of no change."); })
      .finally(() => setLoading(false));
    return () => { active = false; };
  }, [open, policy, pages.length, revision]);

  const oldest = pages[pages.length - 1];
  const loadEarlier = useCallback(() => {
    if (!oldest?.nextBefore) return;
    setLoading(true); setError("");
    getPackageTrend(policy, oldest.nextBefore).then(answer => setPages(current => [...current, answer]))
      .catch(() => setError("The earlier collections could not be loaded."))
      .finally(() => setLoading(false));
  }, [policy, oldest]);

  const newest = pages[0];
  const points = flattenPages(pages);
  const status = newest?.countStatus;
  const newestPoint = points[points.length - 1];

  return <Box component="section" aria-label="Trend over collections" data-insight-trend
    sx={{ my: 2, border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, bgcolor: m3.scLowest }}>
    <Button type="button" aria-expanded={open} onClick={() => setOpen(o => !o)} sx={{ width: "100%", justifyContent: "flex-start", textTransform: "none", fontWeight: 600, p: 1.25 }}>
      {open ? "▾" : "▸"} Trend over collections
    </Button>
    {open && <Box sx={{ p: 1.5, pt: 0 }}>
      <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mb: 1 }}>
        Each number is the count of insights in that queue, as counted at that collection of this package (stored counts, not a live count). Oldest collection first.
      </Typography>
      {loading && pages.length === 0 && <Typography role="status">Loading the trend…</Typography>}
      {error && <Box role="alert" sx={{ my: 1 }}>{error}{pages.length === 0 && <Button size="small" onClick={() => setRevision(r => r + 1)}>Retry</Button>}</Box>}
      {newest && status && (status === "NOT_COUNTED_YET" || status === "NOT_COVERED" || points.length === 0)
        && <Typography role="status" data-trend-empty={status} sx={{ my: 1 }}>
          {status === "NOT_COUNTED_YET" || status === "NOT_COVERED" ? STATUS_WORDS[status]
            : "No collection of this package has a count under the current counting definition, so there is no trend to show."}
          {" "}Nothing is drawn: an empty chart would read as no insights, and that is not known.
        </Typography>}
      {newest && points.length > 0 && <>
        <Typography variant="body2" data-trend-newest sx={{ mb: 0.5 }}>
          Newest point: as of {formatStamp(newestPoint.snapshotCollectedAt)} — {relativeAge(newestPoint.snapshotCollectedAt, new Date())}, the age of that collection.
          {status ? ` ${STATUS_WORDS[status]}` : ""}
        </Typography>
        <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mb: 1 }}>
          {points.length} {points.length === 1 ? "collection" : "collections"} shown, each counted once under its thresholds; the current thresholds are{" "}
          {newest.unusedDays !== undefined && newest.expiringHorizonDays !== undefined ? thresholdWords({ unusedDays: newest.unusedDays, expiringHorizonDays: newest.expiringHorizonDays }) : "UNKNOWN"}.
          {newest.trend && newest.trend.earlierDefinitionVersionHeaders > 0
            && ` ${formatCount(newest.trend.earlierDefinitionVersionHeaders)} earlier ${newest.trend.earlierDefinitionVersionHeaders === 1 ? "count was" : "counts were"} made under an older counting definition and ${newest.trend.earlierDefinitionVersionHeaders === 1 ? "is" : "are"} not joined into this trend.`}
        </Typography>
        {oldest?.moreEarlier && oldest.nextBefore && oldest.trend && <Button size="small" variant="outlined" disabled={loading} onClick={loadEarlier} data-trend-earlier
          title="Load the next page of earlier collections" sx={{ mb: 1, textTransform: "none" }}>
          {earlierLabel(oldest.trend.earlierCollections, oldest.trend.earlierCapped)}
        </Button>}
        <Box sx={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 1.5, mb: 1.5 }}>
          {TREND_QUEUES.map(queue => <QueueChartView key={queue} queue={queue} points={points} />)}
        </Box>
        <Box sx={{ overflowX: "auto" }}>
          <Table size="small" aria-label="Insights per queue at each collection">
            <TableHead>
              <TableRow>
                <TableCell>Collection</TableCell>
                <TableCell>Thresholds counted under</TableCell>
                {TREND_QUEUES.map(queue => <TableCell key={queue} align="right" title={`Insights in this queue, as counted at that collection: ${QUEUE_COUNTS[queue]}`}>{QUEUE_TITLE[queue]}</TableCell>)}
              </TableRow>
            </TableHead>
            <TableBody>
              {points.map(point => <PointRows key={point.snapshotCollectedAt} point={point} />)}
            </TableBody>
          </Table>
        </Box>
      </>}
    </Box>}
  </Box>;
}
