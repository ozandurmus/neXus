import { Box, Chip, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { DEFAULT_EXPIRING_HORIZON_DAYS, expiringHorizonDays, horizonDaysWords } from "../../auth/policyScheduleSettingsApi";
import type { PolicyHygieneSummary, PolicyHygieneSummaryRow } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { plural } from "../../ui-kit/plural";
import { m3 } from "../../theme/m3Theme";
import { OPEN_IN_INSIGHTS, fleetCountCell } from "./policyInsightsDeepLink";
import type { ActionQueueSlug } from "./policyInsightActions";

export type HaPairOutcome = "SAME" | "HA_POLICY_DIVERGENT" | "UNKNOWN";

/** The "expired" count split in two (one rule once): schedule ended, and schedule ends within the expiring horizon; `asOf` is the instant the analysis ran, `expiringHorizonDays` the horizon (days) it used (14 when an older answer does not say). */
export type ExpiredDetail = { readonly ended: number; readonly expiring: number; readonly asOf?: string | null; readonly expiringHorizonDays?: number };

export type PolicyHygieneSummaryRowWithHa = PolicyHygieneSummaryRow & {
  readonly expiredDetail?: ExpiredDetail;
  readonly pairRef?: string;
  readonly haContext?: string;
  readonly haOutcome?: HaPairOutcome;
  readonly haReason?: string | null;
};

export type PolicyHygieneSummaryWithHa = Omit<PolicyHygieneSummary, "containers"> & {
  readonly containers: readonly PolicyHygieneSummaryRowWithHa[];
  readonly haPairsCountedOnce?: number;
  readonly haPairsDivergent?: number;
  readonly haPairsUnknown?: number;
  readonly expiredDetailTotals?: ExpiredDetail;
};

/** The counted classes in display order; UNKNOWN is its own column and is never folded into a clean count. */
export const HYGIENE_SUMMARY_COLUMNS: readonly (readonly [string, string])[] = [
  ["shadowed", "Shadowed"], ["conflict", "Conflicting"], ["disabled", "Disabled"], ["unused", "Unused"], ["expired", "Expired or expiring"], ["broad", "Broad"], ["unknown", "UNKNOWN"],
];

/** Hover text per class key (kept out of the `[key, label]` tuples): the column header names both facts; each cell then splits its number (see `expiredSplit`). */
export const hygieneSummaryColumnTitles = (horizonDays: number = DEFAULT_EXPIRING_HORIZON_DAYS): Readonly<Record<string, string>> => ({
  expired: `Rules whose stored schedule has ended, and rules whose schedule ends within ${horizonDaysWords(horizonDays)}. A rule counted here may still be active.`,
});
export const HYGIENE_SUMMARY_COLUMN_TITLES: Readonly<Record<string, string>> = hygieneSummaryColumnTitles();

const isCount = (n: unknown): n is number => typeof n === "number" && Number.isFinite(n) && n >= 0;

/** "N ended · M ending soon" and its hover text; null when the answer carries no usable split (an older answer): nothing is invented, no "0 ended". */
export function expiredSplit(detail: ExpiredDetail | undefined): { readonly text: string; readonly title: string } | null {
  if (!detail || !isCount(detail.ended) || !isCount(detail.expiring)) return null;
  const asOf = detail.asOf ? `as of ${formatStamp(detail.asOf)}` : "as of UNKNOWN";
  return {
    text: `${detail.ended} ended · ${detail.expiring} ending soon`,
    title: `The first number counts rules whose stored schedule has ended (an UNKNOWN time zone counts as ended only after the 26 hour margin of the schedule evaluation); the second counts rules whose schedule ends within ${horizonDaysWords(expiringHorizonDays(detail))}; ${asOf}. The analysis is reused while the snapshots are unchanged, so it can be older than now.`,
  };
}

/** The classes whose count opens the matching Insights queue of the package (design 2026-11-24 section 8). */
const INSIGHT_QUEUES: Readonly<Record<string, ActionQueueSlug>> = { expired: "expired", disabled: "disabled", shadowed: "shadowed", unused: "unused" };

/** A count of a class that has an Insights queue: a link when the container is one package and the count is known, plain text otherwise. */
function CountLink({ count, queue, policyId, label }: { readonly count: number | undefined; readonly queue: ActionQueueSlug; readonly policyId: string | null; readonly label: string }) {
  const cell = fleetCountCell(count, queue, policyId);
  if (!cell.href) return <span title={cell.reason}>{cell.text}</span>;
  return <a href={cell.href} onClick={event => event.stopPropagation()} aria-label={`${cell.text} ${label}: ${OPEN_IN_INSIGHTS}`} title={OPEN_IN_INSIGHTS}
    style={{ color: "inherit", textDecoration: "underline", textUnderlineOffset: 2 }}>{cell.text}</a>;
}

function ExpiredCell({ count, detail, bold, policyId = null }: { readonly count: number | undefined; readonly detail?: ExpiredDetail; readonly bold?: boolean; readonly policyId?: string | null }) {
  const split = expiredSplit(detail);
  const cell = { px: 1, py: 0.75, ...(bold ? { fontWeight: 600 } : {}) };
  return (
    <TableCell align="right" sx={cell} title={split?.title}>
      {policyId !== null || count === undefined ? <CountLink count={count} queue="expired" policyId={policyId} label="expired or expiring" /> : count}
      {split && <Typography component="span" variant="caption" sx={{ display: "block", color: "text.secondary", fontWeight: 400, whiteSpace: "nowrap" }}>{split.text}</Typography>}
    </TableCell>
  );
}

function haPairChip(row: PolicyHygieneSummaryRowWithHa) {
  if (row.haOutcome === "SAME") {
    return (
      <Box sx={{ mt: 0.25 }}>
        <Chip size="small" variant="outlined" label="HA pair · identical content counted once; hit-derived per member"
          title="Both members' policy-relevant content is identical, so content findings are counted once. Unused and hit-counter UNKNOWN findings are member-specific and counted per member wherever hit counters are read; Cisco ASA and FortiGate hit counters are not read in this phase."
          sx={{ height: 20, fontSize: "0.7rem", color: m3.onSurfaceVar, borderColor: m3.outlineVar }} />
      </Box>
    );
  }
  if (row.haOutcome === "HA_POLICY_DIVERGENT") {
    return (
      <Box sx={{ mt: 0.25 }}>
        <Chip size="small" color="warning" label="HA_POLICY_DIVERGENT · members differ"
          title="The two members differ in policy-relevant content, so each member is counted on its own; this is not merged."
          sx={{ height: 20, fontSize: "0.7rem", bgcolor: m3.warningContainer, color: m3.onWarningContainer, fontWeight: 600 }} />
      </Box>
    );
  }
  if (row.haOutcome === "UNKNOWN") {
    const label = row.haReason ? `HA pair · comparison UNKNOWN (${row.haReason})` : "HA pair · comparison UNKNOWN";
    return (
      <Box sx={{ mt: 0.25 }}>
        <Chip size="small" variant="outlined" label={label}
          title="The comparison could not be decided from the stored evidence; the members are counted separately, not as a pair."
          sx={{ height: 20, fontSize: "0.7rem", color: m3.warningInk, borderColor: m3.outlineVar }} />
      </Box>
    );
  }
  return null;
}

/**
 * Fleet hygiene table (Policy > Hygiene, no container open): one row per stored container with the number of rules carrying
 * a finding of each class, the rule count and the time of the snapshot the counts were read from, and a total row. A container
 * whose analysis has not finished is shown as "not analysed yet", never as zeros. Counts are rules per class (a rule with two
 * findings counts once in each column), so the columns are not additive per rule. The "Expired or expiring" cell keeps that
 * number and, when the answer carries the split, says under it how many of those rules have ended and how many only end within the horizon the answer names.
 */
export function PolicyHygieneSummaryTable({ summary, open, policyIdOf }: {
  readonly summary: PolicyHygieneSummaryWithHa; readonly open?: (containerId: string, sourceId: string) => void;
  /** The one package of a container (null when it holds several or none): the count links need a package. */
  readonly policyIdOf?: (containerId: string, sourceId: string) => string | null;
}) {
  const cell = { px: 1, py: 0.75 } as const;
  const titles = hygieneSummaryColumnTitles(expiringHorizonDays(summary.expiredDetailTotals ?? summary));
  return (
    <Box component="section" aria-label="Hygiene by container" sx={{ overflowX: "auto" }}>
      <Table size="small" aria-label="Hygiene findings per container">
        <TableHead><TableRow>
          <TableCell scope="col" sx={cell}>Container</TableCell>
          <TableCell scope="col" sx={cell}>Snapshot</TableCell>
          <TableCell scope="col" align="right" sx={cell}>Rules</TableCell>
          {HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => <TableCell key={key} scope="col" align="right" sx={cell} title={titles[key]}>{label}</TableCell>)}
        </TableRow></TableHead>
        <TableBody>
          {summary.containers.map(row => (
            <TableRow key={`${row.sourceId}/${row.containerId}`} hover={!!open} onClick={open ? () => open(row.containerId, row.sourceId) : undefined} sx={open ? { cursor: "pointer" } : undefined}>
              <TableCell sx={cell}>
                {row.containerName}
                <Typography component="span" variant="caption" sx={{ display: "block", color: "text.secondary" }}>{row.sourceName}</Typography>
                {haPairChip(row)}
              </TableCell>
              <TableCell sx={cell}>{formatStamp(row.snapshotAt)}</TableCell>
              {row.state === "READY" && row.counts
                ? <>
                  <TableCell align="right" sx={cell}>{row.rules ?? 0}</TableCell>
                  {HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => key === "expired"
                    ? <ExpiredCell key={key} count={policyIdOf ? row.counts![key] : row.counts![key] ?? 0} detail={row.expiredDetail} policyId={policyIdOf ? policyIdOf(row.containerId, row.sourceId) : null} />
                    : policyIdOf && INSIGHT_QUEUES[key]
                      ? <TableCell key={key} align="right" sx={cell}><CountLink count={row.counts![key]} queue={INSIGHT_QUEUES[key]} policyId={policyIdOf(row.containerId, row.sourceId)} label={label.toLowerCase()} /></TableCell>
                      : <TableCell key={key} align="right" sx={cell}>{row.counts![key] ?? 0}</TableCell>)}
                </>
                : <TableCell colSpan={HYGIENE_SUMMARY_COLUMNS.length + 1} sx={{ ...cell, color: "text.secondary" }}>Not analysed yet</TableCell>}
            </TableRow>
          ))}
          <TableRow aria-label="Total">
            <TableCell sx={{ ...cell, fontWeight: 600 }}>Total · {plural(summary.containers.length - summary.pending, "container")}</TableCell>
            <TableCell sx={cell} />
            <TableCell align="right" sx={{ ...cell, fontWeight: 600 }}>{summary.rules}</TableCell>
            {HYGIENE_SUMMARY_COLUMNS.map(([key]) => key === "expired"
              ? <ExpiredCell key={key} count={summary.totals[key] ?? 0} detail={summary.expiredDetailTotals} bold />
              : <TableCell key={key} align="right" sx={{ ...cell, fontWeight: 600 }}>{summary.totals[key] ?? 0}</TableCell>)}
          </TableRow>
        </TableBody>
      </Table>
      {summary.pending > 0 && <Typography variant="caption" role="status" sx={{ color: "text.secondary", display: "block", mt: 0.5 }}>
        {plural(summary.pending, "container")} not analysed yet; totals cover the analysed ones only.
      </Typography>}
    </Box>
  );
}
