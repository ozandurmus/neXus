import { Box, Chip, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { DEFAULT_EXPIRING_HORIZON_DAYS, expiringHorizonDays, horizonDaysWords } from "../../auth/policyScheduleSettingsApi";
import type { PolicyHygieneSummary, PolicyHygieneSummaryRow } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { plural } from "../../ui-kit/plural";
import { m3 } from "../../theme/m3Theme";
import { OPEN_IN_INSIGHTS, fleetCountCell, insightsLink } from "./policyInsightsDeepLink";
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

/**
 * One definition per finding (PO 2026-12-09, design section 9 item 3): Check Point and Palo Alto containers are judged by the Insights
 * engine, whose shadowed, conflicting, broad and not-evaluated counts are not the hygiene engine's. Those four columns therefore carry no
 * number for such a container (it says "In Insights" and the container's own screen has the count); only Cisco ASA and FortiGate, which the
 * Insights engine does not cover, show the hygiene count. Disabled, unused and expired are the same finding in both and stay numbers.
 */
export const INSIGHTS_ENGINE_VENDORS: ReadonlySet<string> = new Set(["CP", "PAN"]);
export const INSIGHTS_OWNED_COLUMNS: ReadonlySet<string> = new Set(["shadowed", "conflict", "broad", "unknown"]);
export const IN_INSIGHTS_WORD = "In Insights";
export const IN_INSIGHTS_TITLE = "Counted by the Insights engine for Check Point and Palo Alto: open the container for the number, so one finding has one count.";
export const isInsightsOwned = (row: PolicyHygieneSummaryRowWithHa, key: string): boolean => INSIGHTS_OWNED_COLUMNS.has(key) && INSIGHTS_ENGINE_VENDORS.has(row.vendor);
/**
 * The fleet total of one column: the summary's own total for a column both engines count; for a column the Insights engine owns, the sum
 * over the containers it does not cover (plus those members' own hit-derived peer counts), or null when there is no such container; undefined when the answer carries no total.
 */
export function fleetColumnTotal(summary: PolicyHygieneSummaryWithHa, key: string): number | null | undefined {
  if (!INSIGHTS_OWNED_COLUMNS.has(key)) return summary.totals[key];
  const own = summary.containers.filter(row => !INSIGHTS_ENGINE_VENDORS.has(row.vendor));
  if (own.length === 0) return null;
  return own.reduce((sum, row) => sum + (row.state === "READY" ? (row.counts?.[key] ?? 0) + ((row as { peerMemberSpecific?: Record<string, number> }).peerMemberSpecific?.[key] ?? 0) : 0), 0);
}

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

/**
 * The rules of the fleet by rulebase (PO 2026-12-09, section 9 item 4): access and NAT rules are never one mixed number. Each total is the sum of the
 * READY rows' own count, so the total row adds up what the rows above show; it is undefined (UNKNOWN, never 0) when a READY row lacks the count (an older
 * service) or nothing is analysed yet.
 */
export type FleetRuleCounts = { readonly access?: number; readonly inlineLayer?: number; readonly nat?: number; readonly other?: number; readonly inheritedAccess?: number; readonly inheritedNat?: number };
const RULE_COUNT_FIELDS = { access: "accessRules", inlineLayer: "inlineLayerRules", nat: "natRules", other: "otherRules", inheritedAccess: "inheritedAccessRules", inheritedNat: "inheritedNatRules" } as const;
export function fleetRuleCounts(summary: PolicyHygieneSummaryWithHa): FleetRuleCounts {
  const ready = summary.containers.filter(row => row.state === "READY");
  const out: { -readonly [K in keyof FleetRuleCounts]: number } = {};
  for (const [key, field] of Object.entries(RULE_COUNT_FIELDS) as [keyof FleetRuleCounts, (typeof RULE_COUNT_FIELDS)[keyof FleetRuleCounts]][]) {
    if (ready.length === 0 && summary.pending > 0) continue;
    if (ready.every(row => isCount(row[field]))) out[key] = ready.reduce((sum, row) => sum + (row[field] as number), 0);
  }
  return out;
}
export const ACCESS_RULES_TITLE = "Access and security rules of the stored policy, inline-layer rules included. NAT rules, and default or not-evaluated rules, are counted apart.";
export const NAT_RULES_TITLE = "NAT rules of the stored policy, counted apart from the access rules.";
export const RULE_COUNT_UNKNOWN_TITLE = "The service did not send this count for this container; it is UNKNOWN, not 0.";
export const otherRulesTitle = (other: number): string => `${other} default or not-evaluated ${other === 1 ? "rule" : "rules"} not counted here`;
/** The caption under the table: a Palo Alto rule inherited from a shared scope is counted in every device group that carries it. Null when nothing is inherited or the counts are unknown. */
export function inheritedCaption(totals: FleetRuleCounts): string | null {
  const { inheritedAccess, inheritedNat } = totals;
  if (inheritedAccess === undefined || inheritedNat === undefined || (inheritedAccess === 0 && inheritedNat === 0)) return null;
  return `A rule that a Palo Alto device group inherits from a shared scope is counted in every device group that carries it (${inheritedAccess} such access ${inheritedAccess === 1 ? "rule" : "rules"}, ${inheritedNat} NAT ${inheritedNat === 1 ? "rule" : "rules"} in this total); the Policy headline shows distinct rules.`;
}

/** One rule-count cell of a READY row; UNKNOWN (never the all-rulebase number, never 0) when the service did not send the count. */
function RuleCountCell({ count, title, caption, bold }: { readonly count: number | undefined; readonly title?: string; readonly caption?: string; readonly bold?: boolean }) {
  const cell = { px: 1, py: 0.75, ...(bold ? { fontWeight: 600 } : {}) };
  if (!isCount(count)) return <TableCell align="right" sx={{ ...cell, color: "text.secondary" }} title={RULE_COUNT_UNKNOWN_TITLE}>UNKNOWN</TableCell>;
  return (
    <TableCell align="right" sx={cell} title={title}>
      {count}
      {caption && <Typography component="span" variant="caption" sx={{ display: "block", color: "text.secondary", fontWeight: 400, whiteSpace: "nowrap" }}>{caption}</Typography>}
    </TableCell>
  );
}

/** The classes whose count opens the matching Insights queue of the package (design 2026-11-24 section 8). */
const INSIGHT_QUEUES: Readonly<Record<string, ActionQueueSlug>> = { expired: "expired", disabled: "disabled", shadowed: "shadowed", unused: "unused" };

/** A count of a class that has an Insights queue: a link when the container is one package and the count is known, plain text otherwise. */
function CountLink({ count, queue, policyId, label }: { readonly count: number | undefined; readonly queue: ActionQueueSlug; readonly policyId: string | null; readonly label: string }) {
  const cell = fleetCountCell(count, queue, policyId);
  if (!cell.href) return <span title={cell.reason}>{cell.text}</span>;
  return <a href={cell.href} aria-label={`${cell.text} ${label}: ${OPEN_IN_INSIGHTS}`} title={OPEN_IN_INSIGHTS}
    style={{ color: "inherit", textDecoration: "underline", textUnderlineOffset: 2 }}>{cell.text}</a>;
}

/** The queue of the package that holds an Insights-owned class (shadowed and conflicting are one queue; UNKNOWN is the not-evaluated rows of every queue). */
const INSIGHT_QUEUE_OF_OWNED: Readonly<Record<string, ActionQueueSlug | undefined>> = { shadowed: "shadowed", conflict: "shadowed", broad: "broad" };
/** "In Insights": a link to the package's queue (or its overview) when the container is one package, plain words otherwise. */
function InInsights({ queue, policyId }: { readonly queue: ActionQueueSlug | undefined; readonly policyId: string | null }) {
  if (!policyId) return <span>{IN_INSIGHTS_WORD}</span>;
  return <a href={insightsLink(policyId, queue ? { queue } : {})} aria-label={`${IN_INSIGHTS_WORD}: ${OPEN_IN_INSIGHTS}`}
    style={{ color: "inherit", textDecoration: "underline", textUnderlineOffset: 2 }}>{IN_INSIGHTS_WORD}</a>;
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
  const ruleTotals = fleetRuleCounts(summary);
  const inherited = inheritedCaption(ruleTotals);
  const titles = hygieneSummaryColumnTitles(expiringHorizonDays(summary.expiredDetailTotals ?? summary));
  return (
    <Box component="section" aria-label="Hygiene by container" sx={{ overflowX: "auto" }}>
      <Table size="small" aria-label="Hygiene findings per container">
        <TableHead><TableRow>
          <TableCell scope="col" sx={cell}>Container</TableCell>
          <TableCell scope="col" sx={cell}>Snapshot</TableCell>
          <TableCell scope="col" align="right" sx={cell} title={ACCESS_RULES_TITLE}>Access rules</TableCell>
          <TableCell scope="col" align="right" sx={cell} title={NAT_RULES_TITLE}>NAT rules</TableCell>
          {HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => <TableCell key={key} scope="col" align="right" sx={cell} title={titles[key]}>{label}</TableCell>)}
        </TableRow></TableHead>
        <TableBody>
          {summary.containers.map(row => (
            // A count link keeps bubbling (the app shell navigates in place); the row only skips its own open for it.
            <TableRow key={`${row.sourceId}/${row.containerId}`} hover={!!open} sx={open ? { cursor: "pointer" } : undefined}
              onClick={open ? event => { if (!(event.target as Element).closest("a[href]")) open(row.containerId, row.sourceId); } : undefined}>
              <TableCell sx={cell}>
                {row.containerName}
                <Typography component="span" variant="caption" sx={{ display: "block", color: "text.secondary" }}>{row.sourceName}</Typography>
                {haPairChip(row)}
              </TableCell>
              <TableCell sx={cell}>{formatStamp(row.snapshotAt)}</TableCell>
              {row.state === "READY" && row.counts
                ? <>
                  <RuleCountCell count={row.accessRules}
                    title={isCount(row.accessRules) && isCount(row.otherRules) && row.otherRules > 0 ? otherRulesTitle(row.otherRules) : undefined}
                    caption={isCount(row.inlineLayerRules) && row.inlineLayerRules > 0 ? `${row.inlineLayerRules} in inline layers` : undefined} />
                  <RuleCountCell count={row.natRules} />
                  {HYGIENE_SUMMARY_COLUMNS.map(([key, label]) => isInsightsOwned(row, key)
                    ? <TableCell key={key} align="right" sx={{ ...cell, color: "text.secondary" }} title={IN_INSIGHTS_TITLE} data-in-insights={key}>
                      <InInsights queue={INSIGHT_QUEUE_OF_OWNED[key]} policyId={policyIdOf ? policyIdOf(row.containerId, row.sourceId) : null} /></TableCell>
                    : key === "expired"
                    ? <ExpiredCell key={key} count={policyIdOf ? row.counts![key] : row.counts![key] ?? 0} detail={row.expiredDetail} policyId={policyIdOf ? policyIdOf(row.containerId, row.sourceId) : null} />
                    : policyIdOf && INSIGHT_QUEUES[key]
                      ? <TableCell key={key} align="right" sx={cell}><CountLink count={row.counts![key]} queue={INSIGHT_QUEUES[key]} policyId={policyIdOf(row.containerId, row.sourceId)} label={label.toLowerCase()} /></TableCell>
                      : <TableCell key={key} align="right" sx={cell}>{row.counts![key] ?? 0}</TableCell>)}
                </>
                : <TableCell colSpan={HYGIENE_SUMMARY_COLUMNS.length + 2} sx={{ ...cell, color: "text.secondary" }}>Not analysed yet</TableCell>}
            </TableRow>
          ))}
          <TableRow aria-label="Total">
            <TableCell sx={{ ...cell, fontWeight: 600 }}>Total · {plural(summary.containers.length - summary.pending, "container")}</TableCell>
            <TableCell sx={cell} />
            <RuleCountCell count={ruleTotals.access} bold />
            <RuleCountCell count={ruleTotals.nat} bold />
            {HYGIENE_SUMMARY_COLUMNS.map(([key]) => {
              if (key === "expired") return <ExpiredCell key={key} count={summary.totals[key] ?? 0} detail={summary.expiredDetailTotals} bold />;
              const total = fleetColumnTotal(summary, key);
              return total === null
                ? <TableCell key={key} align="right" sx={{ ...cell, color: "text.secondary" }} title={IN_INSIGHTS_TITLE}>{IN_INSIGHTS_WORD}</TableCell>
                  : <TableCell key={key} align="right" sx={{ ...cell, fontWeight: 600 }} title={INSIGHTS_OWNED_COLUMNS.has(key) ? "Cisco ASA and FortiGate containers only; Check Point and Palo Alto are counted in Insights." : undefined}>{total ?? 0}</TableCell>;
            })}
          </TableRow>
        </TableBody>
      </Table>
      {inherited && <Typography variant="caption" data-inherited-rules-caption sx={{ color: "text.secondary", display: "block", mt: 0.5 }}>{inherited}</Typography>}
      {summary.pending > 0 && <Typography variant="caption" role="status" sx={{ color: "text.secondary", display: "block", mt: 0.5 }}>
        {plural(summary.pending, "container")} not analysed yet; totals cover the analysed ones only.
      </Typography>}
    </Box>
  );
}
