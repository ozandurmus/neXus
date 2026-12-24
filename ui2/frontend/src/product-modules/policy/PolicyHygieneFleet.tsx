import { useEffect, useState } from "react";
import { Box, Typography } from "@mui/material";

import { getPolicyHygieneSummary, type PolicyHygieneSummary } from "../../auth/adminApi";
import { PolicyHaPairsList } from "./PolicyHaPairsList";
import { PolicyLocalGatewayList } from "./PolicyLocalGatewayList";
import { PolicyHygieneSummaryTable, fleetColumnTotal, type PolicyHygieneSummaryWithHa } from "./PolicyHygieneSummaryTable";
import { HYGIENE_TABLE_ANCHOR, PolicyInsightFleetOverview } from "./PolicyInsightFleetOverview";
import { buildHygieneFleetCsv, hygieneFleetCsvFileName } from "./policyHygieneFleetCsv";
import { downloadText } from "../../ui-kit/csv";
import { missingGatewayReasons, missingGateways } from "../../modules/policy/gatewayCoverage";

import { KpiCard, KpiRow } from "../../ui-kit/KpiCard";
import { plural } from "../../ui-kit/plural";
import { relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { M3Button } from "../../ui-kit/M3Widgets";
import type { ContainerSummary } from "./PolicyScreen";
import { snapshotFreshness } from "./PolicyRuleViewer";
import { useFreshnessThresholds } from "./snapshotFreshnessSetting";
import { InsightsLabelFilter, labelRefusalText } from "../../shared-domain/InsightsLabelFilter";
import { useApprovedLabels, useLabelFilter } from "../../shared-domain/LabelFilter";
import { formatLabelFilter, labelFilterWords } from "../../shared-domain/labelModel";

/**
 * The sentence for enrolled Cisco ASA / FortiGate gateways that are not in the counts, from counts only; null when the
 * coverage is absent (unknown is not a claim) or no gateway is missing.
 */
export function missingGatewaysSentence(coverage: PolicyHygieneSummary["localGateways"]): string | null {
  const m = missingGateways(coverage);
  if (m.vendors.length === 0) return null;
  return `${m.total} enrolled ${m.vendors.map(v => v.word).join(" / ")} ${m.total === 1 ? "gateway is" : "gateways are"} not in these counts: ${missingGatewayReasons(m)}. Their policy is UNKNOWN here, not 'no findings'.`;
}

/** Reason -> rule count as ranked list text: the largest `limit` entries ("reason (N rules)"), "+N more" for the rest; empty when the service sent no map. */
export function reasonList(reasons: Record<string, number> | undefined, limit: number): { readonly shown: readonly string[]; readonly more: number } {
  if (!reasons) return { shown: [], more: 0 };
  const ranked = Object.entries(reasons).filter(([, n]) => Number.isFinite(n) && n > 0)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b));
  return { shown: ranked.slice(0, limit).map(([reason, n]) => `${reason} (${plural(n, "rule")})`), more: Math.max(0, ranked.length - limit) };
}

/**
 * The fleet summary Policy > Insights opens on while no container is chosen (it was the Hygiene tab's opening view) (UI review 2026-11-05, C2; Argon R-16): the
 * tab used to be a bare prompt. It states only what the loaded catalog proves about the estate's stored policy -- how many
 * containers and packages there are, how many rule snapshots are stale (the hygiene verdict is only as current as the
 * snapshot it reads), how many containers no gateway is assigned to -- and says plainly that the finding counts themselves
 * are computed per policy, so they are **not evaluated** here rather than shown as zero. Opening a container runs the
 * analysis for it, as before.
 */
export function PolicyHygieneFleet({ rows, now, open, allPolicyIds, rowsOf }: { readonly rows: readonly ContainerSummary[]; readonly now: Date; readonly open?: (containerId: string, sourceId: string) => void;
  /** Every stored policy, for the label counts; the rows' own ids when not given. */
  readonly allPolicyIds?: readonly string[];
  /** The container rows of the given policies only, for what this view counts itself under a label filter. */
  readonly rowsOf?: (policyIds: ReadonlySet<string>) => readonly ContainerSummary[] }) {
  const labelRead = useApprovedLabels();
  const [labelValues, setLabelValues] = useLabelFilter();
  const labels = formatLabelFilter(labelValues) ?? "";
  // The summary is computed in the background from the stored snapshots; while any container is still pending it is re-read.
  const thresholds = useFreshnessThresholds();
  // An answer belongs to the label filter it was asked for: another filter never shows its numbers.
  const [answered, setAnswered] = useState<{ labels: string; summary: PolicyHygieneSummary } | null>(null);
  const summary = answered && answered.labels === labels ? answered.summary : null;
  const [unfiltered, setUnfiltered] = useState<{ labels: string; text: string } | null>(null);
  useEffect(() => {
    let active = true, timer: ReturnType<typeof setTimeout> | undefined;
    setUnfiltered(null);
    const failed = (failure: unknown) => {
      // Without a filter the card stays "not evaluated"; nothing is shown as zero.
      if (active && labels) setUnfiltered({ labels, text: labelRefusalText(failure) ?? "The summary for the chosen labels could not be read (UNKNOWN). Nothing is shown as zero." });
    };
    const load = () => getPolicyHygieneSummary(labels).then(result => {
      if (!active) return;
      // An answer that does not say it was filtered is not shown as the filtered one.
      if (!Array.isArray(result.containers) || (labels && !result.labelFilter)) { failed(null); return; }
      setAnswered({ labels, summary: result });
      if (result.pending > 0) timer = setTimeout(load, 15000);
    }).catch(failed);
    load();
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [rows.length, labels]);
  if (rows.length === 0) return null;
  const haSummary = summary as PolicyHygieneSummaryWithHa | null;
  const haPairsCountedOnce = typeof haSummary?.haPairsCountedOnce === "number" && haSummary.haPairsCountedOnce > 0 ? haSummary.haPairsCountedOnce : 0;
  const haPairsDivergent = typeof haSummary?.haPairsDivergent === "number" && haSummary.haPairsDivergent > 0 ? haSummary.haPairsDivergent : 0;
  const haPairsUnknown = typeof haSummary?.haPairsUnknown === "number" && haSummary.haPairsUnknown > 0 ? haSummary.haPairsUnknown : 0;
  const missingGateways = missingGatewaysSentence(summary?.localGateways);
  const analysed = summary ? summary.containers.length - summary.pending : 0;
  // Under a filter the cards count the containers and packages of the policies the service matched, and nothing before it answers.
  const matched = labels ? new Set(summary?.labelFilter?.policyIds ?? []) : null;
  const shownRows = !matched ? rows : rowsOf ? rowsOf(matched)
    : rows.map(row => ({ ...row, policyIds: row.policyIds.filter(id => matched.has(id)) })).filter(row => row.policyIds.length > 0);
  const packages = shownRows.reduce((sum, row) => sum + row.policyIds.length, 0);
  const stale = shownRows.filter((row) => { const state = snapshotFreshness(row.collectedAt, now, thresholds).state; return state === "stale" || state === "old"; });
  const unknownAge = shownRows.filter((row) => snapshotFreshness(row.collectedAt, now, thresholds).state === "unknown").length;
  const unassigned = shownRows.filter((row) => row.gateways.length === 0).length;
  // The summary on screen, handed over as it is (no request); the instant is the one this screen already reads time from.
  const exportCsv = (shown: PolicyHygieneSummaryWithHa) => {
    const at = now.toISOString();
    downloadText(hygieneFleetCsvFileName(shown, at), buildHygieneFleetCsv(shown, at, labels ? labelFilterWords(labelValues, labelRead.labels?.groups ?? []) : ""));
  };
  const oldest = shownRows.map((row) => Date.parse(row.collectedAt)).filter(Number.isFinite).sort((a, b) => a - b)[0];
  return (
    <Box component="section" aria-label="Hygiene fleet summary" sx={{ display: "flex", flexDirection: "column", gap: 2, mb: 2 }}>
      <InsightsLabelFilter read={labelRead} policyIds={allPolicyIds ?? rows.flatMap(row => row.policyIds)} value={labelValues} onChange={setLabelValues} />
      {labels && !summary && <Typography role="status" variant="body2" data-label-summary>
        {unfiltered && unfiltered.labels === labels ? unfiltered.text : "Reading the summary for the chosen labels…"}
      </Typography>}
      {labels && summary && summary.containers.length === 0 && <Typography role="status" variant="body2">No policy carries the chosen labels.</Typography>}
      {(!labels || summary) && <KpiRow>
        <KpiCard label="Containers" value={shownRows.length} sentence={`${plural(packages, "package")} stored`} />
        <KpiCard label="Stale snapshots" value={stale.length} sentence={unknownAge
          ? `of ${shownRows.length} containers older than ${thresholds.staleHours} h · ${unknownAge} with no collection time`
          : `of ${shownRows.length} containers older than ${thresholds.staleHours} h${oldest !== undefined && stale.length ? ` · oldest ${relativeAge(new Date(oldest).toISOString(), now)}` : ""}`}
          detail={stale.length ? "Hygiene reads the snapshot as it was, not as the policy is now." : undefined} />
        <KpiCard label="Without a gateway" value={unassigned} sentence={`of ${shownRows.length} containers have no installation target`} />
        {summary && analysed > 0
          ? <KpiCard label="Findings" value={["shadowed", "conflict", "disabled", "unused", "expired", "broad"].reduce((sum, key) => sum + (fleetColumnTotal(summary as PolicyHygieneSummaryWithHa, key) ?? 0), 0)}
            sentence={`rule findings across ${plural(analysed, "analysed container")}, as the table below counts them${haPairsCountedOnce > 0 ? ` (${plural(haPairsCountedOnce, "identical HA pair")} counted once)` : ""}`} />
          : <KpiCard label="Findings" state="not_evaluated"
            reason="The fleet hygiene summary is computed in the background from the stored snapshots and has not produced a result yet."
            sentence="not evaluated yet" />}
      </KpiRow>}
      <PolicyInsightFleetOverview now={now} />
      {haPairsDivergent > 0 && (
        <Typography variant="body2" role="status" sx={{ color: m3.warningInk, fontWeight: 600, maxWidth: 820 }}>
          {plural(haPairsDivergent, "HA pair context")} flagged HA_POLICY_DIVERGENT: member policies differ, so both members are counted separately and never merged.
        </Typography>
      )}
      {(haPairsDivergent > 0 || haPairsCountedOnce > 0 || haPairsUnknown > 0) && (labels
        ? <Typography variant="body2" sx={{ color: "text.secondary" }}>The HA pair list is not narrowed by labels: clear the labels to see it.</Typography>
        : <PolicyHaPairsList />)}
      {missingGateways && (
        <Typography variant="body2" role="status" sx={{ color: m3.warningInk, fontWeight: 600, maxWidth: 820 }}>{missingGateways}{labels ? " These are all enrolled gateways: labels do not narrow them." : ""}</Typography>
      )}
      {missingGateways && <PolicyLocalGatewayList now={now} />}
      <Typography variant="body2" sx={{ color: "text.secondary", maxWidth: 820 }}>
        Counts are rules carrying a finding of each class, read from each container's stored snapshot (time shown); a finding the stored evidence cannot decide is never counted as clean. Check Point and Palo Alto containers show "In Insights" for shadowed, conflicting, broad and UNKNOWN: Insights counts those, so every finding has one count and one definition.{haPairsCountedOnce > 0 ? ` Identical HA pairs (${plural(haPairsCountedOnce, "pair")}) are counted once for policy-content findings; unused and hit-counter UNKNOWN findings are member-specific and counted per member wherever hit counters are read (Cisco ASA and FortiGate hit counters are not read in this phase).` : ""} Open a container below for the rules behind the numbers.
      </Typography>
      {summary && summary.containers.length > 0 && (
        <Box sx={{ display: "flex", alignItems: "center", gap: 1.5, flexWrap: "wrap" }}>
          <M3Button emphasis="tonal" onClick={() => exportCsv(summary)}>Export CSV</M3Button>
          <Typography variant="caption" sx={{ color: "text.secondary" }}>One row per container, counts of rules per class as shown; containers still being analysed are marked, not zero.</Typography>
        </Box>
      )}
      {summary && (
        <Box id={HYGIENE_TABLE_ANCHOR}>
          <PolicyHygieneSummaryTable summary={summary} open={open} policyIdOf={(containerId, sourceId) => {
            const ids = rows.find(row => row.containerId === containerId && row.sourceId === sourceId)?.policyIds ?? [];
            return ids.length === 1 ? ids[0] : null;
          }} />
        </Box>
      )}
    </Box>
  );
}
