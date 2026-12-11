import { SeverityPill } from "../../ui-kit/severity";
import { useState } from "react";
import Box from "@mui/material/Box";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  getLogCoverage, getLogFindings, getLogRetention, getLogSuppressions, type LogCoverageAnswer, type LogFinding, type LogFindingChipData,
  type LogFindingsAnswer,
} from "../../auth/adminApi";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { PLANE_OPERATIONS } from "../../app-shell/actionAccess";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { StatePanel } from "../../ui-kit/States";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../../theme/m3Theme";
import { LogFindingAcknowledgeDialog } from "./LogFindingAcknowledgeDialog";
import { LogFindingCards } from "../../shared-domain/LogFindingCards";
import { LogFindingChip } from "./LogFindingChip";
import { LogFindingEvidenceLines } from "./LogFindingEvidenceLines";
import { LogFindingPeerLine } from "./LogFindingPeerLine";
import { LogDeviceTemplates } from "./LogDeviceTemplates";
import { LogFindingsTimeline } from "./LogFindingsTimeline";
import { FINDING_TIMES_HINT, findingTimeLine } from "./logFindingTimes";
import {
  acknowledgementLine, acknowledgementNote, analysedCoverageLine, countedFindings, coverageEvaluated, coverageLine, expectedWindowReason, findingCounts, findingTitle, labelWord, layerBKindWord, layerBKinds,
  logRetentionNote, layerBStatsLine, layerBStatusLine, scoreLine, severityRuleWord, severityTone, shadowNote, splitSuppressed, suppressedCountLine, suppressionLine, versionsLine,
} from "./logFindingsModel";
import { cardsOf } from "../../shared-domain/logFindingCardsModel";
import { RevokeControl, SuppressControl } from "./LogSuppressionControls";
import { sourceLabel } from "./DeviceLogsPanel";

/**
 * Device > Logs > Findings (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, P1 & P2). Layer A (severity by rule and
 * hardware/kernel markers) and Layer B (frozen template catalog, fleet rarity, rate spike, silence and ordering score).
 * Read-only apart from the acknowledgement, which the server decides (role, audit).
 *
 *  - Every figure says what it counts; the evidence is pointers (chunk, offset), counts and closed-vocabulary templates,
 *    never a raw log line: a line is read only through the masked log viewer.
 *  - Coverage is part of the answer: a device with an unevaluated window is UNKNOWN there, never green.
 *  - While the shadow period runs the findings are shown on this screen only.
 */

/** The chip data this panel's own reads support: the server's chip wording, rebuilt from the two answers. */
export function chipFromAnswers(deviceId: string, findings: LogFindingsAnswer, coverage: LogCoverageAnswer): LogFindingChipData {
  const open = countedFindings(findings.findings.filter((f) => f.review_state === "OPEN"));
  const rank = (s: string) => (s === "CRITICAL" ? 2 : 1);
  const better = (a: LogFinding, f: LogFinding) =>
    rank(f.severity) > rank(a.severity) || (rank(f.severity) === rank(a.severity) && (f.score.score ?? -1) > (a.score.score ?? -1));
  const worst = open.reduce<LogFinding | null>((a, f) => (a === null || better(a, f) ? f : a), null);
  const allEvaluated = coverage.summary.windows_total > 0 && coverage.summary.windows_evaluated === coverage.summary.windows_total;
  if (worst) {
    return { device_id: deviceId, state: "FINDINGS", severity: worst.severity, count: open.length, text: findingTitle(worst), coverage: coverage.summary };
  }
  return {
    device_id: deviceId,
    state: allEvaluated ? "NO_FINDINGS" : "UNKNOWN",
    severity: null,
    count: 0,
    text: allEvaluated ? "No findings" : "No findings in the evaluated windows",
    coverage: coverage.summary,
  };
}

function FindingCard({ finding, onAcknowledged, clusterMember, mayWrite = false }: {
  readonly finding: LogFinding; readonly onAcknowledged: () => void; readonly clusterMember: boolean; readonly mayWrite?: boolean;
}) {
  const [acknowledging, setAcknowledging] = useState(false);
  const kinds = layerBKinds(finding);
  const stats = layerBStatsLine(finding);
  return (
    <Box id={`log-finding-${finding.finding_id}`} data-finding={finding.finding_id} data-severity={finding.severity} data-layer={finding.layer} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.5 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <SeverityPill severity={finding.severity} dense title={severityRuleWord(finding.severity_rule)} />
        {kinds.map((k) => <StatusChip key={k} tone="neutral" label={k} dense title={layerBKindWord(k)} />)}
        <Typography sx={{ fontFamily: MONO, fontWeight: 650, fontSize: 13.5 }}>{findingTitle(finding)}</Typography>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{sourceLabel(finding.source_key)}</Typography>
        {finding.review_state !== "OPEN" && <StatusChip tone="neutral" label={finding.review_state} dense />}
      </Stack>
      {finding.layer_b?.template_text && (
        <Box sx={{ mt: 0.75 }}>
          <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {`Template (vocabulary form${finding.versions.catalog ? ` · catalog ${finding.versions.catalog}` : ""}${finding.versions.normaliser ? ` · ${finding.versions.normaliser}` : ""})`}
          </Typography>
          <Typography
            data-testid="finding-template-text"
            sx={{ mt: 0.25, fontFamily: MONO, fontSize: 12.5, bgcolor: m3.scLow, px: 1, py: 0.5, borderRadius: 1, overflowWrap: "anywhere" }}
          >
            {finding.layer_b.template_text}
          </Typography>
        </Box>
      )}
      <Typography variant="body2" sx={{ mt: 0.75 }}>{findingCounts(finding)}</Typography>
      <Typography data-testid="finding-times" variant="caption" title={FINDING_TIMES_HINT} sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>{findingTimeLine(finding)}</Typography>
      {expectedWindowReason(finding) && (
        <Typography data-testid="finding-expected-window" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>
          {expectedWindowReason(finding)}
        </Typography>
      )}
      {stats && (
        <Typography data-testid="finding-layer-b-stats" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>
          {stats}
        </Typography>
      )}
      <Typography data-testid="finding-score" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5 }}>
        {scoreLine(finding)}
      </Typography>
      <Typography data-testid="finding-versions" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5, fontFamily: MONO }}>
        {versionsLine(finding)}
      </Typography>
      {finding.labels.length > 0 && (
        <Stack direction="row" spacing={0.75} sx={{ mt: 0.75 }} flexWrap="wrap" useFlexGap>
          {finding.labels.map((l) => <StatusChip key={l} tone="neutral" label={labelWord(l)} dense />)}
        </Stack>
      )}
      <Typography variant="caption" sx={{ display: "block", color: m3.onSurfaceVar, mt: 0.5, fontFamily: MONO }}>
        {finding.evidence_pointers.length === 0
          ? "evidence: none recorded"
          : `evidence: ${finding.evidence_pointers.length} pointer${finding.evidence_pointers.length === 1 ? "" : "s"} (chunk ${finding.evidence_pointers[0].chunk_id}, offset ${finding.evidence_pointers[0].offset})`}
      </Typography>
      <LogFindingEvidenceLines pointers={finding.evidence_pointers} evidenceState={finding.evidence_state} source={finding.source_key} />
      {clusterMember && <LogFindingPeerLine findingId={finding.finding_id} />}
      {suppressionLine(finding) && (
        <Typography data-testid="finding-suppression" variant="body2" sx={{ mt: 0.75 }}>{suppressionLine(finding)}</Typography>
      )}
      {acknowledgementLine(finding) && (
        <Box data-testid="finding-acknowledgement" sx={{ mt: 0.75 }}>
          <Typography variant="body2">{acknowledgementLine(finding)}</Typography>
          {acknowledgementNote(finding) && (
            <Typography data-testid="finding-acknowledgement-note" variant="body2" sx={{ color: m3.onSurfaceVar, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {`Note: ${acknowledgementNote(finding)}`}
            </Typography>
          )}
        </Box>
      )}
      {mayWrite && finding.suppression && <RevokeControl suppressionId={finding.suppression.suppression_id} onDone={onAcknowledged} />}
      {mayWrite && finding.review_state !== "SUPPRESSED" && finding.review_state !== "CLOSED" && (
        <SuppressControl finding={finding} onDone={onAcknowledged} />
      )}
      {finding.review_state === "OPEN" && finding.severity !== "INFO" && (
        <Box sx={{ mt: 1 }}>
          <M3Button emphasis="outlined" plane={PLANE_OPERATIONS} onClick={() => setAcknowledging(true)}>Acknowledge</M3Button>
          {acknowledging && (
            <LogFindingAcknowledgeDialog finding={finding} onClose={() => setAcknowledging(false)} onAcknowledged={onAcknowledged} />
          )}
        </Box>
      )}
    </Box>
  );
}

export function LogFindingsPanel({ deviceId, clusterMember = false }: { readonly deviceId: string; readonly clusterMember?: boolean }) {
  const findings = useFetchOnMount(() => getLogFindings(deviceId), describeApiError);
  const coverage = useFetchOnMount(() => getLogCoverage(deviceId), describeApiError);
  // Whether this session may suppress is the server's answer (`may_write`); a failed read only means the action is not offered.
  const suppressions = useFetchOnMount(() => getLogSuppressions(), describeApiError);
  // The sentence of what is kept comes from the server (the retention ages are settings); a failed read only means the default text.
  const retention = useFetchOnMount(() => getLogRetention(), describeApiError);
  const [showSuppressed, setShowSuppressed] = useState(false);

  if (findings.error || coverage.error) {
    // A failed read is UNKNOWN, never "no findings".
    return (
      <Box data-testid="log-findings-panel">
        <StatePanel variant="unknown" title="Log findings: UNKNOWN" body={`The findings or their coverage could not be read (${findings.error ?? coverage.error}).`} />
      </Box>
    );
  }
  if (!findings.data || !coverage.data) {
    return <Typography data-testid="log-findings-panel" variant="body2" sx={{ color: m3.onSurfaceVar }}>Reading log findings…</Typography>;
  }
  const f = findings.data;
  const c = coverage.data;
  const chip = chipFromAnswers(deviceId, f, c);
  const shadow = shadowNote(f.shadow, f.shadow_until);
  const { open, suppressed } = splitSuppressed(f.findings);
  const shown = showSuppressed ? f.findings : open;
  const mayWrite = suppressions.data?.may_write === true;
  const refreshAll = () => {
    findings.refresh();
    suppressions.refresh();
  };
  return (
    <Stack spacing={1.5} data-testid="log-findings-panel">
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography component="h3" sx={{ fontSize: 16, fontWeight: 650 }}>Log findings</Typography>
        <LogFindingChip chip={chip} />
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
          {`${f.layers.includes("B") ? "layers A & B: severity markers, template catalog, rarity and rate" : "layer A: severity and hardware markers"} · last ${f.days} days · ${f.time_basis === "DEVICE_LOCAL" ? "device-local times" : f.time_basis}`}
        </Typography>
      </Stack>
      {!f.enabled && (
        <StatePanel variant="unknown" title="Log detection is switched off" body="No chunk is analysed while the switch is off; this device shows no findings because nothing was evaluated, not because it is healthy." />
      )}
      {shadow && <Typography data-testid="log-findings-shadow" variant="body2" sx={{ color: m3.onSurfaceVar }}>{shadow}</Typography>}
      <Box data-testid="log-findings-coverage">
        <Typography variant="body2" sx={{ fontWeight: 600 }}>{`Coverage: ${coverageLine(c.summary)}`}</Typography>
        {analysedCoverageLine(c) && (
          <Typography data-testid="log-findings-analysed-coverage" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {analysedCoverageLine(c)}
          </Typography>
        )}
        {layerBStatusLine(f.p2_status ?? c.p2_status) && (
          <Typography data-testid="log-findings-layer-b-status" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {layerBStatusLine(f.p2_status ?? c.p2_status)}
          </Typography>
        )}
        <Stack direction="row" spacing={0.75} sx={{ mt: 0.5 }} flexWrap="wrap" useFlexGap>
          {c.sources.map((s) => (
            <StatusChip
              key={s.source_key}
              tone={s.windows_evaluated === s.windows_total ? "ok" : "unknown"}
              label={`${sourceLabel(s.source_key)} ${s.windows_evaluated}/${s.windows_total}`}
              dense
              title={Object.entries(s.by_state).map(([k, n]) => `${n} ${k} (${coverageEvaluated(k) ? "evaluated" : "UNKNOWN"})`).join(", ")}
            />
          ))}
        </Stack>
      </Box>
      <Typography data-testid="log-findings-kept" variant="caption" sx={{ color: m3.onSurfaceVar }}>{logRetentionNote(retention.data?.kept)}</Typography>
      <LogFindingsTimeline findings={{ ...f, findings: shown }} coverage={c} />
      <LogFindingCards cards={cardsOf(f)} complete={f.cards_complete} />
      {f.findings.length === 0 ? (
        <Typography variant="body2" data-testid="log-findings-empty">
          {chip.state === "NO_FINDINGS"
            ? `No findings; ${coverageLine(c.summary)}.`
            : `No findings in the evaluated windows; ${coverageLine(c.summary)}. This is not a statement of health.`}
        </Typography>
      ) : (
        <Stack spacing={1}>
          {suppressed.length > 0 && (
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="log-findings-suppressed-summary">
              <Typography variant="body2">{suppressedCountLine(suppressed.length, f.days)}</Typography>
              <M3Button emphasis="outlined" onClick={() => setShowSuppressed((v) => !v)}>
                {showSuppressed ? "Hide suppressed" : "Show suppressed"}
              </M3Button>
            </Stack>
          )}
          {shown.length === 0 && (
            <Typography variant="body2" data-testid="log-findings-all-suppressed">
              {`Every finding in the last ${f.days} days is suppressed (${suppressed.length}); none is counted in the chip. ${coverageLine(c.summary)}.`}
            </Typography>
          )}
          {shown.map((finding) => (
            <FindingCard key={finding.finding_id} finding={finding} onAcknowledged={refreshAll} clusterMember={clusterMember} mayWrite={mayWrite} />
          ))}
          {f.truncated && <Typography variant="caption">list truncated: narrow with the CLI (log-findings)</Typography>}
        </Stack>
      )}
      <LogDeviceTemplates deviceId={deviceId} />
    </Stack>
  );
}
