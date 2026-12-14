import { SeverityPill } from "../../ui-kit/severity";
import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import TextField from "@mui/material/TextField";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  getLogCoverage, getLogFindings, getLogRetention, getLogSuppressions, responsesAreMasked, type LogCoverageAnswer, type LogFinding,
  type LogFindingChipData, type LogFindingReviewState, type LogFindingSeverity, type LogFindingsAnswer,
} from "../../auth/adminApi";
import { M3Button, StatusChip } from "../../ui-kit/M3Widgets";
import { PLANE_OPERATIONS } from "../../app-shell/actionAccess";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { StatePanel } from "../../ui-kit/States";
import { downloadText } from "../../ui-kit/csv";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { MONO, m3 } from "../../theme/m3Theme";
import { ROLE_COLORS } from "../../theme/tokens";
import { LogFindingAcknowledgeDialog } from "./LogFindingAcknowledgeDialog";
import { LogFindingCards } from "../../shared-domain/LogFindingCards";
import { deviceExportTitle, deviceFindingsCsv, deviceFindingsFileName } from "../../shared-domain/logFindingsCsv";
import { LogFindingChip } from "./LogFindingChip";
import { LogFindingEvidenceLines } from "./LogFindingEvidenceLines";
import { LogFindingPeerLine } from "./LogFindingPeerLine";
import { LogDeviceTemplates } from "./LogDeviceTemplates";
import { LogFindingsTimeline } from "./LogFindingsTimeline";
import { FINDING_TIMES_HINT, findingTimeLine } from "./logFindingTimes";
import {
  acknowledgementLine, acknowledgementNote, analysedCoverageLine, countedFindings, coverageEvaluated, coverageLine, expectedWindowReason, findingCounts, findingHistoryLabel, findingTitle, findingsOverflow, groupByIncident, historyWords, incidentHeader, labelWord, layerBKindWord, layerBKinds, silentDayCount, unknownWindowLines,
  logRetentionNote, layerBStatsLine, layerBStatusLine, scoreLine, severityRuleWord, severityTone, shadowNote, splitSuppressed, suppressedCountLine, suppressionLine, versionsLine, worstIncidentSeverity,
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
  // Never green with a silent day: a day with no coverage row of any source is an UNKNOWN window (design 7.4, amendment 2026-12-13).
  const allEvaluated = coverage.summary.windows_total > 0 && coverage.summary.windows_evaluated === coverage.summary.windows_total
    && silentDayCount(coverage.summary) === 0;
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

/** The windows the list control offers (days; the server reads 1 to 180). */
const LIST_WINDOWS = [7, 14, 30, 90, 180] as const;
const LIST_SEVERITIES: readonly LogFindingSeverity[] = ["CRITICAL", "ATTENTION", "INFO", "UNKNOWN"];
const LIST_STATES: readonly LogFindingReviewState[] = ["OPEN", "ACKNOWLEDGED", "SUPPRESSED", "CLOSED"];

/** What the card list shows: the window and the two narrowings. The default is the 7-day answer the chip already reads. */
interface ListSelection {
  readonly days: number;
  readonly severity: "" | LogFindingSeverity;
  readonly state: "" | LogFindingReviewState;
}
const DEFAULT_SELECTION: ListSelection = { days: 7, severity: "", state: "" };
const isDefaultSelection = (s: ListSelection) => s.days === 7 && s.severity === "" && s.state === "";

/** The second read of a non-default selection; the default selection makes no request. A new selection or refresh reads again. */
function useSelectedList(deviceId: string, selection: ListSelection, active: boolean) {
  const [generation, setGeneration] = useState(0);
  const [result, setResult] = useState<{ readonly key: string; readonly data?: LogFindingsAnswer; readonly error?: string } | null>(null);
  const key = `${deviceId}|${selection.days}|${selection.severity}|${selection.state}|${generation}`;
  useEffect(() => {
    if (!active) return undefined;
    let cancelled = false;
    getLogFindings(deviceId, {
      days: selection.days,
      ...(selection.severity ? { severity: selection.severity } : {}),
      ...(selection.state ? { state: selection.state } : {}),
    }).then(
      (data) => { if (!cancelled) setResult({ key, data }); },
      (err: unknown) => { if (!cancelled) setResult({ key, error: describeApiError(err) }); },
    );
    return () => { cancelled = true; };
    // `key` carries the device, the selection and the refresh generation.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, active]);
  const current = active && result?.key === key ? result : null;
  return { data: current?.data ?? null, error: current?.error ?? null, refresh: () => setGeneration((g) => g + 1) };
}

/** "severity CRITICAL, review state ACKNOWLEDGED" or "any severity, any review state": what a selection narrows to. */
const selectionWords = (s: ListSelection) => `${s.severity ? `severity ${s.severity}` : "any severity"}, ${s.state ? `review state ${s.state}` : "any review state"}`;

/** The "List" control row: window, severity and review state of the card list below (the chip, timeline and coverage stay on 7 days). */
function ListControls({ selection, onChange }: { readonly selection: ListSelection; readonly onChange: (s: ListSelection) => void }) {
  return (
    <Stack spacing={0.5} data-testid="log-findings-list-controls">
      <Stack direction="row" spacing={1.5} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650 }}>List</Typography>
        <TextField select size="small" label="Window" value={String(selection.days)} SelectProps={{ native: true }} sx={{ minWidth: 120 }}
          onChange={(e) => onChange({ ...selection, days: Number(e.target.value) })} inputProps={{ "data-testid": "log-list-days" }}>
          {LIST_WINDOWS.map((d) => <option key={d} value={String(d)}>{`${d} days`}</option>)}
        </TextField>
        <TextField select size="small" label="Severity" value={selection.severity} SelectProps={{ native: true }} sx={{ minWidth: 140 }}
          onChange={(e) => onChange({ ...selection, severity: e.target.value as ListSelection["severity"] })} inputProps={{ "data-testid": "log-list-severity" }}>
          <option value="">any</option>
          {LIST_SEVERITIES.map((v) => <option key={v} value={v}>{v}</option>)}
        </TextField>
        <TextField select size="small" label="Review state" value={selection.state} SelectProps={{ native: true }} sx={{ minWidth: 160 }}
          onChange={(e) => onChange({ ...selection, state: e.target.value as ListSelection["state"] })} inputProps={{ "data-testid": "log-list-state" }}>
          <option value="">any</option>
          {LIST_STATES.map((v) => <option key={v} value={v}>{v}</option>)}
        </TextField>
      </Stack>
      <Typography variant="caption" data-testid="log-list-caption" sx={{ color: m3.onSurfaceVar }}>
        The chip, the timeline, the cards above and the coverage always read the last 7 days; only the findings list below follows this selection.
      </Typography>
    </Stack>
  );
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
      {(finding.labels.length > 0 || findingHistoryLabel(finding)) && (
        <Stack direction="row" spacing={0.75} sx={{ mt: 0.75 }} flexWrap="wrap" useFlexGap>
          {finding.labels.map((l) => <StatusChip key={l} tone="neutral" label={labelWord(l)} dense />)}
          {findingHistoryLabel(finding) && <StatusChip tone="neutral" label={findingHistoryLabel(finding) as string} dense />}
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
  const [selection, setSelection] = useState<ListSelection>(DEFAULT_SELECTION);
  const selected = !isDefaultSelection(selection);
  const selectedList = useSelectedList(deviceId, selection, selected);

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
    selectedList.refresh();
  };
  // The list below follows the selection; the default selection is the 7-day answer already read (no second request).
  const list = selected ? selectedList.data : f;
  const listSplit = list ? splitSuppressed(list.findings) : { open: [], suppressed: [] };
  // A review-state selection shows exactly that state; only "any" hides the suppressed rows behind the toggle.
  const splitList = !selected || selection.state === "";
  const overflow = list ? findingsOverflow(list) : null;
  const unknownWindows = unknownWindowLines(c.windows ?? []);
  const listShown = !list ? [] : splitList && !showSuppressed ? listSplit.open : list.findings;
  const exportRows = () => {
    if (list && listShown.length > 0) {
      downloadText(deviceFindingsFileName(new Date()), deviceFindingsCsv({ ...list, findings: listShown }, {
        masked: responsesAreMasked(), severity: selection.severity, reviewState: selection.state,
      }));
    }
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
        <Typography variant="body2" sx={{ fontWeight: 600 }} title={historyWords(c.summary) ? c.summary.history_days_counts : undefined}>{`Coverage: ${coverageLine(c.summary)}`}</Typography>
        {analysedCoverageLine(c) && (
          <Typography data-testid="log-findings-analysed-coverage" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {analysedCoverageLine(c)}
          </Typography>
        )}
        {silentDayCount(c.summary) > 0 && (
          <Typography data-testid="log-findings-silent-days" variant="caption" sx={{ display: "block", color: m3.onSurfaceVar }}>
            {`${silentDayCount(c.summary)} day(s) with no collection record, each counted as an UNKNOWN window${c.summary.silent_day_list && c.summary.silent_day_list.length > 0 ? `: ${c.summary.silent_day_list.join(", ")}` : ""}`}
          </Typography>
        )}
        {unknownWindows.lines.length > 0 && (
          <Box data-testid="log-findings-unknown-windows" sx={{ color: m3.onSurfaceVar }}>
            <Typography variant="caption" sx={{ display: "block" }}>Windows not evaluated (UNKNOWN), with the reason:</Typography>
            {unknownWindows.lines.map((line, i) => (
              <Typography key={`${i}-${line}`} data-testid="log-findings-unknown-window" variant="caption" sx={{ display: "block", pl: 1 }}>{line}</Typography>
            ))}
            {unknownWindows.more > 0 && (
              <Typography data-testid="log-findings-unknown-windows-more" variant="caption" sx={{ display: "block", pl: 1 }}>{`+${unknownWindows.more} more (see the timeline)`}</Typography>
            )}
          </Box>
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
      <ListControls selection={selection} onChange={setSelection} />
      {selected && !list && selectedList.error === null && (
        <Typography data-testid="log-findings-list-loading" variant="body2" sx={{ color: m3.onSurfaceVar }}>Reading log findings…</Typography>
      )}
      {selected && selectedList.error !== null && (
        <Typography data-testid="log-findings-list-unknown" variant="body2">{`Log findings list: UNKNOWN (${selectedList.error})`}</Typography>
      )}
      {list && list.findings.length === 0 && selected && (
        <Typography variant="body2" data-testid="log-findings-list-empty">
          {`No findings match this selection in the last ${list.days} days (${selectionWords(selection)}).`}
        </Typography>
      )}
      {list && list.findings.length === 0 && !selected && (
        <Typography variant="body2" data-testid="log-findings-empty">
          {chip.state === "NO_FINDINGS"
            ? `No findings; ${coverageLine(c.summary)}.`
            : `No findings in the evaluated windows; ${coverageLine(c.summary)}. This is not a statement of health.`}
        </Typography>
      )}
      {list && list.findings.length > 0 && (
        <Stack spacing={1}>
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Button variant="outlined" size="small" disabled={listShown.length === 0} onClick={exportRows} data-testid="log-findings-list-export"
              title={deviceExportTitle({ shown: listShown.length, truncated: list.truncated })} sx={{ textTransform: "none" }}>
              Download CSV
            </Button>
            {selected && <Typography variant="caption" data-testid="log-findings-list-counts" sx={{ color: m3.onSurfaceVar }}>
              {`${list.findings.length} finding${list.findings.length === 1 ? "" : "s"} in the last ${list.days} days (${selectionWords(selection)})`}
            </Typography>}
          </Stack>
          {splitList && listSplit.suppressed.length > 0 && (
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="log-findings-suppressed-summary">
              <Typography variant="body2">{suppressedCountLine(listSplit.suppressed.length, list.days)}</Typography>
              <M3Button emphasis="outlined" onClick={() => setShowSuppressed((v) => !v)}>
                {showSuppressed ? "Hide suppressed" : "Show suppressed"}
              </M3Button>
            </Stack>
          )}
          {listShown.length === 0 && (
            <Typography variant="body2" data-testid="log-findings-all-suppressed">
              {`Every finding in the last ${list.days} days is suppressed (${listSplit.suppressed.length}); none is counted in the chip. ${coverageLine(c.summary)}.`}
            </Typography>
          )}
          {groupByIncident(listShown).map((members) => {
            const cards = members.map((finding) => (
              <FindingCard key={finding.finding_id} finding={finding} onAcknowledged={refreshAll} clusterMember={clusterMember} mayWrite={mayWrite} />
            ));
            if (members.length < 2) return cards;
            return (
              <Stack key={`incident-${members[0].finding_id}`} spacing={1} data-testid="log-incident-group" data-count={members.length}
                sx={{ borderLeft: `3px solid ${ROLE_COLORS[severityTone(worstIncidentSeverity(members))].border}`, pl: 1.25 }}>
                <Typography data-testid="log-incident-header" component="h4" sx={{ fontSize: 13.5, fontWeight: 650 }}>{incidentHeader(members)}</Typography>
                {cards}
              </Stack>
            );
          })}
          {list.truncated && !selected && <Typography variant="caption">list truncated: narrow with the selection above or the CLI (log-findings)</Typography>}
          {list.truncated && selected && (
            <Typography variant="caption" data-testid="log-findings-list-truncated">
              {`${list.truncated_note?.trim() ? `${list.truncated_note.trim()} ` : ""}List truncated: first ${list.findings.length} of the selection; narrow the window, severity or review state.`}
            </Typography>
          )}
          {overflow && (
            <Typography variant="caption" data-testid="log-findings-overflow" data-critical={overflow.critical ? "true" : "false"} data-unknown={overflow.unknown ? "true" : "false"}
              sx={{ display: "block", fontWeight: overflow.critical ? 650 : undefined, color: overflow.critical ? ROLE_COLORS.bad.fg : m3.onSurfaceVar }}>
              {overflow.critical ? `${overflow.text}: CRITICAL findings are among the ones not listed` : overflow.text}
            </Typography>
          )}
        </Stack>
      )}
      <LogDeviceTemplates deviceId={deviceId} />
    </Stack>
  );
}
