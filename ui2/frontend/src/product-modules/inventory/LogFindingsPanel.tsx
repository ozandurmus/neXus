import { useEffect, useState } from "react";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import TextField from "@mui/material/TextField";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import {
  getLogCoverage, getLogFindings, getLogRetention, getLogSuppressions, responsesAreMasked, type LogCoverageAnswer, type LogFinding,
  type LogFindingChipData, type LogFindingReviewState, type LogFindingSeverity, type LogFindingsAnswer, type LogScenarioCard,
} from "../../auth/adminApi";
import { M3Button } from "../../ui-kit/M3Widgets";
import { describeApiError } from "../../ui-kit/apiErrorText";
import { StatePanel } from "../../ui-kit/States";
import { downloadText } from "../../ui-kit/csv";
import { useFetchOnMount } from "../../ui-kit/useFetchOnMount";
import { m3 } from "../../theme/m3Theme";
import { ROLE_COLORS } from "../../theme/tokens";
import { LogFindingCards } from "../../shared-domain/LogFindingCards";
import { deviceExportTitle, deviceFindingsCsv, deviceFindingsFileName } from "../../shared-domain/logFindingsCsv";
import { LogDeviceTemplates } from "./LogDeviceTemplates";
import { LogFindingsTable } from "./LogFindingsTable";
import { LogFindingsTimeline } from "./LogFindingsTimeline";
import { LogWhatWasChecked } from "./LogWhatWasChecked";
import {
  countedFindings, findingTitle, findingsHeadline, findingsOverflow, incidentHeader, notReadSentence, shadowNote, silentDayCount,
  splitSuppressed, suppressedCountLine,
} from "./logFindingsModel";
import { findingRows, incidentsOf, type Incident } from "./logFindingsRows";
import { cardStateWord, cardsOf, incompleteNote } from "../../shared-domain/logFindingCardsModel";
import { sourceLabel } from "./DeviceLogsPanel";

/**
 * Device > Logs > Findings (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 9, P1 & P2). Layer A (severity by rule and
 * hardware/kernel markers) and Layer B (frozen template catalog, fleet rarity, rate spike, silence and ordering score).
 * Read-only apart from the acknowledgement, which the server decides (role, audit).
 *
 *  - Every figure says what it counts; the evidence is pointers (chunk, offset), counts and closed-vocabulary templates,
 *    never a raw log line: a line is read only through the masked log viewer.
 *  - Coverage is part of the answer: a device with an unevaluated window is UNKNOWN there, never green.
 *  - Order (PO 2026-12-23): the headline and what was not read, the timeline, the findings as one short table (one row per
 *    distinct finding, worst and newest first; `LogFindingsTable`), "What was checked" (closed), the message templates
 *    (closed). A source that is not analysed is listed in "What was checked", never per day.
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

const selectSx = { "& .MuiInputBase-root": { height: 32, fontSize: 13 } } as const;

/** The control row of the findings table: window, severity, review state and incident. The chip and timeline stay on 7 days. */
function ListControls({ selection, onChange, incidents, incident, onIncident }: {
  readonly selection: ListSelection;
  readonly onChange: (s: ListSelection) => void;
  readonly incidents: readonly Incident[];
  readonly incident: string;
  readonly onIncident: (group: string) => void;
}) {
  return (
    <Stack spacing={0.5} data-testid="log-findings-list-controls">
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ pt: 0.75 }}>
        <Typography component="h4" sx={{ fontSize: 14, fontWeight: 650 }}>Findings</Typography>
        <TextField select size="small" label="Window" value={String(selection.days)} SelectProps={{ native: true }} sx={{ ...selectSx, minWidth: 100 }}
          onChange={(e) => onChange({ ...selection, days: Number(e.target.value) })} inputProps={{ "data-testid": "log-list-days" }}>
          {LIST_WINDOWS.map((d) => <option key={d} value={String(d)}>{`${d} days`}</option>)}
        </TextField>
        <TextField select size="small" label="Severity" value={selection.severity} InputLabelProps={{ shrink: true }} SelectProps={{ native: true }} sx={{ ...selectSx, minWidth: 110 }}
          onChange={(e) => onChange({ ...selection, severity: e.target.value as ListSelection["severity"] })} inputProps={{ "data-testid": "log-list-severity" }}>
          <option value="">any</option>
          {LIST_SEVERITIES.map((v) => <option key={v} value={v}>{v}</option>)}
        </TextField>
        <TextField select size="small" label="Review state" value={selection.state} InputLabelProps={{ shrink: true }} SelectProps={{ native: true }} sx={{ ...selectSx, minWidth: 130 }}
          onChange={(e) => onChange({ ...selection, state: e.target.value as ListSelection["state"] })} inputProps={{ "data-testid": "log-list-state" }}>
          <option value="">any</option>
          {LIST_STATES.map((v) => <option key={v} value={v}>{v}</option>)}
        </TextField>
        {incidents.length > 0 && (
          <TextField select size="small" label="Incident" value={incident} InputLabelProps={{ shrink: true }} SelectProps={{ native: true }} sx={{ ...selectSx, minWidth: 130 }}
            onChange={(e) => onIncident(e.target.value)} inputProps={{ "data-testid": "log-list-incident" }}>
            <option value="">all findings</option>
            {incidents.map((i) => <option key={i.group} value={i.group}>{`Incident ${i.number} (${i.members.length} findings)`}</option>)}
          </TextField>
        )}
      </Stack>
      <Typography variant="caption" data-testid="log-list-caption" sx={{ color: m3.onSurfaceVar }}>
        Only the findings below follow this selection; the rest of the page always shows the last 7 days.
      </Typography>
    </Stack>
  );
}

/**
 * The scenario cards behind one line: each card's state word (NOT CHECKED stays in sight) and name; the full cards, with
 * their evidence and action text, open below.
 */
function ScenarioCards({ cards, complete, onOpenFinding }: {
  readonly cards: readonly LogScenarioCard[]; readonly complete?: boolean; readonly onOpenFinding: (id: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const note = incompleteNote({ cards_complete: complete });
  if (cards.length === 0) return <LogFindingCards cards={cards} complete={complete} />;
  const names = cards.map((c) => `${cardStateWord(c)} ${c.name}`);
  const summary = names.length > 2 ? `${names.slice(0, 2).join("; ")}; +${names.length - 2} more` : names.join("; ");
  return (
    <Box data-testid="log-scenario-cards">
      <Button size="small" onClick={() => setOpen((v) => !v)} aria-expanded={open} sx={{ textTransform: "none", px: 0.5, fontWeight: 650, textAlign: "left" }}>
        {`${open ? "▾" : "▸"} Scenario cards (${cards.length}): ${summary}`}
      </Button>
      {note && !open && <Typography variant="caption" sx={{ display: "block" }}>{note}</Typography>}
      {open && <LogFindingCards cards={cards} complete={complete} onOpenFinding={onOpenFinding} />}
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
  const [incident, setIncident] = useState("");
  const [focus, setFocus] = useState<{ readonly findingId: string; readonly nonce: number } | null>(null);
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
  // The headline counts the 7-day answer. A switched-off engine is never "no findings", whatever the stored windows say.
  const state = !f.enabled && chip.state === "NO_FINDINGS" ? "UNKNOWN" : chip.state;
  const notListed = findingsOverflow(f);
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
  const listShown = !list ? [] : splitList && !showSuppressed ? listSplit.open : list.findings;
  const incidents = incidentsOf(listShown);
  // A filter whose incident left the list (acknowledged elsewhere, another window) is no filter.
  const filtered = incidents.find((i) => i.group === incident) ?? null;
  const tableFindings = filtered ? filtered.members : listShown;
  // A timeline bar or a scenario card asks for a 7-day finding: show it, whatever the table was narrowed to.
  const openFinding = (findingId: string) => {
    if (!tableFindings.some((x) => x.finding_id === findingId)) {
      setIncident("");
      setSelection(DEFAULT_SELECTION);
    }
    setFocus((previous) => ({ findingId, nonce: (previous?.nonce ?? 0) + 1 }));
  };
  const exportRows = () => {
    if (list && tableFindings.length > 0) {
      downloadText(deviceFindingsFileName(new Date()), deviceFindingsCsv({ ...list, findings: tableFindings }, {
        masked: responsesAreMasked(), severity: selection.severity, reviewState: selection.state,
      }));
    }
  };
  return (
    <Stack spacing={1} data-testid="log-findings-panel">
      <Box>
        <Stack direction="row" spacing={1.5} alignItems="baseline" flexWrap="wrap" useFlexGap>
          <Typography component="h3" sx={{ fontSize: 16, fontWeight: 650 }}>Log findings</Typography>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            {`Last ${f.days} days · ${f.time_basis === "DEVICE_LOCAL" ? "device-local times" : f.time_basis}`}
          </Typography>
        </Stack>
        <Typography data-testid="log-findings-headline" data-state={state} data-severity={chip.severity ?? ""} sx={{ fontSize: 18, fontWeight: 650, mt: 0.25 }}>
          {findingsHeadline(f, c.summary)}
        </Typography>
        {notListed && (
          <Typography data-testid="log-findings-headline-overflow" variant="body2" sx={{ fontWeight: 650, color: notListed.critical ? ROLE_COLORS.bad.fg : m3.onSurface }}>
            {notListed.critical ? `Not listed: ${notListed.text}. CRITICAL findings are among them.` : `Not listed: ${notListed.text}.`}
          </Typography>
        )}
        <Typography data-testid="log-findings-not-read" data-silent-days={silentDayCount(c.summary)} variant="body2" sx={{ mt: 0.25 }}>
          {`${!f.enabled && f.findings.some((x) => x.review_state === "OPEN") ? "Log detection is switched off: nothing new is being checked. " : ""}${notReadSentence(c, sourceLabel)}`}
        </Typography>
      </Box>
      <LogFindingsTimeline findings={{ ...f, findings: shown }} coverage={c} onOpenFinding={openFinding} />
      {shadow && <Typography data-testid="log-findings-shadow" variant="caption" sx={{ color: m3.onSurfaceVar }}>{shadow}</Typography>}
      <ScenarioCards cards={cardsOf(f)} complete={f.cards_complete} onOpenFinding={openFinding} />
      <ListControls selection={selection} onChange={(next) => { setSelection(next); setIncident(""); }} incidents={incidents} incident={filtered?.group ?? ""}
        onIncident={setIncident} />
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
      {list && list.findings.length > 0 && (
        <Stack spacing={0.75}>
          {filtered && (
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
              <Typography data-testid="log-incident-header" variant="body2" sx={{ fontWeight: 650 }}>{incidentHeader(filtered.members)}</Typography>
              <Button size="small" onClick={() => setIncident("")} sx={{ textTransform: "none" }}>Show all findings</Button>
            </Stack>
          )}
          {listShown.length === 0 && (
            <Typography variant="body2" data-testid="log-findings-all-suppressed">
              {`Every finding in the last ${list.days} days is suppressed (${listSplit.suppressed.length}); none is counted as open.`}
            </Typography>
          )}
          {tableFindings.length > 0 && (
            <LogFindingsTable rows={findingRows(tableFindings)} incidents={incidents} onFilterIncident={setIncident} focus={focus}
              onChanged={refreshAll} clusterMember={clusterMember} mayWrite={mayWrite} truncated={list.truncated} />
          )}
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
          {splitList && listSplit.suppressed.length > 0 && (
            <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-testid="log-findings-suppressed-summary">
              <Typography variant="body2">{suppressedCountLine(listSplit.suppressed.length, list.days)}</Typography>
              <M3Button emphasis="outlined" onClick={() => setShowSuppressed((v) => !v)}>
                {showSuppressed ? "Hide suppressed" : "Show suppressed"}
              </M3Button>
            </Stack>
          )}
          <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
            <Button variant="outlined" size="small" disabled={tableFindings.length === 0} onClick={exportRows} data-testid="log-findings-list-export"
              title={deviceExportTitle({ shown: tableFindings.length, truncated: list.truncated })} sx={{ textTransform: "none" }}>
              Download CSV
            </Button>
            {selected && <Typography variant="caption" data-testid="log-findings-list-counts" sx={{ color: m3.onSurfaceVar }}>
              {`${list.findings.length} finding${list.findings.length === 1 ? "" : "s"} in the last ${list.days} days (${selectionWords(selection)})`}
            </Typography>}
          </Stack>
        </Stack>
      )}
      <LogWhatWasChecked findings={f} coverage={c} kept={retention.data?.kept} />
      <LogDeviceTemplates deviceId={deviceId} />
    </Stack>
  );
}
