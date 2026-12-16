import { useRef, useState } from "react";
import { Box, Button, FormControlLabel, MenuItem, Stack, Switch, TextField, Typography } from "@mui/material";
import {
  downloadPolicyChangeInvestigation, getPolicyChangeInvestigation, type PolicyInvestigationRequest, type PolicyInvestigationResponse, type PolicyMetadata, type PolicyTarget,
} from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { KpiCard } from "../../ui-kit/KpiCard";
import { RestrictedPanel, StatePanel } from "../../ui-kit/States";
import { InvestigationActorPicker, InvestigationCoverageLine, InvestigationCoveragePanel, InvestigationHypothesesPanel } from "./PolicyInvestigationPanels";
import { PolicyInvestigationRows } from "./PolicyInvestigationRows";
import { PolicyInvestigationScopePicker } from "./PolicyInvestigationScopePicker";
import {
  FILTER_CHOICES, browserZone, defaultRange, gradeWord, investigationFailure, requestOf, statementWords, timeStatusWord, validOffsets, zonedStamp,
  type InvestigationDraft, type InvestigationFailureWords,
} from "./policyChangeInvestigationModel";

type Run =
  | { kind: "idle" }
  | { kind: "loading" }
  | { kind: "failure"; words: InvestigationFailureWords }
  | { kind: "data"; data: PolicyInvestigationResponse; request: PolicyInvestigationRequest; now: Date };

const filterLabels = { vendor: "Vendor", changeType: "Change type", grade: "Grade", field: "Changed field", timeStatus: "Time status" } as const;
const filterWord = (key: keyof typeof filterLabels, value: string) => key === "grade" ? gradeWord(value).label : key === "timeStatus" ? timeStatusWord(value) : value;
const countLine = (title: string, counts: Record<string, number> | undefined, word: (key: string) => string = key => key) => {
  const entries = Object.entries(counts ?? {});
  return entries.length === 0 ? null : <Typography variant="caption" display="block" key={title}>{title}: {entries.map(([key, n]) => `${word(key)} ${n}`).join(" · ")}</Typography>;
};

/**
 * Policy change investigation (contract POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16, slice 1c): which rule revisions were
 * recorded for chosen policies in a range, in a named zone, with the attribution grade, the time basis and the coverage of the
 * read. One typed read (`GET /api/v2/policy/change-investigation`); read-only. `security_admin` sees raw values, `replay_viewer`
 * the masked projection; every other role is refused by the server and gets the restricted panel. A run never says that nothing
 * changed: completeness is NOT_PROVEN, and UNKNOWN, UNAVAILABLE and NOT_EVALUATED never read as OK.
 */
export function PolicyChangeInvestigationTab({ policies, devices, openRule, openPolicy }: {
  policies: PolicyMetadata[]; devices: PolicyTarget[]; openRule: (policy: string, rule: string) => void; openPolicy: (policy: string) => void;
}) {
  const [draft, setDraft] = useState<InvestigationDraft>(() => {
    const zone = browserZone();
    const range = defaultRange(new Date(), zone);
    return { ...range, startOffset: "", endOffset: "", zone, policies: [], actors: [], vendor: "", changeType: "", grade: "", field: "", timeStatus: "", includeInitial: false };
  });
  const [run, setRun] = useState<Run>({ kind: "idle" });
  const [countOnce, setCountOnce] = useState(false);
  const [csvNote, setCsvNote] = useState("");
  const [exporting, setExporting] = useState(false);
  const serial = useRef(0);
  const patch = (next: Partial<InvestigationDraft>) => setDraft(previous => ({ ...previous, ...next }));

  const start = (override: Partial<InvestigationDraft> = {}) => {
    const next = { ...draft, ...override };
    setDraft(next); setCsvNote("");
    const mine = ++serial.current;
    setRun({ kind: "loading" });
    const request = requestOf(next);
    getPolicyChangeInvestigation(request).then(data => {
      if (mine !== serial.current) return;
      if (!data || !Array.isArray(data.rows) || !data.summary || !data.coverage || !data.range) throw new Error("Invalid investigation response");
      setRun({ kind: "data", data, request, now: new Date() });
    }).catch((failure: unknown) => {
      if (mine === serial.current) setRun({ kind: "failure", words: investigationFailure(failure) });
    });
  };
  const exportCsv = async (request: PolicyInvestigationRequest) => {
    setExporting(true); setCsvNote("");
    try {
      const blob = await downloadPolicyChangeInvestigation(request);
      const url = URL.createObjectURL(blob), link = document.createElement("a");
      link.href = url; link.download = "policy-change-investigation.csv"; link.click(); URL.revokeObjectURL(url);
    } catch (failure) { setCsvNote(investigationFailure(failure).text); }
    finally { setExporting(false); }
  };

  const failure = run.kind === "failure" ? run.words : null;
  // The two offsets of an ambiguous bound, offered on the field(s) that really are ambiguous in the chosen zone.
  const ambiguous = failure?.code === "LOCAL_TIME_AMBIGUOUS"
    ? (["start", "end"] as const).map(field => ({ field, offsets: validOffsets(draft[field], draft.zone) })).filter(item => item.offsets.length === 2) : [];
  const missing = failure?.code === "LOCAL_TIME_NOT_IN_ZONE"
    ? (["start", "end"] as const).filter(field => validOffsets(draft[field], draft.zone).length === 0 && draft[field] !== "") : [];

  const done = run.kind === "data" ? run : null;
  if (failure?.kind === "restricted") return <RestrictedPanel area="Policy change investigation" />;

  return <Box role="tabpanel" aria-label="Policy change investigation">
    <Typography variant="body2" sx={{ mb: 1 }}>
      Which rule revisions were recorded for the chosen policies in a range, with who is evidenced, when it is evidenced and what the read covers.
      The range is half-open: the start is included, the end is not. A run lists recorded changes only; it never states that nothing changed.</Typography>
    <Box component="form" aria-label="Investigation request" onSubmit={event => { event.preventDefault(); if (draft.policies.length > 0) start(); }}>
      <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mb: 1.5 }}>
        <TextField size="small" label="Start (local)" type="datetime-local" InputLabelProps={{ shrink: true }} value={draft.start}
          onChange={e => patch({ start: e.target.value, startOffset: "" })} error={missing.includes("start") || ambiguous.some(a => a.field === "start")} />
        <TextField size="small" label="End (local, not included)" type="datetime-local" InputLabelProps={{ shrink: true }} value={draft.end}
          onChange={e => patch({ end: e.target.value, endOffset: "" })} error={missing.includes("end") || ambiguous.some(a => a.field === "end")} />
        <TextField size="small" label="Zone (IANA id)" value={draft.zone} sx={{ minWidth: 200 }} inputProps={{ maxLength: 64, spellCheck: false }}
          helperText="For example Europe/Berlin, or UTC" onChange={e => patch({ zone: e.target.value, startOffset: "", endOffset: "" })} />
        {(Object.keys(filterLabels) as (keyof typeof filterLabels)[]).map(key => <TextField key={key} select size="small" label={filterLabels[key]} value={draft[key]} sx={{ minWidth: 150 }}
          onChange={e => patch({ [key]: e.target.value } as Partial<InvestigationDraft>)}>
          <MenuItem value="">Any</MenuItem>{FILTER_CHOICES[key].map(v => <MenuItem key={v} value={v}>{filterWord(key, v)}</MenuItem>)}
        </TextField>)}
        <FormControlLabel control={<Switch size="small" checked={draft.includeInitial} onChange={e => patch({ includeInitial: e.target.checked })} />} label="Include initial captures" />
      </Stack>
      <PolicyInvestigationScopePicker policies={policies} devices={devices} selected={draft.policies} onChange={ids => patch({ policies: ids })} />
      <Stack direction="row" gap={1} alignItems="center" sx={{ my: 1.5 }}>
        <Button type="submit" variant="contained" disabled={draft.policies.length === 0 || run.kind === "loading"}>{run.kind === "loading" ? "Reading…" : "Run investigation"}</Button>
        {draft.actors.length > 0 && <Typography variant="caption">{draft.actors.length} {draft.actors.length === 1 ? "actor" : "actors"} selected: the run is filtered to them.</Typography>}
      </Stack>
    </Box>

    {failure && <StatePanel variant="error" title={failure.text} code={failure.code} announce="alert">
      {ambiguous.map(({ field, offsets }) => <Stack key={field} direction="row" gap={1} alignItems="center" flexWrap="wrap" aria-label={`Choose the ${field} offset`}>
        <Typography variant="body2">{field === "start" ? "Start" : "End"} {draft[field].replace("T", " ")} happens twice:</Typography>
        <Button size="small" variant="outlined" onClick={() => start({ [`${field}Offset`]: offsets[0] } as Partial<InvestigationDraft>)}>Use the earlier one ({offsets[0]})</Button>
        <Button size="small" variant="outlined" onClick={() => start({ [`${field}Offset`]: offsets[1] } as Partial<InvestigationDraft>)}>Use the later one ({offsets[1]})</Button>
      </Stack>)}
      {missing.map(field => <Typography key={field} variant="body2">{field === "start" ? "Start" : "End"} {draft[field].replace("T", " ")} does not exist in {draft.zone}.</Typography>)}
    </StatePanel>}
    {run.kind === "loading" && <Typography role="status">Reading the recorded rule revisions… (given up after 20 s)</Typography>}
    {run.kind === "idle" && <Typography variant="body2" role="status" sx={{ color: m3.onSurfaceVar }}>Nothing has been read yet. Choose the range, the zone and the policies, then run the investigation.</Typography>}

    {done && <Results data={done.data} request={done.request} now={done.now} countOnce={countOnce} onCountOnce={setCountOnce}
      draftActors={draft.actors} onActors={actors => patch({ actors })} onRerun={() => start()} exporting={exporting} csvNote={csvNote} onCsv={request => void exportCsv(request)}
      openRule={openRule} openPolicy={openPolicy} />}
  </Box>;
}

function Results({ data, request, now, countOnce, onCountOnce, draftActors, onActors, onRerun, exporting, csvNote, onCsv, openRule, openPolicy }: {
  data: PolicyInvestigationResponse; request: PolicyInvestigationRequest; now: Date; countOnce: boolean; onCountOnce: (on: boolean) => void;
  draftActors: readonly string[]; onActors: (actors: string[]) => void; onRerun: () => void; exporting: boolean; csvNote: string; onCsv: (request: PolicyInvestigationRequest) => void;
  openRule: (policy: string, rule: string) => void; openPolicy: (policy: string) => void;
}) {
  const masked = data.projection === "MASKED";
  const range = data.range, summary = data.summary;
  const notListed = data.rowsNotListed ?? 0;
  const rows = data.rows;
  return <Box>
    <Typography variant="body2" data-range-header title={`${range.start} — ${range.end} (UTC)`} sx={{ fontWeight: 500, mt: 1 }}>
      [{zonedStamp(range.startLocal ?? range.start)}, {zonedStamp(range.endLocal ?? range.end)}) {range.zone}</Typography>
    {masked
      ? <Typography variant="caption" display="block" role="note" data-masked-line>Masked view (aiview): addresses and device identities are masked and administrator names are shown as stored. The CSV and the ambiguous-actor candidates are not available here.</Typography>
      : <Stack direction="row" gap={1} alignItems="center" sx={{ my: 0.5 }}>
        <Button size="small" variant="outlined" disabled={exporting} onClick={() => onCsv(request)}>{exporting ? "Exporting…" : "Download CSV"}</Button>
        {csvNote && <Typography variant="caption" role="alert">{csvNote}</Typography>}
      </Stack>}

    <StatePanel variant="not_evaluated" announce="status" title={statementWords(data.coverage.statement, data.coverage.completeness)}
      body="The list shows recorded changes only. Skipped captures and ambiguous keys are not retained in this slice, so a range is never reported as free of changes." />

    <Box aria-label="Investigation summary" sx={{ display: "grid", gap: 1.5, gridTemplateColumns: "repeat(auto-fit, minmax(190px, 1fr))", my: 2 }}>
      <KpiCard label={countOnce ? "Distinct rule changes" : "Rule revisions listed"} value={countOnce ? summary.rowsCountOnce : summary.rows}
        sentence={countOnce ? "a rule changed in several policies of one batch is counted once" : "one per rule revision per policy; recorded, not a completeness claim"} />
    </Box>
    <FormControlLabel control={<Switch size="small" checked={countOnce} onChange={e => onCountOnce(e.target.checked)} />}
      label={`Count a shared rule once (${summary.rowsCountOnce} instead of ${summary.rows})`} />
    {countLine("Rule revisions listed, by change type", summary.byChangeType)}
    {countLine("Rule revisions listed, by grade", summary.byGrade, key => gradeWord(key).label)}
    {countLine("Rule revisions listed, by time status", summary.byTimeStatus)}
    {notListed > 0 && <Typography variant="body2" role="status" data-rows-not-listed>+{notListed} more rule revisions not listed (the list is capped).</Typography>}

    <InvestigationActorPicker values={data.actorPicker?.values ?? []} more={data.actorPicker?.more ?? 0} selected={draftActors} onChange={onActors} />
    {draftActors.length > 0 && <Button size="small" variant="outlined" onClick={onRerun}>Run again for the selected actors</Button>}
    {data.coverageLine && <InvestigationCoverageLine line={data.coverageLine} />}

    {rows.length > 0
      ? <PolicyInvestigationRows rows={rows} now={now} canSeeCandidates={!masked} openRule={openRule} openPolicy={openPolicy} />
      : <Typography variant="body2" role="status" sx={{ my: 1 }}>No recorded rule revision matches this range and these filters. Read the coverage below before drawing any conclusion.</Typography>}
    {data.hypotheses && <InvestigationHypothesesPanel hypotheses={data.hypotheses} rows={rows} now={now} />}
    <InvestigationCoveragePanel coverage={data.coverage} now={now} />
  </Box>;
}
