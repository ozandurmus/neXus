import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Checkbox, FormControlLabel, MenuItem, Radio, RadioGroup, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { listOfflineAnalyses, tightenRule, type RuleTighteningResult, type TighteningRule } from "../../auth/adminApi";
import { FILE_HINT, NO_PREVIEW_NOTE, PLAIN_PREVIEW_BYTES, csvText, gzipPreviewText, isCsvName, isGzipName, parsePreview, suggestMapping, type OfflineField } from "./offlineCsv";
import { isPolicyBusy, POLICY_BUSY_MESSAGE } from "./PolicyRuleViewer";
import { downloadText } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";

/** The columns this analysis reads; the rule column is required, because a row counts only when the log itself names the rule. */
const COLUMNS: readonly { field: OfflineField; label: string; needed: boolean }[] = [
  { field: "source", label: "Source IP", needed: true }, { field: "destination", label: "Destination IP", needed: true },
  { field: "port", label: "Destination port", needed: true }, { field: "protocol", label: "Protocol", needed: true },
  { field: "rule", label: "Log rule id, UID or name", needed: true }, { field: "time", label: "Time", needed: false },
  { field: "action", label: "Action", needed: false }, { field: "count", label: "Count", needed: false },
];
type Mapping = Partial<Record<OfflineField, string>>;
const picked = (mapping: Mapping): Record<string, string> =>
  Object.fromEntries(COLUMNS.flatMap(({ field }) => mapping[field] ? [[field, mapping[field] as string]] : []));
const complete = (mapping: Mapping) => {
  const used = Object.values(picked(mapping));
  return COLUMNS.every(c => !c.needed || mapping[c.field]) && new Set(used).size === used.length;
};

const STATUS_WORDS: Readonly<Record<string, string>> = {
  NOT_ELIGIBLE: "This rule cannot be narrowed from the stored policy.",
  NO_TRAFFIC_OBSERVED: "The log holds no usable traffic of this rule. That does not prove the rule is unused.",
  MANUAL_REVIEW_REQUIRED: "An exact result is too large to propose. It was not widened to fit; review the rule by hand.",
  VALIDATION_FAILED: "The proposal did not pass its own check and is withheld.",
  INSUFFICIENT_EVIDENCE: "The evidence has gaps: the rules below match only the traffic that could be read and attributed to this rule.",
  PROVISIONAL_RECOMMENDATION: "The rules below match the observed traffic exactly. People still have to approve them.",
};
const REASON_WORDS: Readonly<Record<string, string>> = {
  INVALID_ROWS: "Some rows could not be read.",
  ROWS_WITHOUT_RULE_IDENTITY: "Some rows that could belong to this rule do not name one rule.",
  ROWS_WITH_UNKNOWN_RULE: "Some rows that could belong to this rule name a rule the stored policy does not hold; they are not in the proposal.",
  ACTION_VALUES_NOT_RECOGNISED: "Some rows of this rule have an action that is not recognised as allowed or blocked; they are not in the proposal.",
  FLOWS_NOT_IPV4_TCP_UDP: "The rule also carried traffic that is not IPv4 tcp or udp; it is not in the proposal.",
  FLOWS_OUTSIDE_STORED_RULE: "The log names this rule for traffic the stored rule does not match: the rule changed, or addresses were translated.",
  OBSERVATION_TOO_SHORT: "Too few days with traffic, or the time column is not mapped.",
  POLICY_OLDER_THAN_LOG: "The stored policy is older than the end of the log.",
  RULE_CHANGE_DATE_UNKNOWN: "The date of the rule's last change is not stored, so it may have changed during the log period.",
  RULE_CHANGED_DURING_PERIOD: "The rule was changed after the log period began.",
  NO_FLOW_OF_THIS_RULE: "No accepted flow in the log names this rule.",
  FLOW_LIMIT_EXCEEDED: "The log holds more distinct flows of this rule than can be analysed.",
  RULE_EXPANSION_LIMIT_EXCEEDED: "More rules, or longer lists, are needed than the limit allows.",
  INSIDE_ORIGINAL_RULE: "Check not passed: every new rule lies inside the original rule.",
  NO_UNOBSERVED_COMBINATION: "Check not passed: nothing is opened that was not observed.",
  OBSERVED_TRAFFIC_KEPT: "Check not passed: all observed traffic stays allowed.",
  UNSUPPORTED_VENDOR: "Only Check Point and Palo Alto rules are supported.",
  SNAPSHOT_INCOMPLETE: "The stored policy is not completely collected.",
  RULE_NOT_ENABLED: "The rule is not enabled.",
  NOT_AN_ALLOW_RULE: "The rule does not allow traffic.",
  SERVICE_DEPENDS_ON_APPLICATION_OR_SOURCE_PORT: "The service depends on the application or on a source port.",
};
const REMOVAL_WORDS: Readonly<Record<string, string>> = {
  NO_LATER_ALLOW: "No later rule of the stored rulebase would allow the rest of its traffic.",
  LATER_ALLOW_OVERLAPS: "A later rule still allows part or all of its traffic, so removing it closes less than expected.",
  INDETERMINATE: "UNKNOWN: what later rules would do with its traffic could not be decided.",
};
export const reasonWords = (code: string) => REASON_WORDS[code]
  ?? (code.startsWith("RULE_NOT_RESOLVED: ") ? `The rule could not be resolved: ${code.slice("RULE_NOT_RESOLVED: ".length)}.` : "UNKNOWN reason.");
/** A decimal string with thousands separators; a value that is not one is UNKNOWN, never a guess. */
export const wholeNumber = (text: string | undefined) => text && /^\d+$/.test(text) ? text.replace(/\B(?=(\d{3})+$)/g, ",") : "UNKNOWN";

type Option = "several" | "single";
type Cells = Pick<TighteningRule, "source" | "destination" | "service">;
/** The rules of one option; one rule that would open unobserved access is never an option. */
export function optionRules(result: RuleTighteningResult, option: Option): readonly Cells[] {
  if (option === "several") return result.proposedRules ?? [];
  const one = result.singleRule;
  return one?.selectable && one.source && one.destination && one.service ? [{ source: one.source, destination: one.destination, service: one.service }] : [];
}
export const tighteningCsv = (rules: readonly Cells[]) =>
  csvText([["Position", "Source", "Destination", "Service"], ...rules.map((r, i) => [String(i + 1), r.source.join(" "), r.destination.join(" "), r.service.join(" ")])]);

function Result({ result }: { readonly result: RuleTighteningResult }) {
  const [option, setOption] = useState<Option>("several");
  const several = result.proposedRules ?? [], one = result.singleRule;
  const rules = optionRules(result, option);
  const exactInOne = several.length === 1;
  const gaps = [...new Set([...result.reasons, ...(result.evidenceGaps ?? [])])];
  return <Box role="region" aria-label="Narrower rules" data-tightening-status={result.status} sx={{ mt: 1.5 }}>
    <Alert severity={result.status === "PROVISIONAL_RECOMMENDATION" ? "info" : "warning"}>{STATUS_WORDS[result.status] ?? "UNKNOWN result."}</Alert>
    {gaps.length > 0 && <Box component="ul" aria-label="What limits this result" sx={{ m: 0, mt: 1, pl: 2.5 }}>
      {gaps.map(code => <li key={code}><Typography variant="body2">{reasonWords(code)}</Typography></li>)}</Box>}
    {result.evidence && <Typography variant="body2" sx={{ mt: 1 }}>Traffic on {result.evidence.observedDays} days · {result.distinctFlows ?? "UNKNOWN"} different source, destination and port combinations
      {typeof result.flowsSeenOnOneDay === "number" ? ` · ${result.flowsSeenOnOneDay} of them seen on one day only` : ""}.</Typography>}
    {several.length > 0 && <>
      <Typography variant="body2" sx={{ mt: 1 }}>Combinations the rule allows today: {wholeNumber(result.combinationsBefore)}. With the narrower rules: {wholeNumber(result.combinationsAfter)}.</Typography>
      {!exactInOne && <RadioGroup aria-label="How to write it" value={option} onChange={(_e, value) => setOption(value as Option)} sx={{ mt: 1 }}>
        <FormControlLabel value="several" control={<Radio size="small" />} label={`${several.length} rules: opens only what was observed`} />
        <FormControlLabel value="single" control={<Radio size="small" />} disabled={!one?.selectable}
          label={`One rule: ${one?.selectable ? "opens only what was observed" : `not available, it would open ${wholeNumber(one?.unobservedCombinations)} combinations that were not observed`}`} />
      </RadioGroup>}
      <Box sx={{ overflowX: "auto", mt: 1 }}><Table size="small" aria-label="Proposed rules">
        <TableHead><TableRow>{["#", "Source", "Destination", "Service"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
        <TableBody>{rules.map((r, i) => <TableRow key={i}><TableCell>{i + 1}</TableCell>
          {[r.source, r.destination, r.service].map((cell, j) => <TableCell key={j} sx={{ overflowWrap: "anywhere", verticalAlign: "top" }}>{cell.join(", ")}</TableCell>)}</TableRow>)}</TableBody>
      </Table></Box>
      <Button size="small" variant="outlined" sx={{ mt: 1 }} onClick={() => downloadText("narrower-rules.csv", tighteningCsv(rules))}>Export rules (CSV)</Button>
      {result.placement && <Typography variant="body2" sx={{ mt: 1 }}>Where to write them: {result.placement}</Typography>}
      {result.afterRemoval && <Typography variant="body2" sx={{ mt: 0.5 }}>If the original rule is removed later: {REMOVAL_WORDS[result.afterRemoval.outcome] ?? "UNKNOWN."}</Typography>}
    </>}
    {result.limitations.map(text => <Typography key={text} variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>{text}</Typography>)}
  </Box>;
}

/**
 * "Narrow this rule" on the detail of a broad rule: one log file in, exact narrower rules out. The file, its rows and the answer are
 * never stored, and nothing contacts a device or enters a change list. Shown only when the server says this user may upload a log.
 */
export function PolicyRuleTightening({ policy, ruleId }: { readonly policy: string; readonly ruleId: string }) {
  // The policy the server said this user may upload a log for; the role planes are wider than that permission.
  const [managed, setManaged] = useState<string | null>(null);
  const [open, setOpen] = useState(false), [file, setFile] = useState<File | null>(null), [headers, setHeaders] = useState<string[]>([]), [note, setNote] = useState("");
  const [mapping, setMapping] = useState<Mapping>({}), [confirmed, setConfirmed] = useState(false);
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [result, setResult] = useState<RuleTighteningResult | null>(null);
  const request = useRef(0);
  useEffect(() => () => { request.current++; }, []);
  useEffect(() => {
    let current = true;
    setManaged(null);
    listOfflineAnalyses(policy).then(data => { if (current && data?.canManage === true) setManaged(policy); }).catch(() => {});
    return () => { current = false; };
  }, [policy]);
  if (managed !== policy) return null;

  const choose = async (selected?: File) => {
    const mine = ++request.current;
    setFile(null); setHeaders([]); setNote(""); setMapping({}); setConfirmed(false); setError(""); setResult(null);
    if (!selected) return;
    if (!isCsvName(selected.name) || !selected.size || selected.size > 100_000_000) { setError(`${FILE_HINT}.`); return; }
    try {
      let head: { text: string; complete: boolean } | null;
      if (isGzipName(selected.name)) head = await gzipPreviewText(selected);
      else { const prefix = selected.slice(0, PLAIN_PREVIEW_BYTES); head = { text: await prefix.text(), complete: prefix.size === selected.size }; }
      if (request.current !== mine) return;
      if (!head) { setNote(NO_PREVIEW_NOTE); setFile(selected); return; }
      const parsed = parsePreview(head.text, head.complete);
      setHeaders(parsed.headers); setMapping(suggestMapping(parsed.headers)); setFile(selected);
    } catch { if (request.current === mine) setError("The CSV header could not be read. Use UTF-8, commas and valid quoting."); }
  };
  const submit = async () => {
    if (!file || !confirmed || !complete(mapping) || busy) return;
    const mine = ++request.current;
    setBusy(true); setError(""); setResult(null);
    try {
      const answer = await tightenRule(policy, ruleId, file, picked(mapping));
      if (request.current !== mine) return;
      if (typeof answer?.status !== "string" || !Array.isArray(answer.reasons) || !Array.isArray(answer.limitations)) setError("The answer could not be read.");
      else setResult(answer);
    } catch (failure) {
      if (request.current !== mine) return;
      const { status, body } = failure as { status?: number; body?: { error?: string } };
      setError(isPolicyBusy(failure) ? POLICY_BUSY_MESSAGE : status === 403 ? "Your role may not upload a log." : status === 429 ? "Another analysis is running. Retry shortly."
        : status === 0 ? "The request timed out. Nothing was stored; try again." : `Upload rejected. ${body?.error ?? "Check the CSV and column mapping."}`);
    } finally { if (request.current === mine) setBusy(false); }
  };
  const setColumn = (field: OfflineField, value: string) => { setMapping(m => ({ ...m, [field]: value })); setConfirmed(false); };

  if (!open) return <Button size="small" variant="outlined" sx={{ mt: 1.5 }} onClick={() => setOpen(true)}>Narrow this rule from a log</Button>;
  return <Box role="group" aria-label="Narrow this rule from a log" sx={{ mt: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="body2">Upload a traffic log that names this rule. Nothing is sent to a device, and the file and the result are never saved.</Typography>
    <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="center" sx={{ mt: 1 }}>
      <Button component="label" role={undefined} variant="outlined" size="small" disabled={busy}>Choose log export
        <input aria-label="Traffic log CSV file" type="file" accept=".csv,.csv.gz,text/csv" hidden onChange={e => { void choose(e.target.files?.[0]); e.target.value = ""; }} /></Button>
      {file && <Typography component="span" variant="body2" sx={{ overflowWrap: "anywhere" }}>{file.name}</Typography>}
    </Stack>
    {file && <>
      {note && <Typography variant="caption" display="block" role="status" sx={{ mt: 1 }}>{note}.</Typography>}
      <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1.5 }}>
        {COLUMNS.map(({ field, label, needed }) => <TextField key={field} size="small" select={!note} label={label} required={needed} disabled={busy} value={mapping[field] ?? ""}
          sx={{ minWidth: 170 }} onChange={e => setColumn(field, e.target.value)}>
          {note ? undefined : [<MenuItem key="" value="">{needed ? "Select column" : "Not mapped"}</MenuItem>, ...headers.map(h => <MenuItem key={h} value={h}>{h}</MenuItem>)]}
        </TextField>)}
      </Stack>
      <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mt: 1 }}>
        <FormControlLabel label="I confirm the columns" control={<Checkbox size="small" checked={confirmed} disabled={busy || !complete(mapping)} onChange={e => setConfirmed(e.target.checked)} />} />
        <Button size="small" variant="contained" disabled={busy || !confirmed || !complete(mapping)} onClick={() => void submit()}>Find narrower rules</Button>
      </Stack>
    </>}
    {busy && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Analysing… a large log may take several minutes.</Typography>}
    {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
    {result && <Result result={result} />}
  </Box>;
}
