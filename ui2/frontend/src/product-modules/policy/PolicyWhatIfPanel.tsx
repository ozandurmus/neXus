import { useState } from "react";
import { Accordion, AccordionDetails, AccordionSummary, Alert, Box, Button, Chip, MenuItem, Stack, TextField, Typography } from "@mui/material";
import { downloadPolicyWhatIf, runPolicyWhatIf, type PolicyWhatIfResult, type WhatIfPlacement } from "../../auth/adminApi";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { policyFailureText, SnapshotFreshnessChip } from "./PolicyRuleViewer";
import {
  EMPTY_FORM, HEADLINE_WORDS, MAX_CELL_ENTRIES, NOTE_WORDS, PLACEMENT_LABEL, WHAT_IF_ENTRY_HELP, WHAT_IF_HEADING, WHAT_IF_INTRO, WHAT_IF_LIMIT_PREFIX,
  breadthSentence, buildWhatIfRequest, cappedRules, downstreamSentence, entryCount, formReady, mergeSentence, proofFileName, reachabilitySentence,
  stateLabel, stateTone, zoneSentence, type WhatIfForm,
} from "./policyWhatIfModel";

/**
 * Policy Insights cleanup step 5 (Flow 10, Q32): the pre-change what-if check of a planned rule. Read-only; the request is sent only when
 * the user clicks, stores nothing and contacts no device. Four checks, each with its own state; a check that could not be evaluated says so.
 */
function Check({ id, title, state, sentence, children }: { id: string; title: string; state: string | undefined; sentence: string; children?: React.ReactNode }) {
  return <Box component="section" aria-label={title} data-check={id} data-state={state} sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 2, p: 1.5, minWidth: 0 }}>
    <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
      <Typography variant="subtitle2" component="h4">{title}</Typography>
      <Chip size="small" color={stateTone(state)} variant={stateTone(state) === "default" ? "outlined" : "filled"} label={stateLabel(state)} />
    </Stack>
    <Typography variant="body2" sx={{ mt: 0.5 }}>{sentence}</Typography>
    {children}
  </Box>;
}

function RuleList({ label, rows }: { label: string; rows: ReturnType<typeof cappedRules> }) {
  if (rows.labels.length === 0) return null;
  return <Box component="ul" aria-label={label} sx={{ m: 0, mt: 0.5, pl: 2.5, fontSize: 13 }}>
    {rows.labels.map(text => <li key={text}>{text}</li>)}
    {rows.more > 0 && <li>+{rows.more} more</li>}
  </Box>;
}

export function WhatIfResultView({ result, onDownload, busy }: { result: PolicyWhatIfResult; onDownload: () => void; busy: boolean }) {
  if (!result.supported || !result.checks || !result.candidate) {
    return <Alert severity="info" role="status">The stored package is of a vendor Policy Insights does not analyse; no check was run, which does not mean the rule is fine.</Alert>;
  }
  const c = result.checks, cand = result.candidate;
  const notes = cand.notes.filter(note => NOTE_WORDS[note]);
  return <Stack gap={1.5} data-what-if-result data-headline={result.headline}>
    <Alert severity={result.headline === "SEGMENTATION_VIOLATION" || result.headline === "CONFLICTS_WITH_EARLIER_RULE" ? "error" : result.headline === "NO_FINDING" ? "success" : "warning"} role="status">
      {HEADLINE_WORDS[result.headline ?? ""] ?? "Not evaluated."}
    </Alert>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>
        Rule placed at position {cand.position} of the {cand.ruleCountBefore} rules of one section; evidence is the stored snapshot collected {formatStamp(result.collectedAt)}.
      </Typography>
      <SnapshotFreshnessChip at={result.collectedAt} now={new Date()} />
    </Stack>
    {notes.length > 0 && <Box component="ul" aria-label="Notes on the input" sx={{ m: 0, pl: 2.5, fontSize: 13 }}>{notes.map(note => <li key={note}>{NOTE_WORDS[note]}</li>)}</Box>}
    <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", md: "1fr 1fr" }, gap: 1.5 }}>
      <Check id="zoneMatrix" title="1. Zone matrix" state={c.zoneMatrix.state} sentence={zoneSentence(result)}>
        {(c.zoneMatrix.pairs ?? []).length > 0 && <Box component="ul" aria-label="Violated zone pairs" sx={{ m: 0, mt: 0.5, pl: 2.5, fontSize: 13 }}>
          {(c.zoneMatrix.pairs ?? []).slice(0, 10).map((p, i) => <li key={i}>{p.from} to {p.to} ({p.severity}; {p.notAllowedServiceCount} service(s) not allowed)</li>)}
        </Box>}
      </Check>
      <Check id="reachability" title="2. Rules before this position" state={c.reachability.state} sentence={reachabilitySentence(result)}>
        <RuleList label="Earlier rules" rows={cappedRules(c.reachability.rules, c.reachability.more)} />
      </Check>
      <Check id="mergeAlternative" title="3. Merge instead" state={c.mergeAlternative.state} sentence={mergeSentence(result)}>
        <RuleList label="Rule to widen" rows={cappedRules(c.mergeAlternative.rules, 0)} />
      </Check>
      <Check id="downstream" title="4. Rules behind it and breadth" state={c.downstream.state} sentence={downstreamSentence(result)}>
        <RuleList label="Newly affected rules" rows={cappedRules(c.downstream.rules, c.downstream.more)} />
        <Typography variant="body2" sx={{ mt: 1 }} data-breadth>{breadthSentence(result)}</Typography>
      </Check>
    </Box>
    {(result.notEvaluated ?? []).length > 0 && <Typography variant="caption" role="note" sx={{ color: m3.onSurfaceVar }}>
      Not evaluated: {(result.notEvaluated ?? []).join(", ")}. A check that was not evaluated is not a pass.
    </Typography>}
    <Box>
      <Typography variant="caption" sx={{ fontWeight: 700 }}>{WHAT_IF_LIMIT_PREFIX}</Typography>
      <Box component="ul" aria-label={WHAT_IF_LIMIT_PREFIX} sx={{ m: 0, pl: 2.5, fontSize: 12, color: m3.onSurfaceVar }}>{(result.limits ?? []).map(text => <li key={text}>{text}</li>)}</Box>
    </Box>
    <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
      <Button size="small" variant="outlined" disabled={busy} onClick={onDownload} sx={{ textTransform: "none" }}>Download POL-01 what-if proof (CSV)</Button>
      {result.digest && <Typography variant="caption" sx={{ color: m3.onSurfaceVar, overflowWrap: "anywhere" }}>SHA-256 of this assessment: {result.digest}</Typography>}
    </Stack>
  </Stack>;
}

export function PolicyWhatIfPanel({ policy }: { policy: string }) {
  const [form, setForm] = useState<WhatIfForm>(EMPTY_FORM);
  const [result, setResult] = useState<PolicyWhatIfResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const set = <K extends keyof WhatIfForm>(key: K, value: WhatIfForm[K]) => setForm(f => ({ ...f, [key]: value }));
  const run = async () => {
    setBusy(true); setFailure(null);
    try { setResult((await runPolicyWhatIf(policy, buildWhatIfRequest(form))).whatIf); }
    catch (error) { setResult(null); setFailure(policyFailureText(error, "The what-if check could not be run")); }
    finally { setBusy(false); }
  };
  const download = async () => {
    setBusy(true); setFailure(null);
    try {
      const url = URL.createObjectURL(await downloadPolicyWhatIf(policy, buildWhatIfRequest(form))), a = document.createElement("a");
      a.href = url; a.download = proofFileName(); a.click(); URL.revokeObjectURL(url);
    }
    catch (error) { setFailure(policyFailureText(error, "The what-if proof could not be downloaded")); }
    finally { setBusy(false); }
  };
  const cell = (key: "source" | "destination" | "service" | "application", label: string) => <TextField size="small" multiline minRows={2} maxRows={6} label={label} value={form[key]}
    onChange={event => set(key, event.target.value)} inputProps={{ "aria-label": label }}
    helperText={entryCount(form[key]) > MAX_CELL_ENTRIES ? `Only the first ${MAX_CELL_ENTRIES} entries are checked (+${entryCount(form[key]) - MAX_CELL_ENTRIES} more are not).` : undefined} />;
  return <Accordion disableGutters variant="outlined" sx={{ mt: 2 }} data-what-if-panel>
    <AccordionSummary aria-label={WHAT_IF_HEADING}><Typography variant="subtitle1" component="h3">{WHAT_IF_HEADING}</Typography></AccordionSummary>
    <AccordionDetails>
      <Stack gap={1.5}>
        <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>{WHAT_IF_INTRO}</Typography>
        <Stack direction="row" gap={1} flexWrap="wrap" alignItems="flex-start">
          <TextField select size="small" label="Action" value={form.action} onChange={event => set("action", event.target.value as "accept" | "drop")} sx={{ minWidth: 120 }}>
            <MenuItem value="accept">Accept</MenuItem><MenuItem value="drop">Drop</MenuItem>
          </TextField>
          <TextField select size="small" label="Position" value={form.placement} onChange={event => set("placement", event.target.value as WhatIfPlacement)} sx={{ minWidth: 200 }}>
            {(Object.keys(PLACEMENT_LABEL) as WhatIfPlacement[]).map(key => <MenuItem key={key} value={key}>{PLACEMENT_LABEL[key]}</MenuItem>)}
          </TextField>
          {(form.placement === "ABOVE" || form.placement === "BELOW") && <TextField size="small" label="Rule number or id" value={form.anchor}
            onChange={event => set("anchor", event.target.value)} helperText="The rule the new one goes above or below." />}
        </Stack>
        <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>{WHAT_IF_ENTRY_HELP}</Typography>
        <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", md: "repeat(3, 1fr)" }, gap: 1 }}>
          {cell("source", "Source")}{cell("destination", "Destination")}{cell("service", "Service")}
        </Box>
        <Box sx={{ display: "grid", gridTemplateColumns: { xs: "1fr", md: "repeat(3, 1fr)" }, gap: 1 }}>
          {cell("application", "Application (Palo Alto)")}
          <TextField size="small" label="From zones (Palo Alto)" value={form.fromZones} onChange={event => set("fromZones", event.target.value)} />
          <TextField size="small" label="To zones (Palo Alto)" value={form.toZones} onChange={event => set("toZones", event.target.value)} />
        </Box>
        <Box><Button variant="contained" size="small" disabled={busy || !formReady(form)} onClick={() => void run()} sx={{ textTransform: "none" }}>Run what-if check</Button></Box>
        {failure && <Alert severity="error" role="alert">{failure}</Alert>}
        {result && <WhatIfResultView result={result} onDownload={() => void download()} busy={busy} />}
      </Stack>
    </AccordionDetails>
  </Accordion>;
}
