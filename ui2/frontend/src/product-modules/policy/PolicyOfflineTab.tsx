import { useEffect, useRef, useState, type ReactNode } from "react";
import { Alert, Box, Button, Checkbox, CircularProgress, FormControlLabel, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import { deleteOfflineAnalysis, getOfflineAnalysis, getPolicy, listOfflineAnalyses, uploadBoundOfflineAnalysis, uploadOfflineAnalysis, type OfflineAnalysisResult, type OfflineAnalysisSummary, type OfflineBoundUpload } from "../../auth/adminApi";
import { FILE_HINT, NO_PREVIEW_NOTE, PLAIN_PREVIEW_BYTES, bindingFields, csvText, fields, gzipPreviewText, isCsvName, isGzipName, parsePreview, presetName, headerDigest, rememberMapping, rememberedMapping, required, suggestMapping, type OfflineField } from "./offlineCsv";
import { RuleUsagePicker, type RuleChoice } from "./RuleUsagePicker";
import { RuleUsagePolicyResult } from "./RuleUsagePolicyResult";
import { insightsLink } from "./policyInsightsDeepLink";
import { RuleUsageResult, UNOBSERVED_LISTS_WARNING, listsMayAllowUnobserved, ruleUsageCsv } from "./RuleUsageResult";
import { BINDING_OUTCOME_WORDS, counted } from "./ruleUsageWords";
import { PLANE_ADMIN, useRoleAllows } from "../../app-shell/actionAccess";
import { RestrictedDropZone } from "../../ui-kit/RestrictedDropZone";
import { plural } from "../../ui-kit/plural";
import { downloadText } from "../../ui-kit/csv";
import { isPolicyBusy, policyFailureText, POLICY_BUSY_MESSAGE } from "./PolicyRuleViewer";
import { m3 } from "../../theme/m3Theme";

const labels: Record<OfflineField, string> = { source: "Source IP", destination: "Destination IP", port: "Destination port", protocol: "Protocol",
  time: "Time", action: "Action", sourceZone: "Source zone", destinationZone: "Destination zone", rule: "Log rule id, UID or name", count: "Count",
  layer: "Layer UUID (Check Point, optional)", device: "Firewall serial (Palo Alto, optional)" };
const isRequired = (field: OfflineField) => (required as readonly string[]).includes(field);
type Mapping = Partial<Record<OfflineField, string>>;
const mappingIsValid = (mapping: Mapping) => {
  const used = Object.values(mapping).filter(Boolean);
  return required.every(f => mapping[f]) && new Set(used).size === used.length;
};
export function offlineResultsCsv(result: OfflineAnalysisResult): string {
  const rows: string[][] = [["Field", "Value"]];
  const visit = (value: unknown, path: string) => {
    if (value !== null && typeof value === "object") Object.entries(value).forEach(([key, child]) => visit(child, path ? `${path}.${key}` : key));
    else rows.push([path, value == null ? "" : String(value)]);
  };
  visit(result, "");
  (result.rules ?? []).forEach((rule, i) => { if (listsMayAllowUnobserved(rule.narrowing)) rows.push([`rules.${i}.narrowing.warning`, UNOBSERVED_LISTS_WARNING]); });
  return csvText(rows);
}
/** The two analyses of Rule object usage: one rule's objects, or every rule of the policy (the former Offline analysis). */
export type RuleUsageMode = "rule" | "policy";
/** What the server said about the rule of a One-rule upload (ROU-1): refused by name, never resolved by a guess. */
export function ruleRefusalText(code: string | undefined): string | null {
  if (code?.startsWith("RULE_NOT_FOUND")) return "The rule was not found in this policy snapshot. Choose it from the list or check the pasted rule UID / id. Nothing was analysed.";
  if (code?.startsWith("RULE_AMBIGUOUS")) return "That rule UID / id matches more than one rule of this snapshot. Choose the rule from the list. Nothing was analysed.";
  return null;
}
/**
 * The upload, its column mapping, the stored analyses and their result (ledger amendment section 13, PO 2026-11-30).
 * The upload is one line: file, columns, analyze. A log with a rule column names no policy: each row goes to the stored
 * policy that holds its rule (D17), and the analysis is of the whole policy. `mode` is what the next upload asks for;
 * `auto` lets the file decide (whole policy with a rule column, one rule without). A stored analysis is shown in the view
 * of the mode it was made in, whatever the switch says.
 */
export function PolicyOfflineTab({ policy, openRule, mode = "policy", onMode, policyLabel, policyPicker, ruleId, onRuleId }: {
  policy: string; openRule: (ruleId: string, policyId: string) => void; mode?: RuleUsageMode | "auto"; onMode?: (mode: RuleUsageMode) => void;
  policyLabel?: (policyId: string) => string;
  /** The control that chooses the stored policy; drawn where a policy is needed (an upload that has to name one, the stored list). */
  policyPicker?: ReactNode;
  /**
   * The rule the address names (`rule=`), when the screen keeps the rule in its address: the tab starts on it and follows it
   * (back/forward, a shared link). `undefined` leaves the rule to the picker alone. `onRuleId` reports a rule chosen or cleared in the picker.
   */
  ruleId?: string | null; onRuleId?: (ruleId: string | null) => void;
}) {
  const [rule, setRule] = useState<RuleChoice | null>(null);
  // The rule id the policy snapshot was asked for and did not hold (a stale link): said plainly, never replaced by a guess.
  const [ruleMissing, setRuleMissing] = useState<string | null>(null);
  const ruleRef = useRef(rule), lastPolicy = useRef(policy);
  ruleRef.current = rule;
  const [analyses, setAnalyses] = useState<OfflineAnalysisSummary[]>([]), [canManage, setCanManage] = useState(false);
  const [page, setPage] = useState(0), [refresh, setRefresh] = useState(0), [loading, setLoading] = useState(true);
  const [file, setFile] = useState<File | null>(null), [preview, setPreview] = useState<{ headers: string[]; rows: string[][] } | null>(null), [previewNote, setPreviewNote] = useState("");
  const [mapping, setMapping] = useState<Mapping>({}), [confirmed, setConfirmed] = useState(false);
  // The digest of this file's header (null when it cannot be remembered), whether its mapping came from an earlier upload, and whether the mapping fields are open.
  const [digest, setDigest] = useState<string | null>(null), [recalled, setRecalled] = useState(false), [editing, setEditing] = useState(false);
  // With a rule column the rows find their own policies; the operator may still send the whole file to one policy.
  const [target, setTarget] = useState<"byRule" | "chosen">("byRule");
  const [bound, setBound] = useState<OfflineBoundUpload | null>(null);
  const [result, setResult] = useState<OfflineAnalysisResult | null>(null), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const generation = useRef(0), resultRequest = useRef(0), inFlight = useRef(false), mounted = useRef(true);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; generation.current++; resultRequest.current++; }; }, []);
  // A rule belongs to one policy snapshot: another policy starts without a chosen rule and at the first page of its list.
  useEffect(() => { setPage(0); }, [policy]);
  // The rule of the address is looked up in the chosen snapshot with the same search the picker uses; it is picked only when that
  // search returns a rule with exactly this id, otherwise it stays an unpicked id that the server resolves or refuses by name (ROU-1).
  useEffect(() => {
    const policyChanged = lastPolicy.current !== policy;
    lastPolicy.current = policy;
    const current = policyChanged ? null : ruleRef.current;
    if (policyChanged && ruleRef.current) { ruleRef.current = null; setRule(null); }
    if (ruleId === undefined) return;
    if (!policy || !ruleId) { if (ruleRef.current) { ruleRef.current = null; setRule(null); } return; }
    if (current?.ruleId === ruleId) return;
    ruleRef.current = { ruleId, picked: false };
    setRule({ ruleId, picked: false }); setRuleMissing(null);
    let active = true;
    getPolicy(policy, 0, ruleId).then((found) => {
      if (!active) return;
      for (const section of found.sections ?? []) {
        const hit = (section.rules ?? []).find((r) => r.id === ruleId);
        if (hit) { setRule({ ruleId, picked: true, number: hit.number, name: hit.name, sectionName: section.name }); return; }
      }
      setRuleMissing(ruleId);
    }).catch(() => undefined);
    return () => { active = false; };
  }, [policy, ruleId]);
  const chooseRule = (choice: RuleChoice | null) => { setRule(choice); onRuleId?.(choice ? choice.ruleId : null); };
  useEffect(() => {
    let active = true; setLoading(true); setCanManage(false); setError(""); setAnalyses([]);
    if (!policy) { setLoading(false); return; }
    listOfflineAnalyses(policy, page).then(data => { if (active) { setAnalyses(data.analyses); setCanManage(data.canManage); } })
      .catch(failure => { if (active) setError(policyFailureText(failure, "Stored analyses could not be loaded.")); }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [policy, page, refresh]);
  const clearFile = () => { setFile(null); setPreview(null); setPreviewNote(""); setConfirmed(false); setMapping({}); setDigest(null); setRecalled(false); setEditing(false); setTarget("byRule"); };
  const take = async (request: number, selected: File, parsed: { headers: string[]; rows: string[][] }) => {
    const key = await headerDigest(parsed.headers);
    if (generation.current !== request) return;
    // The same header as a file whose mapping the operator confirmed before needs no second look.
    const known = rememberedMapping(key, parsed.headers);
    const usable = known !== null && mappingIsValid(known);
    setFile(selected); setPreview(parsed); setMapping(usable ? known : suggestMapping(parsed.headers)); setDigest(key); setRecalled(usable); setConfirmed(usable); setEditing(!usable);
  };
  const selectFile = async (selected?: File) => {
    const request = ++generation.current; clearFile(); setError("");
    if (!selected) return;
    if (!isCsvName(selected.name) || selected.size > 100_000_000 || !selected.size) { setError(`${FILE_HINT}.`); return; }
    try {
      if (isGzipName(selected.name)) {
        // A compressed file is previewed from its first ~1.3 MB; without a usable preview the operator names the columns.
        const head = await gzipPreviewText(selected);
        if (generation.current !== request) return;
        if (!head) { setFile(selected); setPreview({ headers: [], rows: [] }); setPreviewNote(NO_PREVIEW_NOTE); setEditing(true); return; }
        await take(request, selected, parsePreview(head.text, head.complete)); return;
      }
      const prefix = selected.slice(0, PLAIN_PREVIEW_BYTES); const text = await prefix.text();
      const parsed = parsePreview(text, prefix.size === selected.size);
      if (generation.current === request) await take(request, selected, parsed);
    } catch { if (generation.current === request) setError("CSV preview failed. Use UTF-8, commas and valid quoting; records must not exceed 65536 characters."); }
  };
  const show = async (id: string) => {
    const request = ++resultRequest.current; setError(""); setResult(null);
    try { const data = await getOfflineAnalysis(id); if (mounted.current && resultRequest.current === request) setResult(data); }
    catch (failure) { if (mounted.current && resultRequest.current === request) setError(policyFailureText(failure, "Analysis could not be loaded.")); }
  };
  const validMapping = mappingIsValid(mapping);
  const hasRuleColumn = Boolean(mapping.rule);
  // The file decides when nothing else did: a rule column means every rule of the policies it names, none means one rule of a chosen policy.
  const effective: RuleUsageMode = mode === "auto" ? (file && !hasRuleColumn ? "rule" : "policy") : mode;
  const byRule = effective === "policy" && hasRuleColumn && target === "byRule";
  // Only an upload that cannot bind by rule identity names its policy (D17).
  const needsPolicy = effective === "rule" || (file !== null && !byRule);
  const ready = file !== null && confirmed && validMapping && (!needsPolicy || Boolean(policy)) && (effective !== "rule" || rule !== null);
  const submit = async () => {
    if (!file || !ready || inFlight.current) return;
    inFlight.current = true; setBusy(true); setError("");
    // A mapping confirmed against a previewed header is kept for the next file with that header; typed column names are not.
    const remember = () => { if (preview && preview.headers.length > 0) rememberMapping(digest, preview.headers, mapping); };
    try {
      const columns: Record<string, string> = Object.fromEntries(Object.entries(mapping).filter(([, value]) => value));
      if (byRule) {
        // No policy is named: the service gives each row to the stored policy that holds its rule (ROU ledger amendment D17).
        const data = await uploadBoundOfflineAnalysis(file, columns);
        remember();
        if (mounted.current) { clearFile(); setBound(data); setResult(null); setRefresh(r => r + 1); if (data.id) await show(data.id); }
        return;
      }
      // One-rule mode names its rule inside the same mapping document; whole-policy mode sends the columns alone, as before.
      const data = await uploadOfflineAnalysis(policy, file, effective === "rule" && rule ? { ...columns, ruleId: rule.ruleId } : columns);
      remember();
      if (mounted.current) { setBound(null); clearFile(); setRefresh(r => r + 1); await show(data.id); }
    } catch (failure) {
      if (mounted.current) {
        const code = (failure as { status?: number }).status;
        const refusal = code === 400 ? ruleRefusalText((failure as { body?: { error?: string } }).body?.error) : null;
        // The bulkhead's wait is not a rejected CSV: the file and mapping are fine, the server is busy.
        setError(refusal ?? (isPolicyBusy(failure) ? POLICY_BUSY_MESSAGE : code === 403 ? "Administrator permission is required." : code === 429 ? "Another analysis is running. Retry shortly."
          : code === 0 ? "The request timed out. Refresh the stored list before retrying; the server may have completed the analysis."
          : `Upload rejected. ${(failure as { body?: { error?: string } }).body?.error ?? "Check the CSV and column mapping."}`));
      }
    } finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  };
  const remove = async () => {
    if (!result || inFlight.current) return;
    const id = result.id;
    inFlight.current = true; setBusy(true); setError("");
    try {
      await deleteOfflineAnalysis(id);
      if (mounted.current) { setResult(null); setBound(b => b ? { ...b, analyses: b.analyses.filter(a => a.id !== id) } : b); setRefresh(r => r + 1); }
    }
    catch (failure) { if (mounted.current) setError(policyFailureText(failure, "Analysis could not be deleted.")); }
    finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  };
  // Before a policy is chosen the server has not said who may upload; the session's plane list already says a role
  // without Admin never can (post-release review 2026-10-18, 2.5), so the locked dropzone is there from the first look.
  const roleMayUpload = useRoleAllows(PLANE_ADMIN);
  const canUpload = policy ? canManage : roleMayUpload;
  const shownFields: readonly OfflineField[] = needsPolicy ? fields : [...fields, ...bindingFields];
  const shownMode: RuleUsageMode | null = result ? (result.mode === "ONE_RULE" ? "rule" : "policy") : null;
  const columnsLine = !file ? "read from the file's header"
    : !validMapping ? "map the required columns below"
    : confirmed ? (recalled ? "same header as an earlier upload · mapping remembered" : "mapping confirmed")
    : "detected from the header · confirm below";
  const waitingFor = !file ? "" : !validMapping ? "Map the required columns." : !confirmed ? "Confirm the mapping."
    : needsPolicy && !policy ? "Choose the policy." : effective === "rule" && !rule ? "Choose the rule: a One rule analysis is made for exactly one rule." : "";
  const setColumn = (field: OfflineField, value: string) => { setMapping(m => ({ ...m, [field]: value })); setConfirmed(false); setRecalled(false); };
  const step = (n: number, label: string) => <Typography component="span" variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600, whiteSpace: "nowrap" }}>{n} {label}</Typography>;
  const picker = policyPicker ? <Box data-policy-picker sx={{ minWidth: 280, maxWidth: 420, flex: 1 }}>{policyPicker}</Box> : null;
  return <Box role="region" aria-label={effective === "rule" ? "One rule analysis" : "Whole policy analysis"} data-usage-mode={effective}>
    <Typography variant="body2">Nothing is sent to a device, and the file and its rows are never saved.</Typography>
    {loading && <Typography role="status">Loading stored analyses…</Typography>}
    {error && <Alert severity="error">{error}</Alert>}
    {/* A role that cannot upload still sees where the upload goes, locked and saying why (UI review 2026-10-18, P0-4B);
        the same zone before a policy is chosen, so the tab never opens on an empty form. */}
    {!loading && !canUpload && <RestrictedDropZone label="SIEM CSV upload" title="Drop a SIEM CSV here">
      {!policy ? `${plural(0, "stored analysis", "stored analyses")} · select a stored policy to list its analyses.`
        : analyses.length === 0 ? "No stored analysis for this policy." : `${plural(analyses.length, "stored analysis", "stored analyses")} for this policy; choose one below to read it.`}
    </RestrictedDropZone>}
    {!loading && canUpload && <Box role="group" aria-label="New analysis" sx={{ my: 2, p: 2, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
      {/* The whole upload in one line: file, columns, analyze. */}
      <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="center" data-upload-line>
        {step(1, "File")}
        <Button component="label" role={undefined} variant="outlined" disabled={busy}>Choose log export<input aria-label="SIEM CSV file" type="file" accept=".csv,.csv.gz,text/csv" hidden onChange={e => { void selectFile(e.target.files?.[0]); e.target.value = ""; }} /></Button>
        {file && <Typography component="span" data-file-name sx={{ overflowWrap: "anywhere" }}>{file.name}</Typography>}
        <Box component="span" aria-hidden sx={{ color: m3.onSurfaceVar }}>→</Box>
        {step(2, "Columns")}
        <Typography component="span" role="status" data-columns-state={!file ? "none" : confirmed ? "confirmed" : "open"}>{columnsLine}</Typography>
        {file && !editing && <Button size="small" disabled={busy} onClick={() => setEditing(true)}>Change mapping</Button>}
        <Box component="span" aria-hidden sx={{ color: m3.onSurfaceVar }}>→</Box>
        {step(3, "Analyze")}
        <Button variant="contained" disabled={busy || !ready} onClick={() => void submit()}>Upload and analyze</Button>
      </Stack>
      {waitingFor && <Typography variant="caption" display="block" data-waiting-for sx={{ mt: 0.5 }}>{waitingFor}</Typography>}
      <Box component="details" sx={{ mt: 1 }}>
        <Box component="summary" sx={{ cursor: "pointer", color: m3.onSurfaceVar, fontSize: "0.8125rem" }}>File format and limits</Box>
        <Typography variant="caption" display="block">UTF-8 CSV or gzip-compressed .csv.gz, up to 2,000,000 rows. {FILE_HINT}. Maximum 256 columns and 65536 characters per record. Count: 1–1,000,000,000. Time: ISO-8601 UTC or epoch seconds/milliseconds. Only TCP and UDP flows over IPv4 are analysed; other protocols and IPv6 are counted and reported as not analysed. A very large sample may have to be split at 500,000 distinct rule/value aggregates.</Typography>
      </Box>
      {(file || mode !== "auto") && <Stack direction="row" gap={2} flexWrap="wrap" alignItems="flex-start" sx={{ mt: 2 }} data-upload-scope>
        {onMode && <ToggleButtonGroup exclusive size="small" value={effective} aria-label="Analysis mode" disabled={busy}
          onChange={(_e, value: RuleUsageMode | null) => { if (value) onMode(value); }}>
          <ToggleButton value="policy">Whole policy</ToggleButton>
          <ToggleButton value="rule">One rule</ToggleButton>
        </ToggleButtonGroup>}
        {file && effective === "policy" && hasRuleColumn && <ToggleButtonGroup exclusive size="small" value={target} aria-label="Where the rows go" disabled={busy}
          onChange={(_e, value: "byRule" | "chosen" | null) => { if (value) setTarget(value); }}>
          <ToggleButton value="byRule">Each row to the policy that holds its rule</ToggleButton>
          <ToggleButton value="chosen">One policy I choose</ToggleButton>
        </ToggleButtonGroup>}
        {needsPolicy && picker}
      </Stack>}
      {file && effective === "policy" && !hasRuleColumn && <Typography variant="caption" display="block" role="note" sx={{ mt: 1 }}>Map the rule column (Check Point rule UID, Palo Alto Rule UUID) and each row goes to the stored policy that holds that rule; no policy has to be chosen. Without a rule column, choose the policy{policyPicker ? "" : " above"}.</Typography>}
      {mode === "auto" && file && effective === "rule" && <Typography variant="caption" display="block" role="note" sx={{ mt: 1 }}>This file has no rule column, so its rows cannot find their own policy. Choose the policy and the rule to check, or switch to Whole policy and choose only the policy.</Typography>}
      {effective === "rule" && !policy && !policyPicker && <Typography variant="caption" display="block" role="note" sx={{ mt: 1 }}>A One rule analysis names its policy and its rule: select a stored policy first.</Typography>}
      {effective === "rule" && policy && (file || mode !== "auto") && <>
        <RuleUsagePicker policy={policy} value={rule} onChange={chooseRule} disabled={busy} />
        {rule && !rule.picked && ruleMissing === rule.ruleId && <Typography variant="caption" display="block" role="note" data-rule-missing sx={{ mt: -1, mb: 1 }}>Rule {rule.ruleId} was not found in this policy snapshot; choose it from the list.</Typography>}
      </>}
      {preview && editing && <Box data-mapping-editor sx={{ mt: 1 }}>
        <Typography variant="subtitle1">Confirm column mapping · {file?.name}</Typography>
        {previewNote && <Typography variant="caption" display="block" role="status" data-preview-note>{previewNote}. Type the exact header of each column; the server refuses a name the file does not have.</Typography>}
        <Stack direction="row" gap={1} flexWrap="wrap" sx={{ my: 2 }}>
          {shownFields.map(field => previewNote
            ? <TextField key={field} label={labels[field]} value={mapping[field] ?? ""} required={isRequired(field)} disabled={busy} sx={{ minWidth: 180 }}
              onChange={e => setColumn(field, e.target.value)} />
            : <TextField key={field} select label={labels[field]} value={mapping[field] ?? ""} required={isRequired(field)} disabled={busy}
              sx={{ minWidth: 180 }} onChange={e => setColumn(field, e.target.value)}>
              <MenuItem value="">{isRequired(field) ? "Select column" : "Not mapped"}</MenuItem>
              {preview.headers.map(header => <MenuItem key={header} value={header}>{header}</MenuItem>)}
            </TextField>)}
        </Stack>
        {!previewNote && presetName(preview.headers) && <Typography variant="body2" role="note" data-mapping-preset>Mapped as a {presetName(preview.headers)} - check the columns before you start</Typography>}
        <Typography variant="caption">The columns are a suggestion read from the header. Action is informational; the stored policy decides. A rule value must equal the stored rule id, UID or unambiguous name.{digest ? " A confirmed mapping is remembered in this browser for the next file with the same header; nothing of the file is kept." : ""}</Typography>
        {!previewNote && <Box sx={{ overflow: "auto", maxHeight: 300 }}><Table size="small" aria-label="CSV preview, first 20 rows"><TableHead><TableRow>{preview.headers.map(h => <TableCell key={h}>{h}</TableCell>)}</TableRow></TableHead>
          <TableBody>{preview.rows.map((row, i) => <TableRow key={i}>{row.map((value, j) => <TableCell key={j}>{value}</TableCell>)}</TableRow>)}</TableBody></Table></Box>}
        <FormControlLabel label="I confirm the mapping" control={<Checkbox checked={confirmed} disabled={busy || !validMapping} onChange={e => setConfirmed(e.target.checked)} />} />
      </Box>}
    </Box>}
    {busy && <Stack direction="row" gap={1} role="status"><CircularProgress size={20} /><Typography>Processing… Large CSV samples may take several minutes.</Typography></Stack>}
    {bound && <Box role="region" aria-label="Where the uploaded rows went" data-bound-upload={bound.uploadId} sx={{ my: 2 }}>
      <Typography variant="h6">Where the rows went</Typography>
      <Typography>{bound.binding.totalRows} rows · {bound.analyses.length === 0 ? "no row was attributed to a stored policy" : `${plural(bound.analyses.length, "policy", "policies")} received rows`} · {bound.binding.storedPolicies} stored policies searched</Typography>
      {BINDING_OUTCOME_WORDS.filter(([key]) => (bound.binding.rows[key] ?? 0) > 0).map(([key, words]) =>
        <Typography key={key} variant="body2" data-outcome={key}>{words}: {bound.binding.rows[key]} rows · {bound.binding.flows[key]} flows</Typography>)}
      {bound.binding.otherRuleRows > 0 && <Typography variant="body2">Rows of other rules or policies, set aside: {bound.binding.otherRuleRows}</Typography>}
      {bound.analyses.length === 0 && <Typography variant="body2" role="note">If the rule column holds rule names rather than rule UIDs, upload again and send the file to one policy you choose.</Typography>}
      <Stack direction="row" gap={1} flexWrap="wrap" sx={{ my: 1 }}>
        {bound.analyses.map(a => <Button key={a.id} variant={result?.id === a.id ? "contained" : "outlined"} disabled={busy} onClick={() => void show(a.id)}>
          {policyLabel ? policyLabel(a.policyId) : a.policyId} · {a.rowCount} rows · {a.attributedFlows} attributed flows</Button>)}
      </Stack>
    </Box>}
    <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" role="group" aria-label="Stored analyses" sx={{ my: 2 }}>
      {!needsPolicy && picker}
      {policy ? <>
        <TextField select label="Stored analysis" sx={{ minWidth: 280 }} value={analyses.some(a => a.id === result?.id) ? result!.id : ""} disabled={busy} onChange={e => void show(e.target.value)}>
          <MenuItem value="" disabled>Select analysis</MenuItem>{analyses.map(a => <MenuItem key={a.id} value={a.id}>{a.fileName} · {a.createdAt} · {counted(a.rowCount, "row")}{a.mode ? ` · ${a.mode === "ONE_RULE" ? "One rule" : "Whole policy"}` : ""}</MenuItem>)}
        </TextField>
        <Button disabled={page === 0 || busy} onClick={() => setPage(p => p - 1)}>Previous analyses</Button>
        <Button disabled={analyses.length < 50 || busy} onClick={() => setPage(p => p + 1)}>Next analyses</Button>
        <Button disabled={busy} onClick={() => setRefresh(r => r + 1)}>Refresh list</Button>
      </> : policyPicker ? <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>Choose a policy to read the analyses stored for it.</Typography> : null}
    </Stack>
    {result && shownMode !== effective && (file !== null || mode !== "auto") && <Typography variant="body2" role="note" sx={{ mb: 1 }}>
      This stored analysis is a {shownMode === "rule" ? "One rule" : "Whole policy"} analysis and is shown as one.</Typography>}
    {result?.policyId && <Button size="small" component="a" href={insightsLink(result.policyId, { queue: "broad" })}>Start a cleanup run from these findings</Button>}
    {result && shownMode === "rule" && <RuleUsageResult result={result} openRule={(id) => openRule(id, result.policyId)} busy={busy}
      onExport={() => downloadText("rule-object-usage.csv", ruleUsageCsv(result))} onDelete={canUpload ? () => void remove() : undefined} />}
    {result && shownMode === "policy" && <RuleUsagePolicyResult result={result} policyName={policyLabel ? policyLabel(result.policyId) : ""} openRule={(id) => openRule(id, result.policyId)} busy={busy}
      onExportAll={() => downloadText("policy-log-analysis.csv", offlineResultsCsv(result))} onDelete={canUpload ? () => void remove() : undefined} />}
  </Box>;
}
