import { RestrictedDropZone } from "../../ui-kit/RestrictedDropZone";
import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, MenuItem, Stack, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import {
  confirmRuleUsageLedgerAlias, deleteRuleUsageLedgerUpload, getRuleUsageLedger, getRuleUsageLedgerReadiness, listRuleUsageLedgerAliases, removeRuleUsageLedgerAlias, uploadRuleUsageLedgerDay,
  type PolicyTarget, type RuleUsageLedgerAlias, type RuleUsageLedgerReadiness, type RuleUsageLedgerDay, type RuleUsageLedgerOutcome, type RuleUsageLedgerSummary, type RuleUsageLedgerUpload,
} from "../../auth/adminApi";
import { downloadText, toCsv } from "../../ui-kit/csv";
import { plural } from "../../ui-kit/plural";
import { m3 } from "../../theme/m3Theme";
import { FILE_HINT, NO_PREVIEW_NOTE, PLAIN_PREVIEW_BYTES, gzipPreviewText, isCsvName, isGzipName, parsePreview } from "./offlineCsv";
import {
  LEDGER_DELETE_WORDS, LEDGER_FIELDS, LEDGER_LABELS, LEDGER_OUTCOME_WORDS, LEDGER_QUEUE_WORDS, LEDGER_REQUIRED, READINESS_COVERED_DAY_NOTE, READINESS_UNKNOWN_WORDS, SUPERSEDE_NOTE, elapsedWords, ledgerLimitSentence, ledgerLimitsCaption, ledgerMappingValid, ledgerOutcomeSentence, ledgerReasons, previewGateways,
  readinessHeadline, readinessWhyNot, sharedGatewayNotes, suggestLedgerMapping, type LedgerField, type LedgerQueueState,
} from "./ruleUsageLedgerWords";
import { policyFailureText } from "./PolicyRuleViewer";
import { RuleUsageLedgerLimitsControl } from "./RuleUsageLedgerLimitsControl";
import { RuleUsageLedgerEvidenceControl } from "./RuleUsageLedgerEvidenceControl";
import { RuleUsageLedgerRetentionControl } from "./RuleUsageLedgerRetentionControl";
import { RuleUsageLedgerValueSets } from "./RuleUsageLedgerValueSets";
import { RuleUsageLedgerRemovedRules } from "./RuleUsageLedgerRemovedRules";
import { ruleUsageLedgerDaysCsv, ruleUsageLedgerDaysFileName } from "./ruleUsageLedgerDaysCsv";

type Mapping = Partial<Record<LedgerField, string>>;
const reasons = ledgerReasons;
/** The most files one selection takes: a policy enrols at most 200 gateways, and a day is split by gateway. */
const MAX_QUEUE = 200;
/** One file of the queue. `headers` and `rows` are the preview only (null when the browser could not preview the file); nothing of the file is kept after the upload. */
interface QueueItem {
  id: number; file: File; state: LedgerQueueState; headers: string[] | null; rows: string[][]; outcome?: RuleUsageLedgerOutcome; error?: string; startedAt?: number; elapsedMs?: number;
}

function OutcomeAlert({ outcome }: { outcome: RuleUsageLedgerOutcome }) {
  const words = LEDGER_OUTCOME_WORDS[outcome.outcome];
  const limitNamed = outcome.outcome === "LIMIT_EXCEEDED" && ledgerLimitSentence(outcome) !== null;
  return <Alert severity={words?.accepted ? "success" : "warning"} sx={{ mt: 0.5 }} data-ledger-outcome={outcome.outcome} data-ledger-limit={limitNamed ? outcome.limit : undefined}>
    <strong>{outcome.outcome}</strong>{outcome.day ? ` · ${outcome.day}` : ""} · {ledgerOutcomeSentence(outcome) ?? outcome.error ?? "The server gave a word this screen does not know."}
    <Box component="div" data-ledger-outcome-counts>
      {outcome.rows} rows read · {outcome.attributedRows} attributed to a rule · {outcome.unattributableRows} with no usable rule identity · {outcome.notInSnapshotRows} whose rule is not in this policy
      {outcome.dayMismatchRows > 0 ? ` · ${outcome.dayMismatchRows} outside the day` : ""} · {outcome.coveredGateways} {outcome.coveredGateways === 1 ? "gateway" : "gateways"} covered
      {outcome.unresolvedGatewayValues > 0 ? ` · ${outcome.unresolvedGatewayValues} gateway ${outcome.unresolvedGatewayValues === 1 ? "value" : "values"} with no confirmed alias` : ""}
      {reasons(outcome.invalidByReason).length > 0 ? ` · not used: ${reasons(outcome.invalidByReason).join("; ")}` : ""}
      {words?.accepted && !outcome.identityFactsRecorded && outcome.outcome !== "ALREADY_INGESTED" ? " · the rule and member list could not be updated; the next upload repeats it" : ""}
    </Box>
  </Alert>;
}

/** The uploads of one held day, named by their opaque id; a delete is offered only to a role that may manage and only while the day is correctable. */
function UploadList({ day, canManage, busy, onDelete }: { day: RuleUsageLedgerDay; canManage: boolean; busy: boolean; onDelete: (upload: RuleUsageLedgerUpload) => void }) {
  const uploads = day.uploadList ?? [];
  return <Box component="ul" aria-label={`Uploads of ${day.day}`} sx={{ m: 0, pl: 2 }}>
    {uploads.map(upload => <Box component="li" key={upload.uploadId} data-ledger-upload={upload.uploadId}>
      <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap">
        <Typography component="span" variant="body2">Upload {upload.uploadId.slice(0, 8)} · variant {upload.variant} · {plural(upload.gatewayCount, "gateway", "gateways")} covered · {plural(upload.rows, "row", "rows")} read
          · uploaded {upload.uploadedAt || "at an unknown time"}{upload.status === "SEALED" || !upload.deletable ? " · sealed, cannot be deleted" : ""}</Typography>
        {canManage && day.status === "LIVE" && upload.deletable && <Button size="small" color="error" disabled={busy} aria-label={`Delete this upload of ${day.day} (${upload.uploadId.slice(0, 8)})`}
          onClick={() => onDelete(upload)}>Delete this upload</Button>}
      </Stack>
    </Box>)}
  </Box>;
}

/**
 * "Evidence readiness": how many rules of the policy reached the covered days that unlock removal proposals (D1), how many are under observation
 * and why the rest cannot count. It loads on its own: a failed read is a warning inside the card and the rest of the screen is unaffected. An
 * UNKNOWN answer prints its reason in words and no number, and is never drawn like zero. The date is the newest ledger day on record, not an age.
 */
function ReadinessCard({ policy, refresh }: { policy: string; refresh: number }) {
  const [answer, setAnswer] = useState<RuleUsageLedgerReadiness | null>(null), [failure, setFailure] = useState("");
  useEffect(() => {
    let active = true; setAnswer(null); setFailure("");
    if (!policy) return;
    getRuleUsageLedgerReadiness(policy).then(data => { if (active) setAnswer(data); })
      .catch(reason => { if (active) setFailure(policyFailureText(reason, "The evidence readiness could not be read.")); });
    return () => { active = false; };
  }, [policy, refresh]);
  const known = answer?.state === "KNOWN" ? answer : null, why = known ? readinessWhyNot(known) : "";
  return <Box role="region" aria-label="Evidence readiness" data-ledger-readiness sx={{ mt: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="subtitle1">Evidence readiness</Typography>
    {failure && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-readiness-failure>{failure}</Alert>}
    {!answer && !failure && <Typography role="status" variant="body2">Reading the evidence readiness…</Typography>}
    {answer?.state === "UNKNOWN" && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-readiness-unknown={answer.reason}>
      <strong>UNKNOWN</strong> · {READINESS_UNKNOWN_WORDS[answer.reason] ?? "The server gave a reason this screen does not know."}</Alert>}
    {known && <>
      <Typography sx={{ mt: 0.5 }} data-ledger-readiness-headline>{readinessHeadline(known)}</Typography>
      {why && <Typography variant="body2" data-ledger-readiness-why>{why}</Typography>}
      <Typography variant="body2" data-ledger-readiness-seen>{plural(known.rulesSeenInLogs, "rule was", "rules were")} seen in the uploaded logs at least once.</Typography>
      <Typography variant="body2" data-ledger-readiness-newest>{known.newestLedgerDay ? `Newest ledger day with a coverage word: ${known.newestLedgerDay}.` : "No ledger day with a coverage word is on record."}</Typography>
    </>}
    {known && <Typography variant="caption" display="block" sx={{ mt: 0.5 }} data-ledger-readiness-note>{READINESS_COVERED_DAY_NOTE(known.coveredDayThreshold)}</Typography>}
  </Box>;
}

/**
 * Daily uploads of the rule object usage ledger (amendment sections 6 and 13, step L5), under the policy result: what the ledger holds for the
 * chosen policy, and one control that posts one day of an S1 export (a log already aggregated per day: rule identity, gateway identity, source,
 * destination, service, count, first and last time). Read-only apart from that upload and the gateway alias confirmation. Every count says what it
 * counts; coverage is UNKNOWN until the service says otherwise; a day held is what was uploaded, never a claim that a rule is covered.
 */
export function RuleUsageLedgerPanel({ policy, targets }: { policy: string; targets: readonly PolicyTarget[] }) {
  const [summary, setSummary] = useState<RuleUsageLedgerSummary | null>(null), [failure, setFailure] = useState("");
  const [queue, setQueue] = useState<QueueItem[]>([]), [headers, setHeaders] = useState<string[]>([]), [note, setNote] = useState("");
  const [mapping, setMapping] = useState<Mapping>({}), [busy, setBusy] = useState(false), [error, setError] = useState(""), [refresh, setRefresh] = useState(0);
  const [open, setOpen] = useState<string | null>(null), [confirming, setConfirming] = useState<{ day: string; upload: RuleUsageLedgerUpload } | null>(null);
  const [deleted, setDeleted] = useState("");
  const [now, setNow] = useState(0);
  const [aliases, setAliases] = useState<RuleUsageLedgerAlias[]>([]), [aliasValue, setAliasValue] = useState(""), [aliasDevice, setAliasDevice] = useState("");
  const mounted = useRef(true), generation = useRef(0), inFlight = useRef(false);
  useEffect(() => { mounted.current = true; return () => { mounted.current = false; generation.current++; }; }, []);
  useEffect(() => { generation.current++; setQueue([]); setHeaders([]); setMapping({}); setNote(""); setError(""); setOpen(null); setConfirming(null); setDeleted(""); }, [policy]);
  const reading = queue.some(item => item.state === "reading");
  useEffect(() => {
    if (!reading) return;
    setNow(Date.now());
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [reading]);
  useEffect(() => {
    let active = true; setSummary(null); setFailure("");
    if (!policy) return;
    getRuleUsageLedger(policy).then(data => { if (active) setSummary(data); })
      .catch(reason => { if (active) setFailure(policyFailureText(reason, "The daily uploads could not be read.")); });
    return () => { active = false; };
  }, [policy, refresh]);
  /** Reads the summary again without blanking the panel, so the control that asked keeps its answer on screen (a failed re-read keeps what is held). */
  const reread = useCallback(() => {
    const asked = policy;
    getRuleUsageLedger(asked).then(data => { if (mounted.current && asked === policy) setSummary(data); }).catch(() => undefined);
  }, [policy]);
  const canConfirm = summary?.canConfirmAliases === true;
  useEffect(() => {
    let active = true; setAliases([]);
    if (!policy || !canConfirm) return;
    listRuleUsageLedgerAliases(policy).then(data => { if (active) setAliases(data.aliases); }).catch(() => { if (active) setAliases([]); });
    return () => { active = false; };
  }, [policy, canConfirm, refresh]);

  const patch = (id: number, change: Partial<QueueItem>) => setQueue(items => items.map(item => item.id === id ? { ...item, ...change } : item));
  const choose = useCallback(async (selected: File[]) => {
    const request = ++generation.current;
    setQueue([]); setHeaders([]); setMapping({}); setNote(""); setError("");
    if (!selected.length) return;
    const usable = selected.filter(file => isCsvName(file.name) && file.size > 0), skipped = selected.length - usable.length;
    const taken = usable.slice(0, MAX_QUEUE), capped = usable.length - taken.length;
    const problems = [skipped > 0 ? `${plural(skipped, "file", "files")} left out: ${FILE_HINT}.` : "", capped > 0 ? `+${capped} more ${capped === 1 ? "file" : "files"} not added: one selection takes at most ${MAX_QUEUE}.` : ""].filter(Boolean);
    if (!taken.length) { setError(problems.join(" ")); return; }
    try {
      const items: QueueItem[] = [];
      let firstNote = "";
      for (const [at, file] of taken.entries()) {
        let parsed: { headers: string[]; rows: string[][] } | null = null;
        if (isGzipName(file.name)) {
          const head = await gzipPreviewText(file);
          if (generation.current !== request) return;
          parsed = head ? parsePreview(head.text, head.complete) : null;
          if (!head && at === 0) firstNote = NO_PREVIEW_NOTE;
        } else {
          const prefix = file.slice(0, PLAIN_PREVIEW_BYTES);
          parsed = parsePreview(await prefix.text(), prefix.size === file.size);
        }
        if (generation.current !== request) return;
        items.push({ id: at, file, state: "waiting", headers: parsed?.headers ?? null, rows: parsed?.rows ?? [] });
      }
      setQueue(items); setNote(firstNote); setHeaders(items[0].headers ?? []);
      setMapping(items[0].headers ? suggestLedgerMapping(items[0].headers) : {});
      if (problems.length) setError(problems.join(" "));
    } catch { if (generation.current === request) setError("CSV preview failed. Use UTF-8, commas and valid quoting."); }
  }, []);

  const valid = ledgerMappingValid(mapping);
  const pending = queue.filter(item => item.state !== "recorded");
  /** The queue runs strictly one file after another: the next request is sent only after the answer of the one before it. */
  const upload = async () => {
    if (!pending.length || !valid || inFlight.current) return;
    const run = generation.current, todo = pending;
    inFlight.current = true; setBusy(true); setError("");
    setQueue(items => items.map(item => todo.some(t => t.id === item.id) ? { ...item, state: "waiting", outcome: undefined, error: undefined, startedAt: undefined, elapsedMs: undefined } : item));
    const columns: Record<string, string> = Object.fromEntries(Object.entries(mapping).filter(([, value]) => value));
    let halted = false;
    try {
      for (const item of todo) {
        if (!mounted.current) return;
        if (halted || generation.current !== run) { patch(item.id, { state: "stopped" }); continue; }
        const startedAt = Date.now();
        patch(item.id, { state: "reading", startedAt });
        try {
          const answer = await uploadRuleUsageLedgerDay(policy, item.file, columns);
          if (!mounted.current) return;
          patch(item.id, { state: LEDGER_OUTCOME_WORDS[answer.outcome]?.accepted ? "recorded" : "refused", outcome: answer, elapsedMs: Date.now() - startedAt });
        } catch (reason) {
          if (!mounted.current) return;
          const code = (reason as { status?: number }).status;
          halted = true;
          patch(item.id, { state: "failed", elapsedMs: Date.now() - startedAt, error: code === 403 ? "Administrator permission is required." : code === 429 ? "Another upload is running. Retry shortly."
            : code === 0 ? "The request timed out. Refresh the list before retrying; the server may have stored the day."
            : policyFailureText(reason, "The day could not be uploaded.") });
        }
      }
    } finally {
      inFlight.current = false;
      if (mounted.current) { setBusy(false); setRefresh(r => r + 1); }
    }
  };
  const confirmAlias = async () => {
    if (!aliasValue || !aliasDevice || inFlight.current) return;
    inFlight.current = true; setBusy(true); setError("");
    try { await confirmRuleUsageLedgerAlias(policy, aliasValue, aliasDevice); if (mounted.current) { setAliasValue(""); setAliasDevice(""); setRefresh(r => r + 1); } }
    catch (reason) {
      if (mounted.current) setError((reason as { status?: number }).status === 409 ? "This log value already has a confirmed alias." : policyFailureText(reason, "The alias could not be confirmed."));
    } finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  };
  const removeAlias = async (id: string) => {
    if (inFlight.current) return;
    inFlight.current = true; setBusy(true); setError("");
    try { await removeRuleUsageLedgerAlias(policy, id); if (mounted.current) setRefresh(r => r + 1); }
    catch (reason) { if (mounted.current) setError(policyFailureText(reason, "The alias could not be removed.")); }
    finally { inFlight.current = false; if (mounted.current) setBusy(false); }
  };
  const deleteUpload = async () => {
    if (!confirming || inFlight.current) return;
    const { day: heldDay, upload: chosen } = confirming;
    inFlight.current = true; setBusy(true); setError(""); setDeleted("");
    try {
      await deleteRuleUsageLedgerUpload(policy, chosen.uploadId);
      if (mounted.current) { setDeleted(`The upload of ${heldDay} was deleted. Its counts are out of the ledger; the other uploads of the day and the older days stay.`); }
    } catch (reason) {
      if (mounted.current) {
        const code = (reason as { status?: number }).status ?? -1;
        setError(LEDGER_DELETE_WORDS[code] ?? policyFailureText(reason, "The upload could not be deleted."));
      }
    } finally { inFlight.current = false; if (mounted.current) { setBusy(false); setConfirming(null); setRefresh(r => r + 1); } }
  };
  /** The held days as CSV, made from the summary on screen only; the instant is taken once per click and shared by the file name and the body. */
  const exportDays = () => {
    if (!summary) return;
    const exportedAt = new Date();
    downloadText(ruleUsageLedgerDaysFileName(policy, exportedAt), toCsv(ruleUsageLedgerDaysCsv(summary, { policyId: policy, exportedAt })));
  };
  const targetName = (id: string) => targets.find(t => t.deviceId === id)?.name || id;

  if (!policy) return null;
  const position = (id: number) => queue.findIndex(item => item.id === id) + 1;
  const missingColumns = (item: QueueItem) => item.headers ? Object.values(mapping).filter((header): header is string => !!header && !item.headers!.includes(header)) : [];
  const shared = sharedGatewayNotes(queue.map(item => ({ name: item.file.name, gateways: previewGateways(item.headers ?? [], item.rows, mapping.device) })));
  return <Box role="region" aria-label="Daily uploads" data-ledger-panel sx={{ my: 3, p: 2, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="h6">Daily uploads</Typography>
    <Typography variant="body2">One day of a log export that the log platform already counted per rule, gateway, source, destination and service. The ledger keeps counts and times per rule and object; the file and its rows are never saved, and nothing is sent to a device.</Typography>
    <ReadinessCard policy={policy} refresh={refresh} />
    {failure && <Alert severity="error" sx={{ mt: 1 }}>{failure}</Alert>}
    {!summary && !failure && <Typography role="status" sx={{ mt: 1 }}>Reading the daily uploads…</Typography>}
    {summary && <>
      <Typography sx={{ mt: 1 }} data-ledger-days-held>{summary.daysHeld === 0 ? "No day is held for this policy yet." : `${plural(summary.daysHeld, "day", "days")} held for this policy`} · rule coverage of the held days: <strong data-ledger-coverage>{summary.coverage}</strong></Typography>
      <RuleUsageLedgerValueSets policy={policy} held={summary.valueSetsHeld} canManage={summary.canManage} onChanged={reread} />
      {summary.days.length > 0 && <Box sx={{ mt: 1 }}>
        <Button size="small" variant="outlined" onClick={exportDays} aria-label="Export the held days as CSV" data-ledger-days-export>Export CSV</Button>
      </Box>}
      {summary.days.length > 0 && <Box sx={{ overflow: "auto" }}>
        <Table size="small" aria-label="Days held by the ledger">
          <TableHead><TableRow>
            <TableCell>Day</TableCell><TableCell>State of the day</TableCell><TableCell align="right">Uploads of the day</TableCell><TableCell align="right">Rows read</TableCell>
            <TableCell align="right">Rows attributed to a rule</TableCell><TableCell align="right">Rows with no usable rule identity</TableCell>
            <TableCell align="right">Rows whose rule is not in this policy</TableCell><TableCell align="right">Gateways covered</TableCell>
            <TableCell>Rows not used, by reason</TableCell><TableCell>Rule coverage</TableCell>
          </TableRow></TableHead>
          <TableBody>{summary.days.flatMap(day => {
            const uploads = day.uploadList ?? [], expanded = open === day.day;
            return [<TableRow key={day.day} data-ledger-day={day.day}>
              <TableCell>{day.day}</TableCell>
              <TableCell>{day.status === "SEALED" ? "Sealed (no longer correctable)" : "Correctable"}</TableCell>
              <TableCell align="right">{day.uploads}{uploads.length > 0 && <Button size="small" aria-expanded={expanded} aria-label={`${expanded ? "Hide" : "Show"} the uploads of ${day.day}`}
                onClick={() => setOpen(expanded ? null : day.day)}>{expanded ? "Hide" : "Show"}</Button>}</TableCell>
              <TableCell align="right">{day.rows}</TableCell><TableCell align="right">{day.attributedRows}</TableCell>
              <TableCell align="right">{day.unattributableRows}</TableCell><TableCell align="right">{day.notInSnapshotRows}</TableCell><TableCell align="right">{day.gatewayCount}</TableCell>
              <TableCell>{reasons(day.invalidByReason).join("; ") || "none"}</TableCell>
              <TableCell>{day.coverage}</TableCell>
            </TableRow>, ...(expanded ? [<TableRow key={`${day.day}-uploads`} data-ledger-uploads={day.day}><TableCell colSpan={10}>
              <UploadList day={day} canManage={summary.canManage} busy={busy} onDelete={upload => setConfirming({ day: day.day, upload })} />
            </TableCell></TableRow>] : [])];
          })}</TableBody>
        </Table>
      </Box>}
      {summary.moreDays > 0 && <Typography variant="body2" data-ledger-more>+{summary.moreDays} more {summary.moreDays === 1 ? "day" : "days"} held, older than the days listed.</Typography>}
      {summary.removedRules && <RuleUsageLedgerRemovedRules policy={policy} removed={summary.removedRules} />}
      {summary.canConfirmAliases && <Box role="group" aria-label="Gateway aliases" sx={{ mt: 2 }}>
        <Typography variant="subtitle1">Gateway aliases · {plural(summary.aliasCount, "alias", "aliases")} confirmed</Typography>
        <Typography variant="caption" display="block">The log names a gateway by a value of its own. Confirm once which enrolled gateway of this policy that exact value is; rows naming a value with no confirmed alias are counted and never attributed, and cover no gateway.</Typography>
        {aliases.map(alias => <Stack key={alias.aliasId} direction="row" gap={1} alignItems="center" data-ledger-alias>
          <Typography component="span" sx={{ overflowWrap: "anywhere" }}>{alias.logValue} = {targetName(alias.deviceId)}</Typography>
          <Button size="small" disabled={busy} onClick={() => void removeAlias(alias.aliasId)}>Remove</Button>
        </Stack>)}
        <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1 }}>
          <TextField size="small" label="Gateway value as the log writes it" value={aliasValue} disabled={busy} inputProps={{ maxLength: 512 }} onChange={e => setAliasValue(e.target.value)} />
          <TextField select size="small" label="Enrolled gateway" value={aliasDevice} disabled={busy} sx={{ minWidth: 220 }} onChange={e => setAliasDevice(e.target.value)}>
            <MenuItem value="">Select gateway</MenuItem>
            {targets.filter(t => t.deviceId).map(t => <MenuItem key={t.deviceId} value={t.deviceId}>{t.name || t.deviceId}</MenuItem>)}
          </TextField>
          <Button variant="outlined" disabled={busy || !aliasValue || !aliasDevice} onClick={() => void confirmAlias()}>Confirm alias</Button>
        </Stack>
      </Box>}
      {!summary.canManage ? <Box data-ledger-locked><RestrictedDropZone label="Upload one day" title="Upload a day" /></Box>
        : <Box role="group" aria-label="Upload one day" sx={{ mt: 2 }}>
          <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="center">
            <Button component="label" variant="outlined" disabled={busy}>Choose the files of one day<input aria-label="Daily CSV files" type="file" multiple accept=".csv,.csv.gz,text/csv" hidden
              onChange={e => { void choose(Array.from(e.target.files ?? [])); e.target.value = ""; }} /></Button>
            <Button variant="contained" disabled={busy || !pending.length || !valid} onClick={() => void upload()}>{pending.length > 1 ? `Upload ${pending.length} files in order` : "Upload this day"}</Button>
          </Stack>
          <Typography variant="caption" display="block"><span data-ledger-limits-caption>{ledgerLimitsCaption(summary.limits)}</span> Every row must start and end on one day. The limits apply to each file; a larger day is split by gateway (origin) and the parts are chosen together.</Typography>
          <RuleUsageLedgerLimitsControl onChanged={next => setSummary(held => held && { ...held, limits: { ...held.limits, maxRows: next.max_rows, maxBytes: next.max_bytes, maxCompressedBytes: next.max_compressed_bytes, source: next.source } })} />
          <RuleUsageLedgerRetentionControl onChanged={reread} />
          <RuleUsageLedgerEvidenceControl onChanged={reread} />
          {queue.length > 0 && <Box data-ledger-queue-region sx={{ mt: 1 }}>
            {queue.length > 1 && <Typography variant="caption" display="block" role="note" data-ledger-supersede>{SUPERSEDE_NOTE}</Typography>}
            {shared.map(line => <Alert key={line} severity="warning" sx={{ mt: 0.5 }} data-ledger-shared-gateway>{line}</Alert>)}
            <Box component="ol" aria-label="Upload queue" data-ledger-queue sx={{ m: 0, mt: 1, pl: 3 }}>
              {queue.map(item => <Box component="li" key={item.id} data-ledger-queue-item={item.file.name} data-ledger-queue-state={item.state} sx={{ mb: 0.5 }}>
                <Typography component="span" sx={{ overflowWrap: "anywhere" }}>{item.file.name}</Typography>
                {" "}<Typography component="span" variant="body2">({Math.max(1, Math.round(item.file.size / 1000)).toLocaleString("en-US")} kB) · <strong>{LEDGER_QUEUE_WORDS[item.state]}</strong>
                  {item.state === "reading" && ` · file ${position(item.id)} of ${queue.length}, ${elapsedWords(now - (item.startedAt ?? now))} elapsed; the server gives no row count until the file is read`}
                  {item.state === "waiting" && busy && " · after the file before it"}
                  {item.state === "stopped" && " · the queue stopped at an earlier file; nothing of this file was sent"}
                  {item.elapsedMs !== undefined && ` · ${elapsedWords(item.elapsedMs)}`}
                </Typography>
                {missingColumns(item).length > 0 && item.state === "waiting" && <Typography variant="caption" display="block" role="note">
                  The header of this file lacks the mapped {missingColumns(item).length === 1 ? "column" : "columns"} {missingColumns(item).join(", ")}; the server will say so if it cannot read it.</Typography>}
                {item.error && <Alert severity="error" sx={{ mt: 0.5 }} data-ledger-queue-error>{item.error}</Alert>}
                {item.outcome && <OutcomeAlert outcome={item.outcome} />}
              </Box>)}
            </Box>
          </Box>}
          {queue.length > 0 && <Box data-ledger-mapping sx={{ mt: 1 }}>
            {note && <Typography variant="caption" display="block" role="status">{note}. Type the exact header of each column.</Typography>}
            <Stack direction="row" gap={1} flexWrap="wrap" sx={{ my: 1 }}>
              {LEDGER_FIELDS.map(field => note
                ? <TextField key={field} size="small" label={LEDGER_LABELS[field]} value={mapping[field] ?? ""} required={LEDGER_REQUIRED.includes(field)} disabled={busy} sx={{ minWidth: 200 }}
                  onChange={e => setMapping(m => ({ ...m, [field]: e.target.value }))} />
                : <TextField key={field} select size="small" label={LEDGER_LABELS[field]} value={mapping[field] ?? ""} required={LEDGER_REQUIRED.includes(field)} disabled={busy} sx={{ minWidth: 200 }}
                  onChange={e => setMapping(m => ({ ...m, [field]: e.target.value }))}>
                  <MenuItem value="">{LEDGER_REQUIRED.includes(field) ? "Select column" : "Not mapped"}</MenuItem>
                  {headers.map(header => <MenuItem key={header} value={header}>{header}</MenuItem>)}
                </TextField>)}
            </Stack>
            {!valid && <Typography variant="caption" role="note">Map the rule, gateway, first-time, source, destination, port and protocol columns, each to a different column.</Typography>}
          </Box>}
        </Box>}
    </>}
    {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
    {deleted && <Alert severity="success" sx={{ mt: 1 }} data-ledger-deleted>{deleted}</Alert>}
    <Dialog open={confirming !== null} onClose={() => { if (!busy) setConfirming(null); }} aria-labelledby="ledger-delete-title">
      <DialogTitle id="ledger-delete-title">Delete this upload?</DialogTitle>
      <DialogContent>
        <Typography data-ledger-delete-text>{confirming && `This removes the counts this upload added for ${confirming.day} (${plural(confirming.upload.rows, "row", "rows")} read, ${plural(confirming.upload.gatewayCount, "gateway", "gateways")} covered). The other uploads of the day and the older days stay. It cannot be undone; the day can be uploaded again.`}</Typography>
      </DialogContent>
      <DialogActions>
        <Button disabled={busy} onClick={() => setConfirming(null)}>Cancel</Button>
        <Button color="error" variant="contained" disabled={busy} onClick={() => void deleteUpload()}>Delete upload</Button>
      </DialogActions>
    </Dialog>
    {busy && <Typography role="status" sx={{ mt: 1 }}>Working… files are sent one at a time; a large file may take several minutes.</Typography>}
  </Box>;
}
