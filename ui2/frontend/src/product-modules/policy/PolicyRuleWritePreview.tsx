import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { collectPolicies, createRuleWriteJob, getPolicyCollectionStatus, previewRuleWrite, type PolicyCollectionStatus, type RuleWriteEntry, type RuleWriteLevel, type RuleWritePreview, type RuleWriteRule } from "../../auth/adminApi";
import { navigateTo } from "../../app-shell/urlParams";
import { JobButton } from "../../app-shell/JobWindow";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { isPolicyBusy, POLICY_BUSY_MESSAGE } from "./policyBusy";

/**
 * "Write these rules": what writing the ticked rules of one narrowing level would do (PO decision 2026-12-27, policy editing engine).
 * The file is computed again on the server and nothing is sent to a manager. The write button makes the rule change job from the
 * same upload and opens its page, where a person approves it. For Palo Alto the job made here is
 * the rehearsal, which commits nothing; the real run is made on the page of the finished rehearsal.
 */
const LEVEL_NAMES: Readonly<Record<RuleWriteLevel, string>> = { EXACT: "Exact", EXACT_CLEAN: "Exact without noise", PRACTICAL: "Practical", FEWEST: "Fewest rules" };
const NUMBER = /^[A-Za-z0-9_/.:-]{1,40}$/;
/** What stands in place of the write button for Palo Alto. */
const PAN_WAY = "Writing to Palo Alto starts with a rehearsal. When it ended Done, its page offers the real run, which is committed on Panorama, not pushed.";
/** What the Palo Alto rehearsal button makes. */
const PAN_REHEARSAL = "A rehearsal job writes to the candidate configuration, reads it back, takes everything back and commits nothing. A person approves it on its page.";
/** How many entries a cell, and how many new objects, are shown before they are opened. */
const FIRST_ENTRIES = 5, FIRST_OBJECTS = 20;

const FAILURES: Readonly<Record<string, string>> = {
  ADMIN_REQUIRED: "Your role may not upload a log.",
  RESULT_CHANGED: "The result is no longer the one you chose from. Run the analysis again.",
  REQUEST_NUMBER_INVALID: "The OCO number was not accepted.",
  POSITIONS_INVALID: "The ticked rules were not accepted. Run the analysis again, or tick fewer rules.",
  LEVEL_INVALID: "The choice was not accepted. Run the analysis again.",
  NO_PROPOSED_RULES: "This log gives no rules at this level.",
  BROAD_RULE_GONE: "The broad rule is no longer in the stored policy.",
  ORDER_NOT_POSSIBLE: "These rules cannot be prepared for writing as they are.",
  POLICY_NOT_FOUND: "No stored collection of this policy was found.",
};
function failureWords(failure: unknown): string {
  const { status, body } = failure as { status?: number; body?: { code?: string; error?: string } };
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  const words = FAILURES[body?.code ?? body?.error ?? ""];
  if (words) return words;
  if (status === 403) return FAILURES.ADMIN_REQUIRED;
  return status === 429 ? "Another analysis is running. Retry shortly."
    : status === 0 ? "The request timed out. Nothing was stored; try again."
    : "The preview could not be made. Run the analysis again.";
}

const readable = (answer: RuleWritePreview | null | undefined) => !!answer?.plan && !!answer.anchor && !!answer.policy
  && [answer.plan.rules, answer.plan.labels, answer.plan.newObjects, answer.plan.warnings, answer.plan.refusals].every(Array.isArray)
  && answer.plan.rules.every(r => [r.source, r.destination, r.service].every(Array.isArray));

type Proof = { readonly verdict: "INSIDE" | "WIDER" | "CANNOT_TELL" | null; readonly reason: string };
/** Whether the new rule is proven not wider than the old one; without an answer the page never says it is. */
export function proofOf(rule: RuleWriteRule): Proof {
  const value = rule.notWider;
  if (value === undefined || value === null) return { verdict: null, reason: "" };
  const holder = typeof value === "object" ? value : null;
  const verdict = holder ? holder.verdict : value;
  const reason = holder?.reason ?? holder?.why ?? rule.notWiderReason ?? "";
  return { verdict: verdict === "INSIDE" || verdict === "WIDER" ? verdict : "CANNOT_TELL", reason };
}
const withReason = (words: string, reason: string) => reason ? `${words}: ${reason}` : words;
function checkWords(rule: RuleWriteRule): string {
  const { verdict, reason } = proofOf(rule);
  const proof = verdict === null ? "Not checked yet" : verdict === "INSIDE" ? "Not wider than the old rule"
    : verdict === "WIDER" ? withReason("Refused, wider than the old rule", reason) : withReason("Not proven", reason);
  if (rule.state === "ALREADY_THERE") return `Already there, not written again. ${proof}`;
  return rule.state === "TO_WRITE" ? proof : `Not proven: an object could not be decided. ${proof === "Not checked yet" ? "" : proof}`.trim();
}

const plural = (count: number, one: string, many: string) => `${count} ${count === 1 ? one : many}`;
const ruleName = (number: number | null | undefined, name: string | null | undefined) => number ? `rule ${number}` : `rule ${name || "UNKNOWN"}`;

/** A rule that would be written: to write, and not refused as wider than the old one. */
const written = (rule: RuleWriteRule) => rule.state === "TO_WRITE" && proofOf(rule).verdict !== "WIDER";

/** The one sentence: what would be written, and what it uses. */
export function summaryWords(preview: RuleWritePreview): string {
  const { plan, anchor } = preview;
  const toWrite = plan.rules.filter(written).length;
  const there = plan.rules.filter(r => r.state === "ALREADY_THERE").length;
  const refused = plan.rules.filter(r => r.state === "TO_WRITE" && proofOf(r).verdict === "WIDER").length;
  const open = plan.rules.filter(r => r.state === "CANNOT_TELL").length;
  const used = new Set(plan.rules.flatMap(r => [...r.source, ...r.destination, ...r.service])
    .flatMap(e => e.state === "FOUND" ? [e.name ?? ""] : e.state === "SAME" ? e.anchorObjects : []));
  return [`${plural(toWrite, "rule", "rules")} above ${ruleName(anchor.number, anchor.name)}`,
    plural(plan.newObjects.length, "new object", "new objects"), `${plural(used.size, "existing one", "existing ones")} used`,
    ...(there ? [`${plural(there, "rule is", "rules are")} already there`] : []),
    ...(open ? [`${plural(open, "rule is", "rules are")} not proven`] : []),
    ...(refused ? [`${plural(refused, "rule is", "rules are")} refused`] : [])].join(", ");
}

const muted = { color: m3.onSurfaceVar };
const Mark = ({ children }: { readonly children: string }) =>
  <Box component="span" sx={{ ...muted, fontSize: 11.5, ml: 0.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 1, px: 0.5, whiteSpace: "nowrap" }}>{children}</Box>;

interface Shown { readonly name: string; readonly mark: string; readonly why?: string }
const shown = (entry: RuleWriteEntry): Shown[] => entry.state === "SAME"
  ? entry.anchorObjects.map(name => ({ name, mark: "exists" }))
  : [{ name: entry.name ?? entry.value ?? "UNKNOWN", mark: entry.state === "FOUND" ? "exists" : entry.state === "NEW" ? "new" : "not proven",
    why: entry.state === "CANNOT_TELL" ? entry.why ?? undefined : undefined }];

function Cell({ entries, label }: { readonly entries: readonly RuleWriteEntry[]; readonly label: string }) {
  const [all, setAll] = useState(false);
  const items = entries.flatMap(shown);
  const more = items.length - FIRST_ENTRIES;
  return <>{(all ? items : items.slice(0, FIRST_ENTRIES)).map((item, i) => <Box key={i} sx={{ overflowWrap: "anywhere" }}>
    {item.name}<Mark>{item.mark}</Mark>{item.why && <Typography variant="caption" display="block" sx={muted}>{item.why}</Typography>}</Box>)}
    {more > 0 && <Button size="small" sx={{ p: 0, minWidth: 0 }} aria-expanded={all} aria-label={`${all ? "Show fewer" : `+${more} more`} ${label}`}
      onClick={() => setAll(!all)}>{all ? "Show fewer" : `+${more} more`}</Button>}</>;
}

const cellSx = { verticalAlign: "top" } as const;

function Preview({ preview }: { readonly preview: RuleWritePreview }) {
  const [allObjects, setAllObjects] = useState(false);
  const { plan, anchor } = preview;
  const label = plan.labels.find(l => l.anchorUid === anchor.uid);
  const old = ruleName(anchor.number, anchor.name);
  const wider = plan.rules.flatMap(r => proofOf(r).verdict === "WIDER"
    ? [withReason(`Refused: ${r.name} would be wider than the old rule`, proofOf(r).reason)] : []);
  const refusals = [...wider, ...plan.refusals.map(n => `Refused: ${n.text}`)];
  const warnings = plan.warnings.map(n => n.text);
  const objects = allObjects ? plan.newObjects : plan.newObjects.slice(0, FIRST_OBJECTS);
  const moreObjects = plan.newObjects.length - FIRST_OBJECTS;
  return <>
    <Typography sx={{ mt: 1.5, fontWeight: 600 }}>{summaryWords(preview)}</Typography>
    {refusals.length + warnings.length > 0 && <Alert severity="warning" sx={{ mt: 1 }}>
      <Typography variant="subtitle2">Look first</Typography>
      <Box component="ul" aria-label="Look first" sx={{ m: 0, pl: 2.5 }}>
        {[...refusals, ...warnings].map((text, i) => <li key={i}><Typography variant="body2">{text}</Typography></li>)}</Box>
    </Alert>}
    <Box sx={{ overflow: "auto", maxHeight: 440, mt: 1 }}><Table size="small" stickyHeader aria-label="Rules to write">
      <TableHead><TableRow>{["Place", "Name", "Source", "Destination", "Service", "Comment", "Check"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
      <TableBody>
        {plan.rules.map((rule, i) => <TableRow key={i}>
          <TableCell sx={cellSx}>Above {ruleName(rule.place?.number, rule.place?.name)}</TableCell>
          <TableCell sx={{ ...cellSx, overflowWrap: "anywhere" }}>{rule.name}</TableCell>
          {([["sources", rule.source], ["destinations", rule.destination], ["services", rule.service]] as const).map(([name, entries]) =>
            <TableCell key={name} sx={{ ...cellSx, minWidth: 130 }}><Cell entries={entries} label={`${name} of ${rule.name}`} /></TableCell>)}
          <TableCell sx={{ ...cellSx, overflowWrap: "anywhere" }}>{rule.comment}</TableCell>
          <TableCell sx={{ ...cellSx, minWidth: 130 }}>{checkWords(rule)}</TableCell>
        </TableRow>)}
        <TableRow data-old-rule sx={{ bgcolor: m3.scHigh }}>
          <TableCell sx={cellSx}>{anchor.number ? `Rule ${anchor.number}` : "Old rule"}</TableCell>
          <TableCell sx={{ ...cellSx, overflowWrap: "anywhere" }}>{anchor.name || "No name"}</TableCell>
          <TableCell sx={cellSx} colSpan={3}>Old rule, stays as it is</TableCell>
          <TableCell sx={{ ...cellSx, overflowWrap: "anywhere" }}>{label ? <>{label.comment}{label.changed && <Mark>label added</Mark>}</> : "As today"}</TableCell>
          <TableCell sx={cellSx}>{label?.changed ? "Only the comment changes" : "Nothing changes"}</TableCell>
        </TableRow>
      </TableBody>
    </Table></Box>
    <Box sx={{ display: "grid", gridTemplateColumns: { xs: "minmax(0, 1fr)", md: "minmax(0, 1fr) minmax(0, 1fr)" }, gap: 2, mt: 2 }}>
      <Box>
        <Typography variant="subtitle2">New objects ({plan.newObjects.length})</Typography>
        {plan.newObjects.length === 0 ? <Typography variant="body2">No new object is needed.</Typography>
          : <Table size="small" aria-label="New objects"><TableHead><TableRow>{["Name", "Type", "Value"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
            <TableBody>{objects.map(o => <TableRow key={o.name}>{[o.name, o.type, o.value].map((v, i) => <TableCell key={i} sx={{ overflowWrap: "anywhere" }}>{v}</TableCell>)}</TableRow>)}</TableBody></Table>}
        {moreObjects > 0 && <Button size="small" aria-expanded={allObjects} onClick={() => setAllObjects(!allObjects)}>{allObjects ? "Show fewer" : `+${moreObjects} more`}</Button>}
      </Box>
      <Box>
        <Typography variant="subtitle2">What happens to {old}</Typography>
        <Typography variant="body2">It stays enabled below the new rules. You disable it later, when its hits have stopped.</Typography>
        {preview.vendor === "PAN" ? <>
          <Typography variant="body2" sx={{ mt: 1 }}>Zones, user, application, category, profile, log setting, tags, group tag and target are copied from {old} to each new rule.</Typography>
          <Typography variant="body2" sx={{ mt: 1 }}>The rules would be committed on Panorama, not pushed. A push is done by a person.</Typography>
        </> : <Typography variant="body2" sx={{ mt: 1 }}>The rules would be published, not installed. Installation is done by a person.</Typography>}
      </Box>
    </Box>
  </>;
}

type ObjectLists = NonNullable<RuleWritePreview["objectLists"]>;
/** The read that was started from this dialog: still running (with its job once it is known), or how it ended. */
type Refresh = { readonly running: true; readonly jobId?: string } | { readonly running: false; readonly words: string; readonly whole: boolean };
const POLL_MS = 3000;
const RUNNING_STATES = ["REQUESTED", "CLAIMED", "EXECUTING", "RECONCILING"];

/** How a finished read ended, in words; `whole` only when every object type was read. */
export function refreshOutcome(status: PolicyCollectionStatus): { words: string; whole: boolean; some: boolean } {
  const read = status.typesRead, unread = status.typesUnread;
  const counted = read === undefined || unread === undefined ? ""
    : ` ${read} object ${read === 1 ? "type" : "types"} read, ${unread} not read.`;
  if (status.state !== "COMPLETED") return { words: `The object lists were not refreshed.${counted}`, whole: false, some: false };
  if (unread === 0 && read !== undefined) return { words: `Object lists refreshed.${counted}`, whole: true, some: true };
  return { words: `Object lists refreshed only in part.${counted} A list read whole before was kept.`, whole: false, some: true };
}

function refreshFailureWords(failure: unknown): string {
  const { status } = failure as { status?: number };
  if (status === 409) return "The source is busy with another read. Try again when it has finished.";
  if (status === 403) return "Your role may not start a policy read.";
  return "The object lists could not be refreshed.";
}

/** A hint beside the plan: how old the domain's object lists are. It never blocks the job. */
function ObjectListsLine({ lists, refresh, onRefresh }: {
  readonly lists: ObjectLists | null; readonly refresh: Refresh | null; readonly onRefresh: () => void;
}) {
  return <Box sx={{ mt: 1.5 }}>
    <Box sx={{ display: "flex", gap: 1.5, flexWrap: "wrap", alignItems: "center" }}>
      {lists && <Typography variant="body2" sx={muted}>Object lists of this domain last read: {lists.readAt
        ? `${formatStamp(lists.readAt)} (${relativeAge(lists.readAt)})` : "UNKNOWN"}</Typography>}
      {lists?.canRefresh && <JobButton size="small" variant="text" disabled={refresh?.running === true} onClick={onRefresh}>Refresh object lists</JobButton>}
    </Box>
    {refresh?.running && <Typography role="status" variant="body2">Refreshing the object lists… you can leave this dialog open.</Typography>}
    {refresh && !refresh.running && <Alert severity={refresh.whole ? "success" : "warning"} sx={{ mt: 0.5 }}>{refresh.words}</Alert>}
  </Box>;
}

export interface WriteChoice {
  readonly policy: string; readonly ruleId: string; readonly vendor?: string; readonly file: File; readonly mapping: Record<string, string>;
  readonly level: RuleWriteLevel; readonly positions: readonly number[]; readonly total: number;
  readonly resultSha256: string; readonly collectedAt?: string;
}

function WriteDialog({ choice, onClose }: { readonly choice: WriteChoice; readonly onClose: () => void }) {
  const { policy, ruleId, file, mapping, level, positions, total, resultSha256, collectedAt } = choice;
  const [number, setNumber] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [preview, setPreview] = useState<RuleWritePreview | null>(null);
  const [making, setMaking] = useState(false), [refused, setRefused] = useState("");
  const [lists, setLists] = useState<ObjectLists | null>(null), [refresh, setRefresh] = useState<Refresh | null>(null);
  const [again, setAgain] = useState(false);
  const asking = useRef(false);
  const fits = NUMBER.test(number);
  const show = async () => {
    if (asking.current || !fits) return;
    asking.current = true;
    setBusy(true); setError(""); setRefused(""); setPreview(null);
    try {
      const answer = await previewRuleWrite(policy, ruleId, file, mapping, { level, positions, requestNumber: number, resultSha256 });
      if (readable(answer)) { setPreview(answer); setLists(answer.objectLists ?? null); } else setError("The answer could not be read.");
    } catch (failure) { setError(failureWords(failure)); }
    finally { asking.current = false; setBusy(false); }
  };
  const refreshLists = async () => {
    if (!lists || refresh?.running) return;
    setRefresh({ running: true });
    try {
      const { jobId } = await collectPolicies(lists.sourceId, lists.domainRef, "OBJECTS");
      setRefresh({ running: true, jobId });
    } catch (failure) { setRefresh({ running: false, whole: false, words: refreshFailureWords(failure) }); }
  };
  const refreshJob = refresh?.running ? refresh.jobId : undefined;
  useEffect(() => {
    if (!refreshJob) return;
    let active = true, timer: number | undefined;
    const poll = async () => {
      try {
        const status = await getPolicyCollectionStatus(refreshJob);
        if (!active) return;
        if (!RUNNING_STATES.includes(status.state)) {
          const { words, whole, some } = refreshOutcome(status);
          setRefresh({ running: false, words, whole });
          if (some) setAgain(true);
          return;
        }
      } catch { /* The job goes on; the next look may answer. */ }
      if (active) timer = window.setTimeout(() => void poll(), POLL_MS);
    };
    timer = window.setTimeout(() => void poll(), POLL_MS);
    return () => { active = false; window.clearTimeout(timer); };
  }, [refreshJob]);
  // The lists changed: the plan that stands here was made with the old ones, so it is asked for again.
  useEffect(() => {
    if (!again || busy || making) return;
    setAgain(false);
    if (preview) void show();
  }, [again, busy, making]); // eslint-disable-line react-hooks/exhaustive-deps
  const why = whyNotWritable(preview);
  const noRehearsal = whyNoRehearsal(preview);
  const write = async () => {
    const stops = preview?.vendor === "PAN" ? noRehearsal : why;
    if (asking.current || stops.length > 0) return;
    asking.current = true;
    setMaking(true); setRefused("");
    try {
      const made = await createRuleWriteJob(policy, ruleId, file, mapping, { level, positions, requestNumber: number, resultSha256 });
      if (!made?.jobId) throw new Error("no job id");
      onClose();
      navigateTo(`/m/change/rule-jobs/${encodeURIComponent(made.jobId)}`);
    } catch (failure) { setRefused(writeFailureWords(failure)); setMaking(false); }
    finally { asking.current = false; }
  };
  const stored = preview?.dataTime ?? collectedAt;
  const paloAlto = choice.vendor === "PAN" || preview?.vendor === "PAN";
  const objectsAt = paloAlto && preview ? preview.plan.objectsCollectedAt : undefined;
  const toWrite = preview ? preview.plan.rules.filter(written).length : positions.length;
  return <Dialog open onClose={() => { if (!busy && !making) onClose(); }} fullWidth maxWidth="xl" aria-labelledby="rule-write-title">
    <DialogTitle id="rule-write-title">Preview: rules to write</DialogTitle>
    <DialogContent>
      <Typography variant="body2" sx={muted}>{preview ? `${preview.policy.name} · ` : ""}{paloAlto && preview?.layer ? `${preview.layer} · ` : ""}
        {stored ? `Stored policy of ${formatStamp(stored)} (${relativeAge(stored)})` : "Age of the stored policy: UNKNOWN"} · {LEVEL_NAMES[level]}, {positions.length} of {plural(total, "rule", "rules")} ticked</Typography>
      <Box component="form" sx={{ display: "flex", gap: 1.5, flexWrap: "wrap", alignItems: "flex-start", mt: 1.5 }}
        onSubmit={e => { e.preventDefault(); void show(); }}>
        <TextField size="small" label="OCO number" required autoFocus disabled={busy || making} value={number} error={number !== "" && !fits}
          helperText="1 to 40 letters, digits or _ / . : -" onChange={e => { setNumber(e.target.value); setPreview(null); setError(""); setRefused(""); }} />
        <Button type="submit" size="small" variant="contained" sx={{ mt: 0.5 }} disabled={busy || making || !fits}>Show the preview</Button>
      </Box>
      {busy && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Preparing… the file is uploaded and calculated again, which may take several minutes.</Typography>}
      {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
      {objectsAt && <Typography variant="body2" sx={{ ...muted, mt: 1.5 }}>Oldest stored object list of Shared and the device groups used: {formatStamp(objectsAt)} ({relativeAge(objectsAt)})</Typography>}
      {(preview?.objectLists || refresh) && <ObjectListsLine lists={lists} refresh={refresh} onRefresh={() => void refreshLists()} />}
      {preview && <Preview preview={preview} />}
      {making && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Making the job… the file is uploaded and calculated again, which may take several minutes.</Typography>}
      {refused && <Alert severity="error" sx={{ mt: 1 }}>{refused}</Alert>}
    </DialogContent>
    <DialogActions sx={{ flexWrap: "wrap", gap: 1 }}>
      <Box sx={{ mr: "auto", pl: 2 }}>
        <Typography id="rule-write-why" variant="body2" sx={muted}>
          {paloAlto ? PAN_WAY : why.length > 0 ? why.join(" ") : "Nothing is written to the manager yet: this makes a rule change job, which a person approves on its page."}</Typography>
        {paloAlto && preview && <Typography id="rule-rehearsal-why" variant="body2" sx={muted}>
          {noRehearsal.length > 0 ? noRehearsal.join(" ") : PAN_REHEARSAL}</Typography>}
      </Box>
      <Button size="small" disabled={busy || making} onClick={onClose}>Close</Button>
      {paloAlto && preview?.writing?.rehearsal === true && <Button size="small" variant="contained" aria-describedby="rule-rehearsal-why"
        disabled={busy || making || noRehearsal.length > 0} onClick={() => void write()}>Make rehearsal job</Button>}
      {!paloAlto && <Button size="small" variant="contained" disabled={busy || making || why.length > 0} aria-describedby="rule-write-why"
        onClick={() => void write()}>Write {plural(toWrite, "rule", "rules")}</Button>}
    </DialogActions>
  </Dialog>;
}

const NOT_WRITABLE: Readonly<Record<string, string>> = {
  NOT_CHECK_POINT: "Writing rules is prepared for Check Point only.",
  NOT_PERMITTED: "Your role may not make a rule change job. Security and operation administrators may.",
};

/** Why the write button is off, in words; empty means it may be pressed. */
export function whyNotWritable(preview: RuleWritePreview | null): string[] {
  if (!preview) return ["Show the preview first."];
  if (preview.vendor === "PAN") return whyNoRehearsal(preview);
  const { writing } = preview;
  const out: string[] = [];
  if (preview.vendor !== "CP") out.push(NOT_WRITABLE.NOT_CHECK_POINT);
  else if (writing?.available !== true) out.push(NOT_WRITABLE[writing?.reason ?? ""] ?? "The server did not say that these rules may be written.");
  return [...out, ...planProblems(preview, out.length === 0)];
}

/** Why the Palo Alto rehearsal button is off, in words; empty means it may be pressed. */
export function whyNoRehearsal(preview: RuleWritePreview | null): string[] {
  if (!preview) return ["Show the preview first."];
  if (preview.vendor !== "PAN" || preview.writing?.rehearsal !== true) {
    return [NOT_WRITABLE[preview.writing?.reason ?? ""] ?? "The server did not say that a rehearsal job may be made."];
  }
  return planProblems(preview, true);
}

/** What of the plan itself keeps a job from being made; an empty plan is said only when nothing else is. */
function planProblems({ plan }: RuleWritePreview, alone: boolean): string[] {
  const out: string[] = [];
  if (plan.refusals.length > 0 || plan.rules.some(r => proofOf(r).verdict === "WIDER")) out.push("The plan has a refusal; see Look first.");
  if (plan.rules.some(r => r.state === "CANNOT_TELL" || (proofOf(r).verdict !== "INSIDE" && proofOf(r).verdict !== "WIDER"))) {
    out.push("A rule of this plan cannot be proven.");
  }
  if (alone && out.length === 0 && !plan.rules.some(written)) out.push("There is no new rule to write.");
  return out;
}

/** What went wrong with the write button; a refusal of the job carries its reason in words. */
function writeFailureWords(failure: unknown): string {
  const { status, body } = failure as { status?: number; body?: { code?: string; message?: string } };
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  if (status === 403) return NOT_WRITABLE.NOT_PERMITTED;
  if (status === 0) return "The request timed out. Look in Rule changes before you press again: the job may have been made.";
  return FAILURES[body?.code ?? ""] ?? body?.message ?? "The job was not made. Run the analysis again.";
}

/** The button beside the export of one level, and its dialog. `choice` is what is ticked now. */
export function WriteRulesButton({ choice, disabled }: { readonly choice: WriteChoice; readonly disabled?: boolean }) {
  const [open, setOpen] = useState<WriteChoice | null>(null);
  return <>
    <Button size="small" variant="outlined" sx={{ mt: 1, ml: 1 }} disabled={disabled || choice.positions.length === 0} onClick={() => setOpen(choice)}>Write these rules…</Button>
    {open && <WriteDialog choice={open} onClose={() => setOpen(null)} />}
  </>;
}
