import { useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Dialog, DialogActions, DialogContent, DialogTitle, Table, TableBody, TableCell, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { createMergeJob, listOfflineAnalyses, previewMerge, type MergeCells, type MergeEntry, type MergePreview, type MergeProof } from "../../auth/adminApi";
import { navigateTo } from "../../app-shell/urlParams";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { isPolicyBusy, POLICY_BUSY_MESSAGE } from "./policyBusy";

/**
 * "Show the merged rule": the rule that merging one I5 finding would write, what happens to the old rules, the place and both
 * proofs. The server plans it from the stored policy; nothing is sent. For a proven plan the write button makes the
 * rehearsal job from the same finding and opens its page, where a person approves it.
 */
const NUMBER = /^[A-Za-z0-9_/.:-]{1,40}$/;
/** How many entries of a cell, and how many rules in the way, are shown before they are opened. */
const FIRST_ENTRIES = 5, FIRST_RULES = 20;
/** Beside the write button: what pressing it does. */
export const MERGE_JOB_WORDS = "Nothing is written to the manager yet: this makes a rule change job, which a person approves on its page. The job is a rehearsal: nothing is published.";
/** Why the preview of a proven merge offers no job, by the server's code word. */
const NOT_WRITABLE: Readonly<Record<string, string>> = {
  NOT_PERMITTED: "Your role may not make a rule change job. Security and operation administrators may.",
  VENDOR_SWITCH_OFF: "The switch for Check Point is off. A security administrator turns it on in Settings.",
  TARGET_NOT_PERMITTED: "Writing to this domain is not permitted. A security administrator permits it in Settings.",
  NOT_CHECK_POINT: "Writing a merge is prepared for Check Point only. Writing to Palo Alto is not switched on yet.",
  GLOBAL_DOMAIN: "Rules of the Global domain are not written.",
  MERGE_WRITING_OFF: "Writing a merge is not available here.",
};

const FAILURES: Readonly<Record<string, string>> = {
  ADMIN_REQUIRED: "Your role may not see what would be written.",
  MERGE_REQUEST_INVALID: "The request was not accepted. Open the insight again.",
  REQUEST_NUMBER_INVALID: "The OCO number was not accepted.",
  POLICY_NOT_FOUND: "No stored collection of this policy was found.",
  POLICY_CHANGED: "The policy was collected again since this insight was shown. Open the insight again.",
  NOT_CHECK_POINT: "Only a merge of Check Point rules can be shown.",
  INSIGHT_GONE: "This merge is no longer a finding of the stored policy. Open the insights again.",
  INSIGHT_NOT_PROVEN: "Whether these rules can be merged is not proven, so there is no merged rule to show.",
};
/** The refusals of the job button, where its words differ from those of the preview. */
const JOB_FAILURES: Readonly<Record<string, string>> = {
  ...FAILURES,
  ADMIN_REQUIRED: "Your role may not make a rule change job.",
  NOT_CHECK_POINT: NOT_WRITABLE.NOT_CHECK_POINT,
  INSIGHT_NOT_PROVEN: "Whether these rules can be merged is not proven, so no job was made.",
  MERGE_WRITING_OFF: NOT_WRITABLE.MERGE_WRITING_OFF,
  PLAN_REFUSED: "This merge cannot be written.",
  CANNOT_TELL: "This merge cannot be proven, so it is not written.",
  NAME_REQUIRED: "The job name was not accepted.",
  REHEARSAL_REQUIRED: "A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.",
  REHEARSAL_FACT_OPEN: "The rehearsal of this order leaves a fact open that the order depends on.",
};
/** These refusals come with the server's own sentence, which says which rule or fact it is. */
const SAID_BY_SERVER: ReadonlySet<string> = new Set(["PLAN_REFUSED", "CANNOT_TELL", "REHEARSAL_FACT_OPEN"]);
function jobFailureWords(failure: unknown): string {
  const { status, body } = failure as { status?: number; body?: { code?: string; message?: string } };
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  const code = body?.code ?? "";
  if (SAID_BY_SERVER.has(code) && body?.message) return body.message;
  const words = JOB_FAILURES[code];
  if (words) return words;
  if (status === 403) return JOB_FAILURES.ADMIN_REQUIRED;
  return status === 0 ? "The request timed out. Look in Rule changes before you press again: the job may have been made."
    : "The job was not made. Try again.";
}

/** Only a plan that is proven in every part gets a job; the server holds the same rule. */
const proven = ({ plan }: MergePreview) => plan.state === "PROVEN" && !!plan.rule && plan.notWider?.state === "INSIDE"
  && plan.nothingLost?.state === "INSIDE" && plan.place?.state === "SAFE" && plan.refusals.length === 0;
function failureWords(failure: unknown): string {
  const { status, body } = failure as { status?: number; body?: { code?: string } };
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  const words = FAILURES[body?.code ?? ""];
  if (words) return words;
  if (status === 403) return FAILURES.ADMIN_REQUIRED;
  return status === 0 ? "The request timed out. Nothing was stored; try again." : "The merged rule could not be shown. Try again.";
}

const cellsRead = (cells: MergeCells) => [cells.source, cells.destination, cells.service].every(Array.isArray);
const readable = (answer: MergePreview | null | undefined) => !!answer?.plan && !!answer.policy
  && [answer.plan.oldRules, answer.plan.warnings, answer.plan.refusals].every(Array.isArray)
  && answer.plan.oldRules.every(cellsRead) && (!answer.plan.rule || cellsRead(answer.plan.rule))
  && (!answer.plan.place || Array.isArray(answer.plan.place.inTheWay));

const ruleName = (number: number | null | undefined, name: string | null | undefined) => number ? `rule ${number}` : `rule ${name || "UNKNOWN"}`;

/** The one sentence. Only a plan the server calls PROVEN is called proven. */
export function mergeSummary({ plan }: MergePreview): string {
  const rules = plan.oldRules.map(r => ruleName(r.number, r.name)).join(" and ");
  if (plan.state === "PROVEN") return `Proven: one new rule would replace ${rules}, and the old rules would be disabled.`;
  if (plan.state === "REFUSED") return `Refused: ${rules || "these rules"} cannot be merged like this.`;
  return `Not proven: whether one new rule can replace ${rules} cannot be told.`;
}

function proofWords(proof: MergeProof | null | undefined, inside: string, wider: string): string {
  if (!proof) return "Not checked";
  const words = proof.state === "INSIDE" ? inside : proof.state === "WIDER" ? wider : "Cannot tell";
  return `${words}. ${proof.reason}`;
}

const muted = { color: m3.onSurfaceVar };
const cellSx = { verticalAlign: "top" } as const;
const wrap = { ...cellSx, overflowWrap: "anywhere" } as const;

function Entries({ entries, label }: { readonly entries: readonly MergeEntry[]; readonly label: string }) {
  const [all, setAll] = useState(false);
  const more = entries.length - FIRST_ENTRIES;
  return <>{(all ? entries : entries.slice(0, FIRST_ENTRIES)).map((entry, i) => <Box key={i} sx={{ overflowWrap: "anywhere", mb: 0.5 }}>
    {entry.name}{entry.value && entry.value !== entry.name ? ` (${entry.value})` : ""}
    {entry.type !== "any" && <Typography variant="caption" display="block" sx={muted}>UID {entry.uid ?? "UNKNOWN"}</Typography>}</Box>)}
    {more > 0 && <Button size="small" sx={{ p: 0, minWidth: 0 }} aria-expanded={all} aria-label={`${all ? "Show fewer" : `+${more} more`} ${label}`}
      onClick={() => setAll(!all)}>{all ? "Show fewer" : `+${more} more`}</Button>}</>;
}

const CellColumns = ({ cells, of }: { readonly cells: MergeCells; readonly of: string }) =>
  <>{([["sources", cells.source], ["destinations", cells.destination], ["services", cells.service]] as const).map(([name, entries]) =>
    <TableCell key={name} sx={{ ...cellSx, minWidth: 150 }}><Entries entries={entries} label={`${name} of ${of}`} /></TableCell>)}</>;

function Plan({ preview }: { readonly preview: MergePreview }) {
  const [allRules, setAllRules] = useState(false);
  const { plan } = preview;
  const { rule, place } = plan;
  const first = [...plan.refusals.map(n => `Refused: ${n.text}`), ...plan.warnings.map(n => n.text)];
  const inTheWay = place?.inTheWay ?? [];
  const more = inTheWay.length - FIRST_RULES;
  return <>
    <Typography sx={{ mt: 1.5, fontWeight: 600 }} data-merge-state={plan.state}>{mergeSummary(preview)}</Typography>
    {first.length > 0 && <Alert severity="warning" sx={{ mt: 1 }}>
      <Typography variant="subtitle2">Look first</Typography>
      <Box component="ul" aria-label="Look first" sx={{ m: 0, pl: 2.5 }}>
        {first.map((text, i) => <li key={i}><Typography variant="body2">{text}</Typography></li>)}</Box>
    </Alert>}
    <Box sx={{ overflow: "auto", maxHeight: 440, mt: 1 }}><Table size="small" stickyHeader aria-label="Merged rule and old rules">
      <TableHead><TableRow>{["Rule", "Name", "Source", "Destination", "Service", "Comment", "What happens"].map(t => <TableCell key={t}>{t}</TableCell>)}</TableRow></TableHead>
      <TableBody>
        {rule && <TableRow data-merged-rule>
          <TableCell sx={cellSx}>New rule</TableCell>
          <TableCell sx={wrap}>{rule.name}</TableCell>
          <CellColumns cells={rule} of="the new rule" />
          <TableCell sx={wrap}>{rule.comment}</TableCell>
          <TableCell sx={cellSx}>Would be created</TableCell>
        </TableRow>}
        {plan.oldRules.map(old => <TableRow key={old.uid} data-old-rule sx={{ bgcolor: m3.scHigh }}>
          <TableCell sx={cellSx}>{old.number ? `Rule ${old.number}` : "Old rule"}</TableCell>
          <TableCell sx={wrap}>{old.name || "No name"}<Typography variant="caption" display="block" sx={muted}>UID {old.uid}</Typography></TableCell>
          <CellColumns cells={old} of={ruleName(old.number, old.name)} />
          <TableCell sx={wrap}>{old.comment || "No comment"}</TableCell>
          <TableCell sx={cellSx}>{rule ? "Stays, would be disabled, not deleted" : "Nothing changes"}</TableCell>
        </TableRow>)}
      </TableBody>
    </Table></Box>
    {rule && <Box sx={{ display: "grid", gridTemplateColumns: { xs: "minmax(0, 1fr)", md: "minmax(0, 1fr) minmax(0, 1fr)" }, gap: 2, mt: 2 }}>
      <Box aria-label="Place" role="group">
        <Typography variant="subtitle2">Place</Typography>
        {!place ? <Typography variant="body2">Not checked</Typography> : <>
          <Typography variant="body2">Directly above {ruleName(place.number, place.name)}, layer {place.layer}.</Typography>
          <Typography variant="body2">{place.state === "SAFE" ? "Safe" : place.state === "UNSAFE" ? "Not safe" : "Cannot tell"}. Enabled rules between the old rules: {place.rulesBetween}.</Typography>
          {inTheWay.length > 0 && <Box component="ul" aria-label="Rules in the way" sx={{ m: 0, pl: 2.5 }}>
            {(allRules ? inTheWay : inTheWay.slice(0, FIRST_RULES)).map(r => <li key={r.uid}><Typography variant="body2">{r.reason}</Typography></li>)}</Box>}
          {more > 0 && <Button size="small" aria-expanded={allRules} onClick={() => setAllRules(!allRules)}>{allRules ? "Show fewer" : `+${more} more`}</Button>}
        </>}
        <Typography variant="body2" sx={{ mt: 1 }}>Action {rule.action}. Track {rule.track.join(", ") || "UNKNOWN"}. Install on {rule.installOn.join(", ") || "UNKNOWN"}.</Typography>
      </Box>
      <Box aria-label="Proof" role="group">
        <Typography variant="subtitle2">Proof</Typography>
        <Typography variant="body2" data-proof="notWider">{proofWords(plan.notWider, "Not wider than the old rules", "Wider than the old rules")}</Typography>
        <Typography variant="body2" data-proof="nothingLost" sx={{ mt: 1 }}>{proofWords(plan.nothingLost, "Nothing is lost", "Traffic would be lost")}</Typography>
      </Box>
    </Box>}
  </>;
}

function MergeDialog({ policy, insightId, collectedAt, onClose }: Props & { readonly onClose: () => void }) {
  const [number, setNumber] = useState(""), [busy, setBusy] = useState(false), [error, setError] = useState("");
  const [preview, setPreview] = useState<MergePreview | null>(null);
  const [making, setMaking] = useState(false), [refused, setRefused] = useState("");
  const asking = useRef(false);
  const fits = NUMBER.test(number);
  const show = async () => {
    if (asking.current || !fits) return;
    asking.current = true;
    setBusy(true); setError(""); setRefused(""); setPreview(null);
    try {
      const answer = await previewMerge(policy, { insightId, requestNumber: number, ...(collectedAt ? { collectedAt } : {}) });
      if (readable(answer)) setPreview(answer); else setError("The answer could not be read.");
    } catch (failure) { setError(failureWords(failure)); }
    finally { asking.current = false; setBusy(false); }
  };
  const writable = !!preview && proven(preview) && preview.writing?.available === true;
  const write = async () => {
    if (asking.current || !preview || !writable) return;
    asking.current = true;
    setMaking(true); setRefused("");
    try {
      // The finding, the number and the policy age of the preview on the screen; the server plans it again.
      const made = await createMergeJob(policy, { insightId, requestNumber: number, ...(preview.dataTime ? { collectedAt: preview.dataTime } : {}) });
      if (!made?.jobId) throw new Error("no job id");
      onClose();
      navigateTo(`/m/change/rule-jobs/${encodeURIComponent(made.jobId)}`);
    } catch (failure) { setRefused(jobFailureWords(failure)); setMaking(false); }
    finally { asking.current = false; }
  };
  const why = !preview ? "Show the preview first."
    : !proven(preview) ? "Only a proven merge can be written."
    : writable ? MERGE_JOB_WORDS
    : NOT_WRITABLE[preview.writing?.reason ?? ""] ?? "The server did not say that this merge may be written.";
  const stored = preview?.dataTime ?? collectedAt;
  const lists = preview?.plan.objectsCollectedAt;
  return <Dialog open onClose={() => { if (!busy && !making) onClose(); }} fullWidth maxWidth="xl" aria-labelledby="merge-preview-title">
    <DialogTitle id="merge-preview-title">Preview: merged rule</DialogTitle>
    <DialogContent>
      <Typography variant="body2" sx={muted}>{preview ? `${preview.policy.name} · ` : ""}
        {stored ? `Stored policy of ${formatStamp(stored)} (${relativeAge(stored)})` : "Age of the stored policy: UNKNOWN"}</Typography>
      <Box component="form" sx={{ display: "flex", gap: 1.5, flexWrap: "wrap", alignItems: "flex-start", mt: 1.5 }}
        onSubmit={e => { e.preventDefault(); void show(); }}>
        <TextField size="small" label="OCO number" required autoFocus disabled={busy || making} value={number} error={number !== "" && !fits}
          helperText="1 to 40 letters, digits or _ / . : -" onChange={e => { setNumber(e.target.value); setPreview(null); setError(""); setRefused(""); }} />
        <Button type="submit" size="small" variant="contained" sx={{ mt: 0.5 }} disabled={busy || making || !fits}>Show the preview</Button>
      </Box>
      {busy && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Preparing the merged rule…</Typography>}
      {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
      {preview && <Typography variant="body2" sx={{ ...muted, mt: 1.5 }}>Oldest stored object list of this domain: {lists ? `${formatStamp(lists)} (${relativeAge(lists)})` : "UNKNOWN"}</Typography>}
      {preview && <Plan preview={preview} />}
      {making && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Making the job…</Typography>}
      {refused && <Alert severity="error" sx={{ mt: 1 }}>{refused}</Alert>}
    </DialogContent>
    <DialogActions sx={{ flexWrap: "wrap", gap: 1 }}>
      <Typography id="merge-write-why" variant="body2" sx={{ ...muted, mr: "auto", pl: 2 }}>{why}</Typography>
      <Button size="small" disabled={busy || making} onClick={onClose}>Close</Button>
      {writable && <Button size="small" variant="contained" disabled={busy || making} aria-describedby="merge-write-why"
        onClick={() => void write()}>Write these rules</Button>}
    </DialogActions>
  </Dialog>;
}

interface Props { readonly policy: string; readonly insightId: string; readonly collectedAt?: string }

/** The button beside the merge evidence. It asks the server whether this role may prepare rules, as the narrowing does; a masked view may not. */
export function PolicyMergePreview(props: Props) {
  const { policy } = props;
  const [allowed, setAllowed] = useState(""), [open, setOpen] = useState(false);
  useEffect(() => {
    let current = true;
    listOfflineAnalyses(policy).then(data => { if (current && data?.canManage === true) setAllowed(policy); }).catch(() => {});
    return () => { current = false; };
  }, [policy]);
  if (allowed !== policy) return null;
  return <>
    <Button size="small" variant="outlined" sx={{ mt: 1 }} onClick={() => setOpen(true)}>Show the merged rule…</Button>
    {open && <MergeDialog {...props} onClose={() => setOpen(false)} />}
  </>;
}
