import { createContext, useContext, useEffect, useRef, useState } from "react";
import { Alert, Box, Button, Checkbox, Dialog, DialogActions, DialogContent, DialogTitle, FormControlLabel, MenuItem, Radio, RadioGroup, Stack, TextField, Typography } from "@mui/material";
import { listOfflineAnalyses, sendTighteningToCleanup, tightenRule, type RuleTighteningResult, type TighteningRule } from "../../auth/adminApi";
import { FILE_HINT, NO_PREVIEW_NOTE, PLAIN_PREVIEW_BYTES, csvText, gzipPreviewText, isCsvName, isGzipName, parsePreview, suggestMapping, type OfflineField } from "./offlineCsv";
import { isPolicyBusy, POLICY_BUSY_MESSAGE } from "./policyBusy";
import { downloadText } from "../../ui-kit/csv";
import { DYNAMIC_PORTS_WARNING, NarrowingChoice, openCellsWarning, readNarrowing, wholeNumber, writesDynamicPorts } from "./PolicyRuleNarrowing";
import { RepliesBlock, readReplies, replyHeader } from "./PolicyRuleReplies";
import { LevelProposal, PracticalProposal, ProposalChoice, readLevels, readPractical, type ProposalView } from "./PolicyRulePractical";
import { RulesTable, seenCsv, type Ticks } from "./PolicyRuleTable";
import { WriteRulesButton, type WriteChoice } from "./PolicyRuleWritePreview";
import { m3 } from "../../theme/m3Theme";
import { PolicyRuleSplunk } from "./PolicyRuleSplunk";

/** The columns this analysis reads; the rule column is required, because a row counts only when the log itself names the rule. */
type Column = OfflineField | "replies";
const COLUMNS: readonly { field: Column; label: string; needed: boolean }[] = [
  { field: "source", label: "Source IP", needed: true }, { field: "destination", label: "Destination IP", needed: true },
  { field: "port", label: "Destination port", needed: true }, { field: "protocol", label: "Protocol", needed: true },
  { field: "rule", label: "Log rule id, UID or name", needed: true }, { field: "time", label: "Time", needed: false },
  { field: "action", label: "Action", needed: false }, { field: "count", label: "Count", needed: false },
  { field: "replies", label: "Reply packets", needed: false },
];
type Mapping = Partial<Record<Column, string>>;
const suggested = (headers: string[]): Mapping => {
  const replies = replyHeader(headers);
  return { ...suggestMapping(headers), ...(replies ? { replies } : {}) };
};
const picked = (mapping: Mapping): Record<string, string> =>
  Object.fromEntries(COLUMNS.flatMap(({ field }) => mapping[field] ? [[field, mapping[field] as string]] : []));
const complete = (mapping: Mapping) => {
  const used = Object.values(picked(mapping));
  return COLUMNS.every(c => !c.needed || mapping[c.field]) && new Set(used).size === used.length;
};

const STATUS_WORDS: Readonly<Record<string, string>> = {
  NOT_ELIGIBLE: "This rule cannot be narrowed from the stored policy.",
  NO_TRAFFIC_OBSERVED: "The log holds no usable traffic of this rule. That does not prove the rule is unused.",
  MANUAL_REVIEW_REQUIRED: "This log holds more than one result can hold: too many different flows, or more rules or longer lists than the limit. Nothing was widened to fit. Analyse a shorter period or fewer rows.",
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
  OBSERVATION_TOO_SHORT: "Too few days with traffic, or the time column is not mapped. A short period does not show rare traffic, for example a job that runs once a month.",
  POLICY_OLDER_THAN_LOG: "The stored policy is older than the end of the log.",
  RULE_CHANGE_DATE_UNKNOWN: "The date of the rule's last change is not stored, so it may have changed during the log period.",
  RULE_CHANGED_DURING_PERIOD: "The rule was changed after the log period began.",
  NO_FLOW_OF_THIS_RULE: "No accepted flow in the log names this rule.",
  FLOW_LIMIT_EXCEEDED: "The log holds more distinct flows of this rule than can be analysed.",
  RULE_EXPANSION_LIMIT_EXCEEDED: "More rules, or longer lists, are needed than the limit allows.",
  ENTRY_LIMIT_EXCEEDED: "Longer lists are needed than the limit allows.",
  UNANSWERED_LEFT_OUT: "Destinations that never answered are left out of these rules, as you chose.",
  ONLY_UNANSWERED_FLOWS: "No destination answered, so nothing is left after leaving them out.",
  INSIDE_ORIGINAL_RULE: "Check not passed: every new rule lies inside the original rule.",
  NO_UNOBSERVED_COMBINATION: "Check not passed: nothing is opened that was not observed.",
  OBSERVED_TRAFFIC_KEPT: "Check not passed: all observed traffic stays allowed.",
  UNSUPPORTED_VENDOR: "Only Check Point and Palo Alto rules are supported.",
  SNAPSHOT_INCOMPLETE: "The stored policy is not completely collected.",
  RULE_NOT_ENABLED: "The rule is not enabled.",
  NOT_AN_ALLOW_RULE: "The rule does not allow traffic.",
  SERVICE_DEPENDS_ON_APPLICATION_OR_SOURCE_PORT: "The service depends on the application or on a source port.",
};
/** The usual words would claim too much once the person left destinations out. */
const LEFT_OUT_WORDS: Readonly<Record<string, string>> = {
  NO_TRAFFIC_OBSERVED: "Nothing is left to propose after leaving out the destinations that never answered. That does not prove the rule is unused.",
  INSUFFICIENT_EVIDENCE: "The evidence has gaps: the rules below match only the traffic that could be read and attributed to this rule, without the destinations that never answered, which you left out.",
  PROVISIONAL_RECOMMENDATION: "The rules below match the observed traffic exactly, apart from the destinations that never answered, which you left out. People still have to approve them.",
};
const REMOVAL_WORDS: Readonly<Record<string, string>> = {
  NO_LATER_ALLOW: "No later rule of the stored rulebase would allow the rest of its traffic.",
  LATER_ALLOW_OVERLAPS: "A later rule still allows part or all of its traffic, so removing it closes less than expected.",
  INDETERMINATE: "UNKNOWN: what later rules would do with its traffic could not be decided.",
};
export const reasonWords = (code: string) => REASON_WORDS[code]
  ?? (code.startsWith("RULE_NOT_RESOLVED: ") ? `The rule could not be resolved: ${code.slice("RULE_NOT_RESOLVED: ".length)}.` : "UNKNOWN reason.");
export { wholeNumber };

/** Address or port ranges in one list of a proposed rule; the server's default and its most. */
const DEFAULT_ENTRIES = 200, MOST_ENTRIES = 1000;
/** The server's most rules; an option that needs more is not helped by longer lists. */
const MOST_RULES = 500;
const ENTRIES_LABEL = "Most entries in one list";
const entriesFit = (entries: string) => /^\d{1,4}$/.test(entries) && Number(entries) >= 1 && Number(entries) <= MOST_ENTRIES;

type Option = "several" | "single";
type Cells = Pick<TighteningRule, "source" | "destination" | "service">;
/** The rules of one option; one rule that would open unobserved access is never an option. */
export function optionRules(result: RuleTighteningResult, option: Option): readonly Cells[] {
  if (option === "several") return result.proposedRules ?? [];
  const one = result.singleRule;
  return one?.selectable && one.source && one.destination && one.service ? [{ source: one.source, destination: one.destination, service: one.service }] : [];
}
/** A rule of a part option: a null cell stays as in the rule today. */
type ShownCells = { readonly [K in keyof Cells]: readonly string[] | null };
/** With `positions`, only those rules are written; each keeps the number it has on screen. */
export const tighteningCsv = (rules: readonly ShownCells[], positions?: readonly number[]) =>
  csvText([["Position", "Source", "Destination", "Service"], ...rules.flatMap((r, i) => positions && !positions.includes(i + 1)
    ? [] : [[String(i + 1), ...[r.source, r.destination, r.service].map(cell => cell ? cell.join(" ") : "UNCHANGED")]])]);

/** Opens one cleanup run on the screen that holds the cleanup runs panel; null where there is none. */
export const OpenCleanupRunContext = createContext<((runId: string) => void) | null>(null);

/** The closed refusals of the send route; any other answer keeps the upload's own failure text. */
const SEND_WORDS: Readonly<Record<string, string>> = {
  ADMIN_REQUIRED: "Your role may not upload a log.",
  PROPOSAL_WRITE_NOT_PERMITTED: "Your role may not start a cleanup run.",
  UPLOADED_LOG_NARROWING_OFF: "Narrowing from an uploaded log is switched off.",
  RESULT_CHANGED: "The result is no longer the one you chose from. Run the analysis again.",
  REASON_REQUIRED: "Give a reason.",
  REASON_INVALID: "A reason has 10 to 2000 characters.",
  PLAN_TOO_LARGE: "The chosen rules are too long for one plan. Tick fewer rules to send them; the CSV export holds all rules while all are ticked.",
  CHOICE_INVALID: "The choice was not accepted. Run the analysis again.",
  POSITIONS_INVALID: "The ticked rules were not accepted. Run the analysis again.",
  SINGLE_RULE_NOT_SELECTABLE: "One rule cannot be chosen: it would open traffic that was not observed, or is too long to write.",
  NO_PROPOSED_RULES: "This log gives no rules that can be sent.",
  NOT_ELIGIBLE: "This rule cannot be narrowed from the stored policy.",
  NO_TRAFFIC_OBSERVED: "The log holds no usable traffic of this rule.",
  MANUAL_REVIEW_REQUIRED: "This log holds more than one result can hold, so there is nothing to send. Analyse a shorter period or fewer rows.",
  VALIDATION_FAILED: "The proposal did not pass its own check and is withheld.",
  RULE_CHANGED: "The broad rule or its objects changed in the stored policy. Run the analysis again.",
  BROAD_RULE_GONE: "The broad rule is no longer in the stored policy.",
  DISABLED_RULE: "The broad rule is disabled in the stored policy.",
  TIMED_RULE: "The broad rule has a time limit, so it cannot be narrowed here.",
  OBJECTS_NOT_RESOLVED: "The objects of the broad rule cannot be resolved, so a later change of them would not be seen.",
  CLEANUP_WAIT_INVALID: "The waiting period is 1 to 90 days.",
  CLEANUP_POLICY_NOT_FOUND: "No stored collection of this policy was found.",
  POLICY_NOT_FOUND: "No stored collection of this policy was found.",
  CLEANUP_VENDOR_UNSUPPORTED: "Cleanup runs are recorded for Check Point and Palo Alto only.",
  SNAPSHOT_NOT_COMPLETE: "The stored policy is not completely collected.",
};
/** A single rule has no rules to untick, so the usual advice does not fit it; {@code several} says whether the other option exists. */
const oneRuleTooLong = (several: boolean) => several
  ? "This one rule is too long for one plan. Choose the several rules option and tick fewer rules, or use the CSV export."
  : "This rule is too long for one plan. Use the CSV export.";
function sendFailure(failure: unknown): string {
  const { status, body } = failure as { status?: number; body?: { code?: string; error?: string } };
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  const words = SEND_WORDS[body?.code ?? body?.error ?? ""];
  if (words) return words;
  return status === 429 ? "Another analysis is running. Retry shortly."
    : status === 0 ? "The request timed out. The run may still have been created; check Cleanup runs before you send again."
    : `Upload rejected. ${body?.error ?? "Check the CSV and column mapping."}`;
}

/** The days a cleanup run normally asks its evidence to cover. */
const CLEANUP_DAYS = 90;
/** On how many days the log has traffic. The server counts 0 when the rows carry no time: then the number is not known. */
export function logDaysWords(days: number | null | undefined): string {
  const asks = `A cleanup run normally asks for ${CLEANUP_DAYS}.`;
  if (!days || days < 0) return `It is not known on how many days the log has traffic. ${asks}`;
  const has = `The log has traffic on ${days === 1 ? "1 day" : `${days} days`}.`;
  return days < CLEANUP_DAYS ? `${has} ${asks}` : has;
}

/**
 * The result together with the file and columns that produced it: later changes of the form never reach the send. `off` holds the
 * findings switched off for the practical proposal; it is not a column, so the send does not carry it.
 */
interface Analysed { readonly id: number; readonly file: File; readonly mapping: Record<string, string>; readonly off: readonly string[]; readonly result: RuleTighteningResult }
interface Target { readonly policy: string; readonly ruleId: string; readonly broadRule: string; readonly vendor?: string }

/** The proposed rules a person unticked, by view ("exact", "practical" or a level id) and position, and the ticks a recomputation dropped. */
interface Choices { readonly skipped: Readonly<Record<string, ReadonlySet<number>>>; readonly dropped: Readonly<Record<string, number>> }
const NO_CHOICES: Choices = { skipped: {}, dropped: {} };
const NONE_SKIPPED: ReadonlySet<number> = new Set();
function rulesByView(result: RuleTighteningResult): Readonly<Record<string, readonly Cells[]>> {
  const practical = readPractical(result);
  return Object.fromEntries([["exact", result.proposedRules ?? []] as const,
    ...(practical ? [["practical", practical.rules] as const, ...readLevels(practical).map(level => [level.id, level.rules] as const)] : [])]);
}
const contentOf = (rule: Cells) => JSON.stringify([rule.source, rule.destination, rule.service].map(cell => [...cell].sort()));
/** A tick stays only on a proposed rule that is still there with the same content; a new or changed rule comes unticked. */
function keptTicks(before: RuleTighteningResult, skipped: Choices["skipped"], after: RuleTighteningResult): Choices {
  const now = rulesByView(after);
  const next: Record<string, ReadonlySet<number>> = {}, dropped: Record<string, number> = {};
  for (const [view, rules] of Object.entries(rulesByView(before))) {
    if (rules.length === 0) continue;
    const ticked = rules.filter((_rule, i) => !skipped[view]?.has(i + 1)).map(contentOf);
    const there = (now[view] ?? []).map(contentOf);
    const kept = new Set(ticked), held = new Set(there);
    next[view] = new Set(there.flatMap((content, i) => kept.has(content) ? [] : [i + 1]));
    dropped[view] = ticked.filter(content => !held.has(content)).length;
  }
  return { skipped: next, dropped };
}
/** Whether the screen shows a policy read after the one the result was computed on; an unreadable time never says so. */
const readAfter = (storedAt: string | undefined, computedAt: string | undefined) =>
  Date.parse(storedAt ?? "") - Date.parse(computedAt ?? "") >= 1000;

function SendToApproval({ analysed, target, option, positions, gaps, portsMayChange, runId, onSent }: {
  readonly analysed: Analysed; readonly target: Target; readonly option: Option; readonly positions: readonly number[]; readonly gaps: readonly string[];
  readonly portsMayChange: boolean;
  /** Held by the result, so that looking at another option does not offer a second send. */
  readonly runId: string; readonly onSent: (runId: string) => void;
}) {
  const { file, mapping, result } = analysed;
  const openRun = useContext(OpenCleanupRunContext);
  const [open, setOpen] = useState(false), [reason, setReason] = useState(""), [wait, setWait] = useState("");
  const [busy, setBusy] = useState(false), [error, setError] = useState("");
  const sending = useRef(false);
  const several = result.proposedRules ?? [];
  const count = option === "single" ? 1 : positions.length;
  const total = result.distinctFlows ?? 0;
  const leftOut = option === "single" ? 0 : total - several.reduce((sum, r, i) => positions.includes(i + 1) ? sum + r.distinctFlows : sum, 0);
  const partial = option === "several" && positions.length < several.length;
  const text = reason.trim();
  const reasonFits = text.length >= 10 && text.length <= 2000;
  const waitFits = wait === "" || (/^\d{1,2}$/.test(wait) && Number(wait) >= 1 && Number(wait) <= 90);

  const send = async () => {
    if (sending.current || !reasonFits || !waitFits || count === 0) return;
    sending.current = true;
    setBusy(true); setError("");
    try {
      const answer = await sendTighteningToCleanup(target.policy, target.ruleId, file, mapping, {
        choice: option === "single" ? "SINGLE" : "SEVERAL", resultSha256: result.resultSha256 ?? "",
        ...(option === "several" ? { positions } : {}), reason: text, ...(wait ? { waitDays: Number(wait) } : {}),
      });
      if (!answer?.cleanupRun?.runId) setError("The answer could not be read. Check Cleanup runs before you send again.");
      else { onSent(answer.cleanupRun.runId); setOpen(false); }
    } catch (failure) {
      const { body } = failure as { body?: { code?: string; error?: string } };
      // With one proposed rule there is no choice of options: it is sent as the several rules, with nothing to untick.
      setError((option === "single" || several.length === 1) && (body?.code ?? body?.error) === "PLAN_TOO_LARGE"
        ? oneRuleTooLong(several.length > 1) : sendFailure(failure));
    } finally { sending.current = false; setBusy(false); }
  };

  if (runId) return <Alert severity="success" sx={{ mt: 1 }}
    action={openRun ? <Button size="small" color="inherit" onClick={() => openRun(runId)}>Open cleanup run</Button> : undefined}>
    Sent to approval: a cleanup run was created. Nothing was changed on the firewall.
    {openRun ? null : " You find the run under Policy, Policy Insights tab, Cleanup runs."}
  </Alert>;
  return <>
    <Button size="small" variant="contained" sx={{ mt: 1, ml: 1 }} disabled={count === 0} onClick={() => { setError(""); setOpen(true); }}>Send to approval</Button>
    <Dialog open={open} onClose={() => { if (!busy) setOpen(false); }} fullWidth maxWidth="sm" aria-labelledby="tightening-send-title">
      <DialogTitle id="tightening-send-title">Send to approval</DialogTitle>
      <DialogContent>
        <Typography variant="body2">{count === 1 ? "1 new rule" : `${count} new rules`} for the broad rule {target.broadRule}.</Typography>
        <Typography variant="body2" sx={{ mt: 1 }}>Overwatch changes nothing on the firewall. An administrator adds the rules by hand after the approval.</Typography>
        <Typography variant="body2" sx={{ mt: 1 }}>{logDaysWords(result.evidence?.observedDays)}</Typography>
        {partial && <Alert severity="warning" sx={{ mt: 1 }}>
          Not all proposed rules are chosen: {leftOut} of {total} observed source, destination and port combinations are left out. The new rules do not allow them.</Alert>}
        {portsMayChange && <Alert severity="warning" sx={{ mt: 1 }}>{DYNAMIC_PORTS_WARNING}</Alert>}
        {gaps.length > 0 && <Box component="ul" aria-label="Evidence gaps" sx={{ m: 0, mt: 1, pl: 2.5 }}>
          {gaps.map(code => <li key={code}><Typography variant="body2">{reasonWords(code)}</Typography></li>)}</Box>}
        <TextField size="small" fullWidth multiline minRows={2} label="Reason" required disabled={busy} value={reason} sx={{ mt: 2 }}
          onChange={e => setReason(e.target.value)} error={text !== "" && !reasonFits}
          helperText="10 to 2000 characters; an uploaded log needs a reason" />
        <TextField size="small" type="number" label="Waiting days" disabled={busy} value={wait} sx={{ mt: 2 }}
          onChange={e => setWait(e.target.value)} error={!waitFits} helperText="1 to 90; empty uses the default" />
        {busy && <Typography role="status" variant="body2" sx={{ mt: 1 }}>Sending… the file is uploaded and calculated again, which may take several minutes.</Typography>}
        {error && <Alert severity="error" sx={{ mt: 1 }}>{error}</Alert>}
      </DialogContent>
      <DialogActions>
        <Button size="small" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
        <Button size="small" variant="contained" disabled={busy || !reasonFits || !waitFits || count === 0} onClick={() => void send()}>Send</Button>
      </DialogActions>
    </Dialog>
  </>;
}

/** The status words of the practical view: the usual ones speak of exact rules. */
const PRACTICAL_WORDS: Readonly<Record<string, string>> = {
  PROVISIONAL_RECOMMENDATION: "The practical rules below are a suggestion from the log, not proof. People still have to approve them.",
  INSUFFICIENT_EVIDENCE: "The evidence has gaps. The practical rules below are a suggestion from what could be read, not proof.",
  MANUAL_REVIEW_REQUIRED: "The exact proposal needs a manual review. The practical rules below are a suggestion from the log, not proof.",
};

/** The status words of a further level. */
const LEVEL_WORDS: Readonly<Record<string, string>> = {
  PROVISIONAL_RECOMMENDATION: "The rules of this level are a suggestion from the log, not proof. People still have to approve them.",
  INSUFFICIENT_EVIDENCE: "The evidence has gaps. The rules of this level are a suggestion from what could be read, not proof.",
  MANUAL_REVIEW_REQUIRED: "The exact proposal needs a manual review. The rules of this level are a suggestion from the log, not proof.",
};

/** The status text while a choice is open or a part is chosen: the usual words speak of rules below, which the table then does not hold. */
function choiceStatusWords(status: string, selected: boolean, partAvailable: boolean): string | undefined {
  if (partAvailable && status === "MANUAL_REVIEW_REQUIRED") return "Narrowing everything needs more than the limit allows. You can narrow part of the rule below.";
  if (partAvailable && status === "VALIDATION_FAILED") return "The proposal that narrows everything did not pass its own check and is withheld. You can narrow part of the rule below.";
  const shown = selected ? "The rules below narrow only part of the rule." : "Choose what to narrow below.";
  if (status === "INSUFFICIENT_EVIDENCE") return `The evidence has gaps. ${shown}`;
  return status === "PROVISIONAL_RECOMMENDATION" ? `${shown} A person still has to review the result.` : undefined;
}

/** Offered where a result says the limit can be raised and there is no form with the limit: the same log again with longer lists. */
function RaiseEntries({ busy, onRaise }: { readonly busy: boolean; readonly onRaise: (entries: string) => void }) {
  const [entries, setEntries] = useState(String(MOST_ENTRIES));
  const fits = entriesFit(entries);
  return <Box sx={{ display: "flex", gap: 1, alignItems: "flex-start", flexWrap: "wrap", mt: 1 }}>
    <TextField size="small" type="number" label={ENTRIES_LABEL} disabled={busy} value={entries} error={!fits}
      helperText={fits ? undefined : `Use a whole number from 1 to ${MOST_ENTRIES}.`} inputProps={{ min: 1, max: MOST_ENTRIES, step: 1 }}
      onChange={e => setEntries(e.target.value)} />
    <Button size="small" variant="outlined" disabled={busy || !fits} onClick={() => onRaise(String(Number(entries)))}>Analyse again with this limit</Button>
  </Box>;
}

function Result({ analysed, target, busy, view, onView, choices, onSkip, onLeaveOut, onApply, onRaise }: {
  /** Given where the columns are not chosen by a person: nothing speaks of mapping them, and the limit is raised here. */
  readonly onRaise?: (entries: string) => void;
  readonly analysed: Analysed; readonly target: Target; readonly busy: boolean; readonly onLeaveOut: (leaveOut: boolean) => void;
  /** Held above the result, so that a new computation keeps it; null until the person chooses. */
  readonly view: ProposalView | null; readonly onView: (view: ProposalView) => void; readonly onApply: (off: readonly string[]) => void;
  readonly choices: Choices; readonly onSkip: (view: string, positions: ReadonlySet<number>) => void;
}) {
  const { result } = analysed;
  const practical = readPractical(result);
  const first: ProposalView = practical && practical.rules.length > 0 ? "practical" : "exact";
  const levels = practical ? readLevels(practical) : [];
  // A level the new answer no longer holds gives way to the view shown first.
  const known = view === "exact" || view === "practical" || levels.some(l => l.id === view);
  const shownView: ProposalView = !practical ? "exact" : view && known ? view : first;
  const isPractical = shownView === "practical", isExactView = shownView === "exact";
  const level = levels.find(l => l.id === shownView);
  const countMapped = !!analysed.mapping.count;
  const [off, setOff] = useState<ReadonlySet<string>>(() => new Set(practical?.findings.filter(f => !f.applied).map(f => f.id)));
  const switchFinding = (id: string, on: boolean) => setOff(prev => { const next = new Set(prev); if (on) next.delete(id); else next.add(id); return next; });
  const replies = readReplies(result);
  // Asking for the column helps only when this rule has traffic that could be analysed.
  const couldAsk = !onRaise && !result.replies && !analysed.mapping.replies && (result.distinctFlows ?? 0) > 0 && !result.reasons.includes("FLOW_LIMIT_EXCEEDED");
  const narrowing = readNarrowing(result);
  const [selected, setSelected] = useState(() => narrowing?.recommended ?? "");
  const [option, setOption] = useState<Option>("several");
  const unticked = choices.skipped.exact ?? NONE_SKIPPED;
  const setUnticked = (positions: ReadonlySet<number>) => onSkip("exact", positions);
  const [runId, setRunId] = useState("");
  const several = result.proposedRules ?? [], one = result.singleRule;
  const chosen = narrowing?.options.find(o => o.available && o.id === selected);
  // Without choices, and with the option that narrows everything, the view and the send are those of the exact result.
  const exact = !narrowing || chosen?.exact === true;
  const part = chosen && !chosen.exact ? chosen : undefined;
  const rules: readonly ShownCells[] = exact ? optionRules(result, option) : part?.rules ?? [];
  const tableShown = exact ? several.length > 0 : rules.length > 0;
  const exactInOne = several.length === 1;
  const portsMayChange = !!narrowing && !!chosen && writesDynamicPorts(narrowing, chosen);
  const gaps = [...new Set([...result.reasons, ...(result.evidenceGaps ?? [])])];
  const canSend = result.canSendToCleanup === true;
  const ticking = exact && canSend && option === "several";
  const positions = several.map((_r, i) => i + 1).filter(p => !unticked.has(p));
  const exported = ticking ? positions.length : rules.length;
  const tick = (position: number, on: boolean) => { const next = new Set(unticked); if (on) next.delete(position); else next.add(position); setUnticked(next); };
  // Writing is prepared for Check Point; an answer without the digest of its levels cannot be previewed.
  // Palo Alto has the preview only: the dialog says that writing is not switched on.
  const writable = (target.vendor === "CP" || target.vendor === "PAN") && !!result.levelsSha256;
  const writeRules = isPractical ? practical?.rules ?? [] : level ? level.rules : several;
  const skipped = choices.skipped[shownView] ?? NONE_SKIPPED;
  const writePositions = writeRules.map((_r, i) => i + 1).filter(p => !skipped.has(p));
  const skip = (next: ReadonlySet<number>) => onSkip(shownView, next);
  // The view the person was on may be gone from the new result; its dropped ticks are still said.
  const lost = choices.dropped[view ?? shownView] ?? 0;
  const levelTicks: Ticks | undefined = writable ? {
    word: "Write", unticked: skipped,
    onTick: (position, on) => { const next = new Set(skipped); if (on) next.delete(position); else next.add(position); skip(next); },
    onAll: () => skip(new Set(writePositions.length === writeRules.length ? writePositions : [])),
  } : undefined;
  const writeChoice: WriteChoice = {
    policy: target.policy, ruleId: target.ruleId, vendor: target.vendor, file: analysed.file,
    mapping: { ...analysed.mapping, practical: "true", ...(analysed.off.length ? { practicalOff: analysed.off.join(",") } : {}) },
    level: isPractical ? "PRACTICAL" : level ? level.id as "EXACT_CLEAN" | "FEWEST" : "EXACT",
    positions: writePositions, total: writeRules.length, resultSha256: result.levelsSha256 ?? "", collectedAt: result.collectedAt,
  };
  const otherVendor = target.vendor !== "CP" && target.vendor !== "PAN" && <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>Writing rules is prepared for Check Point first.</Typography>;
  const writeButton = (disabled: boolean) => writable ? <WriteRulesButton key={shownView} choice={writeChoice} disabled={disabled} /> : otherVendor;
  const available = narrowing?.options.filter(o => o.available) ?? [];
  const leftOut = replies?.leftOut === true || gaps.includes("UNANSWERED_LEFT_OUT");
  const statusWords = (!exact && available.length > 0 ? choiceStatusWords(result.status, part !== undefined, available.some(o => !o.exact)) : undefined)
    ?? (leftOut ? LEFT_OUT_WORDS[result.status] : undefined) ?? STATUS_WORDS[result.status] ?? "UNKNOWN result.";
  // The server uses one code for too many rules and too long lists, so an option that needs too many rules is not counted.
  const fewEnough = (needed: unknown) => typeof needed !== "number" || needed <= MOST_RULES;
  const listsTooLong = (narrowing
    ? narrowing.options.some(o => !o.available && o.reason === "RULE_EXPANSION_LIMIT_EXCEEDED" && fewEnough(o.rulesNeeded))
    : result.reasons.includes("RULE_EXPANSION_LIMIT_EXCEEDED") && fewEnough(result.rulesNeeded))
    || [practical, ...levels].some(p => p?.reasons.includes("ENTRY_LIMIT_EXCEEDED"));
  const canRaise = listsTooLong && Number(analysed.mapping.maxEntries ?? DEFAULT_ENTRIES) < MOST_ENTRIES;
  return <Box role="region" aria-label="Narrower rules" data-tightening-status={result.status} sx={{ mt: 1.5 }}>
    <Alert severity={result.status === "PROVISIONAL_RECOMMENDATION" && (exact || !isExactView) ? "info" : "warning"}>{(isPractical ? PRACTICAL_WORDS[result.status] : level ? LEVEL_WORDS[result.status] : undefined) ?? statusWords}</Alert>
    {lost > 0 && <Alert severity="warning" sx={{ mt: 1 }}>{lost === 1 ? "1 tick was dropped: that proposed rule is" : `${lost} ticks were dropped: those proposed rules are`} not in the new result as before.</Alert>}
    {canRaise && <Typography variant="body2" sx={{ mt: 1 }}>You can raise "{ENTRIES_LABEL}" up to {MOST_ENTRIES} and analyse again.</Typography>}
    {canRaise && onRaise && <RaiseEntries busy={busy} onRaise={onRaise} />}
    {gaps.length > 0 && <Box component="ul" aria-label="What limits this result" sx={{ m: 0, mt: 1, pl: 2.5 }}>
      {gaps.map(code => <li key={code}><Typography variant="body2">{reasonWords(code)}</Typography></li>)}</Box>}
    {result.evidence && <Typography variant="body2" sx={{ mt: 1 }}>Traffic on {result.evidence.observedDays > 0 ? result.evidence.observedDays : "an unknown number of"} days · {result.distinctFlows ?? "UNKNOWN"} different source, destination and port combinations
      {typeof result.flowsSeenOnOneDay === "number" ? ` · ${result.flowsSeenOnOneDay} of them seen on one day only` : ""}.</Typography>}
    {!!result.evidence?.excludedAddressRows && <Typography variant="body2" sx={{ mt: 1 }}>{result.evidence.excludedAddressRows === 1 ? "1 row of the log names" : `${wholeNumber(String(result.evidence.excludedAddressRows))} rows of the log name`} this rule for a source or destination the rule excludes (NOT). {result.evidence.excludedAddressRows === 1 ? "It is" : "They are"} not in the proposal, and no proposed rule holds an excluded address.</Typography>}
    {replies ? <RepliesBlock replies={replies} busy={busy} onLeaveOut={onLeaveOut} />
      : couldAsk && <Typography variant="caption" display="block" sx={{ mt: 1, color: m3.onSurfaceVar }}>Map the reply packets column to see destinations that never answered.</Typography>}
    {practical && <ProposalChoice practical={practical} view={shownView} disabled={busy} onView={onView} />}
    {practical && isPractical && <>
      <PracticalProposal practical={practical} off={off} countMapped={countMapped} busy={busy} words={reasonWords} onSwitch={switchFinding} onApply={onApply}
        ticks={levelTicks} action={writeButton(busy)} />
      {result.placement && <Typography variant="body2" sx={{ mt: 1 }}>Where to write them: {result.placement}</Typography>}
    </>}
    {level && <>
      <LevelProposal level={level} countMapped={countMapped} busy={busy} ticks={levelTicks} action={writeButton(busy)} />
      {result.placement && <Typography variant="body2" sx={{ mt: 1 }}>Where to write them: {result.placement}</Typography>}
    </>}
    {isExactView && narrowing && <NarrowingChoice narrowing={narrowing} selected={chosen?.id ?? ""} onSelect={setSelected} />}
    {isExactView && tableShown && <>
      {narrowing && part && <Alert severity="warning" sx={{ mt: 1 }}>{openCellsWarning(narrowing, part)}</Alert>}
      {portsMayChange && <Alert severity="warning" sx={{ mt: 1 }}>{DYNAMIC_PORTS_WARNING}</Alert>}
      <Typography variant="body2" sx={{ mt: 1 }}>Combinations the rule allows today: {wholeNumber(result.combinationsBefore)}. With the narrower rules: {wholeNumber(part ? part.combinationsAfter : result.combinationsAfter)}.</Typography>
      {exact && !exactInOne && <RadioGroup aria-label="How to write it" value={option} onChange={(_e, value) => setOption(value as Option)} sx={{ mt: 1 }}>
        <FormControlLabel value="several" control={<Radio size="small" />} label={`${several.length} rules: opens only what was observed`} />
        <FormControlLabel value="single" control={<Radio size="small" />} disabled={!one?.selectable}
          label={`One rule: ${one?.selectable ? "opens only what was observed" : `not available, it would open ${wholeNumber(one?.unobservedCombinations)} combinations that were not observed`}`} />
      </RadioGroup>}
      <Typography variant="subtitle2" sx={{ mt: 1 }}>{rules.length === 1 ? "1 rule" : `${rules.length} rules`}{ticking && positions.length < several.length ? `, ${positions.length} ticked` : ""}</Typography>
      <RulesTable key={`${option}-${selected}`} rules={rules} seenColumns={practical ? { countMapped, unobserved: false } : undefined}
        ticks={ticking || (writable && exact && option === "several") ? { word: ticking ? "Send" : "Write", unticked, onTick: tick, onAll: () => setUnticked(new Set(positions.length === several.length ? positions : [])) } : undefined} />
      <Button size="small" variant="outlined" sx={{ mt: 1 }} disabled={ticking && exported === 0}
        onClick={() => downloadText("narrower-rules.csv", practical
          ? seenCsv(exact && option === "several" ? several : rules, countMapped, false, ticking ? positions : undefined)
          : tighteningCsv(rules, ticking ? positions : undefined))}>
        {exported < rules.length ? `Export ${exported} of ${rules.length} rules (CSV)` : "Export rules (CSV)"}</Button>
      {exact && option === "several" ? writeButton(busy) : writable
        ? <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>Writing is prepared for the several rules that narrow everything.</Typography> : otherVendor}
      {canSend && exact && <SendToApproval analysed={analysed} target={target} option={option} positions={positions} gaps={gaps} portsMayChange={portsMayChange} runId={runId} onSent={setRunId} />}
      {canSend && part && <Typography variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>Only the option that narrows everything can be sent to approval for now.</Typography>}
      {result.placement && <Typography variant="body2" sx={{ mt: 1 }}>Where to write them: {result.placement}</Typography>}
      {result.afterRemoval && <Typography variant="body2" sx={{ mt: 0.5 }}>If the original rule is removed later: {REMOVAL_WORDS[result.afterRemoval.outcome] ?? "UNKNOWN."}</Typography>}
    </>}
    {result.limitations.map(text => <Typography key={text} variant="caption" display="block" sx={{ mt: 0.5, color: m3.onSurfaceVar }}>{text}</Typography>)}
  </Box>;
}

/** Whether this person may upload a log for the policy; undefined until the server said so. The role planes are wider than that permission. */
function useMayUpload(policy: string): boolean | undefined {
  const [answer, setAnswer] = useState<{ readonly policy: string; readonly may: boolean }>();
  useEffect(() => {
    let current = true;
    setAnswer(undefined);
    listOfflineAnalyses(policy).then(data => { if (current) setAnswer({ policy, may: data?.canManage === true }); })
      .catch(() => { if (current) setAnswer({ policy, may: false }); });
    return () => { current = false; };
  }, [policy]);
  return answer?.policy === policy ? answer.may : undefined;
}

/** The analysis of one rule: what was computed, from which file and columns, and the recomputations of it. */
function useNarrowing(policy: string, ruleId: string, storedAt: string | undefined, rejected: (error: string | undefined) => string) {
  const [busy, setBusy] = useState(false), [error, setError] = useState(""), [analysed, setAnalysed] = useState<Analysed | null>(null);
  const [view, setView] = useState<ProposalView | null>(null);
  const [choices, setChoices] = useState<Choices>(NO_CHOICES);
  const request = useRef(0);
  const last = useRef<readonly [File, Record<string, string>, readonly string[]] | null>(null);
  useEffect(() => () => { request.current++; }, []);
  const older = analysed !== null && readAfter(storedAt, analysed.result.collectedAt);
  const discard = () => { setAnalysed(null); setView(null); };
  /** A running analysis belongs to what is being replaced; its answer is ignored. */
  const reset = () => { const mine = ++request.current; setBusy(false); setError(""); discard(); return mine; };
  /** A result on screen stays until the new one is there, so that a failure brings it back as it was. */
  const run = async (source: File, columns: Record<string, string>, off: readonly string[] = []) => {
    const mine = ++request.current;
    last.current = [source, columns, off];
    // Ticks follow only a recomputation after the policy was read again; every other new result starts with fresh choices.
    const before = older ? analysed : null;
    setBusy(true); setError("");
    try {
      const answer = await tightenRule(policy, ruleId, source, { ...columns, practical: "true", ...(off.length ? { practicalOff: off.join(",") } : {}) });
      if (request.current !== mine) return;
      if (typeof answer?.status !== "string" || !Array.isArray(answer.reasons) || !Array.isArray(answer.limitations)) setError("The answer could not be read.");
      else {
        setChoices(before ? keptTicks(before.result, choices.skipped, answer) : NO_CHOICES);
        setAnalysed({ id: mine, file: source, mapping: columns, off, result: answer });
      }
    } catch (failure) {
      if (request.current !== mine) return;
      const { status, body } = failure as { status?: number; body?: { error?: string } };
      setError(isPolicyBusy(failure) ? POLICY_BUSY_MESSAGE : status === 403 ? "Your role may not upload a log." : status === 429 ? "Another analysis is running. Retry shortly."
        : status === 0 ? "The request timed out. Nothing was stored; try again." : rejected(body?.error));
    } finally { if (request.current === mine) setBusy(false); }
  };
  return {
    busy, error, setError, analysed, older, view, setView, choices, discard, reset, run,
    isCurrent: (mine: number) => request.current === mine,
    retry: () => { if (last.current) void run(...last.current); },
    again: () => { if (analysed) void run(analysed.file, analysed.mapping, analysed.off); },
    skip: (name: string, positions: ReadonlySet<number>) => setChoices(held => ({ ...held, skipped: { ...held.skipped, [name]: positions } })),
    /** The same file and columns again, with or without the destinations that never answered. */
    leaveOut: (on: boolean) => {
      if (!analysed || busy) return;
      const { leaveOutUnanswered: _before, ...columns } = analysed.mapping;
      void run(analysed.file, on ? { ...columns, leaveOutUnanswered: "true" } : columns, analysed.off);
    },
    /** The same file and columns again, with these findings switched off. */
    applyFindings: (off: readonly string[]) => {
      if (!analysed || busy) return;
      void run(analysed.file, analysed.mapping, off);
    },
    /** The same file and columns again, with longer lists allowed. */
    raise: (entries: string) => {
      if (!analysed || busy) return;
      void run(analysed.file, { ...analysed.mapping, maxEntries: entries }, analysed.off);
    },
  };
}

function NarrowingOutcome({ narrowing, target, busyText, automatic = false }: {
  readonly narrowing: ReturnType<typeof useNarrowing>; readonly target: Target; readonly busyText: string; readonly automatic?: boolean;
}) {
  const { busy, error, analysed, older, view, setView, choices } = narrowing;
  return <>
    {busy && <Typography role="status" variant="body2" sx={{ mt: 1 }}>{busyText}</Typography>}
    {error && <Alert severity="error" sx={{ mt: 1 }}
      action={automatic ? <Button size="small" color="inherit" onClick={narrowing.retry}>Try again</Button> : undefined}>{error}</Alert>}
    {older && !busy && <Alert severity="warning" sx={{ mt: 1 }}
      action={<Button size="small" color="inherit" onClick={narrowing.again}>Analyse again</Button>}>
      The stored policy was read again after this result.</Alert>}
    {/* Hidden while it is computed again: the old rules, export and send must not be used. A new result starts with fresh choices. */}
    {analysed && <div hidden={busy}><Result key={analysed.id} analysed={analysed} target={target} busy={busy} view={view} onView={setView} choices={choices}
      onSkip={narrowing.skip} onLeaveOut={narrowing.leaveOut} onApply={narrowing.applyFindings} onRaise={automatic ? narrowing.raise : undefined} /></div>}
  </>;
}

/** The columns of the day rows the service writes for a finished question, so that nothing is mapped by hand. */
const logColumns = (vendor: string): Record<string, string> => ({
  source: "src", destination: "dest", port: "dest_port", protocol: vendor === "PAN" ? "transport" : "proto",
  rule: vendor === "PAN" ? "rule" : "rule_uid", time: "time", action: "action", count: "count",
});

/**
 * The narrower rules of a rule from the log of a finished question: no upload, no columns, no confirmation. The log is
 * fetched and analysed once when this mounts, so it is keyed by the question; "Try again" repeats only what failed.
 */
export function RuleLogNarrowing({ policy, ruleId, ruleName, vendor, storedAt, log }: {
  readonly policy: string; readonly ruleId: string; readonly ruleName: string; readonly vendor: string; readonly storedAt?: string;
  /** The day rows of the question as CSV text. */
  readonly log: () => Promise<string>;
}) {
  const may = useMayUpload(policy);
  const narrowing = useNarrowing(policy, ruleId, storedAt, error => `The analysis failed. ${error ?? "Try again."}`);
  const [fetchError, setFetchError] = useState("");
  const started = useRef(false), alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);
  const start = async () => {
    setFetchError("");
    try {
      const file = new File([await log()], "splunk-rule-log.csv", { type: "text/csv" });
      if (alive.current) void narrowing.run(file, logColumns(vendor));
    } catch { if (alive.current) setFetchError("The traffic for the analysis could not be fetched. Try again, or ask again."); }
  };
  // The permission is answered after the mount, so strict mode's second mount cannot start this twice.
  useEffect(() => {
    if (!may || started.current) return;
    started.current = true;
    void start();
  }, [may]);
  if (may === false) return <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>No narrower rules are proposed: your role may not narrow a rule from a log.</Typography>;
  const waiting = !narrowing.busy && !narrowing.analysed && !narrowing.error && !fetchError;
  return <Box>
    {waiting && <Typography role="status" variant="body2">Working out narrower rules…</Typography>}
    {fetchError && <Alert severity="error" action={<Button size="small" color="inherit" onClick={() => void start()}>Try again</Button>}>{fetchError}</Alert>}
    <NarrowingOutcome automatic narrowing={narrowing} target={{ policy, ruleId, broadRule: ruleName || ruleId, vendor }} busyText="Working out narrower rules…" />
  </Box>;
}

/**
 * "Narrow this rule" on the detail of a rule: one log file in, exact narrower rules out. The file and its rows are never stored;
 * the chosen rules are stored only when they are sent to approval. Nothing contacts a device or enters a change list. Shown only when
 * the server says this user may upload a log.
 */
export function PolicyRuleTightening({ policy, ruleId, ruleName, vendor, storedAt }: {
  readonly policy: string; readonly ruleId: string; readonly ruleName?: string; readonly vendor?: string;
  /** When the stored policy the screen shows was collected. */
  readonly storedAt?: string;
}) {
  const may = useMayUpload(policy);
  const [open, setOpen] = useState(false), [file, setFile] = useState<File | null>(null), [headers, setHeaders] = useState<string[]>([]), [note, setNote] = useState("");
  const [mapping, setMapping] = useState<Mapping>({}), [confirmed, setConfirmed] = useState(false);
  const [entries, setEntries] = useState(String(DEFAULT_ENTRIES));
  const narrowing = useNarrowing(policy, ruleId, storedAt, error => `Upload rejected. ${error ?? "Check the CSV and column mapping."}`);
  const { busy, analysed, older, setError } = narrowing;
  if (!may) return null;

  const choose = async (selected?: File) => {
    const mine = narrowing.reset();
    setFile(null); setHeaders([]); setNote(""); setMapping({}); setConfirmed(false);
    if (!selected) return;
    if (!isCsvName(selected.name) || !selected.size || selected.size > 100_000_000) { setError(`${FILE_HINT}.`); return; }
    try {
      let head: { text: string; complete: boolean } | null;
      if (isGzipName(selected.name)) head = await gzipPreviewText(selected);
      else { const prefix = selected.slice(0, PLAIN_PREVIEW_BYTES); head = { text: await prefix.text(), complete: prefix.size === selected.size }; }
      if (!narrowing.isCurrent(mine)) return;
      if (!head) { setNote(NO_PREVIEW_NOTE); setFile(selected); return; }
      const parsed = parsePreview(head.text, head.complete);
      setHeaders(parsed.headers); setMapping(suggested(parsed.headers)); setFile(selected);
    } catch { if (narrowing.isCurrent(mine)) setError("The CSV header could not be read. Use UTF-8, commas and valid quoting."); }
  };
  /** The answer of Splunk as the chosen file, its columns mapped as an upload of it would be. */
  const take = (source: File, columns: string[]) => {
    narrowing.reset();
    setNote(""); setConfirmed(false);
    setHeaders(columns); setMapping(suggested(columns)); setFile(source);
  };
  const fits = entriesFit(entries);
  const submit = () => {
    if (!file || !confirmed || !complete(mapping) || !fits || busy) return;
    // A result of the older policy stays for its ticks and level until the new one is there.
    if (!older) narrowing.discard();
    // The default is not sent. What is sent stays with the result, so a recomputation, a preview and a send use the same limit.
    void narrowing.run(file, { ...picked(mapping), ...(Number(entries) === DEFAULT_ENTRIES ? {} : { maxEntries: String(Number(entries)) }) });
  };
  const setColumn = (field: Column, value: string) => { setMapping(m => ({ ...m, [field]: value })); setConfirmed(false); };

  if (!open) return <Button size="small" variant="outlined" sx={{ mt: 1.5 }} onClick={() => setOpen(true)}>Narrow this rule from a log</Button>;
  return <Box role="group" aria-label="Narrow this rule from a log" sx={{ mt: 1.5, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="body2">Upload a traffic log that names this rule. Nothing is sent to a device, and the file is never saved. The chosen rules are saved only when you send them to approval.</Typography>
    <Stack direction="row" gap={1.5} flexWrap="wrap" alignItems="center" sx={{ mt: 1 }}>
      <Button component="label" role={undefined} variant="outlined" size="small" disabled={busy}>Choose log export
        <input aria-label="Traffic log CSV file" type="file" accept=".csv,.csv.gz,text/csv" hidden onChange={e => { void choose(e.target.files?.[0]); e.target.value = ""; }} /></Button>
      {file && <Typography component="span" variant="body2" sx={{ overflowWrap: "anywhere" }}>{file.name}</Typography>}
      <PolicyRuleSplunk key={`${policy}/${ruleId}`} policy={policy} ruleId={ruleId} disabled={busy} onFile={take} />
    </Stack>
    {file && <>
      {note && <Typography variant="caption" display="block" role="status" sx={{ mt: 1 }}>{note}.</Typography>}
      <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 1.5 }}>
        {COLUMNS.map(({ field, label, needed }) => <TextField key={field} size="small" select={!note} label={label} required={needed} disabled={busy} value={mapping[field] ?? ""}
          sx={{ minWidth: 170 }} onChange={e => setColumn(field, e.target.value)}>
          {note ? undefined : [<MenuItem key="" value="">{needed ? "Select column" : "Not mapped"}</MenuItem>, ...headers.map(h => <MenuItem key={h} value={h}>{h}</MenuItem>)]}
        </TextField>)}
      </Stack>
      <TextField size="small" type="number" label={ENTRIES_LABEL} disabled={busy} value={entries} sx={{ mt: 1.5, maxWidth: 420, display: "flex" }}
        onChange={e => setEntries(e.target.value)} error={!fits} inputProps={{ min: 1, max: MOST_ENTRIES, step: 1 }}
        helperText={`${fits ? "" : `Use a whole number from 1 to ${MOST_ENTRIES}. `}Address or port ranges in one source, destination or service list of a proposed rule. Longer lists are harder to review and to install.`} />
      <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mt: 1 }}>
        <FormControlLabel label="I confirm the columns" control={<Checkbox size="small" checked={confirmed} disabled={busy || !complete(mapping)} onChange={e => setConfirmed(e.target.checked)} />} />
        <Button size="small" variant="contained" disabled={busy || !confirmed || !complete(mapping) || !fits} onClick={submit}>Find narrower rules</Button>
      </Stack>
    </>}
    <NarrowingOutcome narrowing={narrowing} target={{ policy, ruleId, broadRule: ruleName || ruleId, vendor }} busyText="Analysing… a large log may take several minutes." />
  </Box>;
}
