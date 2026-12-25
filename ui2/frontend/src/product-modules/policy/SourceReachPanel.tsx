import { useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import { Box, Button, Card, MenuItem, Stack, TextField, Typography } from "@mui/material";

import {
  askTufin, getSourceReach, listPolicies, responsesAreMasked, type PolicyMetadata, type SourceReachAnswer,
  type SourceReachCounts, type TufinProgress,
} from "../../auth/adminApi";
import { navigateTo } from "../../app-shell/urlParams";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp, relativeAge } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { RADIUS } from "../../theme/tokens";
import { policyOptionLabel } from "./PolicyLookupTab";
import { isPolicyBusy, POLICY_BUSY_MESSAGE } from "./PolicyRuleViewer";
import { SourceReachMatrix } from "./SourceReachMatrix";
import { exportErrorText, exportSourceReach, type SourceReachExportOutcome, type SourceReachInput } from "./sourceReachExport";
import { groupOf, mergeParts } from "./sourceReachModel";

/**
 * "Source reach" (PO 2026-12-24): paste source addresses, press Show, get the finished answer: the counts, the matrix and
 * an export. It runs in two visible steps: first from the stored policies and inventory, then Tufin is asked for the
 * destinations whose firewall nothing on file names, and the answer is computed once more with what it said. A choice the
 * inventory cannot make comes back as buttons.
 */

export const SOURCE_REACH_LIMITATION = "From the rules only. It does not prove that the traffic takes this path.";
export const USER_RULES_SENTENCE = "These rules apply only to the named users; the address alone does not decide them.";

interface Failure {
  readonly message: string;
  /** The report computes the same answer without the screen's time limit. */
  readonly offerReport: boolean;
}

function failureOf(error: unknown): Failure {
  if (isPolicyBusy(error)) return { message: POLICY_BUSY_MESSAGE, offerReport: false };
  const e = error as { status?: number; body?: { error?: unknown; message?: unknown } } | undefined;
  const code = typeof e?.body?.error === "string" ? e.body.error : null;
  const message = typeof e?.body?.message === "string" ? e.body.message : null;
  if (code === "SOURCE_REACH_TIME_LIMIT" && message) return { message, offerReport: true };
  if (code === "TIMEOUT") {
    return { message: "The answer took longer than the screen waits. The SRC-01 report computes the same answer without this limit.", offerReport: true };
  }
  if (e?.status === 403) return { message: "This session may not read policies.", offerReport: false };
  return { message: message ?? "Source reach could not be computed. Nothing is known about what the source reaches.", offerReport: false };
}

function ExportButton({ input, waiting = false }: { readonly input: SourceReachInput; readonly waiting?: boolean }) {
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<SourceReachExportOutcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const run = async () => {
    setBusy(true); setOutcome(null); setFailure(null);
    try { setOutcome(await exportSourceReach(input)); } catch (error) { setFailure(exportErrorText(error)); } finally { setBusy(false); }
  };
  return (
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Button variant="contained" disabled={busy || waiting} onClick={() => { void run(); }}>{busy ? "Building the report…" : "Export"}</Button>
      <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>The SRC-01 Excel report of the same input, masked for sharing.</Typography>
      {outcome ? (
        <Typography variant="caption" role="status">
          {outcome.words}{" "}
          <a href={outcome.historyHref} onClick={event => { event.preventDefault(); navigateTo(outcome.historyHref); }}>Open in Reports History ↗</a>
        </Typography>
      ) : null}
      {failure ? <Typography variant="caption" role="alert" sx={{ color: m3.error }}>{failure}</Typography> : null}
    </Stack>
  );
}

function CountTile({ label, value }: { readonly label: string; readonly value: number }) {
  return (
    <Card role="group" aria-label={`${label}: ${value}`} sx={{ px: 2, py: 1.25, minWidth: 180, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` }}>
      <Typography sx={{ fontSize: 30, fontWeight: 700, lineHeight: 1.2 }}>{value}</Typography>
      <Typography variant="body2">{label}</Typography>
    </Card>
  );
}

const age = (iso: string | null) => iso === null ? "unknown" : `${relativeAge(iso)} (${formatStamp(iso)})`;

function Unresolved({ answer, choose, waiting }: {
  readonly answer: SourceReachAnswer; readonly choose: (policyId: string) => void; readonly waiting: boolean;
}) {
  if (answer.unresolved.length === 0) return null;
  return (
    <StatePanel variant="unknown" title={`No answer for ${answer.unresolved.length} source${answer.unresolved.length === 1 ? "" : "s"}`}
      body="These are not in any number or in the matrix. Choosing an entry policy applies it to every pasted source.">
      <Stack gap={1}>
        {answer.unresolved.map(item => (
          <Box key={item.source} data-unresolved={item.source}>
            <Typography variant="body2"><strong>{item.source}</strong>: {item.message}.</Typography>
            {item.candidates.length > 0 ? (
              <Stack direction="row" gap={0.75} flexWrap="wrap" alignItems="center">
                {item.candidates.map(choice => (
                  <Button key={choice.policyId} size="small" variant="outlined" sx={{ textTransform: "none" }} disabled={waiting}
                    onClick={() => choose(choice.policyId)}>
                    Enter at {choice.label}
                  </Button>
                ))}
                {item.moreCandidates > 0 ? <Typography variant="caption">+{item.moreCandidates} more in the Entry policy field</Typography> : null}
              </Stack>
            ) : null}
          </Box>
        ))}
      </Stack>
    </StatePanel>
  );
}

/** What the answer leaves out, in words; nothing is left out silently. */
function leftOut(answer: SourceReachAnswer, asking: boolean): string[] {
  const sum = (pick: (group: SourceReachAnswer["groups"][number]) => number) => answer.groups.reduce((total, group) => total + pick(group), 0);
  const notes: string[] = [];
  const any = sum(group => group.destinationAnyRules);
  const userAny = sum(group => group.userDestinationAnyRules);
  if (any > 0) {
    notes.push(`${any} permit rules allow destination ANY; they are not in the numbers or the matrix.`
      + (userAny > 0 ? ` ${userAny} of them apply only to named users.` : ""));
  }
  const cut = sum(group => group.destinationsNotComputed);
  if (cut > 0) notes.push(`+${cut} more destinations were not computed; what happens to them is not known.`);
  const { tufin } = answer;
  if (!asking && tufin.accesses > 0) {
    notes.push(`${tufin.accesses} accesses to destinations whose firewall is not known have not been asked in Tufin.`);
  }
  if (tufin.beyondLimit > 0) notes.push(`+${tufin.beyondLimit} accesses are more than one answer asks Tufin; they stay not known.`);
  if (tufin.failed > 0) notes.push(`Tufin did not answer ${tufin.failed} of ${tufin.answered + tufin.failed} accesses; those rows say so.`);
  if (answer.dataCenterTableUnread) notes.push("The data center network table could not be read; no firewall is taken from it.");
  answer.groups.filter(group => group.entryRules === 0)
    .forEach(group => notes.push(`${group.sources.join(", ")}: no permit rule of ${group.entryPolicy} matches.`));
  if (answer.unreadable.length > 0) {
    notes.push(`Not read as an address: ${answer.unreadable.map(e => e.text === null ? `entry ${e.position}` : `entry ${e.position} (${e.text})`).join(", ")}.`);
  }
  if (answer.sourcesBeyondLimit > 0) notes.push(`One answer takes ${answer.maxSources} addresses; ${answer.sourcesBeyondLimit} more were not run.`);
  if (answer.policiesNotRead.length > 0) notes.push(`Stored policies that could not be read: ${answer.policiesNotRead.join(", ")}.`);
  const unknown = answer.policiesWithoutNetworks;
  if (unknown.length > 0) {
    const named = unknown.slice(0, 20).join(", ") + (unknown.length > 20 ? `, +${unknown.length - 20} more` : "");
    notes.push(`${unknown.length} of ${answer.firewallPolicies} firewall policies have no known network: ${named}. An address or destination behind them is not found; that is not proof that no firewall holds it.`);
  }
  if (answer.firewallsWithoutInventory > 0) {
    notes.push(`No inventory is stored for ${answer.firewallsWithoutInventory} of ${answer.firewallsInPolicies} policy firewalls, so what sits behind them is not known.`);
  }
  return notes;
}

/** The second step, in the words of the brief: what is being asked now, or why the asking ended early. */
interface Tufin {
  readonly progress: TufinProgress | null;
  readonly note: string | null;
}

function TufinStep({ tufin, stop }: { readonly tufin: Tufin; readonly stop: () => void }) {
  if (tufin.progress) {
    return (
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        <Typography variant="body2" role="status" data-testid="source-reach-tufin">
          Step 2 of 2: asking Tufin, {tufin.progress.done} of {tufin.progress.total}. The answer below is from the rules so far.
        </Typography>
        <Button size="small" variant="outlined" onClick={stop}>Stop asking</Button>
      </Stack>
    );
  }
  return tufin.note ? <Typography variant="body2" role="status" data-testid="source-reach-tufin">{tufin.note}</Typography> : null;
}

/** The whole matrix, asked when the reader opens it: under way, or why it did not come. */
interface Whole {
  readonly busy: boolean;
  readonly failure: string | null;
  /** The request was for the rest of an answer that came in parts. */
  readonly rest?: boolean;
}

/** The first answer compares each destination with the firewalls on its known path; which ones it did not read, in words. */
function notEvaluated(answer: SourceReachAnswer): string | null {
  const names = answer.policiesNotEvaluated;
  const named = names.slice(0, 10).join(", ") + (names.length > 10 ? `, +${names.length - 10} more` : "");
  if (answer.resume !== undefined) {
    return `The time limit came first: ${names.length} of ${answer.firewallPolicies} firewall policies are not evaluated yet: ${named}.`
      + " A row that depends on them is not known.";
  }
  if (answer.allFirewalls) return null;
  return "Each destination is compared with the firewalls on its known path only."
    + (names.length > 0 ? ` ${names.length} of ${answer.firewallPolicies} firewall policies are not evaluated yet: ${named}.` : "")
    + ` "All firewalls" evaluates every one.`;
}

const reasonWords = (counts: SourceReachCounts) =>
  counts.reasons.length === 0 ? "" : `Not known, most often: ${counts.reasons.map(r => `${r.reason} (${r.rows})`).join("; ")}.`;

/** The rules that also need a user: apart, closed until asked for, with their own numbers. */
function UserRules({ answer, busy, evaluateAll }: {
  readonly answer: SourceReachAnswer; readonly busy: boolean; readonly evaluateAll: () => void;
}) {
  const [open, setOpen] = useState(false);
  const group = useMemo(() => groupOf(answer, true), [answer]);
  const sum = (pick: (g: SourceReachAnswer["groups"][number]) => number) => answer.groups.reduce((total, g) => total + pick(g), 0);
  const counts = answer.userCounts;
  const cut = sum(g => g.userDestinationsNotComputed);
  const any = sum(g => g.userDestinationAnyRules);
  if (counts.rows === 0 && any === 0) return null;
  return (
    <Card component="section" aria-label="Rules for named users only"
      sx={{ p: 2, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px`, minWidth: 0 }}>
      <Stack gap={1}>
        <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap">
          <Typography sx={{ fontWeight: 600 }}>
            Rules for named users only: {counts.rows} destinations{cut > 0 ? `, +${cut} of them not computed` : ""}
          </Typography>
          <Button size="small" variant="outlined" aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Hide named-user rules" : "Show named-user rules"}
          </Button>
        </Stack>
        <Typography variant="body2">{USER_RULES_SENTENCE}</Typography>
        {open ? (
          <>
            <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
              Of these destinations: {counts.reachable} reachable, {counts.partly} partly reachable, {counts.blocked} blocked,{" "}
              {counts.undecided} not known
              {counts.notCompared > 0 ? `, ${counts.notCompared} not compared` : ""}
              {counts.toBeChecked ? `, ${counts.toBeChecked} to be checked` : ""}
              {counts.notThroughEntry ? `, ${counts.notThroughEntry} not through the entry firewall` : ""}. {reasonWords(counts)}
              {any > 0 ? ` ${any} of these permit rules allow destination ANY and are in no row.` : ""}
            </Typography>
            <SourceReachMatrix answer={group} waiting={busy} evaluateAll={evaluateAll} label="Source reach matrix, named users"
              emptyText="No destination of a named-user rule was computed." />
          </>
        ) : null}
      </Stack>
    </Card>
  );
}

function Result({ answer, input, tufin, stop, choose, busy, whole, evaluateAll, evaluateRest }: {
  readonly answer: SourceReachAnswer; readonly input: SourceReachInput; readonly tufin: Tufin; readonly stop: () => void;
  readonly choose: (policyId: string) => void; readonly busy: boolean; readonly whole: Whole; readonly evaluateAll: () => void;
  readonly evaluateRest: () => void;
}) {
  const asking = tufin.progress !== null;
  const notes = leftOut(answer, asking);
  const { counts } = answer;
  const partial = notEvaluated(answer);
  const byAddress = useMemo(() => groupOf(answer, false), [answer]);
  return (
    <Stack gap={2} component="section" aria-label="Source reach result">
      <ExportButton input={input} waiting={asking} />
      <TufinStep tufin={tufin} stop={stop} />
      {answer.groups.length > 0 ? (
        <>
          <Stack direction="row" gap={1.5} flexWrap="wrap">
            <CountTile label="destinations reachable" value={counts.reachable} />
            <CountTile label="destinations partly reachable" value={counts.partly} />
            <CountTile label="destinations blocked" value={counts.blocked} />
            <CountTile label="destinations not known" value={counts.undecided} />
            {counts.toBeChecked ? <CountTile label="destinations to be checked" value={counts.toBeChecked} /> : null}
            {counts.notThroughEntry ? <CountTile label="destinations not through the entry firewall" value={counts.notThroughEntry} /> : null}
          </Stack>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            Counted: one destination of one permit rule of the entry policy that the source address alone decides, for sources with
            the same answer. The result joins the entry policy and the firewall the destination sits behind.
            {counts.notCompared > 0 ? ` ${counts.notCompared} more are not compared (ICMP only, multicast or the source's own network).` : ""}
          </Typography>
          {counts.reasons.length > 0 ? <Typography variant="body2" data-testid="source-reach-reasons">{reasonWords(counts)}</Typography> : null}
        </>
      ) : null}
      <Unresolved answer={answer} choose={choose} waiting={busy} />
      {notes.length > 0 ? (
        <Box component="ul" aria-label="Not in this answer" sx={{ m: 0, pl: 2.5 }}>
          {notes.map(note => <Typography component="li" variant="body2" key={note}>{note}</Typography>)}
        </Box>
      ) : null}
      {answer.groups.length > 0 ? (
        <>
          <Typography variant="body2" data-testid="source-reach-limitation" sx={{ fontWeight: 600 }}>
            {SOURCE_REACH_LIMITATION} Oldest policy snapshot used: {age(answer.oldestSnapshot)}
            {answer.snapshotsOfUnknownAge > 0 ? `; ${answer.snapshotsOfUnknownAge} of unknown age` : ""}. Oldest inventory: {age(answer.oldestInventory)}.
          </Typography>
          {partial ? <Typography variant="body2" data-testid="source-reach-not-evaluated">{partial}</Typography> : null}
          {answer.resume !== undefined ? (
            <Box>
              <Button variant="outlined" disabled={busy} onClick={evaluateRest}>
                Evaluate the remaining {answer.policiesNotEvaluated.length} policies
              </Button>
            </Box>
          ) : null}
          {whole.busy ? <Typography variant="body2" role="status">{whole.rest ? "Evaluating the remaining policies…" : "Evaluating all firewalls…"}</Typography> : null}
          {whole.failure ? (
            <Typography variant="body2" role="alert" sx={{ color: m3.error }}>
              {whole.rest ? "The remaining policies were not evaluated; the answer below is the part that was."
                : "All firewalls were not evaluated; the answer below is the first one."} {whole.failure}
            </Typography>
          ) : null}
          <SourceReachMatrix answer={byAddress} waiting={busy} evaluateAll={evaluateAll}
            {...(answer.userCounts.rows > 0 ? { emptyText: "No destination is decided by the source address alone." } : {})} />
          <UserRules answer={answer} busy={busy} evaluateAll={evaluateAll} />
        </>
      ) : null}
    </Stack>
  );
}

export function SourceReachPanel() {
  const [sources, setSources] = useState("");
  const [policyId, setPolicyId] = useState("");
  const [policies, setPolicies] = useState<readonly PolicyMetadata[]>([]);
  const [listFailed, setListFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [computing, setComputing] = useState(false);
  const [tufin, setTufin] = useState<Tufin>({ progress: null, note: null });
  const stopped = useRef(false);
  const gone = useRef(false);
  const [shown, setShown] = useState<{ readonly answer: SourceReachAnswer; readonly input: SourceReachInput; readonly run: number } | null>(null);
  const [failed, setFailed] = useState<{ readonly failure: Failure; readonly input: SourceReachInput } | null>(null);
  const [masked, setMasked] = useState(responsesAreMasked());
  const [whole, setWhole] = useState<Whole>({ busy: false, failure: null });
  const inFlight = useRef(false);
  const runs = useRef(0);

  useEffect(() => {
    let active = true;
    listPolicies().then(
      result => { if (active) setPolicies((result.policies ?? []).filter(p => p.targets.length > 0)); },
      () => { if (active) setListFailed(true); });
    const on = () => setMasked(responsesAreMasked());
    window.addEventListener("nx-masked", on);
    return () => { active = false; window.removeEventListener("nx-masked", on); };
  }, []);

  // Leaving the screen ends the second step: its Tufin run is cancelled rather than left for nobody.
  useEffect(() => { gone.current = false; return () => { gone.current = true; }; }, []);

  const show = async (input: SourceReachInput) => {
    if (inFlight.current) return;
    inFlight.current = true; stopped.current = false;
    setBusy(true); setComputing(true); setShown(null); setFailed(null); setTufin({ progress: null, note: null });
    setWhole({ busy: false, failure: null });
    const query = { sources: input.sources, ...(input.policyId ? { policyId: input.policyId } : {}) };
    const run = ++runs.current;
    try {
      const answer = await getSourceReach(query);
      setShown({ answer, input, run });
      setComputing(false);
      if (answer.tufin.requests.length === 0) return;
      const asked = await askTufin(answer.tufin.requests, {
        onProgress: progress => setTufin({ progress, note: null }),
        cancelled: () => stopped.current || gone.current,
      });
      if (gone.current) return;
      let note = asked.stopped;
      if (asked.runIds.length > 0) {
        const tufinRuns = asked.runIds.join(",");
        try {
          const finished = await getSourceReach({ ...query, tufinRuns });
          setShown({ answer: finished, input: { ...input, tufinRuns }, run });
        } catch (error) {
          // The rules answer stays; the export has no time limit and reads the same runs.
          setShown({ answer, input: { ...input, tufinRuns }, run });
          note = `${note ? `${note} ` : ""}The answer with Tufin's part could not be computed here; the export reads it. ${failureOf(error).message}`;
        }
      }
      setTufin({ progress: null, note });
    } catch (error) {
      setFailed({ failure: failureOf(error), input });
    } finally { inFlight.current = false; setBusy(false); setComputing(false); }
  };

  const evaluateAll = async () => {
    if (inFlight.current || !shown) return;
    inFlight.current = true;
    setBusy(true); setWhole({ busy: true, failure: null });
    const { sources: from, policyId: entry, tufinRuns } = shown.input;
    try {
      const answer = await getSourceReach({ sources: from, ...(entry ? { policyId: entry } : {}),
        ...(tufinRuns ? { tufinRuns } : {}), allFirewalls: true });
      setShown({ ...shown, answer });
      setWhole({ busy: false, failure: null });
    } catch (error) {
      setWhole({ busy: false, failure: failureOf(error).message });
    } finally { inFlight.current = false; setBusy(false); }
  };

  const evaluateRest = async () => {
    if (inFlight.current || !shown?.answer.resume) return;
    inFlight.current = true;
    setBusy(true); setWhole({ busy: true, failure: null, rest: true });
    const { sources: from, policyId: entry, tufinRuns } = shown.input;
    const { evaluatedPolicyIds = [], resume } = shown.answer;
    try {
      const next = await getSourceReach({ sources: from, ...(entry ? { policyId: entry } : {}),
        ...(tufinRuns ? { tufinRuns } : {}), allFirewalls: true, answeredPolicies: evaluatedPolicyIds, resume });
      setShown({ ...shown, answer: mergeParts(shown.answer, next) });
      setWhole({ busy: false, failure: null });
    } catch (error) {
      setWhole({ busy: false, failure: failureOf(error).message, rest: true });
    } finally { inFlight.current = false; setBusy(false); }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (sources.trim() === "") return;
    void show({ sources: sources.trim(), ...(policyId ? { policyId } : {}) });
  };

  const choose = (chosen: string) => {
    if (!shown) return;
    setPolicyId(chosen);
    void show({ sources: shown.input.sources, policyId: chosen });
  };

  return (
    <Stack gap={2} sx={{ minWidth: 0 }}>
      <Box component="form" onSubmit={submit}>
        <Stack gap={1.5} sx={{ maxWidth: 720 }}>
          <TextField label="Source addresses" multiline minRows={3} value={sources} onChange={event => setSources(event.target.value)}
            inputProps={{ maxLength: 4000 }}
            helperText={`Up to 20 IPv4 addresses or networks, separated by spaces, commas or lines.${masked ? " This session sees masked values; what you type is read as the real address and shown masked." : ""}`} />
          <TextField select label="Entry policy" value={policies.some(p => p.id === policyId) ? policyId : ""}
            onChange={event => setPolicyId(event.target.value)} SelectProps={{ displayEmpty: true }} InputLabelProps={{ shrink: true }}
            helperText={listFailed ? "The policy list could not be read; the entry policy is found automatically." : "The policy the sources' traffic enters."}>
            <MenuItem value="">Found automatically</MenuItem>
            {policies.map(p => <MenuItem key={p.id} value={p.id}>{policyOptionLabel(p, policies)}</MenuItem>)}
          </TextField>
          <Box><Button type="submit" variant="contained" disabled={busy || sources.trim() === ""}>Show</Button></Box>
        </Stack>
      </Box>
      {computing ? <StatePanel variant="empty" title="Computing from the stored policies…" announce="status" /> : null}
      {failed ? (
        <StatePanel variant="error" title={failed.failure.message}>
          {failed.failure.offerReport ? <ExportButton input={failed.input} /> : null}
        </StatePanel>
      ) : null}
      {shown ? <Result key={shown.run} answer={shown.answer} input={shown.input} tufin={tufin}
        stop={() => { stopped.current = true; }} choose={choose} busy={busy} whole={whole}
        evaluateAll={() => { void evaluateAll(); }} evaluateRest={() => { void evaluateRest(); }} /> : null}
    </Stack>
  );
}
