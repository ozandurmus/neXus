import { useEffect, useRef, useState, type FormEvent } from "react";
import { Box, Button, Card, MenuItem, Stack, TextField, Typography } from "@mui/material";

import {
  getSourceReach, listPolicies, responsesAreMasked, type PolicyMetadata, type SourceReachAnswer,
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

/**
 * "Source reach" (PO 2026-12-24): paste source addresses, press Show, get the finished answer: four counts, the matrix and
 * an export. Stored policies and inventory only; computed on request, nothing is stored. A choice the inventory cannot make
 * comes back as buttons.
 */

export const SOURCE_REACH_LIMITATION = "From the rules only. It does not prove that the traffic takes this path.";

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

function ExportButton({ input }: { readonly input: SourceReachInput }) {
  const [busy, setBusy] = useState(false);
  const [outcome, setOutcome] = useState<SourceReachExportOutcome | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const run = async () => {
    setBusy(true); setOutcome(null); setFailure(null);
    try { setOutcome(await exportSourceReach(input)); } catch (error) { setFailure(exportErrorText(error)); } finally { setBusy(false); }
  };
  return (
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
      <Button variant="contained" disabled={busy} onClick={() => { void run(); }}>{busy ? "Building the report…" : "Export"}</Button>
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

function Unresolved({ answer, choose }: { readonly answer: SourceReachAnswer; readonly choose: (policyId: string) => void }) {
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
                  <Button key={choice.policyId} size="small" variant="outlined" sx={{ textTransform: "none" }} onClick={() => choose(choice.policyId)}>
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
function leftOut(answer: SourceReachAnswer): string[] {
  const sum = (pick: (group: SourceReachAnswer["groups"][number]) => number) => answer.groups.reduce((total, group) => total + pick(group), 0);
  const notes: string[] = [];
  const any = sum(group => group.destinationAnyRules);
  if (any > 0) notes.push(`${any} permit rules allow destination ANY; they are not in the numbers or the matrix.`);
  const cut = sum(group => group.destinationsNotComputed);
  if (cut > 0) notes.push(`+${cut} more destinations were not computed; what happens to them is not known.`);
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

function Result({ answer, input, choose }: {
  readonly answer: SourceReachAnswer; readonly input: SourceReachInput; readonly choose: (policyId: string) => void;
}) {
  const notes = leftOut(answer);
  const { counts } = answer;
  return (
    <Stack gap={2} component="section" aria-label="Source reach result">
      <ExportButton input={input} />
      {answer.groups.length > 0 ? (
        <>
          <Stack direction="row" gap={1.5} flexWrap="wrap">
            <CountTile label="destinations reachable" value={counts.reachable} />
            <CountTile label="destinations partly reachable" value={counts.partly} />
            <CountTile label="destinations blocked" value={counts.blocked} />
            <CountTile label="destinations undecided" value={counts.undecided} />
          </Stack>
          <Typography variant="body2" sx={{ color: m3.onSurfaceVar }}>
            Counted: one destination of one permit rule of the entry policy, for sources with the same answer. The result joins the
            entry policy and the firewall the destination sits behind.
            {counts.notCompared > 0 ? ` ${counts.notCompared} more are not compared (ICMP only, multicast or the source's own network).` : ""}
          </Typography>
        </>
      ) : null}
      <Unresolved answer={answer} choose={choose} />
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
          <SourceReachMatrix answer={answer} />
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
  const [shown, setShown] = useState<{ readonly answer: SourceReachAnswer; readonly input: SourceReachInput; readonly run: number } | null>(null);
  const [failed, setFailed] = useState<{ readonly failure: Failure; readonly input: SourceReachInput } | null>(null);
  const [masked, setMasked] = useState(responsesAreMasked());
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

  const show = async (input: SourceReachInput) => {
    if (inFlight.current) return;
    inFlight.current = true; setBusy(true); setShown(null); setFailed(null);
    try {
      const answer = await getSourceReach({ sources: input.sources, ...(input.policyId ? { policyId: input.policyId } : {}) });
      setShown({ answer, input, run: ++runs.current });
    } catch (error) {
      setFailed({ failure: failureOf(error), input });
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
      {busy ? <StatePanel variant="empty" title="Computing from the stored policies…" announce="status" /> : null}
      {failed ? (
        <StatePanel variant="error" title={failed.failure.message}>
          {failed.failure.offerReport ? <ExportButton input={failed.input} /> : null}
        </StatePanel>
      ) : null}
      {shown ? <Result key={shown.run} answer={shown.answer} input={shown.input} choose={choose} /> : null}
    </Stack>
  );
}
