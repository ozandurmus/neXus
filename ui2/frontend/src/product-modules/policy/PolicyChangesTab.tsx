import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { Box, Button, Chip, FormControlLabel, ToggleButton, ToggleButtonGroup, MenuItem, Skeleton, Stack, Switch, Table, TableBody, TableCell, TableHead, TableRow, TextField, Tooltip, Typography } from "@mui/material";
import { downloadPolicyChanges, getPolicyActorCandidates, getPolicyChanges, type PolicyChangeFilters, type PolicyChangeRow, type PolicyChangesPage, type PolicyMetadata, type PolicyTarget } from "../../auth/adminApi";
import { m3 } from "../../theme/m3Theme";
import { withFirewallNames } from "./policyFirewalls";
import { freshnessColor, isPolicyBusy, POLICY_BUSY_MESSAGE, snapshotFreshness, type FreshnessState, type SnapshotFreshness } from "./PolicyRuleViewer";
import { useFreshnessThresholds, type FreshnessThresholds } from "./snapshotFreshnessSetting";
import { KpiCard } from "../../ui-kit/KpiCard";
import { StatePanel } from "../../ui-kit/States";
import { Stamp } from "../../ui-kit/PresentedText";
import { RuleDiff } from "../../ui-kit/RuleDiff";
import { ActorBadge, GatewayPill, timeBasisWord } from "./changeProvenance";
import { DISPLAY_TZ_LABEL, displayInputToIso, formatStamp, isoToDisplayInput } from "../../ui-kit/time";
import { ruleLabel, ruleLabelParts } from "./ruleLabel";

const fields = ["name", "number", "enabled", "source", "destination", "service", "application", "action", "log", "comment", "extras", "container", "section", "parentRuleId"];
const initialFilters: PolicyChangeFilters = { from: "", to: "", policy: "", device: "", actor: "", changeType: "", field: "", q: "", includeInitial: false };
const columns = ["When", "Policy / device", "Rule", "Change", "Actor", "Before / after"];
/** After this long the loading line says the estate-wide read is still running (it is given up at the 20 s client timeout). */
export const SLOW_AFTER_MS = 5_000;
/** Component-level bounded wait so the panel never stays in "reading the period" / "Loading changes…" forever. */
export const LOAD_TIMEOUT_MS = 20_000;

function describeChangesFailure(failure: unknown): string {
  if (isPolicyBusy(failure)) return POLICY_BUSY_MESSAGE;
  const f = failure as { status?: number; name?: string; body?: { message?: string; reason?: string; error?: string; code?: string } } | null;
  const timedOut = f?.status === 0 || f?.name === "AbortError" || f?.body?.error === "TIMEOUT";
  if (timedOut) return "Could not load changes · the read timed out after 20 s";
  const reason = f?.body?.message ?? f?.body?.reason ?? f?.body?.error ?? f?.body?.code;
  return typeof reason === "string" && reason.trim() ? `Could not load changes · ${reason.trim()}` : "Could not load changes";
}

/** AMBIGUOUS actor: the candidate administrators are fetched on request, for authorised roles only (never in the list). */
export function ActorCandidates({ revision }: { revision: string }) {
  const [state, setState] = useState<{ names: string[] } | { error: string } | null>(null);
  const load = () => getPolicyActorCandidates(revision)
    .then(result => setState({ names: result.candidates }))
    .catch((failure: { status?: number }) => setState({ error: failure?.status === 403 ? "Withheld in AIView" : "Could not load candidates" }));
  return <Box>
    {state === null && <Button size="small" onClick={load}>Show candidates</Button>}
    {state !== null && "error" in state && <Typography variant="caption" display="block">{state.error}</Typography>}
    {state !== null && "names" in state && <Typography variant="caption" display="block">Candidates: {state.names.join(", ") || "none"}</Typography>}
  </Box>;
}

/** One collection of one policy: the rows a single snapshot publication recorded, in page order. */
export interface ChangeGroup { key: string; policyName: string; collectedAt: string; rows: PolicyChangeRow[]; initialCapture: boolean }
export function groupByCollection(rows: PolicyChangeRow[]): ChangeGroup[] {
  const groups = new Map<string, ChangeGroup>();
  for (const row of rows) {
    const collectedAt = row.collectedAt ?? row.changedOn;
    const key = JSON.stringify([row.policyId, collectedAt]);
    const group = groups.get(key) ?? { key, policyName: row.policyName, collectedAt, rows: [], initialCapture: true };
    group.rows.push(row); group.initialCapture = group.initialCapture && row.initialCapture === true;
    groups.set(key, group);
  }
  return [...groups.values()];
}
function groupLabel(group: ChangeGroup) {
  const counts = ["added", "modified", "removed"].map(type => [type, group.rows.filter(row => row.changeType === type).length] as const).filter(([, n]) => n > 0);
  return `${group.rows.length} ${group.rows.length === 1 ? "change" : "changes"}${counts.length ? ` (${counts.map(([type, n]) => `${n} ${type}`).join(", ")})` : ""}`;
}
/** The stored before/after values as the feed's wire lines (`- field: <JSON>` / `+ field: <JSON>`), so one diff component serves both screens. */
export function diffLinesOf(row: PolicyChangeRow): { op: "-" | "+"; text: string }[] {
  const lines: { op: "-" | "+"; text: string }[] = [];
  for (const change of row.changes) {
    const before = withFirewallNames(change.before, row.targetDevices), after = withFirewallNames(change.after, row.targetDevices);
    if (before !== null && before !== undefined) lines.push({ op: "-", text: `${change.field}: ${JSON.stringify(before)}` });
    if (after !== null && after !== undefined) lines.push({ op: "+", text: `${change.field}: ${JSON.stringify(after)}` });
  }
  return lines;
}
const renumberedOnly = (row: PolicyChangeRow) => row.changeType === "modified" && row.changedFields.length === 1 && row.changedFields[0] === "number";

/** At most this many policies are listed in the "Collections in scope" block; the rest is counted ("+N more"). */
export const SCOPE_LIST_CAP = 8;
export interface PolicyScope { policies: PolicyMetadata[]; /** True when a device filter is set but no policy in the catalog carries that device, so the list is not narrowed by it. */ deviceNotApplied: boolean }
/**
 * The policies the applied filters cover: the selected policy, or all of them when none is selected, narrowed by the device filter
 * where a policy's targets carry that device. When no policy carries the device the list stays whole and says so; nothing is guessed.
 */
export function policiesInScope(policies: readonly PolicyMetadata[], filters: Pick<PolicyChangeFilters, "policy" | "device">): PolicyScope {
  const byPolicy = filters.policy ? policies.filter(policy => policy.id === filters.policy) : [...policies];
  if (!filters.device) return { policies: byPolicy, deviceNotApplied: false };
  const byDevice = byPolicy.filter(policy => (policy.targets ?? []).some(target => target.deviceId === filters.device));
  return byDevice.length > 0 ? { policies: byDevice, deviceNotApplied: false } : { policies: byPolicy, deviceNotApplied: byPolicy.length > 0 };
}
interface JudgedPolicy { policy: PolicyMetadata; fresh: SnapshotFreshness }
/** Each policy's age judgement, the evidence-poorest first (unknown time, then oldest), so a cap never hides the worst ones. */
function judgeScope(scope: PolicyScope, now: Date, thresholds: FreshnessThresholds): JudgedPolicy[] {
  const rank = (state: FreshnessState, age: number | null) => state === "unknown" ? Number.POSITIVE_INFINITY : age ?? 0;
  return scope.policies.map(policy => ({ policy, fresh: snapshotFreshness(policy.collectedAt, now, thresholds) }))
    .sort((a, b) => rank(b.fresh.state, b.fresh.ageHours) - rank(a.fresh.state, a.fresh.ageHours));
}
const countOf = (judged: JudgedPolicy[], ...states: FreshnessState[]) => judged.filter(item => states.includes(item.fresh.state)).length;
const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** An empty result says which policies were read and how old each one's last collection is: no change in a stale or unread policy is not "nothing changed". */
function CollectionsInScope({ judged, deviceNotApplied, thresholds }: { judged: JudgedPolicy[]; deviceNotApplied: boolean; thresholds: FreshnessThresholds }) {
  const late = countOf(judged, "stale", "old"), unknown = countOf(judged, "unknown");
  return <Box component="section" aria-label="Collections in scope" sx={{ mt: 1 }}>
    <Typography variant="subtitle2" component="h3">Collections in scope</Typography>
    {judged.length === 0
      ? <Typography variant="body2">No stored policy is in scope, so no collection age can be given; an empty result here is not evidence that nothing changed.</Typography>
      : (late > 0 || unknown > 0) && <Typography variant="body2" role="status" sx={{ color: freshnessColor("stale"), fontWeight: 500 }}>
        {late} of {judged.length} {judged.length === 1 ? "policy" : "policies"} in scope {late === 1 ? "was" : "were"} last collected more than {thresholds.staleHours} h ago
        {unknown > 0 && ` · ${unknown} with no collection time (not evaluable)`}. Changes after a policy's last collection are not listed.</Typography>}
    {deviceNotApplied && <Typography variant="caption" display="block">The device filter was not applied to this list: no stored policy names that device among its targets.</Typography>}
    <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
      {judged.slice(0, SCOPE_LIST_CAP).map(({ policy, fresh }) => <li key={policy.id} data-freshness={fresh.state}>
        <Typography variant="body2" component="span">{policy.name} · </Typography>
        <Typography variant="body2" component="span" sx={{ color: freshnessColor(fresh.state), fontWeight: fresh.state === "fresh" ? undefined : 500 }}>{fresh.label}</Typography>
        {fresh.state !== "fresh" && <Typography variant="caption" display="block" sx={{ color: freshnessColor(fresh.state) }}>{fresh.reason}</Typography>}
      </li>)}
    </Box>
    {judged.length > SCOPE_LIST_CAP && <Typography variant="caption" display="block">+{judged.length - SCOPE_LIST_CAP} more</Typography>}
  </Box>;
}

export function PolicyChangesTab({ policies, devices, openRule, policyId = "" }: { policies: PolicyMetadata[]; devices: PolicyTarget[]; openRule: (policy: string, rule: string) => void; policyId?: string }) {
  // With a policy open the tab starts on that policy; "All policies" is the explicit estate-wide choice.
  const scoped = policyId ? { ...initialFilters, policy: policyId } : initialFilters;
  const [filters, setFilters] = useState(scoped), [draft, setDraft] = useState(scoped);
  useEffect(() => {
    // The open policy changed: follow it (back to "Selected policy"), restarting the keyset.
    const next = policyId ? { policy: policyId } : { policy: "" };
    setFilters(previous => previous.policy === next.policy ? previous : { ...previous, ...next });
    setDraft(previous => ({ ...previous, ...next })); setCursors([""]); range.current = null;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [policyId]);
  const chooseScope = (next: "selected" | "all") => {
    const policy = next === "selected" ? policyId : "";
    setDraft(previous => ({ ...previous, policy })); setFilters(previous => ({ ...previous, policy })); setCursors([""]); range.current = null;
  };
  // The pressed button always mirrors the applied policy filter; a different policy picked in the form presses neither.
  const scope: "selected" | "all" | null = filters.policy === "" ? "all" : filters.policy === policyId ? "selected" : null;
  const [data, setData] = useState<PolicyChangesPage | null>(null), [error, setError] = useState("");
  const [cursors, setCursors] = useState([""]), [revision, setRevision] = useState(0), [exporting, setExporting] = useState(false);
  // Explicit open/closed choices per collection; otherwise initial captures start collapsed and real changes open.
  const [toggled, setToggled] = useState<Map<string, boolean>>(new Map());
  const range = useRef<{ from: string; to: string } | null>(null);
  const cursor = cursors[cursors.length - 1];
  // The read has a 20 s client timeout (`call`), so "Loading…" can never be permanent (post-release review 2026-10-18,
  // R5): a slow or failed read ends in the error line with Retry, and after a few seconds the wait says it is still a wait.
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    let active = true; setData(null); setError(""); setSlow(false);
    const slowTimer = window.setTimeout(() => { if (active) setSlow(true); }, SLOW_AFTER_MS);
    const timeoutTimer = window.setTimeout(() => {
      if (!active) return;
      active = false;
      window.clearTimeout(slowTimer);
      setSlow(false);
      setError("Could not load changes · the read timed out after 20 s");
    }, LOAD_TIMEOUT_MS);
    getPolicyChanges({ ...filters, ...range.current }, cursor).then(result => {
      if (!Array.isArray(result.rows) || !result.summary) throw new Error("Invalid changes response");
      if (active) { range.current = { from: result.rangeStart, to: result.rangeEnd }; setData(result); }
    }).catch((failure: unknown) => {
      if (active) setError(describeChangesFailure(failure));
    }).finally(() => { window.clearTimeout(slowTimer); window.clearTimeout(timeoutTimer); if (active) setSlow(false); });
    return () => { active = false; window.clearTimeout(slowTimer); window.clearTimeout(timeoutTimer); };
  }, [filters, cursor, revision]);
  const update = (field: keyof PolicyChangeFilters, value: string) => setDraft(previous => ({ ...previous, [field]: value }));
  const includeInitial = (value: boolean) => {
    // Same period, first page: the keyset restarts because the matching set changed.
    setDraft(previous => ({ ...previous, includeInitial: value })); setFilters(previous => ({ ...previous, includeInitial: value })); setCursors([""]);
  };
  const exportCsv = async () => {
    setExporting(true); setError("");
    try {
      const blob = await downloadPolicyChanges({ ...filters, from: data?.rangeStart ?? filters.from, to: data?.rangeEnd ?? filters.to });
      const url = URL.createObjectURL(blob), link = document.createElement("a");
      link.href = url; link.download = "policy-changes.csv"; link.click(); URL.revokeObjectURL(url);
    } catch { setError("Changes CSV could not be exported."); }
    finally { setExporting(false); }
  };
  const hidden = data?.summary.initialCaptures;
  // One clock reading per loaded page (not per keystroke): every age on this screen is judged against it.
  const thresholds = useFreshnessThresholds();
  const now = useMemo(() => new Date(), [data]); // eslint-disable-line react-hooks/exhaustive-deps
  const scopeNow = useMemo(() => policiesInScope(policies, filters), [policies, filters]);
  const judged = useMemo(() => judgeScope(scopeNow, now, thresholds), [scopeNow, now, thresholds]);
  const laterNotListed = data && data.rows.length > 0 ? countOf(judged, "old") : 0, unreadAge = data && data.rows.length > 0 ? countOf(judged, "unknown") : 0;
  const groups = data ? groupByCollection(data.rows) : [];
  const open = (group: ChangeGroup) => toggled.get(group.key) ?? !group.initialCapture;
  return <Box role="tabpanel" aria-label="Changes">
    {policyId && <ToggleButtonGroup exclusive size="small" aria-label="Changes scope" value={scope} sx={{ mb: 1 }}
      onChange={(_, value: "selected" | "all" | null) => { if (value) chooseScope(value); }}>
      <ToggleButton value="selected" aria-label="Selected policy">Selected policy</ToggleButton>
      <ToggleButton value="all" aria-label="All policies">All policies</ToggleButton>
    </ToggleButtonGroup>}
    <Typography variant="body2">Stored rule revisions of the selected policy (or the whole estate when no policy is open or "All policies" is chosen). Default period: last 30 days. Missing actors are UNKNOWN; collection observations do not prove the change time.
      {" "}A policy's first complete collection records every rule as added; these initial captures are not changes and are left out unless included.</Typography>
    {/* The one KPI card (design language, component 3; post-release review 2026-10-20, L10): a skeleton figure while the
        read is in flight, the number when it lands, the hatched UNKNOWN word when the read failed. Never a dash, never 0. */}
    <Box aria-label="Change summary" sx={{ display: "grid", gap: 1.5, gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", my: 2 }}>
      {([["Changes in period", data?.summary.total], ["Distinct actors", data?.summary.actors], ["Distinct rules", data?.summary.rules],
        ...["added", "modified", "removed"].map(type => [type, data?.summary.counts[type]] as const),
        ...(hidden === undefined ? [] : [[filters.includeInitial ? "Initial captures (included)" : "Initial captures (not shown)", hidden] as const])] as ReadonlyArray<readonly [string, number | undefined | null]>).map(([label, value]) =>
        <KpiCard key={label} label={label} sentence={data ? "in the period" : error ? "the read failed" : "reading the period"}
          value={value ?? null} state={!data && error ? "unknown" : undefined} reason={!data && error ? "The changes read failed; nothing is counted." : undefined}>
          {!data && !error ? <Skeleton variant="text" width={64} sx={{ fontSize: 28, lineHeight: "32px" }} aria-hidden /> : undefined}
        </KpiCard>)}
    </Box>
    <Box component="form" onSubmit={event => { event.preventDefault(); range.current = null; setFilters({ ...draft }); setCursors([""]); }}>
      <Stack direction="row" gap={1} flexWrap="wrap" alignItems="center" sx={{ mb: 2 }}>
        {/* Display time like the rest of the product (UI review 2026-10-18): typed and shown in GMT+3, sent as the UTC instant. */}
        {(["from", "to"] as const).map(field => <TextField key={field} size="small" label={field === "from" ? `From (${DISPLAY_TZ_LABEL})` : `Until (${DISPLAY_TZ_LABEL}, exclusive)`} type="datetime-local"
          InputLabelProps={{ shrink: true }} value={isoToDisplayInput(draft[field])} onChange={e => update(field, displayInputToIso(e.target.value) ?? "")} />)}
        <TextField select label="Policy" size="small" value={draft.policy} sx={{ minWidth: 160 }} onChange={e => update("policy", e.target.value)}>
          <MenuItem value="">All policies</MenuItem>{policies.map(p => <MenuItem key={p.id} value={p.id}>{p.name}</MenuItem>)}
        </TextField>
        <TextField select label="Device" size="small" value={draft.device} sx={{ minWidth: 160 }} onChange={e => update("device", e.target.value)}>
          <MenuItem value="">All devices</MenuItem>{devices.map(d => <MenuItem key={d.deviceId} value={d.deviceId}>{d.name}</MenuItem>)}
        </TextField>
        <TextField size="small" label="Actor" value={draft.actor} inputProps={{ maxLength: 256 }} onChange={e => update("actor", e.target.value)} />
        <TextField select label="Change type" size="small" value={draft.changeType} sx={{ minWidth: 140 }} onChange={e => update("changeType", e.target.value)}>
          <MenuItem value="">All types</MenuItem>{["added", "modified", "removed"].map(t => <MenuItem key={t} value={t}>{t}</MenuItem>)}
        </TextField>
        <TextField select label="Changed field" size="small" value={draft.field} sx={{ minWidth: 140 }} onChange={e => update("field", e.target.value)}>
          <MenuItem value="">All fields</MenuItem>{fields.map(f => <MenuItem key={f} value={f}>{f}</MenuItem>)}
        </TextField>
        <TextField size="small" label="Rule name or number" value={draft.q} inputProps={{ maxLength: 1000 }} onChange={e => update("q", e.target.value)} />
        <FormControlLabel control={<Switch size="small" checked={filters.includeInitial === true} onChange={e => includeInitial(e.target.checked)} />} label="Include initial captures" />
        <Button type="submit">Apply change filters</Button><Button disabled={!data || exporting} onClick={() => void exportCsv()}>{exporting ? "Exporting…" : "Export changes CSV"}</Button>
      </Stack>
    </Box>
    {/* The one error state (component 5): a sentence, the next step and Retry; the cards above say UNKNOWN meanwhile. */}
    {error && <StatePanel variant="error" title={error} body={data ? undefined : "Nothing is listed until the estate-wide read of the period lands; the filters above still apply to the next attempt."}
      action={<Button variant="outlined" onClick={() => setRevision(n => n + 1)}>Retry</Button>} />}
    {!data && !error && <Typography role="status">{slow ? "Loading changes… the estate-wide read of the period is still running (given up after 20 s)." : "Loading changes…"}</Typography>}
    {data && <Typography variant="caption">
      <Tooltip title={`${data.rangeStart} — ${data.rangeEnd} (UTC reference)`}><span>{formatStamp(data.rangeStart)} — {formatStamp(data.rangeEnd)}</span></Tooltip>
      {" "}· {data.summary.total} matching changes{!filters.includeInitial && !!hidden && ` · ${hidden} initial-capture rows not shown`}</Typography>}
    {data && data.rows.length > 0 && (laterNotListed > 0 || unreadAge > 0) && <Typography variant="caption" display="block" role="note" sx={{ color: freshnessColor("old") }}>
      {laterNotListed > 0 && `${plural(laterNotListed, "policy", "policies")} in scope ${laterNotListed === 1 ? "was" : "were"} last collected long ago; later changes are not listed. Long ago means more than ${thresholds.oldDays} days.`}
      {laterNotListed > 0 && unreadAge > 0 && " "}
      {unreadAge > 0 && `${plural(unreadAge, "policy", "policies")} in scope ${unreadAge === 1 ? "has" : "have"} no collection time, so later changes cannot be ruled out.`}</Typography>}
    {data && data.rows.length === 0 && <>
      <Typography role="status">No rule changes match these filters.</Typography>
      <CollectionsInScope judged={judged} deviceNotApplied={scopeNow.deviceNotApplied} thresholds={thresholds} />
    </>}
    {!!data?.rows.length && <Box sx={{ overflowX: "auto" }}><Table size="small" aria-label="Policy changes">
      <TableHead><TableRow>{columns.map(label => <TableCell key={label}>{label}</TableCell>)}</TableRow></TableHead>
      <TableBody>{groups.map(group => <Fragment key={group.key}>
        <TableRow sx={{ bgcolor: m3.scLow }}>
          <TableCell colSpan={columns.length} sx={{ py: 0.5 }}>
            <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
              <Button size="small" aria-expanded={open(group)} aria-label={`Collection ${formatStamp(group.collectedAt)} ${group.policyName}`}
                onClick={() => setToggled(previous => new Map(previous).set(group.key, !open(group)))} sx={{ textTransform: "none", minWidth: 0 }}>
                {open(group) ? "▾" : "▸"}
              </Button>
              <Typography variant="body2" component="span">Collection <Stamp at={group.collectedAt} age={false} /> · {group.policyName}</Typography>
              <Typography variant="caption" component="span">{groupLabel(group)}</Typography>
              {group.initialCapture && <Chip size="small" variant="outlined" label="Initial capture" />}
            </Stack>
          </TableCell>
        </TableRow>
        {open(group) && group.rows.map(row => <TableRow key={row.revision}>
          <TableCell><Stamp at={row.changedOn} />{row.observedAtCollection && <Typography variant="caption" display="block">Observed at collection</Typography>}
            {row.changedAtBasis && <Typography variant="caption" display="block" data-time-basis={row.changedAtBasis}>{timeBasisWord(row.changedAtBasis)}</Typography>}</TableCell>
          <TableCell>{row.policyName}<Typography variant="caption" display="block"><GatewayPill names={row.targets.map(t => t.name)} title={row.targets.filter(t => t.serial).map(t => `${t.name}: ${t.serial}`).join("\n") || undefined} /></Typography></TableCell>
          <TableCell><Button onClick={() => openRule(row.policyId, row.ruleId)}>{ruleLabel(row.number, row.name)}</Button>
            {row.currentSnapshotLabel && <Typography variant="caption" display="block">Current snapshot label; historical label unavailable</Typography>}
            {row.changeType === "removed" && <Typography variant="caption" display="block">Removed; current rule details may be unavailable</Typography>}</TableCell>
          <TableCell><Chip size="small" label={row.changeType} />
            {row.initialCapture && <Typography variant="caption" display="block">Initial capture</Typography>}
            {renumberedOnly(row) && <Typography variant="caption" display="block">Position only</Typography>}</TableCell>
          <TableCell>{row.attributionState
            ? <ActorBadge name={row.actorName} state={row.attributionState} reason={row.actorReason} />
            : row.changedBy || "UNKNOWN (observed by collection)"}{row.actorState === "AMBIGUOUS" && <ActorCandidates revision={row.revision} />}</TableCell>
          <TableCell>{row.changes.length === 0 ? "No field details" : <RuleDiff lines={diffLinesOf(row)} readable />}</TableCell>
        </TableRow>)}
      </Fragment>)}</TableBody>
    </Table></Box>}
    {data && <Stack direction="row" alignItems="center"><Button disabled={cursors.length === 1} onClick={() => setCursors(previous => previous.slice(0, -1))}>Previous changes page</Button>
      <Typography variant="caption">Page {cursors.length}</Typography><Button disabled={!data.nextCursor} onClick={() => setCursors(previous => [...previous, data.nextCursor])}>Next changes page</Button></Stack>}
  </Box>;
}
