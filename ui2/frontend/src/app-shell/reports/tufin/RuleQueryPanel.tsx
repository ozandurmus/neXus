import { useEffect, useRef, useState } from "react";
import { Alert, Box, Checkbox, FormControlLabel, Stack, TextField, Typography } from "@mui/material";

import {
  getRuleQueries, retireRuleQuery, saveRuleQuery, startRuleQuery, type RuleQueryList, type RuleQueryRequest,
  type RuleQueryRun, type RuleQueryType, type SavedRuleQuery,
} from "../../../modules/reporting/ruleQueryApi";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { formatStamp } from "../../../ui-kit/time";
import { useFetchOnMount } from "../../../ui-kit/useFetchOnMount";
import { SETTINGS_HREF } from "./accessModel";
import { FirewallPicker } from "./FirewallPicker";
import { RuleQueryRunView } from "./RuleQueryRunView";
import { NEW_FORM, RULE_QUERIES, capped, formOf, queryError, requestOf, warningWords, type QueryForm } from "./ruleQueryModel";

const RECENT = 5;

/** One ready-made rule query: its short form, the saved ones, the earlier runs and the open result. */
export function RuleQueryPanel({ type, rawAllowed, pollMs }: {
  readonly type: RuleQueryType; readonly rawAllowed: boolean; readonly pollMs?: number;
}) {
  const list = useFetchOnMount<RuleQueryList>(getRuleQueries, queryError);
  const [form, setForm] = useState<QueryForm>(NEW_FORM);
  const [editing, setEditing] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [open, setOpen] = useState<{ readonly runId: string; readonly title: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [notes, setNotes] = useState<readonly string[]>([]);
  const [retiring, setRetiring] = useState<string | null>(null);
  const resumed = useRef(false);
  const data = list.data;
  const title = RULE_QUERIES[type].title;

  // A run that is still going is opened again when the page is read, so leaving the page loses nothing.
  useEffect(() => {
    if (!data || resumed.current) return;
    resumed.current = true;
    const going = data.runs.find(r => r.type === type && (r.state === "QUEUED" || r.state === "RUNNING"));
    if (going) setOpen(current => current ?? { runId: going.runId, title });
  }, [data, type, title]);

  if (list.error && !data) {
    return isRestricted(list.rawError)
      ? <RestrictedPanel area="Tufin query" nextStep="It needs read access to both policy and path analysis." />
      : <StatePanel variant="error" title="The query could not be read" body={list.error}
          action={<M3Button emphasis="text" onClick={list.refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography>Reading the query…</Typography>;

  const ready = data.canRun && data.enabled;
  const saved = data.saved.filter(q => q.input.type === type);
  const runs = data.runs.filter(r => r.type === type);
  const request = requestOf(type, form);
  const complete = request.targets.length > 0;
  const set = (next: Partial<QueryForm>) => setForm(f => ({ ...f, ...next }));
  const internet = type === "OPEN_FROM_INTERNET" || type === "OPEN_TO_INTERNET";

  const act = async (work: () => Promise<void>) => {
    setBusy(true); setFailure(null);
    try { await work(); } catch (e) { setFailure(queryError(e)); } finally { setBusy(false); }
  };
  const start = (what: RuleQueryRequest, runTitle: string) => act(async () => {
    const started = await startRuleQuery(what);
    setNotes(started.warnings);
    setOpen({ runId: started.run.runId, title: runTitle });
    list.refresh();
  });
  const save = (queryId: string | null) => act(async () => {
    const kept = await saveRuleQuery(name.trim(), request, queryId ?? undefined);
    setNotes(kept.warnings);
    setEditing(kept.query.queryId);
    setName(kept.query.name);
    list.refresh();
  });
  const retire = (queryId: string) => act(async () => {
    await retireRuleQuery(queryId);
    setRetiring(null);
    if (editing === queryId) { setEditing(null); setName(""); }
    list.refresh();
  });
  const clear = () => { setForm(NEW_FORM); setEditing(null); setName(""); setNotes([]); };

  const savedColumns: DataColumn<SavedRuleQuery>[] = [
    { key: "name", header: "Name", wrap: true, render: q => q.name },
    { key: "targets", header: "Firewalls", wrap: true, render: q => capped(q.input.targets ?? [], 3) },
    { key: "ports", header: "Ports", width: 180, wrap: true, render: q => q.input.ports?.length ? q.input.ports.join(", ") : "every port" },
    { key: "updated", header: "Saved", width: 150, wrap: true, render: q => formatStamp(q.updatedAt) },
    { key: "do", header: "", width: 240, wrap: true, render: q => !data.canRun ? "Read only" : retiring === q.queryId
      ? <>
          <M3Button emphasis="tonal" onClick={() => retire(q.queryId)} disabled={busy}>Retire it</M3Button>
          <M3Button emphasis="text" onClick={() => setRetiring(null)}>Keep</M3Button>
        </>
      : <>
          <M3Button emphasis="tonal" disabled={busy || !ready} onClick={() => start(requestOf(type, formOf(q.input)), q.name)}>Run</M3Button>
          <M3Button emphasis="text" onClick={() => { setForm(formOf(q.input)); setEditing(q.queryId); setName(q.name); }}>Edit</M3Button>
          <M3Button emphasis="text" onClick={() => setRetiring(q.queryId)}>Retire</M3Button>
        </> },
  ];
  const runColumns: DataColumn<RuleQueryRun>[] = [
    { key: "asked", header: "Asked", width: 160, wrap: true, render: r => formatStamp(r.requestedAt) },
    { key: "targets", header: "Firewalls", wrap: true, render: r => capped(r.input.targets ?? [], 3) },
    { key: "state", header: "State", width: 110, render: r => r.state },
    { key: "read", header: "Read", width: 180, wrap: true, render: r =>
      `${r.firewallsRead} of ${r.firewallsTotal}${r.firewallsNotRead ? ` · ${r.firewallsNotRead} NOT READ` : ""}` },
    { key: "do", header: "", width: 110, render: r =>
      <M3Button emphasis="text" onClick={() => setOpen({ runId: r.runId, title: `${title}, ${formatStamp(r.requestedAt)}` })}>Results</M3Button> },
  ];

  return (
    <Stack spacing={1.5} component="section" aria-label={title} sx={{ minWidth: 0 }}>
      {!data.enabled && <StatePanel variant="not_evaluated" title="The Tufin connection is not set up"
        body="A Security Admin switches it on; until then nothing can be asked."
        action={<M3Button emphasis="outlined" href={SETTINGS_HREF}>Open Tufin integration</M3Button>} />}
      {!data.canRun && <Alert severity="info">Running and saving queries needs an operating role; this view only reads.</Alert>}
      {saved.length > 0 && <DataTable ariaLabel="Saved queries" columns={savedColumns} rows={saved} rowKey={q => q.queryId} />}

      <FirewallPicker value={form.targets} onChange={targets => set({ targets })} canRun={ready} pollMs={pollMs}
        listRun={data.runs.find(r => r.type === "DEVICES")} onListRead={list.refresh} />
      {internet && <>
        <TextField label="Own public networks" value={form.publicNetworks} onChange={e => set({ publicNetworks: e.target.value })}
          multiline minRows={2} maxRows={8} fullWidth helperText="IPv4 addresses or networks in CIDR form, one per line." />
        <FormControlLabel label="Also the networks on each firewall's own interfaces" control={<Checkbox size="small"
          checked={form.includeInterfaceNetworks} onChange={e => set({ includeInterfaceNetworks: e.target.checked })} />} />
      </>}
      {type === "BY_ADDRESS" && <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
        <Box sx={{ flex: "1 1 320px", minWidth: 0 }}>
          <TextField label="Source addresses" value={form.sources} onChange={e => set({ sources: e.target.value })} multiline minRows={2}
            maxRows={8} fullWidth disabled={form.sourceAnyOnly} />
          <FormControlLabel label="Only rules with any as source" control={<Checkbox size="small" checked={form.sourceAnyOnly}
            onChange={e => set({ sourceAnyOnly: e.target.checked })} />} />
        </Box>
        <Box sx={{ flex: "1 1 320px", minWidth: 0 }}>
          <TextField label="Destination addresses" value={form.destinations} onChange={e => set({ destinations: e.target.value })}
            multiline minRows={2} maxRows={8} fullWidth disabled={form.destinationAnyOnly} />
          <FormControlLabel label="Only rules with any as destination" control={<Checkbox size="small" checked={form.destinationAnyOnly}
            onChange={e => set({ destinationAnyOnly: e.target.checked })} />} />
        </Box>
      </Stack>}
      <TextField label="Ports" value={form.ports} onChange={e => set({ ports: e.target.value })} fullWidth size="small"
        helperText="443, tcp:443, udp:53 or tcp:8000-8100, separated by commas. Empty: every port." />
      <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap>
        {type === "ANY_ANY" && <FormControlLabel label="Only rules with any service" control={<Checkbox size="small"
          checked={form.serviceAnyOnly} onChange={e => set({ serviceAnyOnly: e.target.checked })} />} />}
        <FormControlLabel label="Leave out user rules" control={<Checkbox size="small" checked={form.leaveOutUserRules}
          onChange={e => set({ leaveOutUserRules: e.target.checked })} />} />
      </Stack>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <M3Button emphasis="filled" disabled={!ready || busy || !complete}
          onClick={() => start(request, saved.find(q => q.queryId === editing)?.name ?? title)}>Run</M3Button>
        <TextField label="Save under a name" size="small" value={name} onChange={e => setName(e.target.value)}
          inputProps={{ maxLength: 80 }} sx={{ minWidth: 260 }} />
        <M3Button emphasis="tonal" disabled={!data.canRun || busy || !complete || !name.trim()} onClick={() => save(editing)}>
          {editing ? "Save changes" : "Save query"}</M3Button>
        {editing && <M3Button emphasis="text" disabled={!data.canRun || busy || !complete || !name.trim()} onClick={() => save(null)}>
          Save as new</M3Button>}
        <M3Button emphasis="text" onClick={clear}>Clear form</M3Button>
      </Stack>
      {failure && <Alert severity="error">{failure}</Alert>}
      {notes.map(w => <Alert key={w} severity="warning">{warningWords(w)}</Alert>)}
      {runs.length > 0 && <DataTable ariaLabel="Earlier runs" columns={runColumns} rows={runs.slice(0, RECENT)} rowKey={r => r.runId}
        footer={runs.length > RECENT ? <Typography variant="caption">+{runs.length - RECENT} more runs</Typography> : undefined} />}
      {open && <RuleQueryRunView key={open.runId} runId={open.runId} title={open.title} canRun={ready} rawAllowed={rawAllowed}
        onChanged={list.refresh} pollMs={pollMs} />}
    </Stack>
  );
}
