import { useEffect, useRef, useState } from "react";
import { Alert, Box, Stack, TextField, Typography } from "@mui/material";

import {
  createAccessQuery, getAccessList, retireAccessQuery, startAccessRun, updateAccessQuery, type AccessList, type AccessQuery,
  type AccessQueryInput,
} from "../../../modules/reporting/accessPathApi";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { formatStamp } from "../../../ui-kit/time";
import { useFetchOnMount } from "../../../ui-kit/useFetchOnMount";
import { AccessRunView } from "./AccessRunView";
import { SETTINGS_HREF, accessError, badLineText, parseAddresses, parseService, queryLines, running, serviceWords } from "./accessModel";

const RECENT = 5;

interface OpenRun {
  readonly runId: string;
  readonly queryId: string;
  readonly title: string;
}

interface Draft {
  /** Null: a new query. */
  readonly queryId: string | null;
  /** True: a query of pasted lines, edited as lines. */
  readonly byLines: boolean;
  readonly name: string;
  readonly sources: string;
  readonly destinations: string;
  readonly service: string;
  readonly lines: string;
}

const NEW_DRAFT: Draft = { queryId: null, byLines: false, name: "", sources: "", destinations: "", service: "any", lines: "" };

function draftOf(query: AccessQuery): Draft {
  return {
    queryId: query.queryId, byLines: query.accesses.length > 0, name: query.name, sources: query.sources.join("\n"),
    destinations: query.destinations.join("\n"), service: serviceWords(query.service), lines: queryLines(query),
  };
}

function unreadableText(lines: readonly number[]): string {
  return `Not read, so not asked: line ${lines.slice(0, 20).join(", ")}${lines.length > 20 ? ` +${lines.length - 20} more` : ""}.`;
}

/**
 * The access check: paste access lines and ask Tufin; saving the query under a name is optional and comes after. Saved
 * queries of source and destination lists can be run again.
 */
export function AccessCheck({ rawAllowed, pollMs }: { readonly rawAllowed: boolean; readonly pollMs?: number }) {
  const list = useFetchOnMount<AccessList>(getAccessList, accessError);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const [unread, setUnread] = useState<readonly number[]>([]);
  const [open, setOpen] = useState<OpenRun | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [saveName, setSaveName] = useState("");
  const [retiring, setRetiring] = useState<string | null>(null);
  // The pasted text of the check just asked, so saving it keeps what was typed.
  const asked = useRef<{ queryId: string; text: string } | null>(null);
  const resumed = useRef(false);

  const data = list.data;
  // A run that is still going is opened again when the page is read, so leaving the page loses nothing.
  useEffect(() => {
    if (!data || resumed.current) return;
    resumed.current = true;
    const going = data.queries.find(q => q.latestRun && running(q.latestRun));
    if (going?.latestRun) setOpen(current => current ?? { runId: going.latestRun!.runId, queryId: going.queryId, title: going.name });
  }, [data]);

  if (list.error && !data) {
    return isRestricted(list.rawError)
      ? <RestrictedPanel area="Tufin query" nextStep="It needs read access to both policy and path analysis." />
      : <StatePanel variant="error" title="The access check could not be read" body={list.error}
          action={<M3Button emphasis="text" onClick={list.refresh}>Retry</M3Button>} />;
  }
  if (!data) return <Typography>Reading the access check…</Typography>;

  const ready = data.canRun && data.enabled;
  const saved = data.queries.filter(q => q.saved);
  const recent = data.queries.filter(q => !q.saved);
  const openQuery = open ? data.queries.find(q => q.queryId === open.queryId) : undefined;

  const run = async (queryId: string, title: string) => {
    setBusy(true); setFailure(null);
    try {
      const started = (await startAccessRun(queryId)).run;
      setOpen({ runId: started.runId, queryId, title });
      list.refresh();
    } catch (e) { setFailure(accessError(e)); } finally { setBusy(false); }
  };

  const ask = async () => {
    setBusy(true); setFailure(null); setUnread([]); setSaveName("");
    try {
      const name = `Check ${new Date().toISOString().slice(0, 16).replace("T", " ")}`;
      const query = (await createAccessQuery({ name, lines: text, save: false })).query;
      setUnread(query.unreadableLines);
      asked.current = { queryId: query.queryId, text };
      const started = (await startAccessRun(query.queryId)).run;
      setOpen({ runId: started.runId, queryId: query.queryId, title: query.name });
      list.refresh();
    } catch (e) { setFailure(accessError(e)); } finally { setBusy(false); }
  };

  const saveCheck = async (query: AccessQuery) => {
    setBusy(true); setFailure(null);
    try {
      const lines = asked.current?.queryId === query.queryId ? asked.current.text : queryLines(query);
      const stored = (await updateAccessQuery(query.queryId, { name: saveName.trim(), lines })).query;
      setOpen(current => current && current.queryId === query.queryId ? { ...current, title: stored.name } : current);
      setSaveName("");
      list.refresh();
    } catch (e) { setFailure(accessError(e)); } finally { setBusy(false); }
  };

  const retire = async (queryId: string) => {
    setBusy(true); setFailure(null);
    try {
      await retireAccessQuery(queryId);
      setRetiring(null);
      if (open?.queryId === queryId) setOpen(null);
      list.refresh();
    } catch (e) { setFailure(accessError(e)); } finally { setBusy(false); }
  };

  const openLast = (q: AccessQuery) => { if (q.latestRun) setOpen({ runId: q.latestRun.runId, queryId: q.queryId, title: q.name }); };

  const columns: DataColumn<AccessQuery>[] = [
    { key: "name", header: "Name", wrap: true, render: q => q.name },
    { key: "size", header: "Addresses", width: 150, wrap: true, render: q => q.accesses.length > 0
      ? `${q.accesses.length} access lines` : `${q.sources.length} sources, ${q.destinations.length} destinations` },
    { key: "service", header: "Service", width: 96, wrap: true, render: q => serviceWords(q.service) },
    { key: "run", header: "Last run", width: 150, wrap: true, render: q => q.latestRun
      ? `${formatStamp(q.latestRun.requestedAt)} · ${q.latestRun.state}` : "Not run" },
    { key: "counts", header: "Pairs of the last run", width: 190, wrap: true, render: q => q.latestRun
      ? `${q.latestRun.verdicts.BLOCKED ?? 0} blocked · ${q.latestRun.verdicts.OPEN_ROUTE ?? 0} open · ${q.latestRun.verdicts.NO_ROUTE ?? 0} no route · ${q.latestRun.verdicts.UNKNOWN ?? 0} unknown`
      : "No result" },
    { key: "actions", header: "Actions", width: 250, wrap: true, render: q => (
      <Stack direction="row" flexWrap="wrap" useFlexGap>
        {q.latestRun && <M3Button emphasis="text" onClick={() => openLast(q)}>Results</M3Button>}
        {data.canRun && <>
          <M3Button emphasis="text" disabled={busy || !data.enabled} onClick={() => run(q.queryId, q.name)}>Run</M3Button>
          <M3Button emphasis="text" onClick={() => setDraft(draftOf(q))}>Edit</M3Button>
          {retiring === q.queryId
            ? <M3Button emphasis="text" disabled={busy} onClick={() => retire(q.queryId)}>Confirm retire</M3Button>
            : <M3Button emphasis="text" onClick={() => setRetiring(q.queryId)}>Retire</M3Button>}
        </>}
      </Stack>) },
  ];

  return (
    <Stack spacing={2} sx={{ minWidth: 0 }}>
      {!data.enabled && <StatePanel variant="not_evaluated" title="The Tufin connection is not set up"
        body="Nothing can be asked until it is. Stored results can still be read."
        nextStep="A Security Administrator sets it up and switches it on."
        action={<M3Button emphasis="tonal" href={SETTINGS_HREF}>Open Tufin integration</M3Button>} />}

      <Box component="section" aria-label="Check with Tufin">
        <Typography variant="h6" component="h3">Check with Tufin</Typography>
        <Typography variant="body2">One access per line: source, destination, TCP or UDP and port.</Typography>
        <TextField label="Access lines" multiline minRows={4} maxRows={16} fullWidth value={text} onChange={e => setText(e.target.value)}
          placeholder={"192.0.2.10 198.51.100.20 TCP 443\n192.0.2.11 198.51.100.20 UDP 53"} sx={{ mt: 1 }} InputProps={{ sx: { fontFamily: "monospace" } }} />
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mt: 1 }}>
          <M3Button emphasis="filled" disabled={!ready || busy || text.trim() === ""} onClick={ask}>Ask</M3Button>
          {!data.canRun && <Typography variant="caption">Asking needs the Security Administrator or Operation Administrator role; this view only reads.</Typography>}
          {busy && <Typography variant="caption" role="status">Working…</Typography>}
        </Stack>
      </Box>
      {failure && <Alert severity="error">{failure}</Alert>}
      {unread.length > 0 && <Alert severity="warning">{unreadableText(unread)}</Alert>}

      {open && <Box component="section" aria-label="Result">
        <AccessRunView key={open.runId} runId={open.runId} title={open.title} canRun={data.canRun} rawAllowed={rawAllowed}
          onChanged={list.refresh} pollMs={pollMs} />
        {openQuery && openQuery.unreadableLines.length > 0 && unread.length === 0
          && <Alert severity="warning" sx={{ mt: 1 }}>{unreadableText(openQuery.unreadableLines)}</Alert>}
        {openQuery && !openQuery.saved && data.canRun && <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mt: 1 }}>
          <TextField label="Save under a name" size="small" value={saveName} onChange={e => setSaveName(e.target.value)}
            inputProps={{ maxLength: 80 }} sx={{ minWidth: 280 }} />
          <M3Button emphasis="tonal" disabled={busy || saveName.trim() === ""} onClick={() => saveCheck(openQuery)}>Save query</M3Button>
        </Stack>}
      </Box>}

      {recent.length > 0 && <Box component="section" aria-label="Recent checks">
        <Typography variant="subtitle1" component="h3">Recent checks (not saved)</Typography>
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
          {recent.slice(0, RECENT).map(q => <M3Button key={q.queryId} emphasis="outlined" disabled={!q.latestRun} onClick={() => openLast(q)}>{q.name}</M3Button>)}
          {recent.length > RECENT && <Typography variant="caption">+{recent.length - RECENT} more</Typography>}
        </Stack>
      </Box>}

      <Box component="section" aria-label="Saved queries">
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap sx={{ mb: 1 }}>
          <Typography variant="h6" component="h3">Saved queries</Typography>
          {data.canRun && <M3Button emphasis="tonal" onClick={() => setDraft(NEW_DRAFT)}>New query</M3Button>}
          <M3Button emphasis="text" onClick={list.refresh}>Refresh</M3Button>
        </Stack>
        {list.error && <Alert severity="warning" sx={{ mb: 1 }}>The last read failed, so this list may be old: {list.error}</Alert>}
        {draft && <QueryForm key={draft.queryId ?? "new"} draft={draft} limits={data.limits} onClose={() => setDraft(null)}
          onSaved={() => { setDraft(null); list.refresh(); }} />}
        <DataTable ariaLabel="Saved queries" columns={columns} rows={saved} rowKey={q => q.queryId}
          emptyText="No query is saved yet. A check above can be saved under a name, or start with New query." />
      </Box>
    </Stack>
  );
}

function QueryForm({ draft, limits, onClose, onSaved }: {
  readonly draft: Draft; readonly limits: AccessList["limits"]; readonly onClose: () => void; readonly onSaved: () => void;
}) {
  const [value, setValue] = useState(draft);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const change = (next: Partial<Draft>) => setValue(v => ({ ...v, ...next }));
  const sources = parseAddresses(value.sources);
  const destinations = parseAddresses(value.destinations);
  const service = parseService(value.service);
  const pairs = sources.addresses.length * destinations.addresses.length;
  const problems: string[] = [];
  if (!value.byLines) {
    if (sources.bad.length > 0) problems.push(badLineText("Sources", sources.bad));
    if (destinations.bad.length > 0) problems.push(badLineText("Destinations", destinations.bad));
    if (service === null) problems.push("The service is any, TCP and a port, or UDP and a port.");
  }
  const complete = value.name.trim() !== "" && (value.byLines ? value.lines.trim() !== ""
    : sources.addresses.length > 0 && destinations.addresses.length > 0);
  const tooMany = !value.byLines && (sources.addresses.length > limits.sources || destinations.addresses.length > limits.destinations
    || pairs > limits.pairs);

  const save = async () => {
    setBusy(true); setFailure(null);
    const input: AccessQueryInput = value.byLines ? { name: value.name.trim(), lines: value.lines }
      : { name: value.name.trim(), sources: sources.addresses, destinations: destinations.addresses, service: service ?? "any" };
    try {
      if (value.queryId) await updateAccessQuery(value.queryId, input);
      else await createAccessQuery(input);
      onSaved();
    } catch (e) { setFailure(accessError(e)); setBusy(false); }
  };

  return (
    <Stack spacing={1} data-query-form sx={{ mb: 2 }}>
      <Typography variant="subtitle1">{value.queryId ? "Edit query" : "New query"}</Typography>
      <TextField label="Name" size="small" value={value.name} onChange={e => change({ name: e.target.value })} inputProps={{ maxLength: 80 }} />
      {value.byLines
        ? <TextField label="Access lines" multiline minRows={4} maxRows={16} value={value.lines} onChange={e => change({ lines: e.target.value })} />
        : <>
            <Stack direction={{ xs: "column", md: "row" }} spacing={1}>
              <TextField label="Sources" multiline minRows={4} maxRows={12} fullWidth value={value.sources}
                onChange={e => change({ sources: e.target.value })} helperText="One IPv4 address per line; commas, spaces and semicolons work too." />
              <TextField label="Destinations" multiline minRows={4} maxRows={12} fullWidth value={value.destinations}
                onChange={e => change({ destinations: e.target.value })} helperText="One IPv4 address per line." />
            </Stack>
            <TextField label="Service" size="small" value={value.service} onChange={e => change({ service: e.target.value })}
              helperText="any, TCP 443 or UDP 53" sx={{ maxWidth: 260 }} />
            <Typography variant="body2" data-pair-count>
              Sources: {sources.addresses.length} · destinations: {destinations.addresses.length} · pairs: {pairs} (duplicates removed)
            </Typography>
          </>}
      {problems.map(p => <Alert key={p} severity="error">{p}</Alert>)}
      {tooMany && <Alert severity="warning">A query takes at most {limits.sources} sources, {limits.destinations} destinations and {limits.pairs} pairs.</Alert>}
      {failure && <Alert severity="error">{failure}</Alert>}
      <Stack direction="row" spacing={1}>
        <M3Button emphasis="filled" disabled={busy || !complete || problems.length > 0} onClick={save}>Save</M3Button>
        <M3Button emphasis="text" onClick={onClose}>Close</M3Button>
      </Stack>
    </Stack>
  );
}
