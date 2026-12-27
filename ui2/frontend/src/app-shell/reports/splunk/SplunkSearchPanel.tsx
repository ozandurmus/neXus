import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import {
  Alert, Box, MenuItem, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TableSortLabel, TextField,
  Typography,
} from "@mui/material";

import { responsesAreMasked, type ApiError } from "../../../auth/apiClient";
import {
  cancelSplunkRun, getSplunkRun, getSplunkSearch, splunkCsvHref, startSplunkSearch,
  type SplunkPeriod, type SplunkRun, type SplunkSort,
} from "../../../auth/splunkSearchApi";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, isRestricted } from "../../../ui-kit/States";

const PERIODS: readonly { readonly id: SplunkPeriod; readonly label: string }[] = [
  { id: "24h", label: "Last 24 hours" },
  { id: "7d", label: "Last 7 days" },
  { id: "31d", label: "Last 31 days" },
  { id: "93d", label: "Last 93 days" },
  { id: "range", label: "From / to" },
];

export const SPLUNK_EXAMPLES: readonly { readonly title: string; readonly search: string }[] = [
  {
    title: "Traffic of one Check Point rule by UID",
    search: 'index=checkpoint sourcetype=cp_log rule_uid="<UID>" action=allowed (proto=6 OR proto=17) | bin _time span=1d '
      + "| stats count by _time src dest dest_port proto rule_uid action | eval time=floor(_time) "
      + "| table time src dest dest_port proto rule_uid action count",
  },
  {
    title: "Busiest destinations of a rule",
    search: 'index=checkpoint sourcetype=cp_log rule_uid="<UID>" action=allowed | stats count by dest dest_port proto '
      + "| sort - count | head 20",
  },
  {
    title: "Fields of the last 100 records",
    search: "index=checkpoint sourcetype=cp_log | head 100 | fieldsummary | table field count distinct_count values",
  },
];

const MONOSPACE = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";
const STATE_WORDS = { RUNNING: "Running", DONE: "Done", FAILED: "Failed", CANCELLED: "Cancelled" } as const;
const number = (value: number) => value.toLocaleString("en-US");

function messageOf(err: unknown): string {
  const e = err as ApiError | undefined;
  const message = (e?.body as { message?: unknown } | undefined)?.message;
  return typeof message === "string" && message ? message : `The request failed${e?.status ? ` (status ${e.status})` : ""}.`;
}

/**
 * The "Splunk search" tab of Reports (PO 2026-12-27): a search the person writes, sent read-only to Splunk, with its result
 * as a table and a CSV download. The server decides who may use it and which commands run.
 */
export function SplunkSearchPanel({ pollMs = 1000 }: { readonly pollMs?: number }) {
  // A masked session is refused on every route of this tab, so none is asked.
  const [restricted, setRestricted] = useState(responsesAreMasked);
  const [ready, setReady] = useState<boolean | null>(null);
  const [search, setSearch] = useState("");
  const [period, setPeriod] = useState<SplunkPeriod>("24h");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [run, setRun] = useState<SplunkRun | null>(null);
  const [sort, setSort] = useState<SplunkSort | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const alive = useRef(true);

  const failed = (err: unknown) => {
    if (!alive.current) return;
    if (isRestricted(err)) setRestricted(true);
    else setError(messageOf(err));
  };

  useEffect(() => {
    alive.current = true;
    if (!restricted) {
      getSplunkSearch().then(current => {
        if (!alive.current) return;
        setReady(current.ready);
        if (current.run) {
          setRun(current.run);
          setSearch(typed => typed || current.run!.search);
        }
      }, failed);
    }
    return () => { alive.current = false; };
  }, []);

  // Ask for the state until the search has ended.
  const runningId = run?.state === "RUNNING" ? run.id : null;
  useEffect(() => {
    if (!runningId) return undefined;
    let timer: ReturnType<typeof setTimeout>;
    let stopped = false;
    let misses = 0;
    const ask = () => {
      getSplunkRun(runningId, null).then(next => {
        if (stopped) return;
        misses = 0;
        setError(null);
        setRun(next);
        if (next.state === "RUNNING") timer = setTimeout(ask, pollMs);
      }, err => {
        if (stopped) return;
        if ((err as ApiError).status === 404) {
          setRun(null);
          failed(err);
          return;
        }
        misses += 1;
        failed(err);
        if (misses < 5) timer = setTimeout(ask, pollMs);
      });
    };
    timer = setTimeout(ask, pollMs);
    return () => { stopped = true; clearTimeout(timer); };
  }, [runningId, pollMs]);

  const running = runningId !== null;
  const rangeMissing = period === "range" && (!from || !to);
  const cannotRun = starting || running || !search.trim() || rangeMissing;

  const start = () => {
    if (cannotRun) return;
    setStarting(true);
    setError(null);
    setSort(null);
    startSplunkSearch({
      search, period,
      ...(period === "range" ? { from: new Date(from).toISOString(), to: new Date(to).toISOString() } : {}),
    }).then(next => { if (alive.current) setRun(next); }, failed)
      .finally(() => { if (alive.current) setStarting(false); });
  };

  const cancel = () => {
    if (run) cancelSplunkRun(run.id).then(next => { if (alive.current) setRun(next); }, failed);
  };

  const sortBy = (column: number) => {
    if (!run) return;
    const next = { column, descending: sort?.column === column && !sort.descending };
    setSort(next);
    getSplunkRun(run.id, next).then(sorted => { if (alive.current) setRun(sorted); }, failed);
  };

  const onKeyDown = (event: KeyboardEvent) => {
    if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) {
      event.preventDefault();
      start();
    }
  };

  if (restricted) return <RestrictedPanel area="Splunk search" role="Security Admin" />;
  if (ready === null) {
    return error ? <Alert severity="error">{error}</Alert> : <Typography>Reading the Splunk connection…</Typography>;
  }
  if (!ready && !run) {
    return (
      <Alert severity="info">
        Splunk is not set up or is switched off: <a href="/admin/platform?section=splunk-integration">Administration &gt;
        Notifications and logging &gt; Splunk integration</a>.
      </Alert>
    );
  }
  return (
    <Stack spacing={2} data-splunk-search sx={{ minWidth: 0 }}>
      <TextField label="Splunk search" value={search} onChange={e => setSearch(e.target.value)} onKeyDown={onKeyDown}
        multiline minRows={5} maxRows={20} fullWidth
        helperText="Read-only commands only. Ctrl+Enter or Cmd+Enter runs it."
        inputProps={{ style: { fontFamily: MONOSPACE }, spellCheck: false }} />
      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
        <Typography variant="body2">Examples:</Typography>
        {SPLUNK_EXAMPLES.map(example => (
          <M3Button key={example.title} emphasis="text" onClick={() => setSearch(example.search)}>{example.title}</M3Button>
        ))}
      </Stack>
      <Stack direction="row" spacing={2} flexWrap="wrap" useFlexGap alignItems="center">
        <TextField select size="small" label="Period" value={period} sx={{ minWidth: 180 }}
          onChange={e => setPeriod(e.target.value as SplunkPeriod)}>
          {PERIODS.map(p => <MenuItem key={p.id} value={p.id}>{p.label}</MenuItem>)}
        </TextField>
        {period === "range" && <>
          <TextField type="datetime-local" size="small" label="From" value={from} onChange={e => setFrom(e.target.value)}
            InputLabelProps={{ shrink: true }} />
          <TextField type="datetime-local" size="small" label="To" value={to} onChange={e => setTo(e.target.value)}
            InputLabelProps={{ shrink: true }} />
        </>}
        <M3Button emphasis="filled" disabled={cannotRun} onClick={start}>Run</M3Button>
        {running && <M3Button emphasis="outlined" onClick={cancel}>Cancel</M3Button>}
        {run && <Typography variant="body2" role="status" data-splunk-state>
          {STATE_WORDS[run.state]} · {number(run.elapsedSeconds)} s
        </Typography>}
      </Stack>
      {/\b(earliest|latest)\s*=/i.test(search) && (
        <Alert severity="info">The search names its own time (earliest or latest); Splunk uses that instead of the period.</Alert>
      )}
      {error && <Alert severity="error">{error}</Alert>}
      {run?.state === "FAILED" && <Alert severity="error">{run.message ?? "The search failed."}</Alert>}
      {run?.state === "DONE" && <Result run={run} sort={sort} onSort={sortBy} />}
    </Stack>
  );
}

function Result({ run, sort, onSort }: {
  readonly run: SplunkRun; readonly sort: SplunkSort | null; readonly onSort: (column: number) => void;
}) {
  const columns = run.columns ?? [];
  const rows = run.rows ?? [];
  const total = run.totalRows ?? rows.length;
  return (
    <Stack spacing={1} sx={{ minWidth: 0 }}>
      {(run.notes ?? []).map(note => (
        <Alert key={note} severity={run.whole ? "info" : "warning"}>{note}</Alert>
      ))}
      <Stack direction="row" spacing={2} alignItems="center">
        <Typography variant="body2">{number(total)} {total === 1 ? "row" : "rows"}{run.whole ? "" : " read, not provably all"}</Typography>
        {columns.length > 0 && <a href={splunkCsvHref(run.id)} download>Download CSV</a>}
      </Stack>
      {columns.length === 0 ? <Typography variant="body2">The search returned no rows.</Typography> : (
        <TableContainer sx={{ maxHeight: "70vh" }}>
          <Table size="small" stickyHeader aria-label="Splunk search result">
            <TableHead>
              <TableRow>
                {columns.map((column, i) => (
                  <TableCell key={i} sortDirection={sort?.column === i ? (sort.descending ? "desc" : "asc") : false}>
                    <TableSortLabel active={sort?.column === i} direction={sort?.column === i && sort.descending ? "desc" : "asc"}
                      onClick={() => onSort(i)}>{column}</TableSortLabel>
                  </TableCell>
                ))}
              </TableRow>
            </TableHead>
            <TableBody>
              {rows.map((row, r) => (
                <TableRow key={r}>
                  {row.map((cell, c) => (
                    <TableCell key={c} sx={{ fontFamily: MONOSPACE, whiteSpace: "pre-wrap", wordBreak: "break-word", maxWidth: 520,
                      verticalAlign: "top" }}>{cell}</TableCell>
                  ))}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </TableContainer>
      )}
      {total > rows.length && <Box><Typography variant="body2">+{number(total - rows.length)} more rows; Download CSV has all of them.</Typography></Box>}
    </Stack>
  );
}
