import { useCallback, useEffect, useRef, useState } from "react";
import { Alert, Box, IconButton, LinearProgress, MenuItem, Stack, TextField, Typography } from "@mui/material";

import { cancelAccessRun, getAccessPairs, getAccessRun, startAccessRun, type AccessPair, type AccessRun } from "../../../modules/reporting/accessPathApi";
import { generateReport, getReportRun, reportDownloadHref, type ReportFormat, type ReportProjection } from "../../../modules/reporting/api";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { Icon } from "../../../ui-kit/Icon";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { StatePanel } from "../../../ui-kit/States";
import { StatStrip } from "../../../ui-kit/StatStrip";
import { formatStamp } from "../../../ui-kit/time";
import {
  NO_FILTER, RESULT_TONES, RESULT_WORDS, accessError, blockerWords, blockingRuleWords, filterPairs, firewallsOf, noteOf, resultOf,
  resumable, running, serviceWords, type PairFilter, type ResultKey,
} from "./accessModel";
import { PairDetail } from "./PairDetail";

const POLL_MS = 3000;
const PAGE = 25;
const EXPORT_FORMATS: readonly ReportFormat[] = ["XLSX", "CSV", "PDF"];
const RESULTS: readonly ResultKey[] = ["BLOCKED", "OPEN_ROUTE", "NO_ROUTE", "UNKNOWN", "FAILED", "NOT_ASKED"];

/**
 * One run: its progress while the worker asks Tufin, and its stored result. The run goes on when the page is left; opening
 * it again reads it where it is.
 */
export function AccessRunView({ runId, title, canRun, rawAllowed, onChanged, pollMs = POLL_MS }: {
  readonly runId: string; readonly title: string; readonly canRun: boolean; readonly rawAllowed: boolean;
  /** The run ended, was cancelled or was resumed: the lists above read again. */
  readonly onChanged: () => void; readonly pollMs?: number;
}) {
  const [run, setRun] = useState<AccessRun | null>(null);
  const [pairs, setPairs] = useState<readonly AccessPair[] | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [actionFailure, setActionFailure] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const [filter, setFilter] = useState<PairFilter>(NO_FILTER);
  const [offset, setOffset] = useState(0);
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set());
  // Pages already read; a page is read again only while it can still change.
  const pages = useRef(new Map<number, readonly AccessPair[]>());
  const wasRunning = useRef(false);
  const changed = useRef(onChanged);
  changed.current = onChanged;

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const load = async () => {
      try {
        const next = (await getAccessRun(runId)).run;
        if (!active) return;
        setRun(next);
        for (let page = 0; page * 10 < next.pairsTotal; page++) {
          const cached = pages.current.get(page);
          if (cached && cached.every(p => p.state !== "PENDING")) continue;
          if (cached && running(next) && page * 10 > next.pairsDone) continue;
          const read = await getAccessPairs(runId, page);
          if (!active) return;
          pages.current.set(page, read.pairs);
          setPairs([...pages.current.entries()].sort((a, b) => a[0] - b[0]).flatMap(entry => entry[1]));
        }
        setPairs([...pages.current.entries()].sort((a, b) => a[0] - b[0]).flatMap(entry => entry[1]));
        setFailure(null);
        if (running(next)) {
          wasRunning.current = true;
          timer = setTimeout(load, pollMs);
        } else if (wasRunning.current) {
          wasRunning.current = false;
          changed.current();
        }
      } catch (e) {
        if (!active) return;
        setFailure(accessError(e));
      }
    };
    void load();
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [runId, generation, pollMs]);

  const reload = useCallback(() => setGeneration(g => g + 1), []);

  const cancel = async () => {
    setActionFailure(null);
    try { await cancelAccessRun(runId); reload(); changed.current(); } catch (e) { setActionFailure(accessError(e)); }
  };
  const resume = async () => {
    if (!run) return;
    setActionFailure(null);
    try {
      await startAccessRun(run.queryId, run.runId);
      pages.current.clear();
      reload(); changed.current();
    } catch (e) { setActionFailure(accessError(e)); }
  };
  const toggle = (pairNo: number) => setOpen(current => {
    const next = new Set(current);
    if (!next.delete(pairNo)) next.add(pairNo);
    return next;
  });
  const narrow = (next: Partial<PairFilter>) => { setFilter(f => ({ ...f, ...next })); setOffset(0); };

  if (failure && !run) return <StatePanel variant="error" title="The run could not be read" body={failure}
    action={<M3Button emphasis="text" onClick={reload}>Retry</M3Button>} />;
  if (!run) return <Typography>Reading the run…</Typography>;

  const all = pairs ?? [];
  const shown = filterPairs(all, filter);
  const firewalls = [...new Set(all.flatMap(firewallsOf))].sort();
  const rows = shown.slice(offset, offset + PAGE);
  const count = (key: ResultKey) => all.filter(p => resultOf(p) === key).length;
  const tile = (label: string, key: ResultKey, value: number) => ({
    label, value, onLinkClick: () => narrow({ result: filter.result === key ? "" : key }),
    linkLabel: filter.result === key ? "Clear" : "Show",
  });

  const columns: DataColumn<AccessPair>[] = [
    { key: "open", header: "", width: 40, render: p => (
      <IconButton size="small" aria-label={`${open.has(p.pairNo) ? "Hide" : "Show"} rules of pair ${p.pairNo}`} aria-expanded={open.has(p.pairNo)}
        onClick={() => toggle(p.pairNo)}>
        <Icon name={open.has(p.pairNo) ? "collapse" : "expand"} size={16} />
      </IconButton>) },
    { key: "result", header: "Result", width: 104, render: p => <StatusChip dense tone={RESULT_TONES[resultOf(p)]} label={RESULT_WORDS[resultOf(p)]} /> },
    { key: "source", header: "Source", width: 128, mono: true, wrap: true, render: p => p.sourceIp },
    { key: "destination", header: "Destination", width: 128, mono: true, wrap: true, render: p => p.destinationIp },
    { key: "service", header: "Service", width: 92, wrap: true, render: p => serviceWords(p.service) },
    { key: "firewall", header: "Blocking firewall", width: 150, wrap: true, render: blockerWords },
    { key: "rule", header: "Blocking rule", wrap: true, render: blockingRuleWords },
    { key: "note", header: "Note", wrap: true, render: noteOf },
  ];

  return (
    <Stack spacing={1.5} data-access-run={run.runId} sx={{ minWidth: 0 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="h6" component="h3" sx={{ overflowWrap: "anywhere" }}>{title}</Typography>
        <StatusChip dense tone={run.state === "DONE" ? "neutral" : run.state === "FAILED" ? "bad" : "warn"} label={run.state} />
      </Stack>
      <Typography variant="body2" data-run-source>
        Source: Tufin, read {run.readAt === null ? "not yet (UNKNOWN)"
          : run.firstReadAt && run.firstReadAt !== run.readAt ? `${formatStamp(run.firstReadAt)} to ${formatStamp(run.readAt)}` : formatStamp(run.readAt)}
        {" · "}Failed pairs: {run.pairsFailed} of {run.pairsTotal}
        {" · "}Excluded user rules: {run.excludedUserRules}
        {run.ciscoListsIgnored > 0 ? ` · Cisco rule lists of other interfaces left out: ${run.ciscoListsIgnored}` : ""}
      </Typography>
      {running(run) && <Box data-run-progress>
        <Typography variant="body2">{run.pairsDone} of {run.pairsTotal} pairs{run.cancelRequested ? " · cancelling" : run.state === "QUEUED" ? " · waiting to start" : ""}</Typography>
        <LinearProgress variant="determinate" aria-label="Run progress" value={run.pairsTotal ? (100 * run.pairsDone) / run.pairsTotal : 0} sx={{ my: 0.5 }} />
        <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
          <Typography variant="caption">A large run takes minutes. It goes on if you leave this page.</Typography>
          {canRun && <M3Button emphasis="outlined" onClick={cancel} disabled={run.cancelRequested}>Cancel run</M3Button>}
        </Stack>
      </Box>}
      {run.state === "FAILED" && <Alert severity="error">The run failed{run.failureCode ? `: ${run.failureCode}` : ""}. {run.pairsDone} of {run.pairsTotal} pairs were asked.</Alert>}
      {run.state === "CANCELLED" && <Alert severity="info">Cancelled after {run.pairsDone} of {run.pairsTotal} pairs.</Alert>}
      {canRun && resumable(run) && <Box><M3Button emphasis="tonal" onClick={resume}>Ask the remaining pairs</M3Button></Box>}
      {actionFailure && <Alert severity="error">{actionFailure}</Alert>}
      {failure && <Alert severity="warning">The last read failed, so this may be old: {failure}
        {" "}<M3Button emphasis="text" onClick={reload}>Retry</M3Button></Alert>}
      {pairs === null ? <Typography>Reading the pairs…</Typography> : <>
        <StatStrip ariaLabel="Pairs by result" cells={[
          tile("Blocked", "BLOCKED", count("BLOCKED")), tile("Open", "OPEN_ROUTE", count("OPEN_ROUTE")),
          tile("No route", "NO_ROUTE", count("NO_ROUTE")), tile("Unknown", "UNKNOWN", count("UNKNOWN")),
          tile("Failed", "FAILED", count("FAILED")),
        ]} />
        <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap>
          <TextField label="Source" size="small" value={filter.source} onChange={e => narrow({ source: e.target.value })} />
          <TextField label="Destination" size="small" value={filter.destination} onChange={e => narrow({ destination: e.target.value })} />
          <TextField label="Result" select size="small" value={filter.result} sx={{ minWidth: 140 }}
            onChange={e => narrow({ result: e.target.value as PairFilter["result"] })}>
            <MenuItem value="">All</MenuItem>
            {RESULTS.map(r => <MenuItem key={r} value={r}>{RESULT_WORDS[r]}</MenuItem>)}
          </TextField>
          <TextField label="Firewall" select size="small" value={filter.firewall} sx={{ minWidth: 180 }}
            onChange={e => narrow({ firewall: e.target.value })}>
            <MenuItem value="">All</MenuItem>
            {firewalls.map(f => <MenuItem key={f} value={f}>{f}</MenuItem>)}
          </TextField>
        </Stack>
        <DataTable ariaLabel="Access check results" columns={columns} rows={rows} rowKey={p => String(p.pairNo)}
          emptyText={all.length === 0 ? "No pair is stored for this run." : "No pair matches the filters."}
          renderExpanded={p => open.has(p.pairNo) ? <PairDetail pair={p} /> : null}
          page={{ offset, size: PAGE, total: shown.length, onPage: setOffset, noun: "pairs" }} />
        <ExportBar runId={run.runId} rawAllowed={rawAllowed} disabled={running(run)} />
      </>}
    </Stack>
  );
}

/** The files go through the Reports pipeline (ACC-01): one masking pass, the stored artefact, the audited download. */
function ExportBar({ runId, rawAllowed, disabled }: { readonly runId: string; readonly rawAllowed: boolean; readonly disabled: boolean }) {
  const [projection, setProjection] = useState<ReportProjection>("MASKED");
  const [state, setState] = useState<{ readonly text: string; readonly error?: boolean; readonly href?: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const alive = useRef(true);
  useEffect(() => { alive.current = true; return () => { alive.current = false; }; }, []);

  const make = async (format: ReportFormat) => {
    setBusy(true); setState({ text: `Building the ${format} file…` });
    try {
      let report = await generateReport({ template_id: "ACC-01", access_run_id: runId, projection: rawAllowed ? projection : "MASKED", format });
      for (let attempt = 0; (report.state === "QUEUED" || report.state === "RUNNING") && attempt < 60 && alive.current; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        report = await getReportRun(report.run_id);
      }
      if (!alive.current) return;
      setState(report.state === "SUCCEEDED" && report.downloadable
        ? { text: `The ${format} file is ready.`, href: reportDownloadHref(report.run_id) }
        : report.state === "FAILED"
          ? { text: `The ${format} file could not be built${report.error_code ? `: ${report.error_code}` : ""}.`, error: true }
          : { text: `The ${format} file is still being built; it will be under Reports, History.` });
    } catch (e) {
      if (alive.current) setState({ text: accessError(e), error: true });
    } finally {
      if (alive.current) setBusy(false);
    }
  };

  return (
    <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap data-export-bar>
      <Typography variant="body2">Export every pair and rule:</Typography>
      {EXPORT_FORMATS.map(f => <M3Button key={f} emphasis="tonal" disabled={busy || disabled} onClick={() => make(f)}>{f}</M3Button>)}
      {rawAllowed
        ? <TextField label="File names and addresses" select size="small" value={projection} sx={{ minWidth: 220 }}
            onChange={e => setProjection(e.target.value as ReportProjection)}>
            <MenuItem value="MASKED">Masked (for sharing)</MenuItem>
            <MenuItem value="RAW">RAW (restricted)</MenuItem>
          </TextField>
        : <Typography variant="caption">Exported files are masked for this account.</Typography>}
      {disabled && <Typography variant="caption">Export is offered when the run has ended.</Typography>}
      {state && <Typography variant="body2" role={state.error ? "alert" : "status"}>{state.text}{" "}
        {state.href && <a href={state.href}>Download</a>}</Typography>}
    </Stack>
  );
}
