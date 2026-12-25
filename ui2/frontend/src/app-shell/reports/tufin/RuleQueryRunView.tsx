import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Alert, Box, Checkbox, FormControlLabel, IconButton, LinearProgress, Link, MenuItem, Stack, TextField, Typography } from "@mui/material";

import {
  cancelRuleQuery, getRuleQueryRows, getRuleQueryRun, type RuleQueryAddress, type RuleQueryFirewall, type RuleQueryMembers,
  type RuleQueryResult, type RuleQueryRow, type RuleQueryRowsFilter, type RuleQueryRows, type RuleQueryType,
} from "../../../modules/reporting/ruleQueryApi";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { Icon } from "../../../ui-kit/Icon";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { StatePanel, Ts } from "../../../ui-kit/States";
import { StatStrip, type StatCell } from "../../../ui-kit/StatStrip";
import { m3 } from "../../../theme/m3Theme";
import { ExportBar } from "./ExportBar";
import {
  GROUP_WORDS, RULE_QUERIES, ZONE_WORDS, askedWords, capped, notJudgedWords, notReadWords, ownNetworkGapWords, publicOnlyWords,
  queryError, warningWords,
} from "./ruleQueryModel";

const POLL_MS = 3000;
const EVERY_ROW: RuleQueryRowsFilter = { firewall: 0, section: "HIT", group: "", nonWeb: false };
const MEMBERS_SHOWN = 50;

/**
 * One run of a ready-made query: progress per firewall while the worker asks Tufin, then the stored result. A firewall that
 * was not read stays named above the tables and the totals say they are without it.
 */
export function RuleQueryRunView({ runId, title, canRun, rawAllowed, onChanged, pollMs = POLL_MS }: {
  readonly runId: string; readonly title: string; readonly canRun: boolean; readonly rawAllowed: boolean;
  /** The run ended or was cancelled: the lists above read again. */
  readonly onChanged: () => void; readonly pollMs?: number;
}) {
  const [result, setResult] = useState<RuleQueryResult | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const [actionFailure, setActionFailure] = useState<string | null>(null);
  const [generation, setGeneration] = useState(0);
  const [filter, setFilter] = useState<RuleQueryRowsFilter>(EVERY_ROW);
  const [page, setPage] = useState(0);
  const [rows, setRows] = useState<RuleQueryRows | null>(null);
  const [rowsFailure, setRowsFailure] = useState<string | null>(null);
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set());
  const wasRunning = useRef(false);
  const changed = useRef(onChanged);
  changed.current = onChanged;

  useEffect(() => {
    let active = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const load = async () => {
      try {
        const next = await getRuleQueryRun(runId);
        if (!active) return;
        setResult(next);
        setFailure(null);
        if (next.run.state === "QUEUED" || next.run.state === "RUNNING") {
          wasRunning.current = true;
          timer = setTimeout(load, pollMs);
        } else if (wasRunning.current) {
          wasRunning.current = false;
          changed.current();
        }
      } catch (e) {
        if (active) setFailure(queryError(e));
      }
    };
    void load();
    return () => { active = false; if (timer) clearTimeout(timer); };
  }, [runId, generation, pollMs]);

  const read = result?.run.firewallsRead;
  const state = result?.run.state;
  useEffect(() => {
    if (state === undefined) return;
    let active = true;
    getRuleQueryRows(runId, filter, page)
      .then(next => { if (active) { setRows(next); setRowsFailure(null); setOpen(new Set()); } })
      .catch(e => { if (active) { setRows(null); setRowsFailure(queryError(e)); } });
    return () => { active = false; };
  }, [runId, filter, page, read, state]);

  const reload = useCallback(() => setGeneration(g => g + 1), []);
  const narrow = (next: Partial<RuleQueryRowsFilter>) => { setFilter(f => ({ ...f, ...next })); setPage(0); setRows(null); };

  if (failure && !result) return <StatePanel variant="error" title="The run could not be read" body={failure}
    action={<M3Button emphasis="text" onClick={reload}>Retry</M3Button>} />;
  if (!result) return <Typography>Reading the run…</Typography>;

  const { run, firewalls } = result;
  const type = run.type as RuleQueryType;
  const groups = RULE_QUERIES[type]?.groups ?? [];
  const going = run.state === "QUEUED" || run.state === "RUNNING";
  const done = firewalls.filter(f => f.state === "DONE");
  const unread = firewalls.filter(f => f.state === "NOT_READ");
  const notJudged = notJudgedWords(type, done.filter(f => f.ownNetworksMissing).length);
  const without = unread.length > 0 ? `without ${unread.length} firewalls` : "";
  const sum = (value: (f: RuleQueryFirewall) => number | null | undefined): number | null => {
    const values = done.map(value);
    return done.length === 0 || values.some(v => v === null || v === undefined) ? null : (values as number[]).reduce((a, v) => a + v, 0);
  };
  const hits = (f: RuleQueryFirewall, group: string) => f.counts?.hits?.[group] ?? 0;
  const nonWeb = (f: RuleQueryFirewall) => f.counts?.nonWeb ? f.counts.nonWeb[groups[0]!] ?? 0 : null;
  const notKept = done.reduce((a, f) => a + (f.counts?.hitsNotKept ?? 0) + (f.counts?.notEvaluatedNotKept ?? 0), 0);

  const tile = (label: string, value: number | null, next?: Partial<RuleQueryRowsFilter>): StatCell => {
    const on = next !== undefined && filter.section === (next.section ?? "HIT") && filter.group === (next.group ?? "")
      && filter.nonWeb === (next.nonWeb ?? false) && filter.firewall === 0;
    return {
      label, value, title: without ? `${label}, ${without}` : label,
      ...(next ? { onLinkClick: () => narrow(on ? EVERY_ROW : { ...EVERY_ROW, ...next }), linkLabel: on ? "Clear" : "Show" } : {}),
    };
  };

  const count = (f: RuleQueryFirewall, value: number | null | undefined, what: string, next?: Partial<RuleQueryRowsFilter>) => {
    if (f.state !== "DONE") return "–";
    if (value === null || value === undefined) return "UNKNOWN";
    if (!next || value === 0) return String(value);
    return <Link component="button" type="button" aria-label={`Show ${what} of ${f.firewall}: ${value}`}
      onClick={() => narrow({ ...EVERY_ROW, ...next, firewall: f.firewallNo })}>{value}</Link>;
  };

  const summaryColumns: DataColumn<RuleQueryFirewall>[] = [
    { key: "firewall", header: "Firewall", wrap: true, render: f => <FirewallCell firewall={f} type={type} /> },
    { key: "state", header: "State", width: 96, render: f => <StatusChip dense
      tone={f.state === "NOT_READ" || f.ownNetworksMissing ? "warn" : "neutral"}
      label={f.state === "DONE" ? f.ownNetworksMissing ? "IN PART" : "READ" : f.state === "NOT_READ" ? "NOT READ"
        : going ? "WAITING" : "NOT ASKED"} /> },
    { key: "rules", header: "Rules", width: 64, render: f => count(f, f.counts?.rulesRead, "rules") },
    ...groups.map((g): DataColumn<RuleQueryFirewall> => ({
      key: g, header: <span title={GROUP_WORDS[g]}>{g.startsWith("SPECIFIC") ? "External" : g === "MATCH" ? "Matching" : GROUP_WORDS[g]}</span>,
      width: 88, render: f => count(f, hits(f, g), GROUP_WORDS[g]!, { group: g }),
    })),
    { key: "nonweb", header: <span title={`${GROUP_WORDS[groups[0] ?? ""]} that opens a port other than 80 and 8080`}>Non-web</span>, width: 80,
      render: f => count(f, nonWeb(f), "non-web rules", { group: groups[0], nonWeb: true }) },
    { key: "users", header: <span title="Excluded user rules">User rules</span>, width: 88,
      render: f => count(f, f.counts?.excludedUserRules, "excluded user rules") },
    ...(type === "OPEN_FROM_INTERNET" ? [{ key: "outside",
      header: <span title="Destination outside the listed networks">Outside</span>, width: 72,
      render: (f: RuleQueryFirewall) => count(f, f.counts?.leftOut?.["DESTINATION_NOT_OWN"] ?? 0, "rules outside the networks") }] : []),
    { key: "notEvaluated", header: <span title="Not evaluated">Not eval.</span>, width: 80,
      render: f => count(f, f.counts?.notEvaluated, "not evaluated rules", { section: "NOT_EVALUATED" }) },
  ];

  const readAtOf = (firewall: string) => firewalls.find(f => f.firewall === firewall)?.readAt ?? null;
  const shownRows = rows?.rows ?? [];
  const indexed = shownRows.map((row, index) => ({ row, index }));
  const ruleColumns: DataColumn<{ row: RuleQueryRow; index: number }>[] = [
    { key: "open", header: "", width: 40, render: ({ row, index }) => (
      <IconButton size="small" aria-label={`${open.has(index) ? "Hide" : "Show"} details of rule ${row.ruleNumber ?? "?"} on ${row.firewall}`}
        aria-expanded={open.has(index)} onClick={() => setOpen(current => {
          const next = new Set(current);
          if (!next.delete(index)) next.add(index);
          return next;
        })}>
        <Icon name={open.has(index) ? "collapse" : "expand"} size={16} />
      </IconButton>) },
    { key: "firewall", header: "Firewall", width: 130, wrap: true, render: ({ row }) => row.firewall },
    { key: "rule", header: "Rule", width: 170, wrap: true, render: ({ row }) => <>
      {row.ruleNumber ?? "?"} {row.ruleName ?? ""}
      {row.coveringDrop && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
        Covered by drop rule {row.coveringDrop.ruleNumber ?? "?"} {row.coveringDrop.name ?? ""}</Typography>}
    </> },
    { key: "source", header: "Source", wrap: true, render: ({ row }) => side(row.sources, row.sourceNegated) },
    { key: "destination", header: "Destination", wrap: true, render: ({ row }) => side(row.destinations, row.destinationNegated) },
    { key: "ports", header: "Open ports", width: 116, wrap: true, mono: true, render: ({ row }) => <>
      {capped(row.openPorts, 8) || "none"}
      <PortsNote row={row} />
    </> },
    { key: "nonweb", header: "Non-web", width: 76, render: ({ row }) => row.opensNonWeb === null ? "UNKNOWN" : row.opensNonWeb ? "YES" : "NO" },
    { key: "group", header: filter.section === "HIT" ? "Group" : "Reason", width: 130, wrap: true,
      render: ({ row }) => filter.section === "HIT" ? GROUP_WORDS[row.group] ?? row.group : row.notEvaluatedReasons.join(", ") },
  ];

  return (
    <Stack spacing={1.5} data-rule-query-run={run.runId} sx={{ minWidth: 0 }}>
      <Stack direction="row" spacing={1} alignItems="center" flexWrap="wrap" useFlexGap>
        <Typography variant="h6" component="h3" sx={{ overflowWrap: "anywhere" }}>{title}</Typography>
        <StatusChip dense tone={run.state === "DONE" ? "neutral" : run.state === "FAILED" ? "bad" : "warn"} label={run.state} />
      </Stack>
      <Typography variant="body2" component="div" data-run-source>
        Source: Tufin, read {run.readAt === null ? "not yet (UNKNOWN)" : <>
          {run.firstReadAt && run.firstReadAt !== run.readAt ? <><Ts at={run.firstReadAt} /> to </> : null}<Ts at={run.readAt} /></>}
        {" · "}Asked ports: {run.input.ports?.length ? run.input.ports.join(", ") : "every port"}
        {" · "}Last hit is not shown: this query reads none.
      </Typography>
      {going && <Box data-run-progress>
        <Typography variant="body2">
          {run.firewallsTotal === 0 ? "Reading the Tufin device list…" : `${run.firewallsRead + run.firewallsNotRead} of ${run.firewallsTotal} firewalls`}
          {run.cancelRequested ? " · cancelling" : run.state === "QUEUED" ? " · waiting to start" : ""}
        </Typography>
        <LinearProgress aria-label="Run progress" variant={run.firewallsTotal ? "determinate" : "indeterminate"}
          value={run.firewallsTotal ? (100 * (run.firewallsRead + run.firewallsNotRead)) / run.firewallsTotal : 0} sx={{ my: 0.5 }} />
        {canRun && <M3Button emphasis="outlined" onClick={() => {
          setActionFailure(null);
          cancelRuleQuery(runId).then(() => { reload(); changed.current(); }).catch(e => setActionFailure(queryError(e)));
        }} disabled={run.cancelRequested}>Cancel run</M3Button>}
      </Box>}
      {run.state === "FAILED" && <Alert severity="error">The run failed{run.failureCode ? `: ${run.failureCode}` : ""}. The result is not complete.</Alert>}
      {run.state === "CANCELLED" && <Alert severity="info">The run was cancelled. The result is not complete.</Alert>}
      {actionFailure && <Alert severity="error">{actionFailure}</Alert>}
      {failure && <Alert severity="warning">The last read failed, so this may be old: {failure}
        {" "}<M3Button emphasis="text" onClick={reload}>Retry</M3Button></Alert>}
      {result.totals && <Typography variant="body2" data-run-totals>
        {result.totals.namesAsked} names asked · {result.totals.namesResolved} resolved · {result.totals.namesUnknown} unknown
        {" · "}{result.totals.firewallsRead} firewalls read · {result.totals.firewallsNotRead} NOT READ
      </Typography>}
      {result.unknownTargets.length > 0 && <Alert severity="warning" data-unknown-names>
        Names not found in Tufin ({result.unknownTargets.length}): {capped(result.unknownTargets)}
        {result.suggestions?.slice(0, 20).map(s => <Box key={s.asked}>
          {s.asked}: close names, not used: {s.close.map(c => `${c.name}${CLOSE_KIND_WORDS[c.kind] ?? ""}`).join(", ")}
        </Box>)}
        {(result.suggestions?.length ?? 0) > 20 && <Box>+{result.suggestions!.length - 20} more names with close names</Box>}
      </Alert>}
      {(result.ownNetworkGaps?.length ?? 0) > 0 && <Alert severity="warning" data-own-network-gaps>
        {result.ownNetworkGaps!.slice(0, 20).map((g, i) => <Box key={`${i} ${g.firewall}`}>
          {g.firewall}: {g.publicNetworksOnly ? publicOnlyWords(type, g.reason) : ownNetworkGapWords(g)}</Box>)}
        {result.ownNetworkGaps!.length > 20 && <Box>+{result.ownNetworkGaps!.length - 20} more</Box>}
      </Alert>}
      {(result.policyGaps?.length ?? 0) > 0 && <Alert severity="warning" data-policy-gaps>
        {result.policyGaps!.slice(0, 20).map(g => <Box key={g.name}>
          Policy {g.name}: {g.notInTufin} of {g.bound} bound firewalls are not in the Tufin device list
          {g.boundToAll ? "; it is installed on All, whose firewalls are not bound" : ""}
        </Box>)}
        {result.policyGaps!.length > 20 && <Box>+{result.policyGaps!.length - 20} more</Box>}
      </Alert>}
      {result.repeatedNames.length > 0 && <Alert severity="info">
        Several Tufin devices carry these names, so all of them were taken: {capped(result.repeatedNames)}</Alert>}
      {result.targetsNotTaken > 0 && <Alert severity="warning">{result.targetsNotTaken} chosen firewalls were beyond the limit of one run.</Alert>}
      {result.warnings.map(w => <Alert key={w} severity="warning">{warningWords(w)}</Alert>)}
      {unread.length > 0 && <Alert severity="warning" data-not-read>
        {unread.length} firewalls were NOT READ, so the totals are {without}:{" "}
        {capped(unread.map(f => `${f.firewall} (${notReadWords(f.notReadReason)})`))}</Alert>}

      <StatStrip ariaLabel="Rules found" cells={[
        ...groups.map(g => tile(GROUP_WORDS[g]!, sum(f => hits(f, g)), { group: g })),
        tile(`${GROUP_WORDS[groups[0] ?? ""]}, non-web`, sum(nonWeb), { group: groups[0], nonWeb: true }),
        tile("Excluded user rules", sum(f => f.counts?.excludedUserRules)),
        tile("Not evaluated", sum(f => f.counts?.notEvaluated), { section: "NOT_EVALUATED" }),
      ]} />
      {notKept > 0 && <Typography variant="caption">+{notKept} more rules are counted but not kept.</Typography>}
      <DataTable ariaLabel="Summary per firewall" columns={summaryColumns} rows={firewalls} rowKey={f => String(f.firewallNo)}
        maxHeight={360} emptyText={going ? "The firewalls are not listed yet." : "No firewall was found for the chosen names."} />

      {type === "BY_ADDRESS" && result.addresses && <Addresses addresses={result.addresses} />}

      <Stack direction="row" spacing={1} flexWrap="wrap" useFlexGap alignItems="center">
        <TextField label="Firewall" select size="small" value={filter.firewall} sx={{ minWidth: 200 }}
          onChange={e => narrow({ firewall: Number(e.target.value) })}>
          <MenuItem value={0}>All</MenuItem>
          {firewalls.map(f => <MenuItem key={f.firewallNo} value={f.firewallNo}>{f.firewall}</MenuItem>)}
        </TextField>
        <TextField label="Show" select size="small" sx={{ minWidth: 220 }}
          value={filter.section === "NOT_EVALUATED" ? "NOT_EVALUATED" : filter.group || "ALL"}
          onChange={e => narrow(e.target.value === "NOT_EVALUATED" ? { section: "NOT_EVALUATED", group: "", nonWeb: false }
            : { section: "HIT", group: e.target.value === "ALL" ? "" : e.target.value })}>
          <MenuItem value="ALL">All listed rules</MenuItem>
          {groups.map(g => <MenuItem key={g} value={g}>{GROUP_WORDS[g]}</MenuItem>)}
          <MenuItem value="NOT_EVALUATED">Not evaluated</MenuItem>
        </TextField>
        <FormControlLabel label="Non-web ports only" control={<Checkbox size="small" checked={filter.nonWeb}
          disabled={filter.section === "NOT_EVALUATED"} onChange={e => narrow({ nonWeb: e.target.checked })} />} />
      </Stack>
      {rowsFailure && <Alert severity="error">The rules could not be read: {rowsFailure}</Alert>}
      {!rows && !rowsFailure && <Typography>Reading the rules…</Typography>}
      {rows && <DataTable ariaLabel="Listed rules" columns={ruleColumns} rows={indexed} rowKey={r => String(r.index)}
        emptyText={done.length === 0 ? "No firewall has been read, so nothing is known about its rules."
          : `No rule of the firewalls that were read matches this choice.${notJudged}`}
        renderExpanded={({ row, index }) => open.has(index) ? <RuleDetail row={row} readAt={readAtOf(row.firewall)} /> : null}
        page={{ offset: page * rows.pageSize, size: rows.pageSize, total: null, hasMore: rows.more, shown: shownRows.length,
          onPage: offset => { setPage(Math.floor(offset / rows.pageSize)); setRows(null); }, noun: "rules" }} />}
      <ExportBar templateId="EXP-01" label="Export the whole result:" runId={run.runId} rawAllowed={rawAllowed} disabled={going}
        errorText={queryError} />
    </Stack>
  );
}

const CLOSE_KIND_WORDS: Readonly<Record<string, string>> = {
  POLICY: " (policy)", DEVICE: " (Overwatch device)", CLUSTER: " (Overwatch cluster)",
};

/** Where the ports of an application-default rule came from, and which applications' ports are not known. */
function PortsNote({ row }: { readonly row: RuleQueryRow }) {
  const unknown = row.unknownPortApplications ?? [];
  return <>
    {row.defaultPortsReadAt && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
      application's default ports from Overwatch's Panorama read of <Ts at={row.defaultPortsReadAt} /></Typography>}
    {unknown.length > 0 && <Typography variant="caption" display="block">
      default ports not known for {capped(unknown, 5)}</Typography>}
  </>;
}

function side(values: readonly string[], negated: boolean): string {
  return `${negated ? "NOT " : ""}${capped(values, 4) || "none"}`;
}

function FirewallCell({ firewall: f, type }: { readonly firewall: RuleQueryFirewall; readonly type: RuleQueryType }) {
  const inbound = type === "OPEN_FROM_INTERNET";
  const facts = [f.vendor, f.rulesFrom && f.rulesFrom !== f.firewall ? `rules from ${f.rulesFrom}` : null,
    f.installedPolicy ? `policy ${f.installedPolicy}${f.installedPolicyDiffers ? " (the installed one differs)" : ""}` : null]
    .filter(Boolean).join(" · ");
  return <>
    <Box component="span" sx={{ fontWeight: 600 }}>{f.firewall}</Box>
    {f.askedAs?.map(a => <Typography key={`${a.via} ${a.name}`} variant="caption" display="block">
      {askedWords(a.name, a.via, a.byAddress, f.firewall)}
      {(a.via === "POLICY" || a.via === "POLICY_TARGET_NAME") && f.installedPolicy && f.installedPolicy.toLowerCase() !== a.name.toLowerCase()
        ? "; the rules are of the installed policy, not the asked one" : ""}
    </Typography>)}
    {facts && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{facts}</Typography>}
    {f.boundFirewalls !== undefined && <Typography variant="caption" display="block">
      {f.boundFirewalls > 0 && !f.ownNetworksUnknown && !f.boundToAll ? `own networks of ${f.boundFirewalls} bound firewalls`
        : ownNetworkGapWords({ bound: f.boundFirewalls, unknown: f.ownNetworksUnknown ?? 0, boundToAll: f.boundToAll ?? false })}
    </Typography>}
    {!!f.sameRulesListedElsewhere && <Typography variant="caption" display="block">
      {f.sameRulesListedElsewhere} rules are the same as on another line of this policy and are listed there only
    </Typography>}
    {f.state === "NOT_READ" && <Typography variant="caption" display="block">{notReadWords(f.notReadReason)}</Typography>}
    {f.readAt && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>read <Ts at={f.readAt} /></Typography>}
    {f.ownNetworksMissing && <Typography variant="caption" display="block">
      {publicOnlyWords(type, f.ownNetworksMissing)}</Typography>}
    {f.networksByVirtualSystemName && <Typography variant="caption" display="block">
      interface networks found by virtual system name</Typography>}
    {f.accessListBindingsFrom === "TUFIN_INTERFACE_LIST" && <Typography variant="caption" display="block">
      access lists bound to interfaces from Tufin's interface list</Typography>}
    {inbound && !f.ownNetworksMissing && f.inventoryCollectedAt && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
      interface networks of <Ts at={f.inventoryCollectedAt} /></Typography>}
  </>;
}

function Addresses({ addresses }: { readonly addresses: readonly RuleQueryAddress[] }) {
  const columns: DataColumn<RuleQueryAddress>[] = [
    { key: "side", header: "Side", width: 110, render: a => a.side === "SOURCE" ? "Source" : "Destination" },
    { key: "address", header: "Address", width: 160, mono: true, wrap: true, render: a => a.address },
    { key: "answer", header: "Answer", width: 260, wrap: true, render: a => a.statement },
    { key: "rules", header: "Rules", wrap: true, render: a => {
      const first = a.rules.slice(0, 5).map(r => `${r.firewall} rule ${r.ruleNumber ?? "?"} ${r.name ?? ""}`.trim()).join("; ");
      const more = a.matched - Math.min(a.rules.length, 5);
      return first ? `${first}${more > 0 ? ` +${more} more` : ""}` : "none";
    } },
  ];
  return <DataTable ariaLabel="Asked addresses" columns={columns} rows={addresses} rowKey={a => `${a.side} ${a.address}`}
    emptyText="No address was asked." />;
}

function Members({ label, members }: { readonly label: string; readonly members: RuleQueryMembers | null }) {
  if (!members) return <Field label={label}>Not read</Field>;
  const shown = members.members.slice(0, MEMBERS_SHOWN);
  const more = members.total - shown.length;
  return (
    <Field label={`${label} (${members.total})`}>
      {shown.length === 0 && more <= 0 ? "none" : shown.map((m, i) => (
        <Box key={i}>{m.path.length ? `${m.path.join(" > ")} > ` : ""}{m.member ?? ""}: {m.value ?? "not read"}</Box>
      ))}
      {more > 0 && <Box>+{more} more</Box>}
    </Field>
  );
}

function Field({ label, children }: { readonly label: string; readonly children: ReactNode }) {
  return (
    <Box sx={{ minWidth: 0 }}>
      <Typography component="dt" variant="caption" sx={{ color: m3.onSurfaceVar, fontWeight: 600 }}>{label}</Typography>
      <Box component="dd" sx={{ m: 0, overflowWrap: "anywhere" }}>{children}</Box>
    </Box>
  );
}

/** Every column of one rule, with the members of its objects. */
function RuleDetail({ row, readAt }: { readonly row: RuleQueryRow; readonly readAt: string | null }) {
  const list = (values: readonly string[]) => capped(values, MEMBERS_SHOWN) || "none";
  const zone = (zones: readonly string[], type: string | null) => `${list(zones)} (${ZONE_WORDS[type ?? ""] ?? "unknown"})`;
  return (
    <Box component="dl" data-rule-detail sx={{ m: 0, display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(260px, 1fr))", gap: 1.5 }}>
      <Field label="Policy">{row.policy ?? "UNKNOWN"}</Field>
      <Field label="Rule uid">{row.ruleUid ?? "none"}</Field>
      <Field label="Tufin rule id">{row.tufinRuleId ?? "not shown"}</Field>
      <Field label="Action">{row.action ?? "UNKNOWN"}{row.ruleType ? ` · ${row.ruleType}` : ""}</Field>
      <Field label="Source">{side(row.sources, row.sourceNegated)}</Field>
      <Field label="Source zone">{zone(row.sourceZones, row.sourceZoneType)}</Field>
      <Field label="Destination">{side(row.destinations, row.destinationNegated)}</Field>
      <Field label="Destination zone">{zone(row.destinationZones, row.destinationZoneType)}</Field>
      <Field label={row.askedSources.length || row.askedDestinations.length ? "Matching asked addresses" : "Matching own network"}>
        {list(row.askedSources.length || row.askedDestinations.length ? [...row.askedSources, ...row.askedDestinations] : row.ownNetworks)}</Field>
      <Field label="Service">{side(row.services, row.serviceNegated)}</Field>
      <Field label="Application">{list(row.applications)}</Field>
      {(row.defaultPortsReadAt || !!row.unknownPortApplications?.length) && <Field label="Application default ports">
        <PortsNote row={row} /></Field>}
      {row.urlCategories.length > 0 && <Field label="URL category">{list(row.urlCategories)}</Field>}
      <Members label="Source members" members={row.sourceMembers} />
      <Members label="Destination members" members={row.destinationMembers} />
      <Members label="Service members" members={row.serviceMembers} />
      <Field label="Covering drop rule">{row.coveringDrop
        ? `${row.coveringDrop.ruleNumber ?? "?"} ${row.coveringDrop.name ?? ""} ${row.coveringDrop.uid ?? ""}` : "none"}</Field>
      <Field label="Comment">{row.comment || "none"}</Field>
      {row.notEvaluatedReasons.length > 0 && <Field label="Not evaluated because">{row.notEvaluatedReasons.join(", ")}</Field>}
      <Field label="Snapshot time">{readAt ? <Ts at={readAt} /> : "UNKNOWN"}</Field>
    </Box>
  );
}
