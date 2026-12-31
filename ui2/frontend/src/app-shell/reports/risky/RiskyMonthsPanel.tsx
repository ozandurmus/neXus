import { useEffect, useMemo, useState } from "react";
import { Alert, Box, Button, MenuItem, Stack, TextField, Typography } from "@mui/material";

import {
  getRiskyMonth, riskyMonthsXlsxHref,
  type RiskyMonth, type RiskyMonthFigures, type RiskyMonthPolicy, type RiskyMonthTotals,
} from "../../../modules/reporting/riskyMonthsApi";
import { m3 } from "../../../theme/m3Theme";
import { DataTable, sortColumnsOf, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button, StatusChip } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, StatePanel, isRestricted } from "../../../ui-kit/States";
import { useTableSort } from "../../../ui-kit/tableSort";
import { formatStamp } from "../../../ui-kit/time";
import { URL_CHANGE_EVENT, urlParam, useLocationSearch, writeUrlParams } from "../../urlParams";
import { PolicyChoice, type PolicyOption } from "../PolicyChoice";
import { RiskyMonthRulesPanel } from "./RiskyMonthRulesPanel";
import { MONTH_ID, REASON_WORDS, changeWords, monthWords, riskyChange, riskyFailureText, totalsOf } from "./riskyMonthWords";

const FILTERS = [
  { id: "ALL", label: "All" },
  { id: "MORE", label: "More" },
  { id: "FEWER", label: "Fewer" },
  { id: "SAME", label: "No change" },
  { id: "NOT_COMPARABLE", label: "Not comparable" },
] as const;
type ChangeFilter = (typeof FILTERS)[number]["id"];

function matches(policy: RiskyMonthPolicy, filter: ChangeFilter): boolean {
  const change = riskyChange(policy);
  switch (filter) {
    case "MORE": return change !== null && change > 0;
    case "FEWER": return change !== null && change < 0;
    case "SAME": return change === 0;
    case "NOT_COMPARABLE": return change === null;
    default: return true;
  }
}

const reasonWords = (policy: RiskyMonthPolicy) => (policy.reason ? REASON_WORDS[policy.reason] : undefined) ?? "Not comparable";

function figureWords(figures: RiskyMonthFigures | null, missing: string) {
  return figures ? String(figures.risky) : missing;
}

function RebuiltChip() {
  return <StatusChip tone="neutral" dense label="Rebuilt from the rule history" />;
}

const columnsFor = (open: (id: string) => void): DataColumn<RiskyMonthPolicy>[] => [
  {
    key: "policy", header: "Policy", wrap: true, sort: { value: row => row.name },
    render: row => <Box>
      <Button size="small" data-risky-month-policy={row.policyId} sx={{ textTransform: "none", justifyContent: "flex-start", textAlign: "left", p: 0 }}
        onClick={event => { event.stopPropagation(); open(row.policyId); }}>{row.name}</Button>
      {row.containerName && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{row.containerName}</Typography>}
    </Box>,
  },
  { key: "vendor", header: "Vendor", width: 80, priority: 2, sort: { value: row => row.vendor }, render: row => row.vendor },
  {
    key: "current", header: "This month", width: 120, wrap: true,
    sort: { value: row => row.current?.risky, kind: "number", firstDirection: "desc" },
    render: row => figureWords(row.current, "Not read this month"),
  },
  {
    key: "previous", header: "Month before", width: 120, wrap: true,
    sort: { value: row => row.previous?.risky, kind: "number", firstDirection: "desc" },
    render: row => <Box>
      {figureWords(row.previous, "Not read")}
      {row.previous?.basis === "REBUILT" && <Box><RebuiltChip /></Box>}
    </Box>,
  },
  {
    key: "change", header: "Change", width: 150, wrap: true,
    sort: { value: riskyChange, kind: "number", firstDirection: "desc" },
    render: row => {
      const change = riskyChange(row);
      return change === null ? reasonWords(row)
        : <StatusChip tone={change > 0 ? "bad" : change < 0 ? "ok" : "neutral"} dense label={changeWords(change)} />;
    },
  },
  { key: "added", header: "Added", width: 90, sort: { value: row => row.added, kind: "number", firstDirection: "desc" }, render: row => row.added ?? "Not known" },
  { key: "removed", header: "Removed", width: 90, sort: { value: row => row.removed, kind: "number", firstDirection: "desc" }, render: row => row.removed ?? "Not known" },
  {
    key: "notEvaluable", header: "Not evaluable", width: 110, priority: 2,
    sort: { value: row => row.current?.notEvaluable, kind: "number", firstDirection: "desc" },
    render: row => row.current?.notEvaluable ?? "Not known",
  },
  {
    key: "readAt", header: "Read at", width: 210, priority: 2, wrap: true, sort: { value: row => row.current?.collectedAt, kind: "time" },
    render: row => !row.current ? "Not read this month" : <Box>
      {formatStamp(row.current.collectedAt)}
      {row.current.basis === "REBUILT" && <Box><RebuiltChip /></Box>}
    </Box>,
  },
];

function Total({ label, value }: { readonly label: string; readonly value: string }) {
  return <Box data-risky-total={label} sx={{ minWidth: 140, px: 2, py: 1, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{label}</Typography>
    <Typography variant="h6" component="p">{value}</Typography>
  </Box>;
}

function Totals({ data, totals }: { readonly data: RiskyMonth; readonly totals: RiskyMonthTotals }) {
  const known = totals.comparable > 0;
  const word = (n: number) => (known ? String(n) : "Not known");
  return (
    <Box>
      <Stack direction="row" flexWrap="wrap" useFlexGap gap={1.5}>
        <Total label={`Risky rules, ${monthWords(data.month)}${data.open ? " so far" : ""}`} value={word(totals.current)} />
        <Total label={`Risky rules, ${monthWords(data.previousMonth)}`} value={word(totals.previous)} />
        <Total label="Difference" value={known ? changeWords(totals.current - totals.previous) : "Not known"} />
        <Total label="Added" value={word(totals.added)} />
        <Total label="Removed" value={word(totals.removed)} />
      </Stack>
      <Typography variant="body2" sx={{ mt: 1 }} data-risky-comparison>
        Policies in the comparison: {totals.comparable}. Not in the comparison: {totals.notComparable}. The totals cover only the policies in the comparison.
        {totals.evaluableChanged ? ` Rules that could be judged in only one of the two months: ${totals.evaluableChanged}.` : ""}
      </Typography>
    </Box>
  );
}

function monthFromAddress(): string | null {
  const month = urlParam("month");
  return month !== null && MONTH_ID.test(month) ? month : null;
}

/** The chosen policies are a repeated `policyId` in the address; a new choice closes the rules opened by hand. */
function writeChoice(ids: readonly string[]) {
  const url = new URL(window.location.href);
  url.searchParams.delete("policyId");
  url.searchParams.delete("policy_id");
  ids.forEach(id => url.searchParams.append("policyId", id));
  window.history.replaceState(null, "", url.toString());
  window.dispatchEvent(new Event(URL_CHANGE_EVENT));
}

/** A chosen policy that the shown month has no row for. */
const absentRow = (option: PolicyOption & { readonly vendor: string }): RiskyMonthPolicy => ({
  ...option, current: null, previous: null, added: null, removed: null, comparable: false, reason: "NOT_READ",
});

/** The "Monthly risky rules" tab of Reports. The month, the chosen policies and the opened one live in the address. */
export function RiskyMonthsPanel() {
  const search = useLocationSearch();
  const month = monthFromAddress();
  const openedId = urlParam("policy_id");
  const [answered, setAnswered] = useState<{ asked: string | null; data: RiskyMonth } | null>(null);
  const [months, setMonths] = useState<readonly string[]>([]);
  // Every policy an answer has named, so a chosen one keeps its name in a month without a row for it.
  const [known, setKnown] = useState<ReadonlyMap<string, PolicyOption & { readonly vendor: string }>>(new Map());
  const [failure, setFailure] = useState<{ asked: string | null; error: unknown } | null>(null);
  const [revision, setRevision] = useState(0);
  const [filter, setFilter] = useState<ChangeFilter>("ALL");

  useEffect(() => {
    // An answer for a month that is no longer asked for is dropped.
    let live = true;
    setFailure(null);
    getRiskyMonth(month).then(
      data => {
        if (!live) return;
        if (!data || !Array.isArray(data.months) || !Array.isArray(data.policies)) {
          setFailure({ asked: month, error: { body: { reason: "The answer could not be read." } } });
          return;
        }
        setMonths(data.months);
        setKnown(before => new Map([...before, ...data.policies.map(({ policyId, name, containerName, vendor }) =>
          [policyId, { policyId, name, containerName, vendor }] as const)]));
        setAnswered({ asked: month, data });
      },
      error => { if (live) setFailure({ asked: month, error }); },
    );
    return () => { live = false; };
  }, [month, revision]);

  const failed = failure && failure.asked === month ? failure.error : null;
  const data = !failed && answered && (answered.asked === month || (month !== null && answered.data.month === month)) ? answered.data : null;
  const shownMonth = data?.month ?? null;
  const open = useMemo(() => (id: string) => writeUrlParams({ month: shownMonth, policy_id: id }), [shownMonth]);
  const columns = useMemo(() => columnsFor(open), [open]);
  const sortColumns = useMemo(() => sortColumnsOf(columns), [columns]);
  const sort = useTableSort(sortColumns);

  const asked = useMemo(() => [...new Set(new URLSearchParams(search).getAll("policyId"))], [search]);
  const chosen = asked.filter(id => known.has(id));
  const ignored = data ? asked.length - chosen.length : 0;
  const byId = new Map((data?.policies ?? []).map(policy => [policy.policyId, policy]));
  const inScope = !data ? [] : chosen.length === 0 ? [...data.policies] : chosen.map(id => byId.get(id) ?? absentRow(known.get(id)!));
  const options = [...(data?.policies ?? []), ...inScope.filter(policy => !byId.has(policy.policyId))]
    .sort((a, b) => a.name.localeCompare(b.name));
  const choose = (ids: string[]) => {
    // Every policy of the month chosen by hand is the same as all of them.
    const every = data !== null && data.policies.length > 1 && data.policies.every(policy => ids.includes(policy.policyId))
      && ids.every(id => byId.has(id));
    writeChoice(every ? [] : ids);
  };

  // The default order: the biggest rise first; what cannot be compared comes last.
  const ordered = [...inScope].sort((a, b) => {
    const x = riskyChange(a), y = riskyChange(b);
    if (x !== y) return x === null ? 1 : y === null ? -1 : y - x;
    return a.name.localeCompare(b.name);
  });
  const rows = sort.apply(ordered.filter(policy => matches(policy, filter)));
  const rebuilt = ordered.some(policy => policy.current?.basis === "REBUILT" || policy.previous?.basis === "REBUILT");
  // One chosen policy shows its rules at once.
  const only = chosen.length === 1 ? chosen[0]! : null;
  const rulesOf = only ? (byId.has(only) ? only : null) : openedId;

  if (failed && isRestricted(failed)) return <RestrictedPanel area="Monthly risky rules" />;
  if (data && (!data.month || data.months.length === 0)) {
    return <StatePanel variant="empty" title="No month is stored yet" body="The first month is recorded after the next policy read." />;
  }
  const selected = data?.month ?? month ?? "";
  const monthOptions = selected && !months.includes(selected) ? [selected, ...months] : months;

  return (
    <Stack spacing={2} data-risky-months sx={{ minWidth: 0 }}>
      <Typography variant="body2">
        A risky rule here is an enabled rule that allows traffic and has at least one of these marks: any source, any destination,
        any service, any source, destination and service, or broad access. A mark is an observation, not a violation.
        A rule with several marks counts once.
      </Typography>
      <Stack direction="row" gap={1.5} flexWrap="wrap" useFlexGap alignItems="center">
        {monthOptions.length > 0 && <TextField select size="small" label="Month" value={selected} sx={{ minWidth: 220 }}
          onChange={event => writeUrlParams({ month: event.target.value })}>
          {monthOptions.map(id => <MenuItem key={id} value={id}>
            {monthWords(id)}{data?.open && data.month === id ? " so far" : ""}
          </MenuItem>)}
        </TextField>}
        {data && <PolicyChoice options={options} chosen={chosen} onChange={choose} />}
        {data?.month && <Button size="small" variant="outlined" component="a" href={riskyMonthsXlsxHref(data.month, chosen)} download>
          Download Excel
        </Button>}
      </Stack>
      {failed ? <Alert severity="error" action={<M3Button emphasis="text" onClick={() => setRevision(n => n + 1)}>Retry</M3Button>}>
        Monthly risky rules could not be read. {riskyFailureText(failed)}
        {month && <> <Button size="small" onClick={() => writeUrlParams({ month: null, policy_id: null })}>Show the newest month</Button></>}
      </Alert> : null}
      {!data && !failed && <Typography role="status" variant="body2">Loading monthly risky rules…</Typography>}
      {data && <>
        {ignored > 0 && <Alert severity="warning">
          Policies named in the address that are not known and are ignored: {ignored}.
        </Alert>}
        <Totals data={data} totals={chosen.length === 0 ? data.totals : totalsOf(inScope)} />
        {rebuilt && <Alert severity="info">
          Rebuilt from the rule history: these numbers were worked out later from the stored rule changes, not recorded from a
          policy read of that month.
        </Alert>}
        <Box>
          <TextField select size="small" label="Change" value={filter} sx={{ minWidth: 180 }}
            onChange={event => setFilter(event.target.value as ChangeFilter)}>
            {FILTERS.map(item => <MenuItem key={item.id} value={item.id}>{item.label}</MenuItem>)}
          </TextField>
        </Box>
        <DataTable ariaLabel="Risky rules by policy" columns={columns} rows={rows} rowKey={row => row.policyId} sort={sort} fitColumns
          selectedKey={rulesOf} onRowClick={row => open(row.policyId)}
          emptyText={ordered.length === 0 ? "No policy is in this month." : "No policy matches the filter."} />
        {rulesOf && data.month && <RiskyMonthRulesPanel key={rulesOf} month={data.month} policyId={rulesOf}
          onClose={only ? undefined : () => writeUrlParams({ policy_id: null })} />}
      </>}
    </Stack>
  );
}
