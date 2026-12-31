import { useEffect, useMemo, useState } from "react";
import { Alert, Box, Button, MenuItem, Stack, TextField, Typography } from "@mui/material";

import { listPolicies } from "../../../auth/adminApi";
import {
  getRuleCleanup, ruleCleanupXlsxHref,
  type CleanupPolicy, type CleanupSummary,
} from "../../../modules/reporting/ruleCleanupApi";
import { m3 } from "../../../theme/m3Theme";
import { DataTable, sortColumnsOf, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { RestrictedPanel, isRestricted } from "../../../ui-kit/States";
import { useTableSort } from "../../../ui-kit/tableSort";
import { formatStamp } from "../../../ui-kit/time";
import { URL_CHANGE_EVENT, urlParam, useLocationSearch, writeUrlParams } from "../../urlParams";
import { PolicyChoice, type PolicyOption } from "../PolicyChoice";
import { riskyFailureText } from "../risky/riskyMonthWords";
import { CleanupRulesPanel } from "./CleanupRulesPanel";
import { PERIODS, windowOf, type PeriodChoice, type PeriodId } from "./cleanupPeriod";

const NOT_KNOWN = "Not known";
const percent = (value: number | null) => (value === null ? NOT_KNOWN : `${value.toFixed(1)}%`);

function reasonWords(policy: CleanupPolicy): string | null {
  switch (policy.reason) {
    case "HISTORY_STARTS_LATER": return `History starts ${formatStamp(policy.historyFrom)}, after the period began`;
    case "INCOMPLETE_READ": return "The last read was not complete";
    case "NOT_READ_SINCE": return "Not read since; later changes are not known";
    case "COUNT_NOT_KNOWN": return "The number of rules is not known";
    default: return null;
  }
}

const caption = (text: string) => <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{text}</Typography>;

const columnsFor = (open: (id: string) => void): DataColumn<CleanupPolicy>[] => [
  {
    key: "policy", header: "Policy", wrap: true, sort: { value: row => row.name },
    render: row => <Box>
      <Button size="small" data-cleanup-policy={row.policyId} sx={{ textTransform: "none", justifyContent: "flex-start", textAlign: "left", p: 0 }}
        onClick={event => { event.stopPropagation(); open(row.policyId); }}>{row.name}</Button>
      {row.containerName && caption(row.containerName)}
    </Box>,
  },
  { key: "vendor", header: "Vendor", width: 80, priority: 2, sort: { value: row => row.vendor }, render: row => row.vendor },
  {
    key: "atStart", header: "Rules at the start", width: 130, wrap: true, sort: { value: row => row.rulesAtStart, kind: "number", firstDirection: "desc" },
    render: row => row.rulesAtStart ?? NOT_KNOWN,
  },
  { key: "disabled", header: "Disabled", width: 90, sort: { value: row => row.disabled, kind: "number", firstDirection: "desc" }, render: row => row.disabled },
  { key: "deleted", header: "Deleted", width: 90, sort: { value: row => row.deleted, kind: "number", firstDirection: "desc" }, render: row => row.deleted },
  { key: "share", header: "Share", width: 100, sort: { value: row => row.share, kind: "number", firstDirection: "desc" }, render: row => percent(row.share) },
  { key: "enabledAgain", header: "Enabled again", width: 110, priority: 2, sort: { value: row => row.enabledAgain, kind: "number", firstDirection: "desc" }, render: row => row.enabledAgain },
  {
    key: "lastRead", header: "Last read", width: 240, wrap: true, sort: { value: row => row.lastReadAt, kind: "time" },
    render: row => <Box data-cleanup-read={row.policyId}>
      {formatStamp(row.lastReadAt)}
      {reasonWords(row) && caption(reasonWords(row)!)}
    </Box>,
  },
];

function Total({ label, value }: { readonly label: string; readonly value: string }) {
  return <Box data-cleanup-total={label} sx={{ minWidth: 140, px: 2, py: 1, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{label}</Typography>
    <Typography variant="h6" component="p">{value}</Typography>
  </Box>;
}

function choiceFromAddress(): PeriodChoice {
  const period = urlParam("period");
  return {
    period: PERIODS.some(item => item.id === period) ? period as PeriodId : "7d",
    day: urlParam("day") ?? "", dateFrom: urlParam("dateFrom") ?? "", dateTo: urlParam("dateTo") ?? "",
  };
}

/** The chosen policies are a repeated `policyId` in the address; a new choice closes the policy opened by hand. */
function writeChoice(ids: readonly string[]) {
  const url = new URL(window.location.href);
  url.searchParams.delete("policyId");
  url.searchParams.delete("policy_id");
  ids.forEach(id => url.searchParams.append("policyId", id));
  window.history.replaceState(null, "", url.toString());
  window.dispatchEvent(new Event(URL_CHANGE_EVENT));
}

/** The "Rule cleanup" tab of Reports. The period, the chosen policies and the opened one live in the address. */
export function RuleCleanupPanel() {
  const search = useLocationSearch();
  const choice = choiceFromAddress();
  const chosen = useMemo(() => [...new Set(new URLSearchParams(search).getAll("policyId"))], [search]);
  const openedId = urlParam("policy_id");
  const [options, setOptions] = useState<readonly PolicyOption[]>([]);
  const [answered, setAnswered] = useState<{ asked: string; data: CleanupSummary } | null>(null);
  const [failure, setFailure] = useState<{ asked: string; error: unknown } | null>(null);
  const [revision, setRevision] = useState(0);
  const [showAll, setShowAll] = useState(false);
  const asked = JSON.stringify([choice.period,
    choice.period === "day" ? choice.day : "", choice.period === "range" ? [choice.dateFrom, choice.dateTo] : "", chosen]);
  // The instants are fixed per choice (and per Retry), so the table, the rules and the file cover the same period.
  const period = useMemo(() => windowOf(choice, Date.now()), [asked, revision]); // eslint-disable-line react-hooks/exhaustive-deps
  const problem = typeof period === "string" ? period : null;

  useEffect(() => {
    let live = true;
    listPolicies().then(
      data => {
        if (live && Array.isArray(data?.policies)) setOptions(data.policies
          .map(p => ({ policyId: p.id, name: p.name, containerName: p.containerName ?? null }))
          .sort((a, b) => a.name.localeCompare(b.name)));
      },
      () => { /* the report itself says what could not be read */ },
    );
    return () => { live = false; };
  }, [revision]);

  useEffect(() => {
    // An answer for a choice that is no longer asked for is dropped.
    let live = true;
    setFailure(null);
    if (typeof period === "string") return;
    getRuleCleanup(period, chosen).then(
      data => {
        if (!live) return;
        if (!data || !data.totals || !Array.isArray(data.policies)) setFailure({ asked, error: { body: { reason: "The answer could not be read." } } });
        else setAnswered({ asked, data });
      },
      error => { if (live) setFailure({ asked, error }); },
    );
    return () => { live = false; };
  }, [period]); // eslint-disable-line react-hooks/exhaustive-deps

  const failed = !problem && failure && failure.asked === asked ? failure.error : null;
  const data = !problem && !failed && answered && answered.asked === asked ? answered.data : null;
  const open = useMemo(() => (id: string) => writeUrlParams({ policy_id: id }), []);
  const columns = useMemo(() => columnsFor(open), [open]);
  const sortColumns = useMemo(() => sortColumnsOf(columns), [columns]);
  const sort = useTableSort(sortColumns);

  // A policy without a change is hidden only when nothing about it is unknown.
  const quiet = (p: CleanupPolicy) => p.disabled + p.deleted + p.enabledAgain === 0 && p.reason === null;
  const ordered = [...(data?.policies ?? [])].sort((a, b) => (b.disabled + b.deleted) - (a.disabled + a.deleted) || a.name.localeCompare(b.name));
  const hidden = chosen.length === 0 ? ordered.filter(quiet).length : 0;
  const rows = sort.apply(showAll || chosen.length > 0 ? ordered : ordered.filter(p => !quiet(p)));
  const opened = data?.policies.find(p => p.policyId === openedId) ?? null;
  const rulesOf = opened ? [opened.policyId] : chosen;
  const rulesTitle = opened ? `Rules of ${opened.name}`
    : chosen.length === 0 ? "Rules of all policies"
      : chosen.length === 1 ? `Rules of ${data?.policies[0]?.name ?? "the chosen policy"}` : "Rules of the chosen policies";

  if (failed && isRestricted(failed)) return <RestrictedPanel area="Rule cleanup" />;
  const totals = data?.totals;

  return (
    <Stack spacing={2} data-rule-cleanup sx={{ minWidth: 0 }}>
      <Typography variant="body2">
        Security rules that were disabled or deleted in the period, as the stored policy reads found them. A change after the
        last read of a policy is not known yet. NAT rules are not counted.
      </Typography>
      <Stack direction="row" gap={1.5} flexWrap="wrap" useFlexGap alignItems="center">
        <TextField select size="small" label="Period" value={choice.period} sx={{ minWidth: 180 }}
          onChange={event => writeUrlParams({ period: event.target.value, policy_id: null })}>
          {PERIODS.map(item => <MenuItem key={item.id} value={item.id}>{item.label}</MenuItem>)}
        </TextField>
        {choice.period === "day" && <TextField size="small" type="date" label="Day" value={choice.day} InputLabelProps={{ shrink: true }}
          onChange={event => writeUrlParams({ day: event.target.value })} />}
        {choice.period === "range" && <>
          <TextField size="small" type="date" label="From" value={choice.dateFrom} InputLabelProps={{ shrink: true }}
            onChange={event => writeUrlParams({ dateFrom: event.target.value })} />
          <TextField size="small" type="date" label="To" value={choice.dateTo} InputLabelProps={{ shrink: true }}
            onChange={event => writeUrlParams({ dateTo: event.target.value })} />
        </>}
        <PolicyChoice options={options} chosen={chosen} onChange={writeChoice} />
        {data && <Button size="small" variant="outlined" component="a" href={ruleCleanupXlsxHref(data, chosen)} download>
          Download Excel
        </Button>}
      </Stack>
      {problem && <Alert severity="info">{problem}</Alert>}
      {failed ? <Alert severity="error" action={<M3Button emphasis="text" onClick={() => setRevision(n => n + 1)}>Retry</M3Button>}>
        Rule cleanup could not be read. {riskyFailureText(failed)}
      </Alert> : null}
      {!problem && !data && !failed && <Typography role="status" variant="body2">Loading rule cleanup…</Typography>}
      {data && totals && <>
        <Typography variant="body2">{formatStamp(data.from)} to {formatStamp(data.to)}</Typography>
        <Box>
          <Stack direction="row" flexWrap="wrap" useFlexGap gap={1.5}>
            <Total label="Disabled" value={String(totals.disabled)} />
            <Total label="Deleted" value={String(totals.deleted)} />
            <Total label="Share of all rules" value={percent(totals.share)} />
            <Total label="Enabled again" value={String(totals.enabledAgain)} />
          </Stack>
          <Typography variant="body2" sx={{ mt: 1 }} data-cleanup-note>
            Rules at the start: {totals.rulesAtStart ?? NOT_KNOWN}. Disabled share: {percent(totals.disabledShare)}. Deleted
            share: {percent(totals.deletedShare)}. Different rules: {totals.differentRules}.
            {totals.policiesNotKnown > 0 ? ` The shares leave out ${totals.policiesNotKnown} of ${totals.policies} policies whose number of rules is not known.` : ""}
          </Typography>
        </Box>
        <DataTable ariaLabel="Rule cleanup by policy" columns={columns} rows={rows} rowKey={row => row.policyId} sort={sort} fitColumns
          selectedKey={opened?.policyId ?? null} onRowClick={row => open(row.policyId)}
          emptyText={data.policies.length === 0 ? "No policy is stored." : "No policy has a disabled or deleted rule in this period."} />
        {hidden > 0 && <Box>
          <Button size="small" onClick={() => setShowAll(value => !value)}>
            {showAll ? "Hide policies without changes" : `Show policies without changes (${hidden})`}
          </Button>
        </Box>}
        <CleanupRulesPanel window={data} policyIds={rulesOf} title={rulesTitle}
          onClose={opened ? () => writeUrlParams({ policy_id: null }) : undefined} />
      </>}
    </Stack>
  );
}
