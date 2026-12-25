import { useEffect, useState } from "react";
import { Box, Button, Chip, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, Typography } from "@mui/material";
import {
  downloadPolicyRiskyRules, getPolicyRiskyRules,
  type PolicyCell, type RiskyList, type RiskyRuleRow, type RiskyRulesPage, type RiskyState,
} from "../../modules/policy/api";
import { policyFailureText } from "./PolicyRuleViewer";
import { InsightsLabelFilter, labelRefusalText } from "../../shared-domain/InsightsLabelFilter";
import { useApprovedLabels, useLabelFilter } from "../../shared-domain/LabelFilter";
import { formatLabelFilter } from "../../shared-domain/labelModel";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";

export const RISKY_LISTS: readonly { id: RiskyList; title: string; mark: string; rule: string }[] = [
  { id: "ANY_SOURCE", title: "Any source", mark: "Any source",
    rule: "The source cell is Any or covers every IPv4 address. A negated cell, a rule limited to users and an access role are not Any." },
  { id: "ANY_DESTINATION", title: "Any destination", mark: "Any destination", rule: "The destination cell is Any or covers every IPv4 address. A negated cell is not Any." },
  { id: "ANY_SERVICE", title: "Any service", mark: "Any service", rule: "The service cell is Any. application-default is not Any." },
  { id: "ANY_ALL", title: "Any source, destination and service", mark: "Any source, destination and service",
    rule: "Source, destination and service are all Any." },
  { id: "BROAD_ACCESS", title: "Broad access", mark: "Broad access", rule: "The stored permissiveness level of the rule is High." },
  { id: "HIGH_RISK_SERVICE", title: "High-risk services", mark: "High-risk service",
    rule: "The service cell includes tcp 21, 23, 80, 389 or 8080. A rule with Any service is listed under Any service, not here. An application or application-default service is not evaluable, because its ports are not read." },
];

const PORT_WORDS: Record<number, string> = { 21: "tcp/21 FTP", 23: "tcp/23 Telnet", 80: "tcp/80 HTTP", 389: "tcp/389 LDAP", 8080: "tcp/8080 HTTP" };
const NAME_CAP = 3;

function capped(values: readonly string[]) {
  const shown = values.slice(0, NAME_CAP).join(", ");
  return values.length > NAME_CAP ? `${shown} +${values.length - NAME_CAP} more` : shown;
}

function cellWords(cell: PolicyCell | undefined, names: ReadonlyMap<string, string>) {
  if (!cell || cell.refs.length === 0) return "—";
  const text = capped(cell.refs.map(ref => names.get(ref) ?? "UNKNOWN"));
  return cell.negated ? `not ${text}` : text;
}

function lastHitWords(row: RiskyRuleRow) {
  if (row.counterState === "NOT_ON_FIREWALL") return "Not on the firewall yet";
  if (row.lastHit) return formatStamp(row.lastHit);
  if (row.hits === 0) return "0 hits reported";
  return typeof row.hits === "number" ? `${formatCount(row.hits)} hits, no date` : "not reported";
}

function markWords(row: RiskyRuleRow, id: RiskyList) {
  const list = RISKY_LISTS.find(entry => entry.id === id);
  const mark = list?.mark ?? "UNKNOWN";
  if (id !== "HIGH_RISK_SERVICE" || row.riskyPorts.length === 0) return mark;
  return `${mark}: ${row.riskyPorts.map(port => PORT_WORDS[port] ?? "UNKNOWN").join(", ")}`;
}

/** The two counts the Insights card shows; null is a count that is not known, never zero. */
export interface RiskyCounts { readonly broad: number | null; readonly anySource: number | null }
export const UNKNOWN_RISKY_COUNTS: RiskyCounts = { broad: null, anySource: null };

/**
 * "Risky rules" of one opened package (PO 2026-12-23): six lists of enabled accept rules, each with its count and the rules
 * it could not evaluate. Read-only; a mark is an observation, never a violation, and nothing is proposed here.
 */
export function PolicyRiskyRules({ policy, policyIds, days, openRule, onCounts }: {
  policy: string; policyIds?: readonly string[]; days: number; openRule: (id: string, days: number) => void;
  /** Told the counts whenever they change, and that they are unknown when this goes away. Must be a stable function. */
  onCounts?: (counts: RiskyCounts) => void;
}) {
  const labelRead = useApprovedLabels();
  const [labelValues, setLabelValues] = useLabelFilter();
  const labels = formatLabelFilter(labelValues) ?? "";
  const [list, setList] = useState<RiskyList>("ANY_SOURCE"), [state, setState] = useState<RiskyState>("MEMBERS");
  const [page, setPage] = useState(0), [text, setText] = useState(""), [query, setQuery] = useState("");
  const [answered, setAnswered] = useState<{ key: string; data: RiskyRulesPage } | null>(null), [error, setError] = useState(""), [revision, setRevision] = useState(0);
  // An answer belongs to the policy and label filter it was asked for: another one never shows its counts.
  const answerKey = JSON.stringify([policy, labels]);
  const data = answered && answered.key === answerKey ? answered.data : null;
  const [exporting, setExporting] = useState(false), [exportError, setExportError] = useState("");

  useEffect(() => {
    const timer = window.setTimeout(() => { if (text !== query) { setQuery(text); setPage(0); } }, 300);
    return () => window.clearTimeout(timer);
  }, [text, query]);

  useEffect(() => {
    let live = true;
    setError(""); setExportError("");
    getPolicyRiskyRules(policy, list, state, page, query, days, labels).then(
      answer => {
        if (!live) return;
        // An answer without its counts is unreadable, never an empty result; so is one that does not say it was filtered.
        const left = answer?.labelFilter?.policyMatches === false;
        if (answer && (!labels || answer.labelFilter) && (answer.supported === false || left || Array.isArray(answer.lists))) setAnswered({ key: JSON.stringify([policy, labels]), data: answer });
        else { setAnswered(null); setError("Risky rules could not be read."); }
      },
      failure => { if (live) { setAnswered(null); setError(labelRefusalText(failure) ?? policyFailureText(failure, "Risky rules could not be read.")); } },
    );
    return () => { live = false; };
  }, [policy, list, state, page, query, days, revision, labels]);
  useEffect(() => { setPage(0); }, [labels]);

  const exportCsv = async () => {
    setExporting(true); setExportError("");
    try {
      const url = URL.createObjectURL(await downloadPolicyRiskyRules(policy, list, state, query, days, labels)), a = document.createElement("a");
      a.href = url; a.download = "policy-risky-rules.csv"; a.click(); URL.revokeObjectURL(url);
    } catch (failure) { setExportError(policyFailureText(failure, "Risky rules CSV could not be exported.")); }
    finally { setExporting(false); }
  };

  const select = (nextList: RiskyList, nextState: RiskyState) => { setList(nextList); setState(nextState); setPage(0); };
  const entry = RISKY_LISTS.find(item => item.id === list)!;
  const counts = new Map((data?.lists ?? []).map(item => [item.id, item]));
  const selected = counts.get(list);
  // The rows belong to the list the service answered for; until it answers for the chosen one the table says it is loading.
  const outside = data?.labelFilter?.policyMatches === false;
  const current = data && data.riskList === list && data.riskState === state && data.page === page ? data : null;
  const names = new Map((current?.objects ?? []).map(object => [object.id, object.name]));
  const users = data?.vendor !== "CP";
  const countOf = (id: RiskyList) => {
    const count = data?.supported && !outside ? counts.get(id)?.count : undefined;
    return typeof count === "number" ? count : null;
  };
  const broadCount = countOf("BROAD_ACCESS"), anySourceCount = countOf("ANY_SOURCE");
  useEffect(() => { onCounts?.({ broad: broadCount, anySource: anySourceCount }); }, [onCounts, broadCount, anySourceCount]);
  useEffect(() => () => onCounts?.(UNKNOWN_RISKY_COUNTS), [onCounts]);
  const total = current?.total ?? 0, pageSize = current?.pageSize ?? 100, pages = Math.max(1, Math.ceil(total / pageSize));

  return <Box component="section" aria-label="Risky rules" data-risky-rules sx={{ my: 2 }}>
    <Typography component="h3" sx={{ fontSize: 16, fontWeight: 700 }}>Risky rules</Typography>
    <InsightsLabelFilter read={labelRead} policyIds={policyIds ?? [policy]} value={labelValues} onChange={setLabelValues} />
    {error && <Stack direction="row" gap={1} alignItems="center">
      <Typography role="status" variant="body2" data-risky-error>{error}</Typography>
      <Button size="small" onClick={() => setRevision(value => value + 1)}>Retry risky rules</Button>
    </Stack>}
    {!data && !error && <Typography role="status" variant="body2">Loading risky rules…</Typography>}
    {outside && <Typography role="status" variant="body2" data-risky-label-outside>
      This policy does not carry the chosen labels, so its risky rules are not listed. This is not a result of nothing found.
    </Typography>}
    {data && !outside && !data.supported && <Typography variant="body2">Risky rules are not evaluated for this policy's vendor. This is not a result of nothing found.</Typography>}
    {data?.supported && !outside && <>
      <Typography variant="body2">
        Enabled rules that accept traffic, read from the stored policy{data.collectedAt ? ` collected ${formatStamp(data.collectedAt)}` : ""}.
        A risk mark is an observation, not a violation; nothing is changed or proposed here.
        A rule can be in several lists, so the counts are not added up.
      </Typography>
      <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
        {formatCount(data.assessed ?? 0)} rules read. Each rule is read on its own cells.
        {data.vendor === "CP" ? " An inline layer's parent rule may narrow a rule further." : ""}
        {data.vendor === "ASA" ? " any4 (and any 0.0.0.0/0 cell) is listed under Any source and Any destination; any6 alone is not." : ""}
        {data.notAssessed ? ` ${formatCount(data.notAssessed)} more rules are not assessed because their enabled state or action is unknown.` : ""}
      </Typography>
      {data.complete === false && <Typography role="status" variant="body2" data-risky-incomplete>
        The collection is incomplete: these counts cover only the collected rules.
      </Typography>}
      <Tabs value={list} variant="scrollable" scrollButtons="auto" aria-label="Risky rule lists" onChange={(_, value: RiskyList) => select(value, "MEMBERS")}>
        {RISKY_LISTS.map(item => <Tab key={item.id} value={item.id} data-risky-tab={item.id} sx={{ textTransform: "none" }}
          label={`${item.title} (${counts.has(item.id) ? formatCount(counts.get(item.id)!.count) : "UNKNOWN"})`} />)}
      </Tabs>
      <Typography variant="caption" display="block" sx={{ mt: 1, color: m3.onSurfaceVar }} data-risky-rule-words>{entry.rule}</Typography>
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ my: 1 }}>
        {state === "MEMBERS"
          ? selected && selected.notEvaluable > 0
            ? <Button size="small" data-risky-not-evaluable onClick={() => select(list, "NOT_EVALUABLE")}>
              +{formatCount(selected.notEvaluable)} not evaluable: show
            </Button>
            : <Typography variant="caption">{selected ? "0 not evaluable" : "Not evaluable: UNKNOWN"}</Typography>
          : <>
            <Typography role="status" variant="body2">Showing the rules that could not be evaluated for this list. They are not counted as safe.</Typography>
            <Button size="small" onClick={() => select(list, "MEMBERS")}>Show the listed rules</Button>
          </>}
        <TextField size="small" label="Filter risky rules" value={text} onChange={event => setText(event.target.value)} />
        <Button size="small" variant="outlined" disabled={exporting} onClick={() => void exportCsv()}>Export risky rules CSV</Button>
      </Stack>
      {exportError && <Typography role="status" variant="body2">{exportError}</Typography>}
      {!current && !error && <Typography role="status" variant="body2">Loading this list…</Typography>}
      {current && (current.rows?.length ?? 0) === 0 && <Typography variant="body2" data-risky-empty>
        {query.trim() ? "No rule of this list matches the filter." : state === "MEMBERS" ? "No rule is listed here." : "No rule is left unevaluated here."}
      </Typography>}
      {current && (current.rows?.length ?? 0) > 0 && <TableContainer sx={{ maxHeight: 440, border: `1px solid ${m3.outlineVar}` }}>
        <Table size="small" stickyHeader aria-label={`Risky rules: ${entry.title}`}>
          <TableHead><TableRow>
            <TableCell>Rule</TableCell><TableCell>Name</TableCell><TableCell>Source</TableCell><TableCell>Destination</TableCell>
            <TableCell>Service</TableCell><TableCell>Application</TableCell>{users && <TableCell>Users</TableCell>}
            <TableCell>Risk marks</TableCell><TableCell>Last hit</TableCell>
          </TableRow></TableHead>
          <TableBody>{current.rows!.map(row => <TableRow key={row.ruleId} data-risky-row={row.ruleId}>
            <TableCell>
              <Button size="small" aria-label={`Open rule ${row.number}`} onClick={() => openRule(row.ruleId, days)}>{row.number}</Button>
              {row.sectionName && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{row.sectionName}</Typography>}
            </TableCell>
            <TableCell>{row.name || "—"}</TableCell>
            <TableCell>{cellWords(row.source, names)}</TableCell>
            <TableCell>{cellWords(row.destination, names)}</TableCell>
            <TableCell>{cellWords(row.service, names)}</TableCell>
            <TableCell>{cellWords(row.application, names)}</TableCell>
            {users && <TableCell>{row["source-user"].length === 0 ? "any" : `limited to users: ${capped(row["source-user"])}`}</TableCell>}
            <TableCell>
              <Stack direction="row" gap={0.5} flexWrap="wrap">
                {row.riskMarks.map(mark => <Chip key={mark} size="small" variant="outlined" label={markWords(row, mark)} />)}
              </Stack>
            </TableCell>
            <TableCell>{lastHitWords(row)}</TableCell>
          </TableRow>)}</TableBody>
        </Table>
      </TableContainer>}
      {current && total > 0 && <Stack direction="row" gap={1} alignItems="center" sx={{ mt: 0.5 }}>
        <Typography variant="caption">
          {formatCount(total)} rules · page {page + 1} of {pages} · most risk marks first, then the broad-access ranking, then the rule number
        </Typography>
        {pages > 1 && <>
          <Button size="small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous risky rules</Button>
          <Button size="small" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next risky rules</Button>
        </>}
      </Stack>}
    </>}
  </Box>;
}
