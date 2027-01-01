import { useEffect, useState } from "react";
import { Alert, Box, Button, Chip, MenuItem, Stack, Tab, Tabs, TextField, Typography } from "@mui/material";

import { canonicalPolicyEntryHref } from "../../../contracts/links";
import {
  getRiskyMonthRules, riskyMonthsXlsxHref,
  type RiskyMonthRule, type RiskyMonthRules, type RiskyRuleChange,
} from "../../../modules/reporting/riskyMonthsApi";
import { m3 } from "../../../theme/m3Theme";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { formatStamp } from "../../../ui-kit/time";
import { MARK_WORDS, REASON_WORDS, monthWords, riskyFailureText, whyWords } from "./riskyMonthWords";

const PAGE = 100;
type View = RiskyRuleChange | "ALL";
const VIEWS: readonly { readonly id: View; readonly label: string }[] = [
  { id: "ADDED", label: "Added" }, { id: "REMOVED", label: "Removed" }, { id: "STAYED", label: "Stayed" }, { id: "ALL", label: "All" },
];
const ORDER: Readonly<Record<RiskyRuleChange, number>> = { ADDED: 0, REMOVED: 1, STAYED: 2 };

/** A rule that went out is shown with the marks it had. */
function marksOf(rule: RiskyMonthRule): string[] {
  const marks = rule.change === "REMOVED" && rule.previousMarks.length > 0 ? rule.previousMarks : rule.marks;
  return marks.filter(mark => mark in MARK_WORDS);
}

function names(values: readonly string[], more: number) {
  if (values.length === 0) return "—";
  return `${values.join(", ")}${more > 0 ? ` +${more} more` : ""}`;
}

function columnsFor(policyId: string, comparable: boolean): DataColumn<RiskyMonthRule>[] {
  const columns: DataColumn<RiskyMonthRule>[] = [
    {
      key: "number", header: "Rule", width: 80, wrap: true,
      render: rule => {
        const label = rule.number ?? "UNKNOWN";
        // A deleted rule has nothing to open.
        if (rule.why === "DELETED") return label;
        return <a aria-label={`Open rule ${label}`}
          href={`${canonicalPolicyEntryHref("rules")}?policy_id=${encodeURIComponent(policyId)}&rule=${encodeURIComponent(rule.ruleId)}`}>{label}</a>;
      },
    },
    {
      key: "name", header: "Name", wrap: true,
      render: rule => <Box data-risky-month-rule={rule.ruleId}>
        {rule.name || "—"}
        {rule.section && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{rule.section}</Typography>}
      </Box>,
    },
    { key: "source", header: "Source", wrap: true, width: "14%", priority: 2, render: rule => names(rule.source, rule.more.source) },
    { key: "destination", header: "Destination", wrap: true, width: "14%", priority: 2, render: rule => names(rule.destination, rule.more.destination) },
    { key: "service", header: "Service", wrap: true, width: "12%", priority: 2, render: rule => names(rule.service, rule.more.service) },
    {
      key: "marks", header: "Marks", wrap: true, width: "18%",
      render: rule => <Stack direction="row" gap={0.5} flexWrap="wrap" useFlexGap>
        {marksOf(rule).map(mark => <Chip key={mark} size="small" variant="outlined" label={MARK_WORDS[mark]} />)}
      </Stack>,
    },
  ];
  if (comparable) {
    columns.push({
      key: "why", header: "What happened", wrap: true, width: "16%",
      render: rule => <Box data-risky-why={rule.ruleId}>
        {whyWords(rule)}
        {rule.changedAt && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{formatStamp(rule.changedAt)}</Typography>}
      </Box>,
    });
  }
  return columns;
}

/** The risky rules of one policy in one month, with what came in and what went out. */
export function RiskyMonthRulesPanel({ month, policyId, onClose }: {
  readonly month: string; readonly policyId: string;
  /** Absent when the policy is the only chosen one: then its rules belong to the choice. */
  readonly onClose?: () => void;
}) {
  const [answered, setAnswered] = useState<{ month: string; data: RiskyMonthRules } | null>(null);
  const [failure, setFailure] = useState<{ month: string; error: unknown } | null>(null);
  const [revision, setRevision] = useState(0);
  const [view, setView] = useState<View>("ALL");
  const [mark, setMark] = useState("ALL");
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    // An answer for an earlier month or policy is dropped (another policy is another panel).
    let live = true;
    setFailure(null);
    setOffset(0);
    getRiskyMonthRules(month, policyId).then(
      data => {
        if (!live) return;
        if (!data || !Array.isArray(data.rules)) setFailure({ month, error: { body: { reason: "The answer could not be read." } } });
        else setAnswered({ month, data });
      },
      error => { if (live) setFailure({ month, error }); },
    );
    return () => { live = false; };
  }, [month, policyId, revision]);

  const failed = failure && failure.month === month ? failure.error : null;
  const data = !failed && answered && answered.month === month ? answered.data : null;
  const marked = (data?.rules ?? []).filter(rule => mark === "ALL" || marksOf(rule).includes(mark));
  const shownView: View = data?.comparable ? view : "ALL";
  const rows = marked.filter(rule => shownView === "ALL" || rule.change === shownView);
  if (data?.comparable) rows.sort((a, b) => ORDER[a.change] - ORDER[b.change]);
  const count = (id: View) => (id === "ALL" ? marked.length : marked.filter(rule => rule.change === id).length);

  return (
    <Box component="section" aria-label="Rules of the chosen policy" sx={{ minWidth: 0 }}>
      <Stack direction="row" gap={1.5} flexWrap="wrap" useFlexGap alignItems="center">
        <Typography component="h3" sx={{ fontSize: 16, fontWeight: 700, overflowWrap: "anywhere" }}>
          {data ? `${data.name}: ` : ""}risky rules, {monthWords(month)}
        </Typography>
        <Button size="small" variant="outlined" component="a" href={riskyMonthsXlsxHref(month, [policyId])} download>
          Download Excel for this policy
        </Button>
        {onClose && <Button size="small" onClick={onClose}>Close the rules</Button>}
      </Stack>
      {failed ? <Alert severity="error" action={<M3Button emphasis="text" onClick={() => setRevision(n => n + 1)}>Retry</M3Button>}>
        The rules of this policy could not be read. {riskyFailureText(failed)}
      </Alert> : null}
      {!data && !failed && <Typography role="status" variant="body2">Loading the rules…</Typography>}
      {data && <Stack spacing={1} sx={{ mt: 1 }}>
        {!data.comparable && <Alert severity="info">
          {(data.reason && REASON_WORDS[data.reason]) ?? "Not comparable"}. What was added or removed is not known.
        </Alert>}
        {data.comparable && <Tabs value={view} variant="scrollable" scrollButtons="auto" aria-label="Rules by change"
          onChange={(_, value: View) => { setView(value); setOffset(0); }}>
          {VIEWS.map(item => <Tab key={item.id} value={item.id} sx={{ textTransform: "none" }} label={`${item.label} (${count(item.id)})`} />)}
        </Tabs>}
        <Box>
          <TextField select size="small" label="Mark" value={mark} sx={{ minWidth: 280 }}
            onChange={event => { setMark(event.target.value); setOffset(0); }}>
            <MenuItem value="ALL">All marks</MenuItem>
            {Object.entries(MARK_WORDS).map(([id, label]) => <MenuItem key={id} value={id}>{label}</MenuItem>)}
          </TextField>
        </Box>
        <DataTable ariaLabel="Rules of the policy" columns={columnsFor(policyId, data.comparable)} rows={rows.slice(offset, offset + PAGE)}
          rowKey={rule => `${rule.change}-${rule.ruleId}`} fitColumns
          page={rows.length > PAGE ? { offset, size: PAGE, total: rows.length, onPage: setOffset, noun: "rules" } : undefined}
          emptyText={data.rules.length > 0 ? "No rule matches the filters."
            : data.reason === "NOT_READ" ? "This policy was not read this month." : "No risky rule is listed for this policy."} />
      </Stack>}
    </Box>
  );
}
