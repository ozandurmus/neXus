import { useEffect, useState } from "react";
import { Alert, Box, Button, Stack, Tab, Tabs, Typography } from "@mui/material";

import { canonicalPolicyEntryHref } from "../../../contracts/links";
import {
  getRuleCleanupRules,
  type CleanupKind, type CleanupNames, type CleanupRule, type CleanupRules, type CleanupWindow,
} from "../../../modules/reporting/ruleCleanupApi";
import { m3 } from "../../../theme/m3Theme";
import { DataTable, type DataColumn } from "../../../ui-kit/DataTable";
import { M3Button } from "../../../ui-kit/M3Widgets";
import { formatStamp } from "../../../ui-kit/time";
import { riskyFailureText } from "../risky/riskyMonthWords";

const KINDS: readonly { readonly id: CleanupKind; readonly label: string }[] = [
  { id: "DISABLED", label: "Disabled" }, { id: "DELETED", label: "Deleted" },
  { id: "ENABLED_AGAIN", label: "Enabled again" }, { id: "ALL", label: "All" },
];
const KIND_WORDS: Readonly<Record<CleanupRule["kind"], string>> = { DISABLED: "Disabled", DELETED: "Deleted", ENABLED_AGAIN: "Enabled again" };

function names(cell: CleanupNames) {
  if (cell.names.length === 0) return "—";
  return `${cell.negated ? "not: " : ""}${cell.names.join(", ")}${cell.more > 0 ? ` +${cell.more} more` : ""}`;
}

const note = (text: string) => <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{text}</Typography>;

function when(rule: CleanupRule) {
  return <Box data-cleanup-when={rule.ruleId}>
    {KIND_WORDS[rule.kind]}
    {note(rule.atSource === "READ"
      ? `found by the read of ${formatStamp(rule.at)}${rule.previousReadAt ? `, the read before was ${formatStamp(rule.previousReadAt)}` : ""}`
      : formatStamp(rule.at))}
    {rule.kind === "DELETED" && rule.disabledBefore && note(rule.disabledSince
      ? `Was already disabled, since ${formatStamp(rule.disabledSince)}` : "Was already disabled, since an unknown time")}
    {rule.createdInPeriod && note("Created and deleted in this period; not in the share")}
  </Box>;
}

const COLUMNS: DataColumn<CleanupRule>[] = [
  { key: "policy", header: "Policy", wrap: true, width: "12%", render: rule => rule.policyName },
  {
    key: "number", header: "Rule", width: 70, wrap: true,
    render: rule => {
      const label = rule.number ?? "UNKNOWN";
      // A deleted rule has nothing to open.
      if (rule.kind === "DELETED") return label;
      return <a aria-label={`Open rule ${label}`}
        href={`${canonicalPolicyEntryHref("rules")}?policy_id=${encodeURIComponent(rule.policyId)}&rule=${encodeURIComponent(rule.ruleId)}`}>{label}</a>;
    },
  },
  {
    key: "name", header: "Name", wrap: true,
    render: rule => <Box data-cleanup-rule={rule.ruleId}>{rule.name || "—"}{rule.section && note(rule.section)}</Box>,
  },
  { key: "uid", header: "UID", wrap: true, mono: true, width: "10%", priority: 2, render: rule => rule.uid || "—" },
  { key: "source", header: "Source", wrap: true, width: "11%", priority: 2, render: rule => names(rule.source) },
  { key: "destination", header: "Destination", wrap: true, width: "11%", priority: 2, render: rule => names(rule.destination) },
  { key: "service", header: "Service", wrap: true, width: "9%", priority: 2, render: rule => names(rule.service) },
  { key: "comment", header: "Comment", wrap: true, width: "10%", priority: 2, render: rule => rule.comment || "—" },
  { key: "when", header: "What and when", wrap: true, width: "16%", render: when },
  { key: "by", header: "By whom", wrap: true, width: "10%", priority: 2, render: rule => rule.by },
];

/** The rules behind the numbers, one kind at a time, in pages the server cuts. */
export function CleanupRulesPanel({ window, policyIds, title, onClose }: {
  readonly window: CleanupWindow;
  readonly policyIds: readonly string[];
  readonly title: string;
  readonly onClose?: () => void;
}) {
  const [kind, setKind] = useState<CleanupKind>("DISABLED");
  const [page, setPage] = useState(0);
  const [answered, setAnswered] = useState<{ asked: string; data: CleanupRules } | null>(null);
  const [failure, setFailure] = useState<{ asked: string; error: unknown } | null>(null);
  const [revision, setRevision] = useState(0);
  const scope = JSON.stringify([window.from, window.to, policyIds]);
  const asked = JSON.stringify([scope, kind, page]);

  useEffect(() => { setPage(0); }, [scope]);
  useEffect(() => {
    // An answer for an earlier choice, tab or page is dropped.
    let live = true;
    setFailure(null);
    getRuleCleanupRules(window, policyIds, kind, page).then(
      data => {
        if (!live) return;
        if (!data || !Array.isArray(data.rows)) setFailure({ asked, error: { body: { reason: "The answer could not be read." } } });
        else setAnswered({ asked, data });
      },
      error => { if (live) setFailure({ asked, error }); },
    );
    return () => { live = false; };
  }, [asked, revision]); // eslint-disable-line react-hooks/exhaustive-deps

  const failed = failure && failure.asked === asked ? failure.error : null;
  const data = !failed && answered && answered.asked === asked ? answered.data : null;
  // The counts of the same choice stay on the tabs while another tab or page loads.
  const counts = answered && JSON.parse(answered.asked)[0] === scope ? answered.data.counts : null;
  const count = (id: CleanupKind) => !counts ? ""
    : ` (${id === "ALL" ? counts.DISABLED + counts.DELETED + counts.ENABLED_AGAIN : counts[id]})`;

  return (
    <Box component="section" aria-label="Rules of the report" sx={{ minWidth: 0 }}>
      <Stack direction="row" gap={1.5} flexWrap="wrap" useFlexGap alignItems="center">
        <Typography component="h3" sx={{ fontSize: 16, fontWeight: 700, overflowWrap: "anywhere" }}>{title}</Typography>
        {onClose && <Button size="small" onClick={onClose}>Back to the chosen policies</Button>}
      </Stack>
      <Tabs value={kind} variant="scrollable" scrollButtons="auto" aria-label="Rules by kind"
        onChange={(_, value: CleanupKind) => { setKind(value); setPage(0); }}>
        {KINDS.map(item => <Tab key={item.id} value={item.id} sx={{ textTransform: "none" }} label={`${item.label}${count(item.id)}`} />)}
      </Tabs>
      {failed ? <Alert severity="error" action={<M3Button emphasis="text" onClick={() => setRevision(n => n + 1)}>Retry</M3Button>}>
        The rules could not be read. {riskyFailureText(failed)}
      </Alert> : null}
      {!data && !failed && <Typography role="status" variant="body2">Loading the rules…</Typography>}
      {data && <DataTable ariaLabel="Disabled and deleted rules" columns={COLUMNS} rows={[...data.rows]}
        rowKey={rule => `${rule.policyId}-${rule.kind}-${rule.ruleId}-${rule.at}`} fitColumns
        page={data.total > data.pageSize ? {
          offset: data.page * data.pageSize, size: data.pageSize, total: data.total, noun: "rules",
          onPage: offset => setPage(Math.floor(offset / data.pageSize)),
        } : undefined}
        emptyText="No rule of this kind in this period." />}
    </Box>
  );
}
