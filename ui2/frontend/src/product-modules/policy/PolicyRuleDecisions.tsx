import { useEffect, useState } from "react";
import { Box, Button, Chip, Stack, Tab, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, Tabs, TextField, Tooltip, Typography } from "@mui/material";
import {
  downloadPolicyRuleDecisions, getPolicyRuleDecisions,
  type PolicyCell, type RuleDecisionRow, type RuleDecisionsPage,
} from "../../modules/policy/api";
import { policyFailureText } from "./PolicyRuleViewer";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";

/** The decision codes in screen order. `words` says what the tab means and what it does not prove. */
const DECISIONS: readonly { id: string; title: string; words: (unused: string, recent: string) => string }[] = [
  { id: "DISABLE", title: "Disable", words: unused => `No hit in the counter for ${unused} days, or an earlier rule takes this traffic first. Confirm in the traffic log before disabling.` },
  { id: "NARROW", title: "Narrow", words: () => "The rule is wider than it should be. Width does not show that the traffic is unwanted; narrow it from a traffic log." },
  { id: "CHANGE_SERVICE", title: "Change the service", words: () => "The service cell opens more than a rule should. This does not show which ports are in use; check the traffic log." },
  { id: "TURN_ON_LOG", title: "Turn on logging", words: () => "The rule does not log, so its traffic cannot be checked. Logging says nothing about the past." },
  { id: "WAIT", title: "Wait", words: (_unused, recent) => `Too early to decide, for example a change in the last ${recent} days or a covering rule that changes first. This does not show that the rule is fine.` },
  { id: "KEEP_PROTECTED", title: "Protected site", words: () => "The rule serves a protected site, so no change is proposed. This does not prove the rule is needed." },
  { id: "KEEP", title: "Keep", words: () => "Nothing to change was found in what was read. This does not prove the rule is safe." },
  { id: "CANNOT_TELL", title: "Cannot tell", words: () => "The evidence needed to decide could not be read. These rules are not counted as safe." },
];

const REASON_WORDS: Record<string, (unused: string, recent: string) => string> = {
  NO_HIT_RECORDED: () => "No hit is recorded in the counter.",
  LAST_HIT_OLD: unused => `The last hit is older than ${unused} days.`,
  COVERED_BY_EARLIER_RULE: () => "An earlier rule takes all of this traffic first.",
  WIDE_SOURCE: () => "The source is wide.",
  WIDE_DESTINATION: () => "The destination is wide.",
  WIDE_SERVICE: () => "The service is wide.",
  DYNAMIC_PORT_RANGE: () => "The service includes a dynamic port range.",
  NOT_LOGGED: () => "The rule does not log.",
  CHANGED_RECENTLY: (_unused, recent) => `The rule changed in the last ${recent} days.`,
  COVERING_RULE_WILL_CHANGE: () => "The rule that covers it is due to change first.",
  PROTECTED_SITE: () => "It serves a protected site.",
  FIREWALL_OWN_RULE: () => "It is a rule for the firewall itself.",
  NOTHING_TO_DO: () => "Nothing to change was found.",
  HITS_UNKNOWN: () => "The hit counter is not known.",
  CELL_UNREADABLE: () => "A cell of the rule could not be read.",
};

const CAUTION_WORDS: Record<string, string> = {
  PROTECTED_SIDE_STAYS: "Leave the protected side as it is",
  HIDES_LOWER_RULES: "Hides lower rules",
  USED_NEAR_THRESHOLD: "Last used close to the limit",
  NOT_USED: "Not used",
  CONFIRM_IN_LOGS: "Confirm in the traffic log",
};

const PROTECTED_WORDS: Record<string, string> = {
  NOT_SET: "No protected site is set, so rules written for a second data center may be listed under Disable.",
  UNREADABLE: "The network list could not be read, so rules of a protected site may be listed under Disable.",
};

const NAME_CAP = 3;
function cellWords(cell: PolicyCell | undefined, names: ReadonlyMap<string, string>) {
  if (!cell || cell.refs.length === 0) return "—";
  const shown = cell.refs.slice(0, NAME_CAP).map(ref => names.get(ref) ?? "UNKNOWN").join(", ");
  const text = cell.refs.length > NAME_CAP ? `${shown} +${cell.refs.length - NAME_CAP} more` : shown;
  return cell.negated ? `not ${text}` : text;
}

const UNITS = ["thousand", "million", "billion", "trillion", "quadrillion", "quintillion", "sextillion", "septillion", "octillion", "nonillion", "decillion"];

/** A decimal string of any size in short words; computed on integers, so nothing is lost above 2^53. */
export function openSpaceWords(value: string): { short: string; full: string } {
  if (!/^\d+$/.test(value)) return { short: "UNKNOWN", full: "UNKNOWN" };
  const exact = BigInt(value), full = exact.toLocaleString("en-US");
  const thousand = BigInt(1000), ten = BigInt(10), two = BigInt(2);
  if (exact < thousand) return { short: full, full };
  let unit = thousand, index = 0;
  const tenthsOf = () => (exact * ten + unit / two) / unit;
  // 999.95 thousand rounds to 1,000.0 thousand, which is said as 1 million.
  while (index < UNITS.length - 1 && tenthsOf() >= thousand * ten) { unit *= thousand; index += 1; }
  const tenths = tenthsOf(), rest = tenths % ten;
  return { short: `${(tenths / ten).toLocaleString("en-US")}${rest === BigInt(0) ? "" : `.${rest}`} ${UNITS[index]}`, full };
}

function lastHitWords(row: RuleDecisionRow) {
  if (row.lastHit) return formatStamp(row.lastHit);
  if (row.hits === 0) return "0 hits reported";
  return typeof row.hits === "number" ? `${formatCount(row.hits)} hits, no date` : "not reported";
}

/** What a related rule is to this one; said only when the reasons and the order support it. */
function relatedWords(row: RuleDecisionRow, number: number) {
  if (number < row.number && row.decisionReasons.includes("COVERED_BY_EARLIER_RULE")) return `Rule ${number} takes this traffic first`;
  if (number < row.number && row.decisionReasons.includes("COVERING_RULE_WILL_CHANGE")) return `Rule ${number} covers this one and is due to change`;
  if (number > row.number && row.decisionCautions.includes("HIDES_LOWER_RULES")) return `This rule hides rule ${number}`;
  return `Related: rule ${number}`;
}

export type DisableQueue = "unused" | "shadowed";

/** What the Insights card shows; a null count is a count that is not known, never zero. */
export interface DecisionCounts {
  readonly state: "UNKNOWN" | "KNOWN" | "UNAVAILABLE" | "UNSUPPORTED";
  readonly disable: number | null; readonly narrow: number | null; readonly wait: number | null;
}
export const UNKNOWN_DECISION_COUNTS: DecisionCounts = { state: "UNKNOWN", disable: null, narrow: null, wait: null };

/**
 * "Rule decisions" of one opened package (PO 2026-12-26): per rule what to do, why, how much it opens and the next step.
 * Read-only: the next step opens the rule or its queue; nothing is changed here.
 */
export function PolicyRuleDecisions({ policy, days, openRule, openQueue, onCounts }: {
  policy: string; days: number; openRule: (id: string, days: number) => void; openQueue: (queue: DisableQueue, ruleId: string) => void;
  /** Told the counts whenever they change, and that they are unknown when this goes away. Must be a stable function. */
  onCounts?: (counts: DecisionCounts) => void;
}) {
  const [decision, setDecision] = useState("DISABLE");
  const [page, setPage] = useState(0), [text, setText] = useState(""), [query, setQuery] = useState("");
  const [data, setData] = useState<RuleDecisionsPage | null>(null), [error, setError] = useState(""), [unavailable, setUnavailable] = useState(false);
  const [revision, setRevision] = useState(0);
  const [exporting, setExporting] = useState(false), [exportError, setExportError] = useState("");

  useEffect(() => {
    const timer = window.setTimeout(() => { if (text !== query) { setQuery(text); setPage(0); } }, 300);
    return () => window.clearTimeout(timer);
  }, [text, query]);

  useEffect(() => {
    let live = true;
    setError(""); setExportError(""); setUnavailable(false);
    getPolicyRuleDecisions(policy, decision, page, query, days).then(
      answer => {
        if (!live) return;
        // An answer without its counts is unreadable, never an empty result.
        if (answer && (answer.supported === false || (answer.supported === true && Array.isArray(answer.decisions)))) setData(answer);
        else { setData(null); setError("Rule decisions could not be read."); }
      },
      failure => {
        if (!live) return;
        setData(null);
        // A server without this route yet.
        if ((failure as { status?: unknown } | null)?.status === 404) setUnavailable(true);
        else setError(policyFailureText(failure, "Rule decisions could not be read."));
      },
    );
    return () => { live = false; };
  }, [policy, decision, page, query, days, revision]);

  const countById = new Map((data?.supported ? data.decisions ?? [] : []).map(item => [item.id, item.count]));
  const countOf = (id: string) => { const count = countById.get(id); return typeof count === "number" ? count : null; };
  const state: DecisionCounts["state"] = unavailable ? "UNAVAILABLE" : !data ? "UNKNOWN" : data.supported ? "KNOWN" : "UNSUPPORTED";
  const disable = countOf("DISABLE"), narrow = countOf("NARROW"), wait = countOf("WAIT");
  useEffect(() => { onCounts?.({ state, disable, narrow, wait }); }, [onCounts, state, disable, narrow, wait]);
  useEffect(() => () => onCounts?.(UNKNOWN_DECISION_COUNTS), [onCounts]);

  const exportCsv = async (chosen: string) => {
    setExporting(true); setExportError("");
    try {
      const url = URL.createObjectURL(await downloadPolicyRuleDecisions(policy, chosen, chosen ? query : "", days)), a = document.createElement("a");
      a.href = url; a.download = "policy-rule-decisions.csv"; a.click(); URL.revokeObjectURL(url);
    } catch (failure) { setExportError(policyFailureText(failure, "Rule decisions CSV could not be exported.")); }
    finally { setExporting(false); }
  };

  const unused = typeof data?.unusedDays === "number" ? String(data.unusedDays) : "UNKNOWN";
  const recent = typeof data?.recentDays === "number" ? String(data.recentDays) : "UNKNOWN";
  const known = new Set(DECISIONS.map(item => item.id));
  const tabs = [...DECISIONS.map(item => ({ id: item.id, title: item.title })),
    ...(data?.decisions ?? []).filter(item => !known.has(item.id)).map(item => ({ id: item.id, title: "UNKNOWN" }))];
  const entry = DECISIONS.find(item => item.id === decision);
  // The rows belong to the list the service answered for; until it answers for the chosen one the table says it is loading.
  const current = data?.supported && data.decision === decision && data.page === page ? data : null;
  const rows = current?.rows ?? [];
  const names = new Map((current?.objects ?? []).map(object => [object.id, object.name ?? "UNKNOWN"]));
  const total = current?.total ?? 0, pageSize = current?.pageSize ?? 100, pages = Math.max(1, Math.ceil(total / pageSize));
  const protectedWords = data?.protectedSites === "SET" ? "" : PROTECTED_WORDS[data?.protectedSites ?? ""] ?? "Whether protected sites are set is UNKNOWN.";

  const nextStep = (row: RuleDecisionRow) => {
    if (row.ruleDecision === "DISABLE") {
      const queue: DisableQueue = row.decisionReasons.includes("COVERED_BY_EARLIER_RULE") ? "shadowed" : "unused";
      return <Button size="small" variant="outlined" aria-label={`Open rule ${row.number} in the ${queue} queue`} onClick={() => openQueue(queue, row.ruleId)}>
        {queue === "shadowed" ? "Open in Shadowed" : "Open in Unused"}
      </Button>;
    }
    const narrowing = row.ruleDecision === "NARROW";
    return <Button size="small" variant="outlined" aria-label={narrowing ? `Narrow rule ${row.number} from a log` : `Next step: open rule ${row.number}`}
      onClick={() => openRule(row.ruleId, days)}>{narrowing ? "Narrow from a log" : "Open the rule"}</Button>;
  };

  return <Box component="section" aria-label="Rule decisions" data-rule-decisions sx={{ my: 2 }}>
    <Typography component="h3" sx={{ fontSize: 16, fontWeight: 700 }}>Rule decisions</Typography>
    {(error || unavailable) && <Stack direction="row" gap={1} alignItems="center">
      <Typography role="status" variant="body2">{unavailable ? "Not available yet: this server does not answer rule decisions." : error}</Typography>
      <Button size="small" onClick={() => setRevision(value => value + 1)}>Retry rule decisions</Button>
    </Stack>}
    {!data && !error && !unavailable && <Typography role="status" variant="body2">Loading rule decisions…</Typography>}
    {data && !data.supported && <Typography variant="body2">Rule decisions are not evaluated for this policy's vendor. This is not a result of nothing found.</Typography>}
    {data?.supported && <>
      <Typography variant="body2">
        What to do with each rule, read from the stored policy{data.collectedAt ? ` collected ${formatStamp(data.collectedAt)}` : ""}. Nothing is changed here.
      </Typography>
      <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>
        {typeof data.assessed === "number" ? formatCount(data.assessed) : "UNKNOWN"} rules assessed.
        {data.notAssessed ? ` ${formatCount(data.notAssessed)} more rules are not assessed.` : ""}
      </Typography>
      {data.complete === false && <Typography role="status" variant="body2" data-decisions-incomplete>
        The collection is incomplete: these counts cover only the collected rules.
      </Typography>}
      <Tabs value={decision} variant="scrollable" scrollButtons="auto" aria-label="Rule decision lists" onChange={(_, value: string) => { setDecision(value); setPage(0); }}>
        {tabs.map(item => <Tab key={item.id} value={item.id} data-decision-tab={item.id} sx={{ textTransform: "none" }}
          label={`${item.title} (${countOf(item.id) === null ? "UNKNOWN" : formatCount(countOf(item.id))})`} />)}
      </Tabs>
      <Typography variant="caption" display="block" sx={{ mt: 1, color: m3.onSurfaceVar }} data-decision-words>{entry ? entry.words(unused, recent) : "UNKNOWN"}</Typography>
      {protectedWords && <Typography role="status" variant="body2" data-decisions-protected sx={{ my: 1, p: 1, border: `1px solid ${m3.outlineVar}`, borderRadius: 1 }}>{protectedWords}</Typography>}
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ my: 1 }}>
        <TextField size="small" label="Filter rule decisions" value={text} onChange={event => setText(event.target.value)} />
        <Button size="small" variant="outlined" disabled={exporting} onClick={() => void exportCsv(decision)}>Export this list CSV</Button>
        <Button size="small" variant="outlined" disabled={exporting} onClick={() => void exportCsv("")}>Export all decisions CSV</Button>
      </Stack>
      {exportError && <Typography role="status" variant="body2">{exportError}</Typography>}
      {!current && !error && <Typography role="status" variant="body2">Loading this list…</Typography>}
      {current && rows.length === 0 && <Typography variant="body2" data-decisions-empty>
        {query.trim() ? "No rule of this list matches the filter." : "No rule is listed here."}
      </Typography>}
      {current && rows.length > 0 && <TableContainer sx={{ maxHeight: 520, border: `1px solid ${m3.outlineVar}` }}>
        <Table size="small" stickyHeader aria-label={`Rule decisions: ${entry?.title ?? "UNKNOWN"}`}>
          <TableHead><TableRow>
            {["Rule", "Name", "Source", "Destination", "Service", "Why", "Opens", "Last hit", "Next step"].map(label => <TableCell key={label}>{label}</TableCell>)}
          </TableRow></TableHead>
          <TableBody>{rows.map(row => {
            const open = row.openSpaceKnown && typeof row.openSpace === "string" ? openSpaceWords(row.openSpace) : null;
            return <TableRow key={row.ruleId} data-decision-row={row.ruleId}>
              <TableCell>
                <Button size="small" aria-label={`Open rule ${row.number}`} onClick={() => openRule(row.ruleId, days)}>{row.number}</Button>
                {row.sectionName && <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar }}>{row.sectionName}</Typography>}
              </TableCell>
              <TableCell>{row.name || "—"}</TableCell>
              <TableCell>{cellWords(row.source, names)}</TableCell>
              <TableCell>{cellWords(row.destination, names)}</TableCell>
              <TableCell>{cellWords(row.service, names)}</TableCell>
              <TableCell sx={{ minWidth: 220 }}>
                {row.decisionReasons.map(reason => <Typography key={reason} variant="body2">{REASON_WORDS[reason]?.(unused, recent) ?? "UNKNOWN"}</Typography>)}
                <Stack direction="row" gap={0.5} flexWrap="wrap" alignItems="center">
                  {row.decisionCautions.map(caution => <Chip key={caution} size="small" variant="outlined" label={CAUTION_WORDS[caution] ?? "UNKNOWN"} />)}
                  {row.relatedRules.map(related => <Button key={related.ruleId} size="small" sx={{ textTransform: "none" }} onClick={() => openRule(related.ruleId, days)}>
                    {relatedWords(row, related.number)}
                  </Button>)}
                </Stack>
              </TableCell>
              <TableCell>{open ? <Tooltip title={open.full}><span>{open.short}</span></Tooltip> : "not known"}</TableCell>
              <TableCell>{lastHitWords(row)}</TableCell>
              <TableCell>{nextStep(row)}</TableCell>
            </TableRow>;
          })}</TableBody>
        </Table>
      </TableContainer>}
      {current && total > 0 && <Stack direction="row" gap={1} alignItems="center" sx={{ mt: 0.5 }}>
        <Typography variant="caption">{formatCount(total)} rules · page {page + 1} of {pages}</Typography>
        {pages > 1 && <>
          <Button size="small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous rule decisions</Button>
          <Button size="small" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next rule decisions</Button>
        </>}
      </Stack>}
    </>}
  </Box>;
}
