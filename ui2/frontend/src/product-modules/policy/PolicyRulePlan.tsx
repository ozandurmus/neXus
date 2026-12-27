import { useEffect, useState } from "react";
import { Box, Button, Link, Stack, Table, TableBody, TableCell, TableContainer, TableHead, TableRow, TextField, Typography } from "@mui/material";
import { downloadPolicyRuleDecisions, getPolicyRuleDecisions, type PolicyObject, type RuleDecisionRow, type RuleDecisionsPage } from "../../modules/policy/api";
import { getPolicyScheduleSettings } from "../../auth/policyScheduleSettingsApi";
import { navigateTo } from "../../app-shell/urlParams";
import { ruleJobNewHref, shellAdminHref } from "../../contracts/links";
import { offerRuleJobHandover } from "../../contracts/ruleJobHandover";
import { responsesAreMasked } from "../../auth/apiClient";
import { useRoleAllows } from "../../ui-kit/gateContext";
import { downloadText } from "../../ui-kit/csv";
import { formatCount } from "../../ui-kit/format";
import { formatStamp } from "../../ui-kit/time";
import { m3 } from "../../theme/m3Theme";
import { policyFailureText } from "./PolicyRuleViewer";
import { PLAN_COLUMNS, PolicyRulePlanLine } from "./PolicyRulePlanLine";
import {
  barParts, copyText, countOf, countWords, firstList, NO_PICKS, pickedCsv, pickedGroups, PLAN_REST, PLAN_STEPS, planJob, planList,
  PROTECTED_WORDS, reasonCount, reasonWords, restLists, ruleCells, rulesWords, stepNote, sumOf,
  type BarPart, type DisableQueue, type PickedRule, type PlanPicks,
} from "./policyRulePlanModel";

/** Where the protected sites are chosen; offered only when the server has the setting. */
export const PROTECTED_SITES_HREF = shellAdminHref({ tab: "platform", section: "policy-schedules" });

const PART_COLORS: Record<BarPart["key"], readonly [string, string]> = {
  disable: [m3.errorContainer, m3.onErrorContainer], smaller: [m3.warningContainer, m3.onWarningContainer],
  log: [m3.attentionContainer, m3.onAttentionContainer], wait: [m3.primaryContainer, m3.onPrimaryContainer],
  person: [m3.scHigh, m3.onSurface], protected: [m3.memberContainer, m3.onMemberContainer],
  keep: [m3.successContainer, m3.onSuccessContainer], unknown: [m3.sc, m3.neutralInk],
};

const focusRing = { "&:focus-visible": { outline: `2px solid ${m3.primary}`, outlineOffset: 2 } };
const muted = { color: m3.onSurfaceVar };

/**
 * The work plan of one opened package (PO 2026-12-27): one result, the steps in the order of work and one line per rule that
 * opens in place. Read-only: nothing is changed here. The ticked rules are held by the caller, so they outlive a look at
 * another tab; they are dropped with the policy or a newer collection of it.
 */
export function PolicyRulePlan({ policy, days, picks, onPicks, openRule, openQueue }: {
  policy: string; days: number;
  picks: PlanPicks; onPicks: (update: (previous: PlanPicks) => PlanPicks) => void;
  openRule: (id: string, days: number) => void; openQueue: (queue: DisableQueue, ruleId: string) => void;
}) {
  const [chosen, setChosen] = useState<string | null>(null);
  const [page, setPage] = useState(0), [text, setText] = useState(""), [query, setQuery] = useState("");
  const [data, setData] = useState<RuleDecisionsPage | null>(null), [error, setError] = useState(""), [unavailable, setUnavailable] = useState(false);
  const [revision, setRevision] = useState(0);
  const [exporting, setExporting] = useState(false), [exportError, setExportError] = useState("");
  const [openId, setOpenId] = useState(""), [restOpened, setRestOpened] = useState(false);
  const [copied, setCopied] = useState(""), [hasSetting, setHasSetting] = useState(false);
  const decision = chosen ?? "TURN_ON_LOG";
  // The permission of the change screens; the masked persona reads only.
  const mayPrepare = useRoleAllows("Operations") && !responsesAreMasked();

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
        if (answer && (answer.supported === false || (answer.supported === true && Array.isArray(answer.decisions)))) {
          setData(answer);
          if (answer.supported) setChosen(previous => previous ?? firstList(answer));
        } else { setData(null); setError("Rule decisions could not be read."); }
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

  // A newer collection renumbers the rules: what was ticked no longer says what it said.
  const collectedAt = data?.collectedAt ?? "";
  useEffect(() => {
    if (collectedAt) onPicks(previous => previous.rules.size > 0 && (previous.policy !== policy || previous.collectedAt !== collectedAt) ? NO_PICKS : previous);
  }, [policy, collectedAt, onPicks]);

  const protectedState = data?.supported ? data.protectedSites ?? "" : "SET";
  const unprotected = protectedState !== "SET";
  useEffect(() => {
    if (!unprotected) return;
    let live = true;
    // An older server has no such setting, and then there is nothing to link to.
    getPolicyScheduleSettings().then(view => { if (live) setHasSetting(!!view && "protected_sites" in view); }, () => {});
    return () => { live = false; };
  }, [unprotected]);

  const picked = picks.policy === policy ? picks.rules : NO_PICKS.rules;
  const groups = pickedGroups(data, picked);
  const job = planJob(groups, policy, data?.supported ? data.protectedSites ?? "" : "");
  // The rows belong to the list the service answered for; until it answers for the chosen one the table says it is loading.
  const current = data?.supported && data.decision === decision && data.page === page ? data : null;
  const rows = current?.rows ?? [];
  const objects = new Map<string, PolicyObject>((current?.objects ?? []).map(object => [object.id, object]));
  const total = current?.total ?? 0, pageSize = current?.pageSize ?? 100, pages = Math.max(1, Math.ceil(total / pageSize));

  const snapshot = (row: RuleDecisionRow): PickedRule =>
    ({ row, cells: ruleCells(row, objects), why: data ? row.decisionReasons.map(reason => reasonWords(reason, data)).join(" ") : "" });
  const setPicked = (change: (rules: Map<string, PickedRule>) => void) => {
    setCopied("");
    onPicks(previous => {
      const rules = new Map(previous.policy === policy ? previous.rules : []);
      change(rules);
      return { policy, collectedAt, rules };
    });
  };
  const toggle = (row: RuleDecisionRow) => setPicked(rules => { if (!rules.delete(row.ruleId)) rules.set(row.ruleId, snapshot(row)); });
  const allOfPage = rows.length > 0 && rows.every(row => picked.has(row.ruleId));
  const selectPage = () => setPicked(rules => { for (const row of rows) rules.set(row.ruleId, snapshot(row)); });

  const choose = (id: string) => { setChosen(id); setPage(0); setOpenId(""); };

  const exportCsv = async (list: string) => {
    setExporting(true); setExportError("");
    try {
      const url = URL.createObjectURL(await downloadPolicyRuleDecisions(policy, list, list ? query : "", days)), a = document.createElement("a");
      a.href = url; a.download = "policy-rule-decisions.csv"; a.click(); URL.revokeObjectURL(url);
    } catch (failure) { setExportError(policyFailureText(failure, "Rule decisions CSV could not be exported.")); }
    finally { setExporting(false); }
  };

  // Only opens the form: nothing is saved, approved or sent from here.
  const createJob = () => {
    if (!job.handover) return;
    offerRuleJobHandover(job.handover);
    navigateTo(ruleJobNewHref());
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(copyText(groups));
      setCopied(`Copied ${rulesWords(picked.size)}.`);
    } catch { setCopied("Copying failed in this browser. Use CSV."); }
  };

  const failed = (error || unavailable) && <Stack direction="row" gap={1} alignItems="center">
    <Typography role="status" variant="body2">{unavailable ? "Not available yet: this server does not answer rule decisions." : error}</Typography>
    <Button size="small" onClick={() => setRevision(value => value + 1)}>Retry rule decisions</Button>
  </Stack>;

  const body = () => {
    if (!data || !data.supported) return null;
    const assessed = typeof data.assessed === "number" ? data.assessed : null;
    const disable = countOf(data, "DISABLE"), smaller = sumOf(data, ["NARROW", "CHANGE_SERVICE"]), logging = countOf(data, "TURN_ON_LOG");
    const change = sumOf(data, ["DISABLE", "NARROW", "CHANGE_SERVICE"]);
    const behind = reasonCount(data, "WAIT", ["COVERING_RULE_WILL_CHANGE"]);
    const protectedWords = unprotected ? PROTECTED_WORDS[protectedState] ?? "Whether protected sites are set is UNKNOWN." : "";
    const rest = restLists(data);
    const restOpen = restOpened || rest.some(list => list.id === decision);
    const step = PLAN_STEPS.find(item => item.list?.id === decision);
    const list = planList(data, decision);
    const unused = typeof data.unusedDays === "number" ? String(data.unusedDays) : "UNKNOWN";
    const recent = typeof data.recentDays === "number" ? String(data.recentDays) : "UNKNOWN";
    const heading = `${step ? `Step ${step.number}: ` : ""}${list.title}, ${rulesWords(countOf(data, decision))}`;

    const stepButton = (id: string, title: string, number: number | null, note: string) => <Box component="button" type="button" key={id}
      data-plan-step={id} aria-current={decision === id ? "step" : undefined} onClick={() => choose(id)}
      sx={{ display: "flex", gap: 1, width: "100%", textAlign: "left", font: "inherit", cursor: "pointer", border: 0, borderRadius: 2, p: 1, color: m3.onSurface,
        bgcolor: decision === id ? m3.primaryContainer : "transparent", ...focusRing }}>
      <StepMark number={number} active={decision === id} />
      <Box component="span" sx={{ flex: 1, minWidth: 0 }}>
        <Typography component="span" display="block" variant="body2" sx={{ fontWeight: 700 }}>{title}</Typography>
        {note && <Typography component="span" display="block" variant="caption" sx={muted}>{note}</Typography>}
      </Box>
      <Typography component="span" variant="body2" data-plan-count sx={{ fontWeight: 700, fontVariantNumeric: "tabular-nums" }}>{countWords(countOf(data, id))}</Typography>
    </Box>;

    return <>
      <Typography component="h2" data-plan-result sx={{ fontSize: 22, fontWeight: 700 }}>
        {countWords(change)} of {countWords(assessed)} rules can be disabled or made smaller
      </Typography>
      <Typography variant="body2" data-plan-summary sx={muted}>
        {countWords(disable)} to disable, {countWords(smaller)} to make smaller.
        {logging !== 0 ? ` ${countWords(logging)} more ${logging === 1 ? "needs" : "need"} logging first.` : ""}
        {` Proposals from the policy stored ${data.collectedAt ? `on ${formatStamp(data.collectedAt)}` : "at a time that is not known"}; confirm in the traffic log. Nothing is changed here.`}
        {data.notAssessed ? ` ${formatCount(data.notAssessed)} more rules are not assessed.` : ""}
      </Typography>
      {data.complete === false && <Typography role="status" variant="body2" data-decisions-incomplete>
        The collection is incomplete: these counts cover only the collected rules.
      </Typography>}

      <Box role="group" aria-label="Rules by decision" sx={{ display: "flex", flexWrap: "wrap", gap: "2px", my: 1.5 }}>
        {barParts(data).map(part => <Box component="button" type="button" key={`${part.key}:${part.opens}`} data-plan-part={part.key}
          aria-label={`${part.title}: ${rulesWords(part.count)}, open the list`} onClick={() => choose(part.opens)}
          sx={{ flex: `${part.count ?? 0} 1 auto`, whiteSpace: "nowrap", textAlign: "left", font: "inherit", fontSize: 12, fontWeight: 700, cursor: "pointer",
            border: `1px solid ${PART_COLORS[part.key][1]}`, borderRadius: 1, px: 1, py: 0.75, bgcolor: PART_COLORS[part.key][0], color: PART_COLORS[part.key][1], ...focusRing }}>
          {part.title} {countWords(part.count)}
        </Box>)}
      </Box>

      {(protectedWords || !!behind) && <Box role="region" aria-label="Look first" data-plan-look
        sx={{ border: `1px solid ${m3.warning}`, borderRadius: 2, p: 1, mb: 1.5, bgcolor: m3.warningContainer, color: m3.onWarningContainer }}>
        <Typography variant="body2" sx={{ fontWeight: 700 }}>Look first</Typography>
        {protectedWords && <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography role="status" variant="body2" data-decisions-protected>{protectedWords}</Typography>
          {hasSetting && <Link href={PROTECTED_SITES_HREF} variant="body2" onClick={event => { event.preventDefault(); navigateTo(PROTECTED_SITES_HREF); }}>Choose the site</Link>}
        </Stack>}
        {!!behind && <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
          <Typography variant="body2" data-plan-behind>
            {formatCount(behind)} {behind === 1 ? "rule waits" : "rules wait"} behind a rule of this plan: changing it can send traffic to {behind === 1 ? "it" : "them"}.
          </Typography>
          <Button size="small" onClick={() => choose("WAIT")}>See the waiting rules</Button>
        </Stack>}
      </Box>}

      <Box sx={{ display: "grid", gridTemplateColumns: "250px minmax(0, 1fr)", gap: 2, alignItems: "start" }}>
        <Box component="nav" aria-label="Steps of the plan">
          {PLAN_STEPS.map(item => item.list
            ? stepButton(item.list.id, item.title, item.number, stepNote(data, item.number))
            : <Box key={item.number} data-plan-step="INSTALL" sx={{ display: "flex", gap: 1, p: 1 }}>
              <StepMark number={item.number} active={false} />
              <Box>
                <Typography variant="body2" sx={{ fontWeight: 700 }}>{item.title}</Typography>
                <Typography variant="caption" sx={muted}>{stepNote(data, item.number)}</Typography>
              </Box>
            </Box>)}
          <Button size="small" data-plan-rest aria-expanded={restOpen} sx={{ textTransform: "none", textAlign: "left", mt: 1 }}
            onClick={() => { if (restOpen && rest.some(item => item.id === decision)) return; setRestOpened(!restOpen); }}>
            Not in the plan: {rest.slice(0, PLAN_REST.length).map(item => `${item.title} ${countWords(countOf(data, item.id))}`).join(" · ")}
          </Button>
          {restOpen && rest.map(item => stepButton(item.id, item.title, null, ""))}
        </Box>

        <Box sx={{ minWidth: 0 }}>
          <Typography component="h3" data-plan-heading sx={{ fontSize: 16, fontWeight: 700 }}>{heading}</Typography>
          <Typography variant="caption" display="block" data-decision-words sx={muted}>{list.words(unused, recent)}</Typography>
          <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" sx={{ my: 1 }}>
            <TextField size="small" label="Filter rule decisions" value={text} onChange={event => setText(event.target.value)} />
            <Button size="small" variant="outlined" disabled={rows.length === 0 || allOfPage} onClick={selectPage}>
              {rows.length === 0 ? "Select all on this page" : `Select the ${rulesWords(rows.length)} of this page`}
            </Button>
            <Button size="small" variant="outlined" disabled={exporting} onClick={() => void exportCsv(decision)}>Export this list CSV</Button>
            <Button size="small" variant="outlined" disabled={exporting} onClick={() => void exportCsv("")}>Export all decisions CSV</Button>
          </Stack>
          {exportError && <Typography role="status" variant="body2">{exportError}</Typography>}
          {!current && !error && <Typography role="status" variant="body2">Loading this list…</Typography>}
          {current && rows.length === 0 && <Typography variant="body2" data-decisions-empty>
            {query.trim() ? "No rule of this list matches the filter." : "No rule is listed here."}
          </Typography>}
          {current && rows.length > 0 && <TableContainer sx={{ border: `1px solid ${m3.outlineVar}` }}>
            <Table size="small" aria-label={`Plan: ${list.title}`} sx={{ tableLayout: "fixed", "& td, & th": { px: 0.75 } }}>
              <TableHead><TableRow>
                {PLAN_COLUMNS.map(([label, width]) => <TableCell key={label} sx={{ width }}>
                  {label === "Pick" ? <Box component="span" sx={{ position: "absolute", left: -10000 }}>Pick</Box>
                    : label === "Evidence" && decision !== "DISABLE" ? "Last hit" : label}
                </TableCell>)}
              </TableRow></TableHead>
              <TableBody>{rows.map(row => <PolicyRulePlanLine key={row.ruleId} row={row} cells={ruleCells(row, objects)} data={current}
                picked={picked.has(row.ruleId)} open={openId === row.ruleId} onPick={() => toggle(row)}
                onToggle={() => setOpenId(id => id === row.ruleId ? "" : row.ruleId)} openRule={id => openRule(id, days)} openQueue={openQueue} />)}
              </TableBody>
            </Table>
          </TableContainer>}
          {current && total > 0 && <Stack direction="row" gap={1} alignItems="center" sx={{ mt: 0.5 }}>
            <Typography variant="caption">{formatCount(total)} rules · page {page + 1} of {pages}</Typography>
            {pages > 1 && <>
              <Button size="small" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous rule decisions</Button>
              <Button size="small" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Next rule decisions</Button>
            </>}
          </Stack>}
        </Box>
      </Box>
    </>;
  };

  return <Box role="tabpanel" aria-label="Rule improvements" data-rule-plan>
    <Typography variant="body2" data-plan-extra sx={muted}>Extra: what could be made better, one proposal per rule. The findings are in Policy Insights.</Typography>
    {failed}
    {!data && !error && !unavailable && <Typography role="status" variant="body2">Loading the plan…</Typography>}
    {data && !data.supported && <Typography variant="body2">Rule decisions are not evaluated for this policy&apos;s vendor. This is not a result of nothing found.</Typography>}
    {body()}
    {picked.size > 0 && <Box role="region" aria-label="Picked rules" data-plan-picks
      sx={{ position: "sticky", bottom: 0, zIndex: 3, mt: 1, p: 1.25, borderRadius: 2, bgcolor: m3.onSurface, color: m3.scLowest,
        display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap", "& .MuiButton-root": { color: "inherit", borderColor: "currentColor" } }}>
      <Typography variant="body2" sx={{ fontWeight: 700, flex: 1 }}>
        {rulesWords(picked.size)} picked: {groups.map(group => `${formatCount(group.rules.length)} ${group.list.title}`).join(", ")}
      </Typography>
      {copied && <Typography role="status" variant="body2">{copied}</Typography>}
      {mayPrepare && <>
        {job.blocked && <Typography variant="body2" data-plan-job-blocked>{job.blocked}</Typography>}
        <Button size="small" variant="outlined" disabled={!!job.blocked} onClick={createJob}
          sx={{ "&.Mui-disabled": { color: "inherit", borderColor: "currentColor", opacity: 0.55 } }}>{job.label}</Button>
      </>}
      <Button size="small" variant="outlined" onClick={() => void copy()}>Copy numbers and UIDs</Button>
      <Button size="small" variant="outlined" onClick={() => downloadText("policy-plan-picked-rules.csv", pickedCsv(groups))}>CSV</Button>
      <Button size="small" variant="outlined" onClick={() => setPicked(rules => rules.clear())}>Clear</Button>
    </Box>}
  </Box>;
}

function StepMark({ number, active }: { number: number | null; active: boolean }) {
  return <Box component="span" aria-hidden={number === null} sx={{ width: 22, height: 22, flexShrink: 0, borderRadius: "50%", display: "inline-flex", alignItems: "center",
    justifyContent: "center", fontSize: 12, fontWeight: 700, ...(number === null ? {} : { bgcolor: active ? m3.primary : m3.sc, color: active ? m3.onPrimary : m3.onSurface }) }}>
    {number}
  </Box>;
}
