import { useEffect, useState } from "react";
import { Alert, Box, Button, Stack, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";

import { getRuleLedgerDetail, type RuleLedgerDetail, type RuleLedgerMember } from "../../auth/adminApi";
import { RuleCoverageDays } from "./RuleCoverageDays";
import { StatusPill } from "../../ui-kit/StatusPill";
import { m3 } from "../../theme/m3Theme";
import { downloadText, toCsv } from "../../ui-kit/csv";
import { calendarFactsLine, countLabel, dayText, dimensionLabel, earlierRemovedSameNameLine, ledgerReasonWords, ledgerStateWords, memberSinceDay, memberSinceLine, noYearEndSentence, notSeenWindowLine, observationLine } from "./ledgerObjectWords";
import { ledgerObjectUsageCsv, ledgerObjectUsageFileName } from "./ledgerObjectUsageCsv";

/**
 * "Seen in logs, per object" in the rule detail (ledger amendment section 13 "Rule detail"; decisions D1 and D14): per object
 * and member of the rule, what the uploaded logs say. It is a second kind of evidence, kept apart from the counter "Last hit"
 * of the rule above it: the counters come from the firewall, this comes from log days an operator uploaded. Nothing is decided
 * here; every word, day and count is the server's answer, UNKNOWN is never drawn like "not used", and every age is the age of
 * the evidence (the last covered day), never "now".
 */

/** The heading hint of the "In the rule since" column: the ledger knows ingested days only (amendment 7.3). */
const MEMBER_SINCE_TITLE = "The first uploaded day on which the object was in the rule; it restarts when the object is removed and added again.";

/** One cell: the stored day, or "not recorded" (never a date) when the server sent none. */
function MemberSinceCell({ member }: { readonly member: RuleLedgerMember }) {
  const since = memberSinceDay(member);
  return <TableCell data-cell="member-since" title={memberSinceLine(member)} sx={{ fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>
    {since ?? <Box component="span" sx={{ color: m3.onSurfaceVar }}>not recorded</Box>}
  </TableCell>;
}

/** Rows drawn before "+N more"; the server caps its own list and says how many it did not list. */
export const LEDGER_ROW_STEP = 100;

type Load = { readonly status: "loading" } | { readonly status: "error"; readonly text: string } | { readonly status: "ready"; readonly detail: RuleLedgerDetail };

const errorText = (error: unknown) => {
  const body = (error as { body?: { error?: string } } | null)?.body;
  if (body?.error === "POLICY_BUSY") return "The policy service is busy; try again in a moment.";
  if ((error as { status?: number } | null)?.status === 404) return "The ledger holds no detail for this rule (the policy or rule is not stored).";
  return "What the uploaded logs say could not be loaded.";
};

export function RuleLedgerObjectUsage({ policyId, ruleId }: { readonly policyId: string; readonly ruleId: string }) {
  const [load, setLoad] = useState<Load>({ status: "loading" });
  const [limit, setLimit] = useState(LEDGER_ROW_STEP);
  useEffect(() => {
    let active = true;
    setLoad({ status: "loading" }); setLimit(LEDGER_ROW_STEP);
    getRuleLedgerDetail(policyId, ruleId).then(detail => {
      if (!active) return;
      if (!detail || !Array.isArray(detail.members)) throw new Error("Invalid ledger detail response");
      setLoad({ status: "ready", detail });
    }).catch(error => { if (active) setLoad({ status: "error", text: errorText(error) }); });
    return () => { active = false; };
  }, [policyId, ruleId]);
  return <Box component="section" aria-label="Seen in logs, per object" data-ledger-detail sx={{ border: `1px solid ${m3.outlineVar}`, borderRadius: 1, p: 1.5 }}>
    <Typography component="h3" variant="subtitle2" sx={{ fontWeight: 700 }}>Seen in logs, per object</Typography>
    <Typography variant="caption" display="block" sx={{ color: m3.onSurfaceVar, mb: 1 }}>
      From the log days uploaded for this policy, not the firewall counters: this is separate from the rule's "Last hit". A day counts only when every gateway of the rule was uploaded and the rule logs.
    </Typography>
    {load.status === "loading" && <Typography role="status">Loading what the uploaded logs say…</Typography>}
    {load.status === "error" && <Alert severity="warning" role="alert">{load.text}</Alert>}
    {load.status === "ready" && <Ready detail={load.detail} limit={limit} more={() => setLimit(n => n + LEDGER_ROW_STEP)} />}
  </Box>;
}

/** The file is built from the answer already on screen (every member the server sent, not only the rows drawn); the instant is read once, here, at click time. */
function ExportButton({ detail }: { readonly detail: RuleLedgerDetail }) {
  const onExport = () => {
    const exportedAt = new Date();
    downloadText(ledgerObjectUsageFileName(detail, exportedAt), toCsv(ledgerObjectUsageCsv(detail, { policyId: detail.policyId, exportedAt })));
  };
  return <Button size="small" variant="outlined" onClick={onExport} aria-label="Export seen in logs per object as CSV" data-ledger-export>Export CSV</Button>;
}

function Ready({ detail, limit, more }: { readonly detail: RuleLedgerDetail; readonly limit: number; readonly more: () => void }) {
  const rule = ledgerStateWords(detail.ledgerState);
  const ruleWide = detail.ledgerState === "UNKNOWN" || detail.ledgerState === "NOT_AUDITABLE" ? detail.ledgerReason : null;
  const counts = detail.memberCounts ?? {};
  const shown = detail.members.slice(0, limit);
  const hidden = detail.members.length - shown.length;
  const unlisted = detail.membersNotShown ?? 0;
  const history = detail.removedMembers ?? [];
  const sameName = earlierRemovedSameNameLine(detail.earlierRemovedRuleSameName);
  if (detail.members.length === 0 && history.length === 0 && ruleWide === null) {
    return <Stack gap={1}>
      {sameName && <Typography variant="body2" data-ledger-same-name sx={{ color: m3.onSurfaceVar }}>{sameName}</Typography>}
      <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap">
        <Typography data-ledger-empty>The ledger lists no object for this rule.</Typography>
        <ExportButton detail={detail} />
      </Stack>
    </Stack>;
  }
  return <Stack gap={1}>
    <Stack direction="row" gap={1} alignItems="center" flexWrap="wrap" data-ledger-summary>
      <StatusPill dense tone={rule.tone} word={`Rule: ${rule.word}`} title={rule.explain} />
      <Typography variant="body2">
        {countLabel(detail.coveredDays)} covered days (days on which every gateway was uploaded and the rule logs) over a calendar span of {countLabel(detail.calendarSpanDays)} days
        {detail.lastCoveredDay ? ` · last covered day ${dayText(detail.lastCoveredDay)}` : " · no covered day yet"}
      </Typography>
      <ExportButton detail={detail} />
    </Stack>
    {sameName && <Typography variant="body2" data-ledger-same-name sx={{ color: m3.onSurfaceVar }}>{sameName}</Typography>}
    <RuleCoverageDays detail={detail} />
    {ruleWide && <Alert severity="info" data-ledger-rule-reason>{ledgerReasonWords(ruleWide)}</Alert>}
    {detail.identityFallback && <Alert severity="warning">This rule is identified by its name: a rename starts a new history.</Alert>}
    {detail.members.length > 0 && <Typography variant="body2" data-ledger-counts>
      {countLabel(counts.USED ?? 0)} seen · {countLabel(counts.NOT_SEEN ?? 0)} not seen ({countLabel(detail.candidateMembers)} {detail.candidateMembers === 1 ? "candidate" : "candidates"} at {countLabel(detail.candidateAfterCoveredDays)} covered days or more) · {countLabel(counts.NOT_AUDITABLE ?? 0)} not auditable · {countLabel(counts.UNKNOWN ?? 0)} UNKNOWN
    </Typography>}
    {detail.members.length > 0 && <Box sx={{ overflowX: "auto" }}>
      <Table size="small" aria-label="Objects of the rule as the uploaded logs show them">
        <TableHead><TableRow>
          <TableCell>Object</TableCell><TableCell>State</TableCell><TableCell title={MEMBER_SINCE_TITLE}>In the rule since (first uploaded day)</TableCell><TableCell>Last seen (day)</TableCell>
          <TableCell align="right">Days seen</TableCell><TableCell align="right">Flows</TableCell><TableCell>Covered days</TableCell>
        </TableRow></TableHead>
        <TableBody>{shown.map((member, index) => <MemberRow key={`${member.dimension}:${member.objectId}:${index}`} member={member} />)}</TableBody>
      </Table>
      {hidden > 0 && <Button onClick={more} data-ledger-more>+{countLabel(hidden)} more</Button>}
      {unlisted > 0 && <Typography variant="caption" display="block" data-ledger-unlisted>
        +{countLabel(unlisted)}{detail.membersNotShownIsLowerBound ? " or more" : ""} more not listed by the server
      </Typography>}
    </Box>}
    {history.length > 0 && <Box data-ledger-removed>
      <Typography variant="body2" sx={{ fontWeight: 600 }}>Removed from the rule · history kept</Typography>
      <Table size="small" aria-label="Objects removed from the rule">
        <TableHead><TableRow><TableCell>Object</TableCell><TableCell>State</TableCell><TableCell title={MEMBER_SINCE_TITLE}>In the rule since (first uploaded day)</TableCell><TableCell>Removed on</TableCell><TableCell>Last seen (day)</TableCell><TableCell align="right">Days seen</TableCell><TableCell align="right">Flows</TableCell></TableRow></TableHead>
        <TableBody>{history.map((member, index) => {
          const words = ledgerStateWords(member.ledgerState);
          return <TableRow key={`${member.dimension}:${member.objectId}:${index}`} data-state={member.ledgerState}>
            <TableCell>{label(member.dimension)}: {member.name || member.objectId}</TableCell>
            <TableCell><StatusPill dense tone={words.tone} word={words.word} title={words.explain} /></TableCell>
            <MemberSinceCell member={member} />
            <TableCell>{dayText(member.ledgerRemovedOn)}</TableCell><TableCell>{dayText(member.ledgerLastSeen)}</TableCell>
            <TableCell align="right">{countLabel(member.daysSeen)}</TableCell><TableCell align="right">{countLabel(member.flowCount)}</TableCell>
          </TableRow>;
        })}</TableBody>
      </Table>
    </Box>}
  </Stack>;
}

const label = dimensionLabel;

function MemberRow({ member }: { readonly member: RuleLedgerMember }) {
  const words = ledgerStateWords(member.ledgerState);
  const line = observationLine(member);
  const reason = member.ledgerState === "UNKNOWN" || member.ledgerState === "NOT_AUDITABLE" ? ledgerReasonWords(member.ledgerReason) : "";
  const window = notSeenWindowLine(member), facts = calendarFactsLine(member), noYearEnd = noYearEndSentence(member);
  return <TableRow data-state={member.ledgerState} data-object={member.objectId} data-dimension={member.dimension} data-observation={member.ledgerObservation ?? undefined}>
    <TableCell sx={{ pl: 1 + Math.min(Math.max(0, member.depth ?? 0), 12) * 2.5, overflowWrap: "anywhere" }}>
      <Box component="span" sx={{ color: m3.onSurfaceVar, fontSize: "0.75rem", mr: 0.75 }}>{label(member.dimension)}</Box>{member.name || member.objectId}
    </TableCell>
    <TableCell><StatusPill dense tone={words.tone} word={words.word} title={words.explain} /></TableCell>
    <MemberSinceCell member={member} />
    <TableCell data-cell="last-seen" sx={{ fontVariantNumeric: "tabular-nums", whiteSpace: "nowrap" }}>{dayText(member.ledgerLastSeen)}</TableCell>
    <TableCell align="right" data-cell="days-seen" sx={{ fontVariantNumeric: "tabular-nums" }} title="Days on which the logs showed traffic for this object">{member.ledgerFirstSeen || member.daysSeen ? countLabel(member.daysSeen) : "—"}</TableCell>
    <TableCell align="right" data-cell="flows" sx={{ fontVariantNumeric: "tabular-nums" }} title="Flows counted in the uploaded logs">{member.ledgerFirstSeen || member.flowCount ? countLabel(member.flowCount) : "—"}</TableCell>
    <TableCell data-cell="covered">
      {line ? <Typography variant="body2" data-ledger-observation={member.ledgerObservation ?? undefined} sx={{ color: member.ledgerObservation === "CANDIDATE" ? m3.error : undefined }}>{line}</Typography> : null}
      {window ? <Typography variant="caption" display="block" data-ledger-window>{window}</Typography> : null}
      {facts ? <Typography variant="caption" display="block" data-ledger-calendar-facts>{facts[0].toUpperCase()}{facts.slice(1)}</Typography> : null}
      {noYearEnd ? <Typography variant="caption" display="block" data-ledger-no-year-end>{noYearEnd}</Typography> : null}
      {reason ? <Typography variant="caption" display="block" data-cell="why">{reason}</Typography> : null}
      {!line && !reason ? <Typography variant="caption" sx={{ color: m3.onSurfaceVar }}>—</Typography> : null}
    </TableCell>
  </TableRow>;
}
