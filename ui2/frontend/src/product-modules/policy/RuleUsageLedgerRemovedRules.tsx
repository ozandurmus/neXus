import { Alert, Box, Button, Table, TableBody, TableCell, TableHead, TableRow, Typography } from "@mui/material";
import type { RuleUsageLedgerRemovedRule, RuleUsageLedgerRemovedRules as RemovedRules } from "../../modules/policy/api";
import { downloadText, toCsv } from "../../ui-kit/csv";
import { m3 } from "../../theme/m3Theme";
import { removedRulesExportable, ruleUsageLedgerRemovedRulesCsv, ruleUsageLedgerRemovedRulesFileName } from "./ruleUsageLedgerRemovedRulesCsv";
import {
  REMOVED_RULES_EMPTY, REMOVED_RULES_NOTE, REMOVED_RULES_UNREADABLE, removedRuleDaysSeen, removedRuleFlows, removedRuleKept, removedRuleLabel, removedRuleSeen,
} from "./ruleUsageLedgerWords";

/**
 * "Removed rules" of the Daily uploads panel (ledger amendment 7.4): the rules the ledger recorded that are no longer in the policy, newest removal first,
 * each with its removal day, the last day seen in the logs, the days seen, the flows and the day its history is deleted. Read-only; no action.
 * An empty list is said only when the read succeeded; an unreadable read says so and is never drawn as an empty list.
 */
export function RuleUsageLedgerRemovedRules({ policy, removed }: { policy: string; removed: RemovedRules }) {
  const rules: RuleUsageLedgerRemovedRule[] = removed.unreadable ? [] : removed.rules;
  /** The list on screen as CSV; the instant is taken once per click and shared by the file name and the body. No file is offered for an unreadable read or an empty list. */
  const onExport = () => {
    if (!removedRulesExportable(removed)) return;
    const exportedAt = new Date();
    downloadText(ruleUsageLedgerRemovedRulesFileName(policy, exportedAt), toCsv(ruleUsageLedgerRemovedRulesCsv(removed, { policyId: policy, exportedAt })));
  };
  return <Box role="region" aria-label="Removed rules" data-ledger-removed-rules sx={{ mt: 2, p: 1.5, border: `1px solid ${m3.outlineVar}`, borderRadius: 2 }}>
    <Typography variant="subtitle1">Removed rules</Typography>
    {removed.unreadable && <Alert severity="warning" sx={{ mt: 0.5 }} data-ledger-removed-unreadable>{REMOVED_RULES_UNREADABLE}</Alert>}
    {!removed.unreadable && rules.length === 0 && <Typography variant="body2" data-ledger-removed-empty>{REMOVED_RULES_EMPTY}</Typography>}
    {!removed.unreadable && rules.length > 0 && <>
      <Typography variant="caption" display="block" data-ledger-removed-note>{REMOVED_RULES_NOTE}</Typography>
      <Box sx={{ mt: 0.5 }}>
        <Button size="small" variant="outlined" onClick={onExport} aria-label="Export the removed rules as CSV" data-ledger-removed-export>Export CSV</Button>
      </Box>
      <Box sx={{ overflow: "auto" }}>
        <Table size="small" aria-label="Rules removed from this policy">
          <TableHead><TableRow>
            <TableCell>Rule</TableCell><TableCell>Removed from the policy</TableCell><TableCell>Last day seen in the logs</TableCell>
            <TableCell align="right">Days seen in the logs</TableCell><TableCell align="right">Flows counted</TableCell><TableCell>History in the ledger</TableCell>
          </TableRow></TableHead>
          <TableBody>{rules.map((rule, at) => <TableRow key={at} data-ledger-removed-rule>
            <TableCell data-ledger-removed-label sx={{ overflowWrap: "anywhere" }}>{removedRuleLabel(rule)}</TableCell>
            <TableCell>Removed {rule.removedOn}</TableCell>
            <TableCell>{removedRuleSeen(rule)}</TableCell>
            <TableCell align="right">{removedRuleDaysSeen(rule)}</TableCell>
            <TableCell align="right">{removedRuleFlows(rule)}</TableCell>
            <TableCell>{removedRuleKept(rule)}</TableCell>
          </TableRow>)}</TableBody>
        </Table>
      </Box>
      {removed.notShown > 0 && <Typography variant="body2" data-ledger-removed-more>+{removed.notShown} more removed {removed.notShown === 1 ? "rule" : "rules"}, removed earlier than the rules listed.</Typography>}
    </>}
  </Box>;
}
