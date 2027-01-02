/** The parts of the job page for a job that merges rules, and for its take back (RULE_MERGE_WRITE_CONTRACT_2026_12_30). */
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import type { RuleJobMerge, RuleJobMergeOldRule, RuleJobTakeBack, RuleJobWrite, RuleWriteJobCell } from "../../modules/change/api";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { cardSx } from "./RuleJobParts";
import { plural, ruleJobPath } from "./ruleChangeModel";
import { RULE_WORDS, stateWords } from "./TakeBackParts";
import { managerSaid } from "./runWords";
import { EntryCell, Heads, cellSx, itemState } from "./WriteJobParts";

const CELLS = [["source", "Source", "sources"], ["destination", "Destination", "destinations"], ["service", "Service", "services"]] as const;

/** An old rule being enabled again, in the words of its state. */
const ENABLE_WORDS: Readonly<Record<string, string>> = {
  PLANNED: "Not enabled yet", INTENT: "Being enabled", WRITTEN: "Enabled, not yet proven", PROVEN: "Enabled and proven",
  TAKEN_BACK: "Not enabled: the change was discarded", SKIPPED: "Left as it is", REFUSED: "Refused", UNCLEAR: "Unclear",
};

const numbered = (rule: RuleJobMergeOldRule) => rule.number ? `Rule ${rule.number}` : "Old rule";
const Cell = ({ cell, label }: { readonly cell: RuleWriteJobCell | null; readonly label: string }) =>
  cell ? <EntryCell cell={cell} label={label} unmarked /> : <>UNKNOWN</>;

/** The order of a merge: the merged rule, its cell with the union and every old rule with the comment it gets. */
export function MergeOrderCard({ order, merge }: { readonly order: RuleJobWrite; readonly merge: RuleJobMerge }) {
  const above = order.anchorNumber ? `rule ${order.anchorNumber}` : `rule ${order.anchorName ?? "UNKNOWN"}`;
  return (
    <Card sx={cardSx} data-testid="merge-order">
      <Typography component="h3" sx={{ ...TYPE.section }}>What this job writes</Typography>
      <Typography sx={{ ...TYPE.body }}>
        {order.rehearsal ? <><strong>Rehearsal.</strong> The job checks every step on the manager and discards before the publish. Nothing is published.</>
          : <><strong>Real run.</strong> The change is published, not installed.</>}
      </Typography>
      <Typography sx={{ ...TYPE.body }}>
        Request {order.requestNumber}: one merged rule directly above {above}{order.layer ? ` in layer ${order.layer}` : ""},
        in place of {plural(merge.oldRules.length, "old rule")}. {plural(order.changes, "change")} in one publish.
      </Typography>
      <Typography sx={{ ...TYPE.body }}>
        Old rules are disabled, not deleted. The hit count of the merged rule starts at zero; hit counts and logs stay with the old rules.
      </Typography>
      <Typography sx={{ ...TYPE.body }}>
        The {merge.unionCell} cell of the merged rule holds the union of the old rules. Enabled rules between the old rules: {merge.rulesBetween}.
      </Typography>
      {order.warnings.length > 0 ? (
        <Alert severity="warning">
          <Box component="ul" aria-label="Warnings" sx={{ m: 0, pl: 2.5 }}>
            {order.warnings.map((warning, i) => <li key={i}>{warning.text}</li>)}
          </Box>
        </Alert>
      ) : null}
      <Box sx={{ overflow: "auto", maxHeight: 440 }}>
        <Table size="small" stickyHeader aria-label="Merged rule and old rules">
          <Heads names={["Rule", "Name", ...CELLS.map(([key, title]) => key === merge.unionCell ? `${title} (union)` : title),
            "Comment written", "State"]} />
          <TableBody>
            {order.rules.map((rule, i) => (
              <TableRow key={i} data-merged-rule>
                <TableCell sx={cellSx}>Merged rule, above {above}</TableCell>
                <TableCell sx={cellSx}>{rule.name ?? "UNKNOWN"}</TableCell>
                {CELLS.map(([key, , many]) => <TableCell key={key} sx={{ ...cellSx, minWidth: 130 }}>
                  <Cell cell={rule[key]} label={`${many} of the merged rule`} /></TableCell>)}
                <TableCell sx={cellSx}>{rule.comment}</TableCell>
                <TableCell sx={cellSx}>{itemState(rule)}</TableCell>
              </TableRow>
            ))}
            {merge.oldRules.map((rule) => (
              <TableRow key={rule.uid} data-old-rule sx={{ bgcolor: m3.scHigh }}>
                <TableCell sx={cellSx}>{numbered(rule)}</TableCell>
                <TableCell sx={cellSx}>{rule.name ?? "UNKNOWN"}</TableCell>
                {CELLS.map(([key, , many]) => <TableCell key={key} sx={{ ...cellSx, minWidth: 130 }}>
                  <Cell cell={rule[key]} label={`${many} of ${rule.name ?? "UNKNOWN"}`} /></TableCell>)}
                <TableCell sx={cellSx}>{rule.comment ?? "UNKNOWN"}</TableCell>
                <TableCell sx={cellSx}>{itemState(rule)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
    </Card>
  );
}

function commentBack(comment: string | null): string {
  if (comment === null) return "As before the merge (not known here)";
  return comment === "" ? "Emptied again: it had none" : comment;
}

/** What the take back of a merge does: the old rules are enabled again, then the merged rule is deleted. All or nothing. */
export function MergeTakeBackCard({ order, merge }: { readonly order: RuleJobTakeBack; readonly merge: RuleJobMerge }) {
  const [key, title, many] = CELLS.find(([name]) => name === merge.unionCell) ?? CELLS[0];
  return (
    <Card sx={cardSx} data-testid="merge-take-back-order">
      <Typography component="h3" sx={{ ...TYPE.section }}>What this take back does</Typography>
      <Typography sx={{ ...TYPE.body }}>
        Request {order.requestNumber}: enables {plural(merge.oldRules.length, "old rule")} again with their old comments, then deletes
        the merged rule{order.layer ? ` in layer ${order.layer}` : ""}, and publishes once. Nothing is installed on a firewall.
      </Typography>
      <Typography sx={{ ...TYPE.body }}>
        All or nothing: if the merged rule or an old rule is no longer what the merge wrote, nothing is changed. If the policy was
        installed after the merge, a person installs it again.
      </Typography>
      <Box sx={{ overflow: "auto", maxHeight: 440 }}>
        <Table size="small" stickyHeader aria-label="Rules of the take back">
          <Heads names={["Rule", "Name", `${title} (union of the merge)`, "Comment it gets back", "State"]} />
          <TableBody>
            {order.rules.map((rule, i) => (
              <TableRow key={i} data-merged-rule>
                <TableCell sx={cellSx}>Merged rule, deleted</TableCell>
                <TableCell sx={cellSx}>{rule.name ?? "UNKNOWN"}</TableCell>
                <TableCell sx={cellSx}>The old rules together</TableCell>
                <TableCell sx={cellSx}>—</TableCell>
                <TableCell sx={cellSx}>{stateWords(RULE_WORDS, rule.state, rule.note)}</TableCell>
              </TableRow>
            ))}
            {merge.oldRules.map((rule) => (
              <TableRow key={rule.uid} data-old-rule sx={{ bgcolor: m3.scHigh }}>
                <TableCell sx={cellSx}>{numbered(rule)}</TableCell>
                <TableCell sx={cellSx}>{rule.name ?? "UNKNOWN"}</TableCell>
                <TableCell sx={{ ...cellSx, minWidth: 130 }}><Cell cell={rule[key]} label={`${many} of ${rule.name ?? "UNKNOWN"}`} /></TableCell>
                <TableCell sx={cellSx}>{commentBack(rule.comment)}</TableCell>
                <TableCell sx={cellSx}>
                  {stateWords(ENABLE_WORDS, rule.state, rule.note)}
                  {rule.managerWords ? <Box>{managerSaid(rule.managerWords)}</Box> : null}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      <Box>
        <M3Button emphasis="text" onClick={() => navigateTo(ruleJobPath(order.sourceJobId))}>Open the merge job</M3Button>
      </Box>
    </Card>
  );
}
