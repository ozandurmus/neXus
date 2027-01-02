/** The parts of the job page for the take back of a write job (RULE_CHANGE_JOBS_CONTRACT_V2 section 5). */
import { useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import { followUpRuleJob, type RuleJobTakeBack, type RuleJobView, type RuleRunView } from "../../modules/change/api";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { cardSx } from "./RuleJobParts";
import { ManagerWords } from "./RunDone";
import { errorText, plural, ruleJobPath } from "./ruleChangeModel";
import { counted, explain, isRule, noteWords } from "./runWords";

export const RULE_WORDS: Readonly<Record<string, string>> = {
  PLANNED: "Not removed yet", INTENT: "Being removed", WRITTEN: "Removed, not yet proven", PROVEN: "Removed and proven",
  TAKEN_BACK: "Not removed: the change was discarded", SKIPPED: "Left as it is", REFUSED: "Refused", UNCLEAR: "Unclear",
};
const COMMENT_WORDS: Readonly<Record<string, string>> = {
  PLANNED: "not put back yet", INTENT: "being put back", WRITTEN: "put back, not yet proven", PROVEN: "put back and proven",
  TAKEN_BACK: "not put back: the change was discarded", SKIPPED: "left as it is", REFUSED: "refused", UNCLEAR: "unclear",
};
/** The note says why something was left or failed; a proven or discarded state says it all by itself. */
export function stateWords(words: Readonly<Record<string, string>>, state: string, note: string | null): string {
  const why = note && ["SKIPPED", "REFUSED", "UNCLEAR"].includes(state) ? `: ${noteWords(note)}` : "";
  return `${words[state] ?? state}${why}`;
}

const cellSx = { verticalAlign: "top", overflowWrap: "anywhere" } as const;
const Heads = ({ names }: { readonly names: readonly string[] }) =>
  <TableHead><TableRow>{names.map((name) => <TableCell key={name}>{name}</TableCell>)}</TableRow></TableHead>;

function restoredWords(restored: string | null): string {
  if (restored === null) return "goes back to what it was before the write";
  return restored === "" ? "is emptied again, as it was before the write" : `goes back to: ${restored}`;
}

/** What the take back removes, puts back and leaves. */
export function TakeBackOrder({ order, paloAlto }: { readonly order: RuleJobTakeBack; readonly paloAlto?: boolean }) {
  const old = order.anchorNumber ? `rule ${order.anchorNumber}` : `rule ${order.anchorName ?? "UNKNOWN"}`;
  return (
    <Card sx={cardSx} data-testid="take-back-order">
      <Typography component="h3" sx={{ ...TYPE.section }}>What this take back does</Typography>
      <Typography sx={{ ...TYPE.body }}>
        Request {order.requestNumber}: removes {plural(order.rules.length, "new rule")} written above {old}
        {order.layer ? ` in layer ${order.layer}` : ""} and {paloAlto ? "commits once. Nothing is pushed to a firewall." : "publishes once. Nothing is installed on a firewall."}
        A rule that changed since it was written is left as it is and named here.
      </Typography>
      <Box sx={{ overflow: "auto", maxHeight: 440 }}>
        <Table size="small" stickyHeader aria-label="Rules to remove">
          <Heads names={["Name", "State"]} />
          <TableBody>
            {order.rules.map((rule, i) => (
              <TableRow key={i}>
                <TableCell sx={cellSx}>{rule.name ?? "UNKNOWN"}</TableCell>
                <TableCell sx={cellSx}>{stateWords(RULE_WORDS, rule.state, rule.note)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      <Typography component="h4" variant="subtitle2">Comment of {old}</Typography>
      <Typography sx={{ ...TYPE.body, overflowWrap: "anywhere" }}>
        {order.comment
          ? `The comment ${restoredWords(order.comment.restored)} (${stateWords(COMMENT_WORDS, order.comment.state, order.comment.note)}). It is put back only if it still is exactly what the write job wrote.`
          : "No comment is put back."}
      </Typography>
      <Typography component="h4" variant="subtitle2">Objects left on the manager ({order.objects.length})</Typography>
      {order.objects.length === 0 ? <Typography sx={{ ...TYPE.body }}>The write job created no object.</Typography> : (
        <>
          <Typography sx={{ ...TYPE.body }}>The write job created these objects. They stay; a take back removes no object.</Typography>
          <Box sx={{ overflow: "auto", maxHeight: 320 }}>
            <Table size="small" stickyHeader aria-label="Objects left">
              <Heads names={["Name", "Type", "Value"]} />
              <TableBody>
                {order.objects.map((object, i) => (
                  <TableRow key={i}>
                    {[object.name, object.type, object.value].map((value, n) => <TableCell key={n} sx={cellSx}>{value}</TableCell>)}
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Box>
        </>
      )}
      <Box>
        <M3Button emphasis="text" onClick={() => navigateTo(ruleJobPath(order.sourceJobId))}>Open the write job</M3Button>
      </Box>
    </Card>
  );
}

/** How a take back ended. A rule counts as removed only when that is proven. */
export function TakeBackResult({ run, paloAlto }: { readonly run: RuleRunView; readonly paloAlto?: boolean }) {
  const ended = paloAlto ? "Committed, not pushed." : "Published, not installed.";
  const removed = counted(run, "PROVEN");
  const total = run.rules.filter(isRule).length;
  // Only a merge has old rules: its take back enables them and removes the merged rule.
  const merge = run.rules.some((rule) => rule.kind === "OLD_RULE");
  const stopped = explain(run.reason);
  const line = run.state === "DONE"
    ? run.reason === "NOTHING_TO_TAKE_BACK" ? "Nothing was written: nothing of the write job was left to take back."
      : merge ? removed === total ? `The old rules are enabled again and the merged rule is removed. ${ended}`
        : `${ended} Not every rule of the merge is proven back.`
      : removed === total ? `The new rules were removed. ${ended}`
      : `${ended} Not every new rule was removed.`
    : run.state === "STOPPED" ? `Stopped. ${stopped.happened} ${stopped.next}` : "Cancelled.";
  return (
    <Card sx={cardSx} data-testid="take-back-result">
      <Typography component="h3" sx={{ ...TYPE.section }}>Result</Typography>
      <Typography role="status" sx={{ ...TYPE.body }}><strong>{line}</strong></Typography>
      {run.state === "DONE" && run.reason !== "NOTHING_TO_TAKE_BACK" ? <Typography sx={{ ...TYPE.body }}>
        {merge ? `${removed} of ${plural(total, "rule")} proven: the merged rule removed and the old rules enabled.`
          : `${removed} of ${plural(total, "new rule")} removed and proven.`} A person {paloAlto ? "pushes" : "installs"} the policy.
      </Typography> : null}
      <ManagerWords run={run} />
    </Card>
  );
}

/** On a finished write job: makes the take back job, which is approved on its own page. Nothing is sent here. */
export function TakeBackButton({ view }: { readonly view: RuleJobView }) {
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const merge = !!view.write?.merge;
  const make = async () => {
    setBusy(true);
    setRefused(null);
    try {
      const made = await followUpRuleJob(view.jobId, "TAKE_BACK", `Take back: ${view.name}`.slice(0, 120));
      navigateTo(ruleJobPath(made.jobId));
    } catch (error) {
      setRefused(errorText(error));
      setBusy(false);
    }
  };
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      <M3Button emphasis="outlined" disabled={busy} onClick={() => void make()}>{merge ? "Take back this merge" : "Take back these rules"}</M3Button>
      <Typography sx={{ ...TYPE.body }}>{merge
        ? "Makes a take back job that enables the old rules again and removes the merged rule. You check and approve it first. Nothing is sent before that."
        : "Makes a take back job that you check and approve first. Nothing is sent before that."}</Typography>
      {refused ? <StatePanel variant="error" title="The take back job was not made" body={refused} /> : null}
    </Box>
  );
}
