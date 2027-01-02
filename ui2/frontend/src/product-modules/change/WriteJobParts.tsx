/** The parts of the job page for a job that writes new rules (RULE_CHANGE_JOBS_CONTRACT_V2 sections 4 and 5). */
import { useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Button from "@mui/material/Button";
import Card from "@mui/material/Card";
import FormControlLabel from "@mui/material/FormControlLabel";
import Radio from "@mui/material/Radio";
import RadioGroup from "@mui/material/RadioGroup";
import Table from "@mui/material/Table";
import TableBody from "@mui/material/TableBody";
import TableCell from "@mui/material/TableCell";
import TableHead from "@mui/material/TableHead";
import TableRow from "@mui/material/TableRow";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import { followUpRuleJob, type RuleJobView, type RuleJobWrite, type RuleRunView, type RuleWriteJobCell } from "../../modules/change/api";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { actorLabel } from "../../ui-kit/presenters";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { cardSx } from "./RuleJobParts";
import { errorText, plural, ruleJobPath } from "./ruleChangeModel";
import { TakeBackButton } from "./TakeBackParts";
import { RULE_STATE_WORDS, counted, explain, isRule, managerSaid, noteWords } from "./runWords";

/** How many entries of a cell are shown before it is opened. */
const FIRST_ENTRIES = 5;

function stateWords(state: string, note: string | null, usedName?: string | null): string {
  if (state === "SKIPPED" && note === "ALREADY_THERE") return "Already there, not written";
  if (state === "SKIPPED" && note?.startsWith("REUSED_")) return `Existing object used: ${usedName ?? "UNKNOWN"}`;
  return `${RULE_STATE_WORDS[state] ?? state}${note ? `: ${noteWords(note)}` : ""}`;
}

interface ItemState { readonly state: string; readonly note: string | null; readonly usedName?: string | null; readonly managerWords?: string | null }
/** The state of an item, and under a refused one what the manager said. */
export const itemState = (item: ItemState) => <>
  {stateWords(item.state, item.note, item.usedName)}
  {item.managerWords ? <Box>{managerSaid(item.managerWords)}</Box> : null}
</>;

/** A Panorama change is committed and pushed where a Check Point change is published and installed. */
export const isPaloAlto = (view: RuleJobView) => view.parts.some((part) => part.vendor === "PAN");

const oldRule = (order: RuleJobWrite) => order.anchorNumber ? `rule ${order.anchorNumber}` : `rule ${order.anchorName ?? "UNKNOWN"}`;

/** `unmarked`: without "exists" or "new", for cells that only hold objects of rules that stand (a merge). */
export function EntryCell({ cell, label, unmarked }: { readonly cell: RuleWriteJobCell; readonly label: string; readonly unmarked?: boolean }) {
  const [all, setAll] = useState(false);
  if (cell.entries === null) return <>{cell.count} {cell.count === 1 ? "entry" : "entries"}</>;
  const more = cell.entries.length - FIRST_ENTRIES;
  return <>
    {(all ? cell.entries : cell.entries.slice(0, FIRST_ENTRIES)).map((entry, i) => (
      <Box key={i} sx={{ overflowWrap: "anywhere" }}>{entry.name}{unmarked ? null : <> <Box component="span" sx={{ color: m3.onSurfaceVar, fontSize: 11.5 }}>({entry.exists ? "exists" : "new"})</Box></>}</Box>
    ))}
    {more > 0 ? <Button size="small" sx={{ p: 0, minWidth: 0 }} aria-expanded={all} aria-label={`${all ? "Show fewer" : `+${more} more`} ${label}`}
      onClick={() => setAll(!all)}>{all ? "Show fewer" : `+${more} more`}</Button> : null}
  </>;
}

export const cellSx = { verticalAlign: "top", overflowWrap: "anywhere" } as const;
export const Heads = ({ names }: { readonly names: readonly string[] }) =>
  <TableHead><TableRow>{names.map((name) => <TableCell key={name}>{name}</TableCell>)}</TableRow></TableHead>;

/** Panorama: what a rehearsal of this order has to show before a real run, each line proven or open. */
function RehearsalFacts({ facts }: { readonly facts: NonNullable<RuleJobWrite["rehearsalFacts"]> }) {
  return <>
    <Typography component="h4" variant="subtitle2">Rehearsal facts ({facts.filter((fact) => fact.proven).length} of {facts.length} proven)</Typography>
    <Box sx={{ overflow: "auto", maxHeight: 440 }}>
      <Table size="small" stickyHeader aria-label="Rehearsal facts">
        <Heads names={["Request line", "What the rehearsal has to show", "State"]} />
        <TableBody>
          {facts.map((fact) => (
            <TableRow key={fact.words}>
              {[fact.lines, fact.words, fact.proven ? "Proven" : fact.acceptedBy ? `Warned, accepted by ${actorLabel(fact.acceptedBy).label}` : "Open"].map((value, n) => <TableCell key={n} sx={cellSx}>{value}</TableCell>)}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </Box>
  </>;
}

/** Panorama: what the manager's validation job answered, so a person can read why the job stopped. */
export function ValidationLines({ order }: { readonly order: RuleJobWrite }) {
  const lines = order.validationLines ?? [];
  if (!lines.length) return null;
  const warnings = lines.filter((line) => line.kind === "WARNING").length;
  const answer = order.validationAnswer;
  return (
    <Card sx={cardSx} data-testid="validation-lines">
      <Typography component="h3" sx={{ ...TYPE.section }}>Validation job lines ({plural(warnings, "warning line")}, {plural(lines.length - warnings, "detail line")})</Typography>
      {answer ? (
        <Typography sx={{ ...TYPE.body, overflowWrap: "anywhere" }} data-testid="validation-answer">
          <strong>{answer.goOn ? "Go on" : "Stop and take my changes back"}</strong>, answered {formatStamp(answer.at)}
          {answer.by ? ` by ${actorLabel(answer.by).label}` : ""}.{answer.reason ? ` Reason: ${answer.reason}` : ""}
        </Typography>
      ) : null}
      <Box sx={{ overflow: "auto", maxHeight: 440 }}>
        <Table size="small" stickyHeader aria-label="Validation job lines">
          <Heads names={["Kind", "The manager's words", "What of this job it names"]} />
          <TableBody>
            {lines.map((line, n) => (
              <TableRow key={n}>
                {[line.kind === "WARNING" ? "Warning" : "Detail", line.text, line.about ?? "—"]
                  .map((value, at) => <TableCell key={at} sx={cellSx}>{value}</TableCell>)}
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
    </Card>
  );
}

/** The order as it is stored: the new rules with their place and cells, the new objects and the label. */
export function WriteOrder({ order, paloAlto }: { readonly order: RuleJobWrite; readonly paloAlto?: boolean }) {
  const there = order.rules.filter((rule) => rule.state === "SKIPPED").length;
  const old = oldRule(order);
  return (
    <Card sx={cardSx} data-testid="write-order">
      <Typography component="h3" sx={{ ...TYPE.section }}>What this job writes</Typography>
      <Typography sx={{ ...TYPE.body }}>
        {order.rehearsal ? <><strong>Rehearsal.</strong> {paloAlto
          ? "The job writes to the candidate configuration of the device group, reads it back, takes everything back and releases its lock. Nothing is committed."
          : "The job checks every step on the manager and discards before the publish. Nothing is published."}</>
          : <><strong>Real run.</strong> {paloAlto ? "The change is committed on Panorama, not pushed." : "The change is published, not installed."}</>}
      </Typography>
      <Typography sx={{ ...TYPE.body }}>
        Request {order.requestNumber}: {plural(order.rules.length - there, "new rule")} above {old}
        {order.layer ? ` in layer ${order.layer}` : ""}, {plural(order.objects.length, "new object")}
        {there ? `, ${plural(there, "rule")} already there` : ""}. {plural(order.changes, "change")} in one {paloAlto ? "commit" : "publish"}.
      </Typography>
      {order.warnings.length > 0 ? (
        <Alert severity="warning">
          <Box component="ul" aria-label="Warnings" sx={{ m: 0, pl: 2.5 }}>
            {order.warnings.map((warning, i) => <li key={i}>{warning.text}</li>)}
          </Box>
        </Alert>
      ) : null}
      <Box sx={{ overflow: "auto", maxHeight: 440 }}>
        <Table size="small" stickyHeader aria-label="New rules">
          <Heads names={["Place", "Name", "Source", "Destination", "Service", "Comment", "State"]} />
          <TableBody>
            {order.rules.map((rule, i) => (
              <TableRow key={i}>
                <TableCell sx={cellSx}>Above {old}</TableCell>
                <TableCell sx={cellSx}>{rule.name}</TableCell>
                {([["sources", rule.source], ["destinations", rule.destination], ["services", rule.service]] as const).map(([what, cell]) =>
                  <TableCell key={what} sx={{ ...cellSx, minWidth: 130 }}><EntryCell cell={cell} label={`${what} of ${rule.name}`} /></TableCell>)}
                <TableCell sx={cellSx}>{rule.comment}</TableCell>
                <TableCell sx={cellSx}>{itemState(rule)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Box>
      <Typography component="h4" variant="subtitle2">New objects ({order.objects.length})</Typography>
      {order.objects.length === 0 ? <Typography sx={{ ...TYPE.body }}>No new object is needed.</Typography> : (
        <Box sx={{ overflow: "auto", maxHeight: 320 }}>
          <Table size="small" stickyHeader aria-label="New objects">
            <Heads names={["Name", "Type", "Value", "State"]} />
            <TableBody>
              {order.objects.map((object, i) => (
                <TableRow key={i}>
                  {[object.name, object.type, object.value, itemState(object)].map((value, n) => <TableCell key={n} sx={cellSx}>{value}</TableCell>)}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </Box>
      )}
      <Typography component="h4" variant="subtitle2">Label</Typography>
      {!order.label ? <Typography sx={{ ...TYPE.body }}>No label is written.</Typography> : (
        <Typography sx={{ ...TYPE.body, overflowWrap: "anywhere" }}>
          {order.label.changed ? `The comment of ${old} becomes: ${order.label.comment} (${stateWords(order.label.state, order.label.note)})${order.label.managerWords ? `. ${managerSaid(order.label.managerWords)}` : ""}`
            : `The label already stands in the comment of ${old}.`}
        </Typography>
      )}
      {order.rehearsalFacts?.length ? <RehearsalFacts facts={order.rehearsalFacts} /> : null}
    </Card>
  );
}

/** What keeps a real run of the order shut, one sentence per open fact. */
const openFacts = (order: RuleJobWrite): readonly string[] => order.realRunBlockedBy?.length ? order.realRunBlockedBy
  : ["A rehearsal of this same order that ended Done in the last 7 days is needed before a real run."];

const OpenFacts = ({ order }: { readonly order: RuleJobWrite }) => (
  <Box component="ul" aria-label="Open before a real run" sx={{ ...TYPE.body, m: 0, pl: 2.5 }}>
    {openFacts(order).map((fact) => <li key={fact}>{fact}</li>)}
  </Box>
);

/** On a finished Palo Alto rehearsal: makes the real run of the same order, which is approved on its own page. Nothing is sent here. */
function RealRunButton({ view, order }: { readonly view: RuleJobView; readonly order: RuleJobWrite }) {
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const make = async () => {
    setBusy(true);
    setRefused(null);
    try {
      const made = await followUpRuleJob(view.jobId, "REAL_RUN", view.name);
      navigateTo(ruleJobPath(made.jobId));
    } catch (error) {
      setRefused(errorText(error));
      setBusy(false);
    }
  };
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      <M3Button emphasis="outlined" disabled={busy} onClick={() => void make()}>Make the real run</M3Button>
      <Typography sx={{ ...TYPE.body }}>
        Makes a job that writes the same order and commits it on Panorama, not pushed. You check and approve it first. Nothing is sent before that.
        {order.rehearsalFacts?.some((fact) => fact.acceptedBy) ? " The validation of this rehearsal ended with a warning that was accepted; the real run validates again and asks again on a warning." : ""}
      </Typography>
      {refused ? <StatePanel variant="error" title="The real run was not made" body={refused} /> : null}
    </Box>
  );
}

/** How a write job ended. A rule counts as written only when it is proven. */
export function WriteResult({ view, order, run, canPrepare }: {
  readonly view: RuleJobView; readonly order: RuleJobWrite; readonly run: RuleRunView; readonly canPrepare: boolean;
}) {
  const merge = !!order.merge;
  const proven = counted(run, "PROVEN");
  const skipped = counted(run, "SKIPPED");
  const taken = run.rules.filter((rule) => isRule(rule) && rule.note === "REMOVED_BY_TAKE_BACK").length;
  // Only rules this job itself created: one it found standing is proven too and is never removed.
  const takeBack = !order.rehearsal && (run.state === "DONE" || run.state === "STOPPED")
    && run.rules.some((rule) => isRule(rule) && rule.state === "PROVEN" && rule.note !== "ALREADY_THERE");
  const stopped = explain(run.reason);
  // Rules found standing are proven too, so only the reason says that this run wrote nothing.
  const nothingWritten = run.reason === "ALREADY_THERE" || (skipped > 0 && skipped === run.rules.filter(isRule).length);
  const line = run.state === "DONE"
    ? nothingWritten ? "Nothing was written: the new rules were already there."
      : order.rehearsal ? `Rehearsal done: nothing was ${isPaloAlto(view) ? "committed" : "published"}.`
      : proven > 0 ? isPaloAlto(view) ? "Committed, not pushed." : "Published, not installed."
      : taken > 0 ? merge ? "The merge was taken back: the old rules are enabled again and the merged rule is removed."
        : "The new rules of this job were taken back."
      : merge ? "The merge is not proven as written. Look at the manager." : "No new rule is proven as written. Look at the manager."
    : run.state === "STOPPED" ? `Stopped. ${stopped.happened} ${stopped.next}` : "Cancelled.";
  return (
    <Card sx={cardSx} data-testid="write-result">
      <Typography component="h3" sx={{ ...TYPE.section }}>Result</Typography>
      <Typography role="status" sx={{ ...TYPE.body }}><strong>{line}</strong></Typography>
      {!order.realRunAllowed && ((order.rehearsal && run.state === "DONE") || run.reason === "REHEARSAL_FACT_OPEN")
        ? <><Typography sx={{ ...TYPE.body }}>A real run of this order is not open:</Typography><OpenFacts order={order} /></> : null}
      {!order.rehearsal && !nothingWritten && proven > 0 ? <Typography sx={{ ...TYPE.body }}>
        {merge ? `${plural(proven, "rule")} proven: the merged rule and the old rules, which are disabled, not deleted. The hit count of the merged rule starts at zero.`
          : `${plural(proven, "new rule")} proven${skipped ? `, ${plural(skipped, "rule")} skipped` : ""}.`} A person {isPaloAlto(view) ? "pushes" : "installs"} the policy.
      </Typography> : null}
      {merge && order.rehearsal && run.state === "DONE" && order.realRunAllowed ? <Typography sx={{ ...TYPE.body }}>
        For the real run, show the same merge again in Policy Insights with the same OCO number, make the job and choose Real run on its page.
      </Typography> : null}
      {taken > 0 ? <Typography sx={{ ...TYPE.body }}>{merge ? "Taken back by a later job: the old rules are enabled again and the merged rule is removed."
        : `${plural(taken, "new rule")} taken back by a later job.`}</Typography> : null}
      {order.rehearsal && run.state === "DONE" && order.realRunAllowed && isPaloAlto(view) && canPrepare ? <RealRunButton view={view} order={order} /> : null}
      {takeBack && canPrepare ? <TakeBackButton view={view} /> : null}
    </Card>
  );
}

/**
 * Rehearsal or real run, beside the approval. What a job was ordered as never changes, so the other choice makes a new job
 * from the same order and cancels this one.
 */
export function RunKindChoice({ view, order }: { readonly view: RuleJobView; readonly order: RuleJobWrite }) {
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);
  const locked = order.rehearsal && !order.realRunAllowed;
  const paloAlto = isPaloAlto(view);
  const choose = async (kind: "REHEARSAL" | "REAL_RUN") => {
    setBusy(true);
    setRefused(null);
    try {
      const next = await followUpRuleJob(view.jobId, kind, view.name);
      navigateTo(ruleJobPath(next.jobId));
    } catch (error) {
      setRefused(errorText(error));
      setBusy(false);
    }
  };
  return (
    <Box>
      <RadioGroup row aria-label="Rehearsal or real run" name="run-kind" value={order.rehearsal ? "REHEARSAL" : "REAL_RUN"}
        onChange={(e) => void choose(e.target.value as "REHEARSAL" | "REAL_RUN")}>
        <FormControlLabel value="REHEARSAL" disabled={busy} control={<Radio size="small" />} label={`Rehearsal (nothing is ${paloAlto ? "committed" : "published"})`} />
        <FormControlLabel value="REAL_RUN" disabled={busy || locked} control={<Radio size="small" />} label={`Real run (${paloAlto ? "committed, not pushed" : "published, not installed"})`} />
      </RadioGroup>
      <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        {locked ? "Only the rehearsal can be chosen." : "Choosing the other one makes a new job from the same order and cancels this one."}
      </Typography>
      {locked ? <OpenFacts order={order} /> : null}
      {refused ? <StatePanel variant="error" title="The choice was not taken" body={refused} /> : null}
    </Box>
  );
}
