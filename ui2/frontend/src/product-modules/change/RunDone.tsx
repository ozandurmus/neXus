/** The finish: counts, what was skipped and why, the report, rule copies and the next job. */
import { useState } from "react";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import CircularProgress from "@mui/material/CircularProgress";
import Typography from "@mui/material/Typography";

import { navigateTo } from "../../app-shell/urlParams";
import {
  followUpRuleJob, listRuleCopies, readRuleCopy, type RuleCopy, type RuleCopyContent, type RuleFollowUp, type RuleJobView,
  type RuleDeleteDay, type RuleRunRule, type RuleRunView,
} from "../../modules/change/api";
import { TYPE } from "../../theme/tokens";
import { MONO } from "../../theme/m3Theme";
import { downloadText, toCsv } from "../../ui-kit/csv";
import { KpiCard, KpiRow } from "../../ui-kit/KpiCard";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { cardSx } from "./RuleJobParts";
import { errorText, plural, ruleJobPath } from "./ruleChangeModel";
import { DONE_WORDS, RULE_STATE_WORDS, counted, explain, isRule, managerSaid, noteWords, rowName, useSecurityAdmin } from "./runWords";

const NAMES_SHOWN = 10;
const UIDS_SHOWN = 50;

/** Every rule that is not proven and not simply waiting, grouped by state and reason. */
export function RuleStates({ run }: { readonly run: RuleRunView }) {
  const groups = new Map<string, RuleRunRule[]>();
  for (const rule of run.rules) {
    if (rule.state === "PROVEN" || rule.state === "PLANNED") continue;
    const key = `${RULE_STATE_WORDS[rule.state] ?? rule.state}: ${noteWords(rule.note)}`;
    // Appended to, not copied: thousands of rules may share a reason.
    const group = groups.get(key);
    if (group) group.push(rule);
    else groups.set(key, [rule]);
  }
  if (groups.size === 0) return null;
  return (
    <Box aria-label="Rules not proven" component="ul" sx={{ m: 0, pl: 2.5 }}>
      {[...groups].map(([key, rules]) => (
        <Typography component="li" key={key} sx={{ ...TYPE.body }}>
          {key} ({plural(rules.length, rules.every(isRule) ? "rule" : "item")}). {rules.slice(0, NAMES_SHOWN).map(rowName).join(", ")}
          {rules.length > NAMES_SHOWN ? ` +${rules.length - NAMES_SHOWN} more` : ""}
        </Typography>
      ))}
    </Box>
  );
}

/** What the manager said to each refused item of this run. */
export function ManagerWords({ run }: { readonly run: RuleRunView }) {
  const refused = run.rules.filter((rule) => rule.managerWords);
  if (refused.length === 0) return null;
  return (
    <Box aria-label="What the manager said" component="ul" sx={{ m: 0, pl: 2.5 }}>
      {refused.slice(0, NAMES_SHOWN).map((rule) => (
        <Typography component="li" key={`${rule.batch}-${rule.line}`} sx={{ ...TYPE.body, overflowWrap: "anywhere" }}>
          {rowName(rule)}. {managerSaid(rule.managerWords ?? "")}
        </Typography>
      ))}
      {refused.length > NAMES_SHOWN ? <Typography component="li" sx={{ ...TYPE.body }}>+{refused.length - NAMES_SHOWN} more</Typography> : null}
    </Box>
  );
}

/** A rule that is not proven has no new UID to hand on; a proven one without it says so. */
const newUid = (rule: RuleRunRule) => (rule.state === "PROVEN" ? rule.createdUid || "UNKNOWN" : "");

const report = (run: RuleRunView, action: string) => {
  const created = action === "CREATE";
  return toCsv([
    ["batch", "line", "rule", "uid", "state", "reason", ...(created ? ["new uid"] : [])],
    ...run.rules.map((r) => [r.batch, r.line, r.name, r.uid, RULE_STATE_WORDS[r.state] ?? r.state, r.note ? noteWords(r.note) : "",
      ...(created ? [newUid(r)] : [])]),
  ]);
};

/** Creating a rule again gives it a new UID, so a later job needs the new ones. */
function NewUids({ rules, canCopy }: { readonly rules: readonly RuleRunRule[]; readonly canCopy: boolean }) {
  const known = rules.flatMap((r) => (r.createdUid ? [r.createdUid] : []));
  const cell = { ...TYPE.body, textAlign: "left", verticalAlign: "top", py: 0.25, pr: 2 } as const;
  const uid = { ...cell, fontFamily: MONO, fontSize: 12, userSelect: "text", overflowWrap: "anywhere" } as const;
  return (
    <Box aria-label="New rule UIDs" component="section" sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      <Typography component="h4" sx={{ ...TYPE.section }}>New rule UIDs</Typography>
      <Typography sx={{ ...TYPE.body }}>
        The manager gave these rules new UIDs. The old ones no longer exist, and Overwatch finds the new ones only after the
        policy is read again.
      </Typography>
      <Box component="table" sx={{ borderCollapse: "collapse", maxWidth: "100%" }}>
        <thead>
          <tr>{["Rule", "Old UID", "New UID"].map((head) => <Box component="th" key={head} sx={cell}>{head}</Box>)}</tr>
        </thead>
        <tbody>
          {rules.slice(0, UIDS_SHOWN).map((rule) => (
            <tr key={`${rule.batch}-${rule.line}`}>
              <Box component="td" sx={cell}>{rowName(rule)}</Box>
              <Box component="td" sx={uid}>{rule.uid ?? "UNKNOWN"}</Box>
              <Box component="td" sx={uid}>{newUid(rule)}</Box>
            </tr>
          ))}
        </tbody>
      </Box>
      {rules.length > UIDS_SHOWN ? <Typography sx={{ ...TYPE.label }}>+{rules.length - UIDS_SHOWN} more in the report</Typography> : null}
      {canCopy && known.length > 0 ? (
        <M3Button emphasis="outlined" onClick={() => { void navigator.clipboard?.writeText(known.join("\n")); }}>Copy new UIDs</M3Button>
      ) : null}
    </Box>
  );
}

function Copies({ jobId }: { readonly jobId: string }) {
  const [copies, setCopies] = useState<readonly RuleCopy[] | null>(null);
  const [content, setContent] = useState<RuleCopyContent | null>(null);
  const [failure, setFailure] = useState<string | null>(null);
  const load = () => listRuleCopies(jobId).then((l) => setCopies(l.copies ?? []), (e) => setFailure(errorText(e)));
  const read = (c: RuleCopy) => readRuleCopy(jobId, c.batch, c.ruleUid).then(setContent, (e) => setFailure(errorText(e)));
  return (
    <Box sx={{ display: "flex", flexDirection: "column", gap: 1, alignItems: "flex-start" }}>
      {copies === null ? <M3Button emphasis="text" onClick={() => void load()}>Show the stored rule copies</M3Button>
        : copies.length === 0 ? <Typography sx={{ ...TYPE.body }}>No rule copy was stored for this job.</Typography>
        : <>
          <Typography sx={{ ...TYPE.body }}>Copies taken before the change, kept one year. Each read is recorded.</Typography>
          {copies.slice(0, 50).map((c) => (
            <M3Button key={`${c.batch}-${c.ruleUid}`} emphasis="text" onClick={() => void read(c)}>{`Read ${c.name}`}</M3Button>
          ))}
          {copies.length > 50 ? <Typography sx={{ ...TYPE.label }}>+{copies.length - 50} more copies</Typography> : null}
        </>}
      {content ? <Box component="pre" aria-label="Stored rule" sx={{ fontFamily: MONO, fontSize: 12, maxWidth: "100%", overflow: "auto" }}>
        {content.content}{content.oldText ? `\nOld text: ${content.oldText}` : ""}
      </Box> : null}
      {failure ? <StatePanel variant="error" title="The copy could not be read" body={failure} /> : null}
    </Box>
  );
}

/** From which day the rules of a finished disable job may be deleted without a reason; the server's reading. */
function deleteDayWords(day: RuleDeleteDay): string {
  if (day.installState !== "INSTALLED" || !day.freeFrom) {
    return "The day from which these rules may be deleted without a reason is not known yet: the firewalls are not seen to run "
      + "the disabled rules. It is 7 days after they do; before that a delete needs a reason.";
  }
  return `These rules may be deleted without a reason from ${formatStamp(day.freeFrom)}; before that a delete needs a reason.`;
}

export function RunDone({ view, run, canPrepare }: { readonly view: RuleJobView; readonly run: RuleRunView; readonly canPrepare: boolean }) {
  const admin = useSecurityAdmin();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<string | null>(null);
  const proven = counted(run, "PROVEN");
  const word = DONE_WORDS[view.action] ?? "changed";
  const words = run.state === "DONE" ? null : explain(run.reason);
  const created = view.action === "CREATE" ? run.rules.filter((rule) => isRule(rule) && rule.state === "PROVEN") : [];

  const next = async (action: RuleFollowUp, label: string) => {
    setBusy(true);
    setFailure(null);
    try {
      const made = await followUpRuleJob(view.jobId, action, `${label}: ${view.name}`.slice(0, 120));
      navigateTo(ruleJobPath(made.jobId));
    } catch (error) {
      setFailure(errorText(error));
      setBusy(false);
    }
  };

  return (
    <Card sx={cardSx} data-testid="run-done">
      <Typography component="h3" sx={{ ...TYPE.section }}>
        {run.state === "DONE" ? "Done" : run.state === "CANCELLED" ? "Cancelled" : "Stopped"}: {plural(proven, "rule")} {word} and proven
      </Typography>
      {words ? <>
        <Typography sx={{ ...TYPE.body }}><strong>What happened.</strong> {words.happened}</Typography>
        <Typography sx={{ ...TYPE.body }}><strong>What to do.</strong> {words.next}</Typography>
      </> : null}
      <KpiRow ariaLabel="Result of the run" minCard={180}>
        <KpiCard label="Proven" value={proven} sentence={`rules ${word}, read back from the manager`} />
        <KpiCard label="Skipped" value={counted(run, "SKIPPED")} sentence="rules left untouched" />
        <KpiCard label="Refused" value={counted(run, "REFUSED")} sentence="rules the manager refused" />
        <KpiCard label="Not proven" value={run.rules.length - proven - counted(run, "SKIPPED") - counted(run, "REFUSED")} sentence="rules not sent, taken back or unclear" />
      </KpiRow>
      <RuleStates run={run} />
      <ManagerWords run={run} />
      {run.deleteDay ? <Typography sx={{ ...TYPE.body }}>{deleteDayWords(run.deleteDay)}</Typography> : null}
      {created.length > 0 ? <NewUids rules={created} canCopy={canPrepare} /> : null}
      {canPrepare ? <>
        <Box sx={{ display: "flex", gap: 1, flexWrap: "wrap", alignItems: "center" }}>
          <M3Button emphasis="outlined" onClick={() => downloadText("rule-change-report.csv", report(run, view.action))}>Download report</M3Button>
          {view.action === "DISABLE" && proven > 0 && run.state !== "CANCELLED" ? <>
            <M3Button emphasis="outlined" disabled={busy} onClick={() => void next("ENABLE", "Enable again")}>Enable again</M3Button>
            <M3Button emphasis="filled" disabled={busy} onClick={() => void next("DELETE", "Delete")}>Delete these rules</M3Button>
          </> : null}
          {view.action === "DELETE" && proven > 0 && run.state !== "CANCELLED" ? (
            <M3Button emphasis="outlined" disabled={busy} onClick={() => void next("CREATE", "Create again")}>Create again</M3Button>
          ) : null}
          {busy ? <CircularProgress size={20} aria-label="Preparing the next job" /> : null}
        </Box>
        {view.action === "DISABLE" && proven > 0 ? <Typography sx={{ ...TYPE.body }}>
          "Delete these rules" prepares a job of exactly the {plural(proven, "proven rule")}; you approve it on the next screen by
          typing the number.
        </Typography> : null}
      </> : null}
      {failure ? <StatePanel variant="error" title="The next job was not prepared" body={failure} /> : null}
      {admin ? <Copies jobId={view.jobId} /> : null}
    </Card>
  );
}
