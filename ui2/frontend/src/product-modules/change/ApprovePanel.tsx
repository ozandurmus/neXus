import { useCallback, useEffect, useRef, useState } from "react";
import Alert from "@mui/material/Alert";
import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Checkbox from "@mui/material/Checkbox";
import CircularProgress from "@mui/material/CircularProgress";
import FormControlLabel from "@mui/material/FormControlLabel";
import MenuItem from "@mui/material/MenuItem";
import TextField from "@mui/material/TextField";
import Typography from "@mui/material/Typography";

import {
  approveRuleJob, getRuleApproval, type RuleApprovalPreview, type RuleJobMerge, type RuleJobView, type RuleJobWrite, type RuleRunView,
} from "../../modules/change/api";
import { getRuleSettings, listRuleAccounts, type RuleAccount, type RuleChangeSettings } from "../../modules/platform-shared/api";
import { m3 } from "../../theme/m3Theme";
import { TYPE } from "../../theme/tokens";
import { M3Button } from "../../ui-kit/M3Widgets";
import { StatePanel } from "../../ui-kit/States";
import { formatStamp } from "../../ui-kit/time";
import { LargeJobWarning, cardSx } from "./RuleJobParts";
import { RULE_JOBS_PATH, WARNING_WORDS, errorText, plural, protectedApprovalLine } from "./ruleChangeModel";
import { BLOCKER_WORDS, useSecurityAdmin } from "./runWords";
import { RunKindChoice, isPaloAlto } from "./WriteJobParts";

interface Readiness {
  readonly preview: RuleApprovalPreview;
  readonly settings: RuleChangeSettings;
  readonly accounts: readonly RuleAccount[];
}

async function readReadiness(jobId: string, account: string): Promise<Readiness> {
  const [preview, settings] = await Promise.all([getRuleApproval(jobId, account), getRuleSettings()]);
  const accounts = preview.managerId ? (await listRuleAccounts(preview.managerId)).accounts ?? [] : [];
  return { preview, settings, accounts };
}

/** What a job that writes new rules will do: all or nothing, one publish. */
function writePlan(order: RuleJobWrite, managers: string, targets: string, paloAlto: boolean): string[] {
  const there = order.rules.filter((rule) => rule.state === "SKIPPED").length;
  return [
    `Overwatch signs in to ${managers} with the account you choose and checks locks and pending changes of ${targets}.`,
    `It checks again that no new rule is wider than the old one and stores a copy, then writes ${plural(order.changes, "change")}: `
      + `${plural(order.rules.length - there, "new rule")}, ${plural(order.objects.length, "new object")}`
      + `${order.label?.changed ? " and the label" : ""}.`
      + (there ? ` The number you type also counts ${plural(there, "rule")} already there.` : ""),
    paloAlto ? order.rehearsal ? "This is a rehearsal: it then takes everything back and releases its lock. Nothing is committed."
      : "It commits once and reads the rules back to prove them. Nothing is pushed to a firewall."
      : order.rehearsal ? "This is a rehearsal: it then discards everything. Nothing is published."
      : "It publishes once and reads the rules back to prove them. Nothing is installed on a firewall.",
    paloAlto ? "One refused or warned change takes all of them back." : "One refused or warned change discards all of them.",
    "It starts at once.",
  ];
}

/** What a merge will do: the merged rule first, then the old rules are disabled; all or nothing, one publish. */
function mergePlanLines(order: RuleJobWrite, merge: RuleJobMerge, managers: string, targets: string): string[] {
  const above = order.anchorNumber ? `rule ${order.anchorNumber}` : `rule ${order.anchorName ?? "UNKNOWN"}`;
  return [
    `Overwatch signs in to ${managers} with the account you choose and checks locks and pending changes of ${targets}.`,
    "It reads the old rules again, proves again that the merged rule is not wider than they are and loses nothing, and stores a copy.",
    `It creates the merged rule above ${above}, reads it back and then disables ${plural(merge.oldRules.length, "old rule")}: `
      + `${plural(order.changes, "change")}. The old rules are disabled, not deleted.`,
    order.rehearsal ? "This is a rehearsal: it then discards everything. Nothing is published."
      : "It publishes once and reads the rules back to prove them. Nothing is installed on a firewall.",
    "The hit count of the merged rule starts at zero; the logs stay with the old rules.",
    "One refused or warned change discards all of them.",
    "It starts at once.",
  ];
}

/** What the take back of a merge will do. */
function mergeTakeBackLines(merge: RuleJobMerge, managers: string, targets: string): string[] {
  return [
    `Overwatch signs in to ${managers} with the account you choose and checks locks and pending changes of ${targets}.`,
    `It reads the merged rule and ${plural(merge.oldRules.length, "old rule")} again. If one of them changed since the merge, nothing is changed.`,
    "It enables the old rules with their old comments, reads them, and only then deletes the merged rule.",
    "It publishes once and reads the result back to prove it. Nothing is installed on a firewall.",
    "One refused or warned change discards all of them.",
    "It starts at once.",
  ];
}

/** What the take back of a write job will do: what is still as written goes, all or nothing, one publish. */
function takeBackPlan(view: RuleJobView, count: number, managers: string, targets: string): string[] {
  const paloAlto = isPaloAlto(view);
  return [
    `Overwatch signs in to ${managers} with the account you choose and checks locks and pending changes of ${targets}.`,
    `It reads the ${plural(count, "rule")} again and removes what is still as written`
      + `${view.takeBack?.comment ? ", after putting the old comment back" : ""}. What changed is left and named.`,
    paloAlto ? "It commits once and reads the result back to prove it. Nothing is pushed to a firewall."
      : "It publishes once and reads the result back to prove it. Nothing is installed on a firewall.",
    paloAlto ? "A refused change stops the job before its commit. After a first change the lock then stays until a person has looked at the device group."
      : "One refused or warned change discards all of them.",
    "It starts at once.",
  ];
}

/** What will happen, in plain words. */
function plan(view: RuleJobView, count: number): string[] {
  const managers = [...new Set(view.parts.map((p) => p.manager))].join(", ");
  const targets = [...new Set(view.parts.map((p) => p.target))].join(", ");
  if (view.write) {
    return view.write.merge ? mergePlanLines(view.write, view.write.merge, managers, targets)
      : writePlan(view.write, managers, targets, isPaloAlto(view));
  }
  if (view.action === "TAKE_BACK") {
    return view.takeBack?.merge ? mergeTakeBackLines(view.takeBack.merge, managers, targets)
      : takeBackPlan(view, count, managers, targets);
  }
  const rules = plural(count, "rule");
  const text = view.settings.description ? ` and writes the text "${view.settings.description}" into each` : "";
  const what = view.action === "DISABLE" ? `turns off ${rules}${text}`
    : view.action === "DELETE" ? `deletes ${rules}`
    : view.action === "ENABLE" ? `turns ${rules} on again and puts the old text back`
    : `creates ${rules} again from the stored copies`;
  return [
    `Overwatch signs in to ${managers} with the account you choose and checks locks and pending changes of ${targets}.`,
    `It stores a copy of every rule, then ${what}, at most ${view.settings.rulesPerCommit} per commit`
      + (view.settings.firstBatch ? `, ${view.settings.firstBatch} in the first batch.` : "."),
    "It commits or publishes only this change and reads the rules back to prove it. Nothing is installed or pushed to a firewall.",
    view.settings.afterBatch === "WAIT" ? "After each batch it waits for you." : "It goes on from batch to batch by itself.",
    view.settings.startAt ? `It starts at ${formatStamp(view.settings.startAt)}.` : "It starts at once.",
  ];
}

function deleteWords(preview: RuleApprovalPreview): string {
  if (preview.reasonCode === "NO_DISABLE_JOB") return "These rules were not disabled by an Overwatch job first, so no disabled rule is left to switch back on. A reason is needed.";
  if (preview.reasonCode === "WITHIN_7_DAYS") {
    return `The disable is on the firewalls for less than 7 days. It is free to delete from ${preview.freeFrom ? formatStamp(preview.freeFrom) : "UNKNOWN"}; before that a reason is needed.`;
  }
  return "It is not proven on the firewall that the disable is installed, so an early delete reason is needed.";
}

/** Everything that keeps the button off, in words; empty means it may be pressed. */
/** The blockers a write job's own sentences say better. */
const REHEARSAL_BLOCKERS = new Set(["REHEARSAL_REQUIRED", "REHEARSAL_FACT_OPEN"]);

function missing(r: Readiness, account: string, typed: string, reason: string, hours: boolean, admin: boolean,
  openFacts: readonly string[]): string[] {
  const { preview, accounts } = r;
  const out: string[] = [];
  if (!admin) out.push("Only a security administrator can approve.");
  for (const blocker of preview.blockers ?? []) {
    if (REHEARSAL_BLOCKERS.has(blocker) && openFacts.length) out.push(...openFacts);
    else out.push(BLOCKER_WORDS[blocker] ?? blocker);
  }
  if (!preview.ruleCount) out.push("No rule is selected.");
  if (preview.rulesWithoutDigest > 0) out.push(`${plural(preview.rulesWithoutDigest, "rule")} cannot be compared with the manager. Collect the policy again and prepare a new job.`);
  if (!preview.managerId) out.push("A job holds the rules of one manager only. Prepare one job per manager.");
  if (!account && accounts.some((a) => a.allowed)) out.push("Choose the account.");
  if (preview.reasonRequired && reason.trim().length < 5) out.push("Write a reason of at least 5 characters.");
  if (preview.businessHoursConfirmRequired && !hours) out.push("Tick the business hours confirmation.");
  if (preview.ruleCount && typed.trim() !== String(preview.ruleCount)) out.push(`Type ${preview.ruleCount}, the number of rules.`);
  return out;
}

export function ApprovePanel({ view, onApproved }: { readonly view: RuleJobView; readonly onApproved: (run: RuleRunView) => void }) {
  const admin = useSecurityAdmin();
  const [ready, setReady] = useState<Readiness | null>(null);
  const [failure, setFailure] = useState<unknown>(null);
  const [account, setAccount] = useState("");
  const [typed, setTyped] = useState("");
  const [reason, setReason] = useState("");
  const [hours, setHours] = useState(false);
  const [busy, setBusy] = useState(false);
  const [refused, setRefused] = useState<string | null>(null);

  // The server names what would stop the run, for the account chosen: a new choice is asked again.
  const asked = useRef(0);
  const load = useCallback(() => {
    setFailure(null);
    const round = ++asked.current;
    readReadiness(view.jobId, account).then((next) => {
      if (round !== asked.current) return;
      setReady(next);
      const allowed = next.accounts.filter((a) => a.allowed);
      setAccount((current) => current || (allowed.length === 1 ? allowed[0].credential_reference_id : ""));
    }, (error) => { if (round === asked.current) setFailure(error); });
  }, [view.jobId, account]);
  // A changed job (ticks, policy) needs a new preview and a new typed count.
  useEffect(() => { setTyped(""); }, [view.digest]);
  useEffect(() => { load(); }, [load, view.digest]);

  const heading = <Typography component="h3" sx={{ ...TYPE.section }}>Approve and start</Typography>;
  if (failure) {
    return (
      <Card sx={cardSx}>{heading}
        <StatePanel variant="error" title="It could not be checked whether this job may start" body={errorText(failure)}
          action={<M3Button emphasis="outlined" onClick={load}>Retry</M3Button>} />
      </Card>
    );
  }
  if (!ready) return <Card sx={cardSx}>{heading}<CircularProgress aria-label="Checking switches and permissions" /></Card>;

  const { preview, settings, accounts } = ready;
  const why = missing(ready, account, typed, reason, hours, admin, view.write?.realRunBlockedBy ?? []);
  const manager = settings.managers?.find((m) => m.device_id === preview.managerId);
  const noCertificate = manager && !manager.certificates.some((c) => c.status === "ACTIVE" || c.status === "PENDING");
  // Rules of protected sites have their own line, which also says when they are not selected.
  const included = Object.entries(view.warnings).filter(([key, n]) => n > 0 && key !== "PROTECTED_SITE_NETWORK"
    && view.tickedClasses.includes(key as keyof typeof WARNING_WORDS));
  const protectedLine = protectedApprovalLine(view.items);

  const approve = async () => {
    setBusy(true);
    setRefused(null);
    try {
      onApproved(await approveRuleJob(view.jobId, {
        digest: view.digest, ruleCount: Number(typed.trim()), credentialReferenceId: account,
        businessHoursConfirmed: hours, reason: reason.trim() || undefined,
      }));
    } catch (error) {
      setRefused(errorText(error));
      load();
    } finally {
      setBusy(false);
    }
  };

  return (
    <Card sx={cardSx} data-testid="approve-panel">
      {heading}
      <Box component="ol" sx={{ m: 0, pl: 2.5 }}>
        {plan(view, preview.ruleCount).map((line) => <Typography component="li" key={line} sx={{ ...TYPE.body }}>{line}</Typography>)}
      </Box>
      {view.action !== "WRITE" && view.action !== "TAKE_BACK" ? <Typography sx={{ ...TYPE.label, color: m3.onSurfaceVar }}>
        Commit wait at most {view.settings.commitWaitMinutes} minutes. It stops after {view.settings.stopAfterFailures} failed rules in a row.
        A commit that fails keeps our lock and waits for you.
      </Typography> : null}
      {view.action !== "WRITE" && view.action !== "TAKE_BACK" ? <LargeJobWarning count={preview.ruleCount} /> : null}
      {view.action === "DELETE" ? <Typography role="alert" sx={{ ...TYPE.body }}>
        {preview.reasonRequired ? deleteWords(preview) : "The disable is proven on the firewalls for more than 7 days."}
      </Typography> : null}
      {preview.warnings?.length ? (
        <Alert severity="warning">
          <Box component="ul" aria-label="Warnings" sx={{ m: 0, pl: 2.5 }}>
            {preview.warnings.map((warning) => <li key={warning.code}>{warning.text}</li>)}
          </Box>
        </Alert>
      ) : null}
      {included.map(([key, n]) => (
        <Typography key={key} sx={{ ...TYPE.body }}>Warning: {plural(n, "rule")} of the kind "{WARNING_WORDS[key as keyof typeof WARNING_WORDS].title}" are included.</Typography>
      ))}
      {protectedLine ? <Typography data-testid="protected-approval" sx={{ ...TYPE.body }}>{protectedLine}</Typography> : null}
      {view.parts.some((p) => !p.complete) ? <Typography sx={{ ...TYPE.body }}>Warning: a stored policy of this job is incomplete.</Typography> : null}
      {noCertificate ? <Typography sx={{ ...TYPE.body }}>
        Warning: no certificate of this manager has been seen yet. The first start stops before any password is sent and puts
        the certificate in Settings; after you accept it, prepare a new job.
      </Typography> : null}

      {view.write ? <RunKindChoice view={view} order={view.write} /> : null}
      <TextField select size="small" label="Account on the manager" value={account} sx={{ maxWidth: 420 }}
        onChange={(e) => setAccount(e.target.value)}>
        {accounts.map((a) => (
          <MenuItem key={a.credential_reference_id} value={a.credential_reference_id}>{a.name}{a.allowed ? "" : " (not permitted)"}</MenuItem>
        ))}
      </TextField>
      {preview.reasonRequired ? <TextField size="small" label={view.action === "TAKE_BACK" ? "Reason for taking back" : "Reason for an early delete"} value={reason} multiline
        inputProps={{ maxLength: 500 }} onChange={(e) => setReason(e.target.value)} /> : null}
      {preview.businessHoursConfirmRequired ? <FormControlLabel
        control={<Checkbox size="small" checked={hours} onChange={(e) => setHours(e.target.checked)} />}
        label="It is business hours (08:00 to 20:00). This change may run now." /> : null}
      <TextField size="small" label={`Type the number of rules (${preview.ruleCount}) to confirm`} value={typed} sx={{ maxWidth: 420 }}
        inputProps={{ inputMode: "numeric", autoComplete: "off" }} onChange={(e) => setTyped(e.target.value)} />

      {refused ? <StatePanel variant="error" title="The job was not started" body={refused} /> : null}
      <Box sx={{ display: "flex", gap: 1, alignItems: "center", flexWrap: "wrap" }}>
        <M3Button emphasis="filled" disabled={busy || why.length > 0} onClick={() => void approve()}>Approve and start</M3Button>
        {busy ? <CircularProgress size={20} aria-label="Starting" /> : null}
        <M3Button emphasis="text" onClick={load}>Check again</M3Button>
        <M3Button emphasis="text" href={`${RULE_JOBS_PATH}/settings`}>Settings</M3Button>
      </Box>
      {why.length > 0 ? (
        <Box data-testid="why-off">
          <Typography sx={{ ...TYPE.body }}>The button is off because:</Typography>
          <Box component="ul" sx={{ m: 0, pl: 2.5 }}>
            {why.map((text) => <Typography component="li" key={text} sx={{ ...TYPE.body }}>{text}</Typography>)}
          </Box>
        </Box>
      ) : null}
    </Card>
  );
}
