import Box from "@mui/material/Box";
import Card from "@mui/material/Card";
import Stack from "@mui/material/Stack";
import Typography from "@mui/material/Typography";

import type { EventTriggerLastPublish, EventTriggerSilentTrial } from "../../../auth/adminApi";
import { StatePanel } from "../../../ui-kit/States";
import { Timestamp } from "../../../ui-kit/Timestamp";
import { m3 } from "../../../theme/m3Theme";
import { RADIUS, TYPE } from "../../../theme/tokens";

/** Closed words of why a result has no "would read" list; a word not listed here is shown as it is. */
const NOT_DETERMINED_LABELS: Readonly<Record<string, string>> = {
  NOT_BOUND: "the source names no management server and domain",
  TOO_MANY: "too many changes",
  NO_CHANGES_SEEN: "a publish without any stored change",
  OTHER_CHANGE: "a kind of change that is not handled",
  NO_STORED_RULE: "no changed access rule is stored yet: only new rules or objects; the scheduled read catches them",
  NO_STORED_POLICY: "no stored policy of the domain",
  SNAPSHOT_UNUSABLE: "a stored policy is incomplete or unreadable",
  UID_NOT_STORED: "a changed uid is in no stored policy",
  USED_BY_NO_RULE: "a changed object is used by no stored rule",
  TOUCHES_MANY: "a changed object touches too many policies",
};

const NOT_EVALUABLE_LABELS: Readonly<Record<string, string>> = {
  NO_RULE_TIMES: "a changed rule carries no last-modified time",
  NO_EARLIER_COPY: "no stored copy from before the publish",
  READ_OVERLAPPED: "a read was running at the publish",
  ANOTHER_PUBLISH: "another publish in between",
  READ_INCOMPLETE: "the next read was incomplete",
  NOT_READ_AGAIN: "the next read reused the earlier copy",
};

/** Closed words of why the newest publish started no read, or why its read waits. */
const READ_REASON_LABELS: Readonly<Record<string, string>> = {
  ...NOT_DETERMINED_LABELS,
  KILL_SWITCH_GLOBAL_OFF: "the global switch is off",
  KILL_SWITCH_VENDOR_OFF: "the Check Point switch is off",
  KILL_SWITCH_SOURCE_OFF: "the switch of the source is off",
  KILL_SWITCH_SETTINGS_UNAVAILABLE: "the switches could not be read",
  SOURCE_REMOVED: "the source was removed",
  BINDING_CHANGED: "the source now names another management server or domain",
  WAITED_TOO_LONG: "it waited too long; the scheduled read catches it",
  ALREADY_READ: "the policy was already read after the publish",
  MANAGER_NOT_ELIGIBLE: "the management server cannot be read",
  MANAGER_READS_PAUSED: "reads of the management server are paused",
  POLICY_GATES_UNAVAILABLE: "the collection commands are not approved",
  POLICY_NOT_STORED: "the policy is no longer stored",
  ONE_JOB_PER_RESULT: "a job for this publish already exists",
  DEFERRED_BACKUP_WINDOW: "backup window",
  DEFERRED_WINDOW_GUARD: "a scheduled read is about to start",
  DEFERRED_SOURCE_BUSY: "the management server is busy",
  DEBOUNCED: "a read was started just before",
  UNIT_COOLDOWN: "the pause between two reads of the domain is running",
  UNIT_HOURLY_CAP: "the hourly cap of the domain is reached",
  FLEET_HOURLY_CAP: "the hourly cap of all domains is reached",
};

const policies = (n: number) => `${n} ${n === 1 ? "policy" : "policies"}`;

/** What the newest publish did, in one sentence. */
function lastPublishText(last: EventTriggerLastPublish): string {
  const why = last.reason ? `${READ_REASON_LABELS[last.reason] ?? "reason"} (${last.reason})` : null;
  switch (last.state) {
    case "JUDGING":
      return "not judged yet; no read started so far.";
    case "STARTED":
      return `started the read of ${policies(last.started)}.`;
    case "PENDING": {
      const sofar = last.started > 0 ? `started the read of ${policies(last.started)}; more is waiting` : `the read of ${policies(last.policies)} is waiting`;
      return why ? `${sofar}: ${why}.` : `${sofar}.`;
    }
    case "NOT_STARTED":
      return why ? `no read started: ${why}.` : "no read started; the reason is UNKNOWN.";
    case "NOT_RECORDED":
      return "no read was started (judged before reads at publish).";
    default:
      return `UNKNOWN (${last.state}).`;
  }
}

function LastPublishLine({ last }: { readonly last: EventTriggerLastPublish | null | undefined }) {
  return (
    <Typography data-testid="silent-trial-last-publish" sx={{ ...TYPE.body, color: m3.onSurface }}>
      {last === undefined ? "Last publish: UNKNOWN." : last === null ? "Last publish: none received."
        : <>Last publish (<Timestamp at={last.publishedAt} />): {lastPublishText(last)}
          {last.objectElsewhere ? " Other policies may use a changed object; the scheduled read covers them." : ""}</>}
    </Typography>
  );
}

function count(value: unknown): string {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 ? value.toLocaleString("en-US") : "UNKNOWN";
}

function Line({ id, value, label, indent = false }: { readonly id: string; readonly value: unknown; readonly label: string; readonly indent?: boolean }) {
  return (
    <Stack direction="row" spacing={1.5} alignItems="baseline" data-testid={`silent-trial-${id}`} sx={{ pl: indent ? 4 : 0 }}>
      <Typography sx={{ ...TYPE.mono, fontWeight: 600, color: m3.onSurface, minWidth: 72, textAlign: "right" }}>{count(value)}</Typography>
      <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>{label}</Typography>
    </Stack>
  );
}

function reasons(counts: Readonly<Record<string, number>> | undefined, labels: Readonly<Record<string, string>>, id: string) {
  return Object.entries(counts ?? {}).map(([word, value]) => (
    <Line key={word} id={`${id}-${word}`} value={value} indent label={labels[word] ? `${labels[word]} (${word})` : word} />
  ));
}

/**
 * "Read at publish" (PO 2026-12-28): what the newest publish did, then the trial counts. A read is started only with every
 * event switch on; this card starts nothing. A server that reports no block is UNKNOWN, never zero.
 */
export function EventTriggerSilentTrialCard({ trial }: { readonly trial: EventTriggerSilentTrial | null | undefined }) {
  if (!trial) {
    return (
      <StatePanel variant="unknown" title="Silent trial not reported" announce="status"
        body="No silent trial counts are reported, so none is shown (not zero)." />
    );
  }
  const undetermined = typeof trial.judged === "number" && typeof trial.wouldRead === "number" ? trial.judged - trial.wouldRead : undefined;
  return (
    <Card role="region" aria-label="Silent trial" data-testid="event-trigger-silent-trial"
      sx={{ p: 2, bgcolor: m3.scLowest, boxShadow: "none", border: `1px solid ${m3.outlineVar}`, borderRadius: `${RADIUS.card}px` }}>
      <Stack spacing={1}>
        <Box>
          <Typography sx={{ ...TYPE.section, color: m3.onSurface }}>Silent trial</Typography>
          <Typography sx={{ ...TYPE.body, color: m3.onSurfaceVar }}>
            What a publish names for a read. A read of those policies is started only when the event switches are on. One result
            is the publishes of one source close together; the counts cover the results kept under the event retention.
          </Typography>
        </Box>
        <LastPublishLine last={trial.lastPublish} />
        <Stack spacing={0.5}>
          <Line id="judged" value={trial.judged} label="results judged" />
          <Line id="would-read" value={trial.wouldRead} label="results with a list of policies to read" />
          <Line id="not-determined" value={undetermined} label="results not determined" />
          {reasons(trial.notDetermined, NOT_DETERMINED_LABELS, "reason")}
          <Line id="match" value={trial.match} label="MATCH: the changed rules are in the listed policies, each listed policy changed or only shares a layer with one that did" />
          <Line id="missed" value={trial.missed} label="MISSED: a changed rule was not in a listed policy" />
          <Line id="extra" value={trial.extra} label="EXTRA: a listed policy shows no changed rule" />
          <Line id="not-evaluable" value={Object.values(trial.notEvaluable ?? {}).reduce((sum, n) => sum + n, 0)} label="NOT_EVALUABLE: could not be compared" />
          {reasons(trial.notEvaluable, NOT_EVALUABLE_LABELS, "unevaluated")}
          <Line id="waiting" value={trial.waitingForRead} label="results waiting for a completed read of the listed policies" />
          <Line id="uid-found" value={trial.uidFound} label="changed uids found among the stored rules" />
          <Line id="uid-not-found" value={trial.uidNotFound} label="changed uids not found among the stored rules" />
        </Stack>
      </Stack>
    </Card>
  );
}
