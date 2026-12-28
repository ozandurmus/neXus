/** Words of the approval, the run and the finish (RULE_CHANGE_JOBS_CONTRACT sections 3 to 6). */
import type { RuleRunRule, RuleRunView } from "../../modules/change/api";
import { useSession } from "../../ui-kit/gateContext";

/** Only a security administrator approves, decides and reads copies; the server holds the same rule. */
export function useSecurityAdmin(): boolean {
  const session = useSession();
  if (!session) return false;
  if (session.roleTokens.length) return session.roleTokens.some((token) => token.endsWith("security_admin"));
  return session.permissions.includes("Admin");
}

/** States in which the run may move without this browser doing anything. */
export const MOVING_STATES: readonly string[] = ["APPROVED", "RUNNING", "WAITING_FOR_PERSON"];
/** States after an approval: the watch screen is shown. */
export const RUN_STATES: readonly string[] = [...MOVING_STATES, "UNCLEAR", "DONE", "STOPPED"];

export const DONE_WORDS: Readonly<Record<string, string>> = {
  DISABLE: "disabled", DELETE: "deleted", ENABLE: "enabled again", CREATE: "created again",
};

export const BATCH_WORDS: Readonly<Record<string, string>> = {
  PLANNED: "Not started", WRITING: "Changing the rules", PROVING_CANDIDATE: "Checking the change before the commit",
  COMMITTING: "Committing on the manager", PROVING_RUNNING: "Checking the running rules", DONE: "Committed and proven",
  STOPPED: "Stopped", UNCLEAR: "Unclear",
};

export const RULE_STATE_WORDS: Readonly<Record<string, string>> = {
  PLANNED: "Not sent", SKIPPED: "Skipped", INTENT: "Being sent", WRITTEN: "Written, not yet proven", REFUSED: "Refused",
  UNCLEAR: "Unclear", PROVEN: "Proven", TAKEN_BACK: "Taken back",
};

const NOTE_WORDS: Readonly<Record<string, string>> = {
  CHANGED_SINCE_APPROVAL: "the rule changed on the manager after the approval",
  NAME_HAS_ANOTHER_UUID: "the name now belongs to another rule", NAME_IN_USE: "another rule already has this name",
  NOT_FOUND: "not found on the manager", NOT_IN_RUNNING: "not in the running rules", NOT_WRITTEN: "not written",
  NOT_SENT: "nothing was sent", NO_STORED_COPY: "no stored copy, so it was not touched",
  STORED_COPY_DIFFERS: "the stored copy differs", REFUSED_BY_MANAGER: "the manager refused it",
  NO_CLEAR_ANSWER: "the manager gave no clear answer", NOT_AT_ITS_PLACE: "not at its old place",
  RESTART: "found after a restart", UNKNOWN_RULEBASE: "the rulebase is not known",
  COMPARE_WANTED_STATE: "the manager has what the job wanted", COMPARE_EARLIER_STATE: "the manager has it as before the job",
  COMPARE_NEITHER: "the manager has neither what was wanted nor what was before", COMPARE_NOT_READ: "it could not be read",
  ALREADY_THERE: "it was already there", REUSED_BY_ADDRESS: "an existing object with this value is used",
  REUSED_BY_NAME: "the existing object of this name is used", NAME_TAKEN: "the name is in use",
  DISCARDED: "discarded, nothing was published", NOT_PROVEN_DISCARDED: "the discard is not proven",
  SESSION_LEFT: "a session on the manager may still hold it", PUBLISH_NOT_PROVEN: "the publish is not proven",
  PUBLISHED_STATE_NOT_PROVEN: "published, but not proven by reading back",
  // A take back and the write job it takes from; no other job records these.
  REMOVED: "removed", OLD_COMMENT_BACK: "the old comment is back", STAYS: "it stays on the manager",
  ALREADY_GONE: "it was already gone", NAME_CHANGED: "its name changed since the write",
  COMMENT_CHANGED: "the comment changed since the write", DISABLED: "it was disabled since the write",
  CONTENT_CHANGED: "it changed since the write", OLD_RULE_GONE: "the narrowed rule is gone",
  REMOVED_BY_TAKE_BACK: "removed by a take back",
  LOCKED_BY_ANOTHER_SESSION: "another session holds a lock on it",
};

/** What one engine job of a rule change job was for. */
export const SESSION_WORDS: Readonly<Record<string, string>> = {
  RUN: "Run as approved", CONTINUE: "Go on", COMMIT_AGAIN: "Commit again", TAKE_BACK: "Take back", COMPARE: "Comparison",
};
export const noteWords = (note: string | null) => (note ? NOTE_WORDS[note] ?? note : "no reason recorded");

interface Explanation { readonly happened: string; readonly next: string }

const LOCKED = "Ask the administrator who holds the lock or the pending change to commit or discard it, then prepare a new job.";
const REASONS: Readonly<Record<string, Explanation>> = {
  BATCH_PAUSE: { happened: "A batch is committed and the job waits, as its settings say.", next: "Look at the result, then go on." },
  BATCH_NOT_FINISHED: { happened: "A batch is not finished.", next: "Choose Commit again or Take back." },
  COMMIT_FAILED: { happened: "The manager's commit failed.", next: "Look at the commit error in the window below and on the manager, then commit again or take back." },
  COMMIT_REFUSED: { happened: "The manager refused the commit.", next: "Look at the answer in the window below, then commit again or take back." },
  COMMIT_LOCKED: { happened: "A commit lock stopped the commit.", next: "Wait until the lock is gone, then commit again, or take back." },
  RESTART: { happened: "The change program restarted and only read what is on the manager.", next: "Compare with the manager, then decide." },
  CANDIDATE_DIFFERS: { happened: "The changed configuration is not exactly what was approved.", next: "Look at the manager before you decide." },
  FOREIGN_LOCK: { happened: "Somebody else holds a lock on the device group.", next: LOCKED },
  CONFIG_LOCKED: { happened: "The configuration is locked.", next: LOCKED },
  LOCK_REFUSED: { happened: "The manager refused our lock.", next: LOCKED },
  DEVICE_GROUP_PENDING_CHANGES: { happened: "The device group has changes that are not committed.", next: LOCKED },
  OWN_PENDING_CHANGES: { happened: "The chosen account has its own changes that are not committed.", next: LOCKED },
  PENDING_CHANGES_OF_UNKNOWN_ADMINISTRATOR: { happened: "There are pending changes of an unknown administrator.", next: LOCKED },
  TOO_MANY_REFUSED_IN_A_ROW: { happened: "Too many rules in a row were refused.", next: "Read the skipped rules below, fix the cause and prepare a new job." },
  RULE_UNCLEAR: { happened: "At least one rule could not be proven.", next: "Look at that rule on the manager, then settle the job." },
  RULE_WRITE_UNCLEAR: { happened: "A change was sent and no clear answer came.", next: "Look at the rule on the manager, then settle the job. It is never sent again by itself." },
  RULE_MOVE_UNCLEAR: { happened: "A rule move was sent and no clear answer came.", next: "Check the position of the rule on the manager, then settle the job." },
  COMMIT_UNCLEAR: { happened: "The commit was sent and its result is not known.", next: "Look at the commit job on the manager, then settle the job." },
  COMMIT_END_NOT_SEEN: { happened: "The commit did not end in the set time.", next: "Look at the commit job on the manager, then settle the job." },
  COMMIT_NOT_PROVEN: { happened: "The commit ended but the running rules do not show the change.", next: "Compare the running rules on the manager, then settle the job." },
  RUNNING_DIFFERS: { happened: "The running rules differ from what was expected.", next: "Compare the running rules on the manager, then settle the job." },
  UNLOCK_UNCLEAR: { happened: "Our lock may still be on the device group.", next: "Look at the locks on the manager and remove ours if it is there, then settle the job." },
  OUR_LOCK_NOT_LISTED: { happened: "Our lock was not listed after it was set.", next: "Look at the locks on the manager." },
  RUN_FAILED: { happened: "The run failed inside Overwatch.", next: "Compare the rules on the manager and tell the Overwatch team." },
  SETTLED: { happened: "A security administrator settled this job after an unclear result.", next: "Prepare a new job for any rule that is still to be changed." },
  PACKAGE_NOT_KNOWN: { happened: "The job does not say which policy package holds the rules. Nothing was changed.", next: "Prepare a new job with the policy chosen." },
  PACKAGE_NOT_ON_MANAGER: { happened: "The manager has no policy package with the name in the stored policy. Nothing was changed.", next: "Collect the policy of this manager again, then prepare a new job." },
  LAYER_IN_SEVERAL_PACKAGES: { happened: "The job lists one access layer under more than one policy package. Nothing was changed.", next: "Prepare one job for each policy package, with that policy chosen." },
  LAYER_NOT_IN_PACKAGE: { happened: "The policy package on the manager does not hold the access layer of the rules, nor a rule that opens it as an inline layer. Nothing was changed.", next: "Collect the policy of this manager again, then prepare a new job." },
  INLINE_LAYER_CALLER_SEVERAL: { happened: "More than one rule of the policy package opens the inline layer of the rules. Nothing was changed.", next: "Change these rules on the manager, or ask the Overwatch team." },
  VENDOR_SWITCH_OFF: { happened: "The switch for this vendor was off.", next: "Turn it on in Settings, then prepare a new job." },
  TARGET_NOT_PERMITTED: { happened: "Writing to the device group or domain is not permitted.", next: "Permit it in Settings, then prepare a new job." },
  CREDENTIAL_NOT_PERMITTED: { happened: "The account may not write on this manager.", next: "Permit it in Settings, then prepare a new job." },
  MANAGER_CERTIFICATE_NOT_ACCEPTED: { happened: "The manager's certificate is not accepted yet. No password or key was sent.", next: "Compare and accept it in Settings, then prepare a new job." },
  MANAGER_CERTIFICATE_CHANGED: { happened: "The manager showed a different certificate. No password or key was sent.", next: "Find out why before you accept it in Settings." },
  MANAGER_READS_PAUSED: { happened: "Reads of this manager are paused.", next: "Resume them, then prepare a new job." },
  RULE_CHANGE_LOCKED: { happened: "Rule changes are locked on the server.", next: "The server administrator unlocks them (NEXUS_RULE_CHANGE_ENABLED)." },
  COMMAND_GATE_UNAVAILABLE: { happened: "A request is not approved in the command gate, so it was not sent.", next: "Tell the Overwatch team." },
  APPROVAL_ENDED: { happened: "The last approval ended before the job started. Nothing was sent.", next: "Approve again." },
  REHEARSAL_REQUIRED: { happened: "A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.", next: "Run the rehearsal first." },
  REHEARSAL_FACT_OPEN: { happened: "The rehearsal of this order leaves a fact open that the order depends on. Nothing was changed.", next: "Read the open facts, then run the rehearsal again." },
  STEP_LIMIT: { happened: "The order holds more new rules than one job may write on this manager. Nothing was changed.", next: "Choose fewer rules, or raise the limit in Settings." },
  OBJECT_NOT_REHEARSED: { happened: "An object the rehearsal found on the manager is not there any more, and creating it was never rehearsed.", next: "Run the rehearsal again." },
  CREATION_ANSWER_LOST: { happened: "The answer to a creation was lost, so a warning from the manager cannot be ruled out. Nothing was published.", next: "Prepare a new job." },
  LABEL_ANSWER_LOST: { happened: "The answer to writing the label was lost, so a warning from the manager cannot be ruled out. Nothing was published.", next: "Prepare a new job." },
  DELETE_ANSWER_LOST: { happened: "The answer to a removal was lost, so a warning from the manager cannot be ruled out. Nothing was published.", next: "Take the rules back again from the write job." },
  COMMENT_ANSWER_LOST: { happened: "The answer to putting the old comment back was lost, so a warning from the manager cannot be ruled out. Nothing was published.", next: "Take the rules back again from the write job." },
  RULE_CONDITION_NOT_SHOWN: { happened: "The manager did not show every condition of a rule to remove, so it is not taken for the rule that was written. Nothing was changed.", next: "Tell the Overwatch team." },
  SOURCE_COPY_NOT_FOUND: { happened: "What the write job stored could not be read. Nothing was changed.", next: "Look at the rules on the manager and tell the Overwatch team." },
  OWN_SESSION_NOT_TOLD_APART: { happened: "The manager's list of sessions does not show which one is this job's. No other session was touched.", next: "Tell the Overwatch team." },
  OLD_RULE_CONDITION_NOT_SHOWN: { happened: "The manager did not show every condition of the narrowed rule, so it is not taken as unrestricted. Nothing was changed.", next: "Tell the Overwatch team." },
  DAY_LIMIT: { happened: "The day limit of new rules for this manager would be passed. Nothing was changed.", next: "Run it on another day, or raise the limit in Settings." },
  EARLIER_SESSION_HOLDS_CHANGES: { happened: "An earlier session of this account holds changes that are not published.", next: "Publish or discard them on the manager, then prepare a new job." },
  LOCKED_BY_ANOTHER_SESSION: { happened: "The narrowed rule is locked by another session.", next: LOCKED },
  OLD_RULE_CHANGED: { happened: "The narrowed rule changed since the approval.", next: "Collect the policy again and prepare a new job." },
  PLAN_CHANGED: { happened: "The rules on the manager are no longer as the plan saw them.", next: "Collect the policy again and prepare a new job." },
  NAME_TAKEN: { happened: "A name the job wanted is in use. No second name is invented.", next: "Look at the object or rule on the manager, then prepare a new job." },
  MANAGER_WARNED: { happened: "The manager answered a change with a warning. A warning is never passed over.", next: "Read the warning in the window below." },
  PUBLISH_FAILED: { happened: "The publish failed and the session was discarded.", next: "Read the answer in the window below, then prepare a new job." },
  PUBLISH_UNCLEAR: { happened: "The publish was sent and its result is not known. It is never sent again.", next: "Look at the manager, then settle the job." },
  PUBLISH_PARTIAL: { happened: "The publish ended only in part. It is never sent again.", next: "Look at the manager, then settle the job." },
  PUBLISH_END_NOT_SEEN: { happened: "The publish did not end in the set time. It is never sent again.", next: "Look at the publish task on the manager, then settle the job." },
  PUBLISHED_STATE_NOT_PROVEN: { happened: "The job published, but reading back does not show what was wanted.", next: "Look at the rules on the manager, then settle the job." },
  WRITE_UNCLEAR: { happened: "A change was sent and no clear answer came.", next: "Look at the manager, then settle the job. It is never sent again by itself." },
  DISCARD_NOT_PROVEN: { happened: "The discard of the session is not proven. It may still hold changes and locks.", next: "Discard the session on the manager, then settle the job." },
  APPROVAL_NO_LONGER_FITS: { happened: "The last approval no longer fits this job. Nothing was sent.", next: "Approve again." },
  CANCELLED: { happened: "The job was cancelled.", next: "Prepare a new job for any rule that is still to be changed." },
};

/** An unknown code is shown as it came, never read as success. */
export function explain(reason: string | null): Explanation {
  if (reason && REASONS[reason]) return REASONS[reason];
  return { happened: reason ? `Overwatch recorded ${reason}.` : "No reason was recorded.", next: "Read the window below and look at the manager." };
}

/** Why "Approve and start" is off: what the server's preview names, in words. */
export const BLOCKER_WORDS: Readonly<Record<string, string>> = {
  RULE_CHANGE_RUN_NOT_BUILT: "Running Check Point jobs is not built yet.",
  RULE_CHANGE_LOCKED: "Rule changes are locked on this server (NEXUS_RULE_CHANGE_ENABLED is off).",
  REHEARSAL_REQUIRED: "A rehearsal of this same order that ended Done in the last 7 days is needed before a real run.",
  REHEARSAL_FACT_OPEN: "The rehearsal of this order leaves a fact open that the order depends on.",
  STEP_LIMIT: "This order writes more new rules than one job may write on this manager (Settings).",
  DAY_LIMIT: "The day limit of new rules for this manager would be passed.",
  NOT_A_MANAGEMENT_SERVER: "The manager of this job is not registered as a management server.",
  MANAGER_READS_PAUSED: "Reads of this manager are paused.",
  MANAGER_CERTIFICATE_NOT_ACCEPTED: "The manager's certificate is not accepted yet. A security administrator accepts it in Settings.",
  MANAGER_CERTIFICATE_CHANGED: "The manager showed a different certificate. A security administrator compares it in Settings.",
  NO_PERMITTED_ACCOUNT: "No account is permitted to write on this manager. A security administrator permits one in Settings.",
  CREDENTIAL_NOT_PERMITTED: "This account is not permitted to write on this manager.",
  VENDOR_SWITCH_OFF: "The switch for this vendor is off. A security administrator turns it on in Settings.",
  TARGET_NOT_PERMITTED: "Writing to the device group or domain is not permitted. A security administrator permits it in Settings.",
  SOURCE_CHANGED: "The write job changed since this take back was made. Make a new take back from the write job.",
  CANNOT_BE_COMPARED: "The stored order cannot be read, so it cannot be compared.",
};

/** A write job also lists its label and objects; every count of rules takes the rules only. */
export const isRule = (row: RuleRunRule) => (row.kind ?? "RULE") === "RULE";

export const counted = (run: RuleRunView, state: string) => run.rules.filter((rule) => isRule(rule) && rule.state === state).length;

/** Rules the run is finished with: everything but not sent and being sent. */
export const handled = (rules: readonly RuleRunRule[]) => rules.filter((r) => isRule(r) && r.state !== "PLANNED" && r.state !== "INTENT").length;

/** What a row of the run is called: a rule by its name, an object or label with its kind, and what was used instead. */
export function rowName(row: RuleRunRule): string {
  const name = row.name ?? row.uid ?? `line ${row.line}`;
  if (isRule(row)) return name;
  const used = row.usedName ? ` (existing: ${row.usedName})` : "";
  return `${row.kind === "LABEL" ? "label of" : "object"} ${name}${used}`;
}
