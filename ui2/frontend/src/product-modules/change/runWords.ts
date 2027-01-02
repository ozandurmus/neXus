/** Words of the approval, the run and the finish (RULE_CHANGE_JOBS_CONTRACT sections 3 to 6). */
import type { RuleRunRule, RuleRunView } from "../../modules/change/api";
import { useSession } from "../../ui-kit/gateContext";

export { explain } from "../../ui-kit/ruleChangeWords";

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
  ALREADY_GONE: "it was already gone", REMOVED_NOT_COMMITTED: "it is removed in the candidate configuration, not committed, and still runs", NAME_CHANGED: "its name changed since the write",
  COMMENT_CHANGED: "the comment changed since the write", DISABLED: "it was disabled since the write",
  CONTENT_CHANGED: "it changed since the write", OLD_RULE_GONE: "the narrowed rule is gone",
  REMOVED_BY_TAKE_BACK: "removed by a take back",
  ENABLED_AGAIN: "enabled again with its old comment", ENABLED_BY_TAKE_BACK: "enabled again by a take back",
  LOCKED_BY_ANOTHER_SESSION: "another session holds a lock on it",
};

/** What one engine job of a rule change job was for. */
export const SESSION_WORDS: Readonly<Record<string, string>> = {
  RUN: "Run as approved", CONTINUE: "Go on", COMMIT_AGAIN: "Commit again", COMMIT_ALL: "Commit everything",
  TAKE_BACK: "Take back", COMPARE: "Comparison",
  RELEASE_LOCK: "Release of this job's lock",
};
export const noteWords = (note: string | null) => (note ? NOTE_WORDS[note] ?? note : "no reason recorded");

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

/**
 * A write job also lists its label and objects; every count of rules takes the rules only: the new ones and, in a merge,
 * the old ones it disables, as the server's `ruleStates` does.
 */
export const isRule = (row: RuleRunRule) => (row.kind ?? "RULE") === "RULE" || row.kind === "OLD_RULE";

export const counted = (run: RuleRunView, state: string) => run.rules.filter((rule) => isRule(rule) && rule.state === state).length;

/** Rules the run is finished with: everything but not sent and being sent. */
export const handled = (rules: readonly RuleRunRule[]) => rules.filter((r) => isRule(r) && r.state !== "PLANNED" && r.state !== "INTENT").length;

/** The manager's own text to a refused request, marked as such. */
export const managerSaid = (text: string): string => `The manager's words: ${text}`;

/** What a row of the run is called: a rule by its name, an object or label with its kind, and what was used instead. */
export function rowName(row: RuleRunRule): string {
  const name = row.name ?? row.uid ?? `line ${row.line}`;
  if ((row.kind ?? "RULE") === "RULE") return name;
  const used = row.usedName ? ` (existing: ${row.usedName})` : "";
  const kind = row.kind === "LABEL" ? "label of" : row.kind === "OLD_RULE" ? "old rule" : "object";
  return `${kind} ${name}${used}`;
}
