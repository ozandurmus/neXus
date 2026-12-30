/**
 * What a rule change job's stop code means (RULE_CHANGE_JOBS_CONTRACT). Kept in the kit because the job lists word the
 * same codes: the engine job of a rule change job ends with `<state>:<code>`.
 */
interface Explanation { readonly happened: string; readonly next: string }

const LOCKED = "Ask the administrator who holds the lock or the pending change to commit or discard it, then prepare a new job.";
const REASONS: Readonly<Record<string, Explanation>> = {
  BATCH_PAUSE: { happened: "A batch is committed and the job waits, as its settings say.", next: "Look at the result, then go on." },
  BATCH_NOT_FINISHED: { happened: "A batch is not finished.", next: "Choose Commit again or Take back." },
  COMMIT_FAILED: { happened: "The manager's commit failed.", next: "Look at the commit error in the window below and on the manager, then commit again or take back." },
  COMMIT_REFUSED: { happened: "The manager refused the commit.", next: "Look at the answer in the window below, then commit again or take back." },
  COMMIT_LOCKED: { happened: "A commit lock stopped the commit.", next: "Wait until the lock is gone, then commit again, or take back." },
  WAITING_FOR_COMMIT_LOCK: { happened: "Waiting: a commit lock that is not this job's stands on the manager.", next: "The job asks again and goes on when it is gone. It never removes it." },
  WAITING_FOR_CONFIG_LOCK: { happened: "Waiting: a configuration lock that is not this job's stands on the manager.", next: "The job asks again and goes on when it is gone. It never removes it." },
  WAITING_FOR_ANOTHER_COMMIT: { happened: "Waiting: another commit is running on the manager and ours is queued behind it.", next: "The job follows its own commit to the end." },
  PENDING_CHANGES_STAY: { happened: "The manager holds changes that are not committed. Those of other administrators do not go with this job's commit.", next: "Nothing to do." },
  COMMIT_LOCK_STAYED: { happened: "A commit lock that is not this job's stayed longer than the job waits.", next: "The window below names its holder. When it is gone, commit again or take back; a job that stopped before writing is prepared again." },
  CONFIG_LOCK_STAYED: { happened: "A configuration lock that is not this job's stayed longer than the job waits.", next: "The window below names its holder. When it is gone, prepare a new job." },
  COMMIT_STILL_QUEUED: { happened: "Our commit was still queued behind another commit when the wait ended.", next: "Look at the commit jobs on the manager, then compare." },
  FULL_COMMIT_NEEDED: { happened: "A full commit to the manager is needed: the manager refused the commit of this job's changes only.", next: "Commit everything to the manager, commit again, or stop and take your changes back." },
  FULL_COMMIT_REFUSED: { happened: "The manager refused the commit of everything too.", next: "Look at the answer in the window below and on the manager, then decide again." },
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
  LOCK_NOT_LISTED_REMOVED: { happened: "Our lock was not listed after it was set, so no rule was changed. The manager accepted the removal of the lock.", next: "Read the line about the listed locks in the window below, then prepare a new job." },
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
  PAN_REAL_RUN_OFF: { happened: "Writing to Palo Alto is not switched on yet. Nothing was sent.", next: "Run the rehearsal of the order." },
  CANDIDATE_DIFFERS_FROM_RUNNING: { happened: "The candidate configuration of the device group differs from the running one. Nothing was changed.", next: LOCKED },
  GROUP_NOT_IN_TREE: { happened: "The manager's device group tree does not hold the group. Nothing was changed.", next: "Collect the policy of this manager again, then prepare a new job." },
  HIERARCHY_CHANGED: { happened: "The device group tree is not as the plan read it.", next: "Collect the policy of this manager again, then prepare a new job." },
  OLD_RULE_NOT_FOUND: { happened: "The narrowed rule is not on the manager under its name.", next: "Collect the policy again and prepare a new job." },
  OBJECT_CHANGED: { happened: "An existing object the plan uses does not hold the planned value any more.", next: "Collect the policy again and prepare a new job." },
  VALIDATE_REFUSED: { happened: "The manager refused the validation, so everything was taken back.", next: "Read the window below, then prepare a new job." },
  VALIDATE_NOT_SEEN: { happened: "The end of the validation was not seen, so everything was taken back.", next: "Look at the validation job on the manager, then prepare a new job." },
  VALIDATE_FAILED: { happened: "The manager's validation failed, so everything was taken back.", next: "Read the validation job on the manager, then prepare a new job." },
  VALIDATE_WARNED: { happened: "The manager's validation gave a warning, so everything was taken back. A warning is never passed over.", next: "Read the validation job on the manager." },
  TAKE_BACK_NOT_PROVEN: { happened: "Taking back what the job wrote is not proven. The lock stays on the device group.", next: "Look at the device group on the manager, then compare, settle and release the lock." },
  PROOF_RULE_ORDER_DIFFERS: { happened: "The rules do not stand in the planned order.", next: "Read the window below, then tell the Overwatch team." },
  PROOF_NEW_RULE_DIFFERS: { happened: "A new rule read back is not what was sent.", next: "Read the window below, then tell the Overwatch team." },
  PROOF_OLD_RULE_DIFFERS: { happened: "The narrowed rule changed in more than its description.", next: "Look at the rule on the manager, then tell the Overwatch team." },
  PROOF_OTHER_RULE_DIFFERS: { happened: "Another rule of the device group changed while the job ran.", next: "Look at the device group on the manager." },
  PROOF_OBJECT_DIFFERS: { happened: "The object lists of the device group are not as expected.", next: "Look at the objects on the manager, then tell the Overwatch team." },
  WAITING_FOR_VALIDATION_ANSWER: { happened: "Waiting: the manager's validation ended OK with a warning.", next: "Read the warning lines, then go on, or stop and take your changes back." },
  VALIDATE_WARNING_NOT_ANSWERED: { happened: "The manager's validation gave a warning and nobody answered in time, so everything was taken back.", next: "Read the validation lines on the job page, then prepare a new job." },
  VALIDATE_WARNING_TAKEN_BACK: { happened: "The manager's validation gave a warning and a person chose to stop, so everything was taken back.", next: "Read the validation lines on the job page, then prepare a new job." },
  APPROVAL_NO_LONGER_FITS: { happened: "The last approval no longer fits this job. Nothing was sent.", next: "Approve again." },
  CANCELLED: { happened: "The job was cancelled.", next: "Prepare a new job for any rule that is still to be changed." },
};

/** An unknown code is shown as it came, never read as success. */
export function explain(reason: string | null): Explanation {
  if (reason && REASONS[reason]) return REASONS[reason];
  return { happened: reason ? `Overwatch recorded ${reason}.` : "No reason was recorded.", next: "Read the window below and look at the manager." };
}

const END_REASON = /^(?:STOPPED|DONE|WAITING_FOR_PERSON|CANCELLED):([A-Z][A-Z0-9_]*)(;.*)?$/;

/** A rule change engine job's end reason in words, the code where there are none; null for any other reason. */
export function ruleChangeReasonWords(reason: string): string | null {
  const end = END_REASON.exec(reason);
  if (!end) return null;
  return (REASONS[end[1]]?.happened ?? end[1]) + (end[2] ?? "");
}
