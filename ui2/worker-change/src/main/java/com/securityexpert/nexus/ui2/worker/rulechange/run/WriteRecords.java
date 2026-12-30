package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.time.Instant;
import java.util.Optional;

import com.securityexpert.nexus.ui2.policy.RehearsalProof;

/**
 * What a job that writes new rules records beside the shared records ({@code RULE_CHANGE_JOBS_CONTRACT_V2} sections 4
 * and 6): the state of its label, objects and rules, what a rehearsal showed, and what its refusals are decided from.
 * Every write is durably committed before the method returns and throws when it cannot be.
 */
public interface WriteRecords {

    /** {@code note} is a code word or empty; {@code managerUid} is the UID the manager gave or the reused object's. */
    record ItemState(RunStates.RuleStatus state, String note, String managerUid) {
    }

    /** A person's answer to a validation warning: who gave it and their reason, both for the job's history. */
    record ValidationAnswer(boolean goOn, String by, String reason) {
        @Override
        public String toString() {
            return "ValidationAnswer[goOn=" + goOn + "]";
        }
    }

    /** The answer given to this job's validation warning, marked as used before it is returned; empty: none yet. */
    Optional<ValidationAnswer> takeValidationAnswer(String jobId);

    ItemState item(String jobId, int seq);

    /**
     * A proven item of a write job that its take back removed: {@code TAKEN_BACK}. The time of the item stays, so a rule
     * taken back still counts against the day it was written. An item that is not proven is left as it is.
     */
    void takenBack(String sourceJobId, int seq, String note);

    /** {@code managerUid} {@code null} keeps the stored one. */
    void setItem(String jobId, int seq, RunStates.RuleStatus state, String note, String managerUid);

    /**
     * A planned new object is not created: the existing one holds exactly its value. The item is {@code SKIPPED} and
     * keeps that object's UID and name.
     */
    void reused(String jobId, int seq, String note, String managerUid, String usedName);

    /**
     * What a rehearsal showed for one of the tests T1-T10: {@code fact} is a code word, {@code value} a code word, a number
     * or yes/no. Never a name, an address or a part of an answer. Recorded once.
     */
    void fact(String jobId, String test, String fact, String value);

    /** New rules that count against the manager's day limit since {@code since}. */
    int newRulesSince(String managerId, Instant since);

    int dailyLimit(String managerId);

    /** Most new rules one real run may write on the manager. */
    int jobLimit(String managerId);

    /** What the newest rehearsal of this job's own order showed, when it ended Done recently enough; empty: none. */
    Optional<RehearsalProof.Rehearsal> rehearsal(String jobId);
}
