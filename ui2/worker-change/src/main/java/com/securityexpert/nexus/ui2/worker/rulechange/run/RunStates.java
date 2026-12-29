package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.util.List;

/**
 * The stored states of a job, its batches and rules ({@code RULE_CHANGE_JOBS_CONTRACT} section 4). Every write is durably
 * committed before the method returns and throws when it cannot be; every read gives the last committed value. A batch or
 * rule that was never written reads as {@code PLANNED}.
 */
public interface RunStates {

    enum JobStatus {
        DRAFT, CHECKED, APPROVED, RUNNING, WAITING_FOR_PERSON, DONE, STOPPED, UNCLEAR, CANCELLED
    }

    enum BatchStatus {
        PLANNED, WRITING, PROVING_CANDIDATE, COMMITTING, PROVING_RUNNING, DONE, STOPPED, UNCLEAR
    }

    enum RuleStatus {
        PLANNED, SKIPPED, INTENT, WRITTEN, REFUSED, UNCLEAR, PROVEN, TAKEN_BACK
    }

    /** Mail of contract section 9; counts only. */
    enum Notice {
        STARTED, BATCH_COMMITTED, WAITING_FOR_PERSON, STOPPED_OR_UNCLEAR, FINISHED
    }

    /**
     * An engine job of a rule change job that is still {@code EXECUTING} although its lease ran out, with the stored state of
     * the rule change job it ran for. {@code comparison}: it only compared an unclear job with the manager.
     */
    record LeftExecuting(String engineJobId, long leaseEpoch, JobStatus job, boolean comparison, String reason,
            boolean takeBack) {
    }

    List<LeftExecuting> leftExecuting();

    /**
     * Ends the engine job of {@code left} with {@code endState} (an engine state), only if it is still {@code EXECUTING} on
     * a run-out lease.
     */
    void endLeftExecuting(LeftExecuting left, String endState, String reason);

    JobStatus job(String jobId);

    /** The code of the rule change job's stored state, or {@code null}. */
    String reason(String jobId);

    /** Whether another job of the same manager is running or waiting, so a lock of its own may stand there. */
    default boolean anotherJobAtWork(String jobId) {
        return false;
    }

    /** Whether this engine job was enqueued by a person's decision to take back. */
    boolean takeBackRun(String engineJobId);

    /** Atomic compare and set: false, and nothing written, when the job is not in {@code from}. {@code reason} is a code word. */
    boolean moveJob(String jobId, JobStatus from, JobStatus to, String reason);

    BatchStatus batch(String jobId, int batch);

    void setBatch(String jobId, int batch, BatchStatus status);

    RuleStatus rule(String jobId, int batch, String ruleUid);

    /** {@code note} is a code word or empty; never a name. */
    void setRule(String jobId, int batch, String ruleUid, RuleStatus status, String note);

    /**
     * How many rules of the batch's device group others' or earlier uncommitted work changed before the job, as far as the
     * rulebases read show it: what a person is told before committing everything.
     */
    default void pendingRules(String jobId, int batch, int count) {
    }

    /** Best effort: must not throw and must not block the run. */
    void notice(String jobId, Notice notice, int rules);

    /** Whether a person asked a running job to stop. The engine job stays CLAIMED, so it cannot carry this. */
    default boolean cancelRequested(String jobId) {
        return false;
    }

    /** {@code RuleComparison.digest} of a rule just proven; a follow-up job of this one is approved with it. */
    default void provenContent(String jobId, int batch, String ruleUid, String contentDigest) {
    }
}
