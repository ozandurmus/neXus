package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.util.List;
import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/** What one vendor does inside the shared run frame. */
public interface VendorDriver {

    /** What the read-only comparison of an {@code UNCLEAR} job found for one rule. */
    enum Compared {
        WANTED_STATE, EARLIER_STATE, NEITHER, NOT_READ
    }

    RuleChangeVendor vendor();

    /** The request lines a fresh run of this action needs; all of them are admitted before anything is sent. */
    List<RuleChangeRequestLine> lines(ApprovedJobs.Action action);

    /** The lines a fresh run of this job needs. */
    default List<RuleChangeRequestLine> lines(ApprovedJobs.ApprovedJob job) {
        return job.write().map(ApprovedJobs.WriteOrder::requestLines)
                .or(() -> job.takeBack().map(ApprovedJobs.TakeBackOrder::requestLines))
                .orElseGet(() -> lines(job.action()));
    }

    /** One run of one job. Nothing is contacted before a method of the result is called. */
    VendorRun open(RunFrame frame);

    /** Each method throws {@link RunStop}; the frame has the batch's scope set when it calls. */
    interface VendorRun {

        /** Checks, lock, copies, writes, proofs, commit; returns with every written rule proven. */
        void run(ApprovedJobs.ApprovedBatch batch);

        /** After a failed commit, on a person's decision. */
        void commitAgain(ApprovedJobs.ApprovedBatch batch);

        /**
         * After the manager refused the commit of our changes only, on a person's decision: the commit of everything to the
         * manager. A vendor without it stops and sends nothing.
         */
        default void commitEverything(ApprovedJobs.ApprovedBatch batch) {
            throw RunStop.stopped("NOT_OFFERED");
        }

        /** Puts the written rules back and proves it; on a person's decision. */
        void takeBack(ApprovedJobs.ApprovedBatch batch);

        /** After a restart: reads only. True when every request of the batch is proven one way or the other. */
        boolean inspect(ApprovedJobs.ApprovedBatch batch);

        /**
         * For an {@code UNCLEAR} or settled job a person asked to compare: reads only, sends nothing that changes and
         * marks each rule that has a stored copy through {@link RunFrame#compared}. Where that says the rule is proven,
         * its content is recorded as after the run's own proof. No job or batch state changes.
         */
        void compare(ApprovedJobs.ApprovedBatch batch);

        /** Before going on: removes a lock of this job that a finished batch left, if no removal is unanswered. */
        void releaseLock(ApprovedJobs.ApprovedBatch batch);

        /**
         * For an ended job a person asked to release: sends the removal of this job's own lock of the batch's target once
         * and says what was found. No rule is touched and no job or batch state changes. False when the release is not
         * proven; a vendor without such a release answers false and sends nothing.
         */
        default boolean releaseLeftLock(ApprovedJobs.ApprovedBatch batch) {
            return false;
        }

        /** The reason a job that ran through ends {@code DONE} with; empty: none. */
        default String doneReason() {
            return "";
        }

        /**
         * The state a job goes to after a restart, when the run does not wait for a person as the others do;
         * {@code proven} is what {@link #inspect} answered for every batch.
         */
        default Optional<RunStates.JobStatus> endAfterRestart(boolean proven) {
            return Optional.empty();
        }
    }
}
