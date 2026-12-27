package com.securityexpert.nexus.ui2.worker.rulechange;

import java.util.function.BooleanSupplier;

import com.securityexpert.nexus.ui2.jobs.lease.ClaimedJob;

/** Runs one claimed rule change job; the two vendor runs replace {@link RunNotBuiltExecutor}. */
public interface RuleChangeRunExecutor {

    /** {@code leaseLost} turns true when the job lease can no longer be renewed: send nothing more. */
    void execute(ClaimedJob job, BooleanSupplier leaseLost);

    /** Called while nothing is queued: settles, by reads only, runs whose engine job was cancelled under them. */
    default void settleCancelled() {
    }

    /** Called at every cycle: ends engine jobs a dead process left open after the rule change job ended or waited. */
    default void settleLeftExecuting() {
    }
}
