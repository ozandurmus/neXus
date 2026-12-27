package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * The approved job as the job records give it. The implementation answers only for a job whose approval is valid
 * ({@code RULE_CHANGE_JOBS_CONTRACT} section 5: digest unchanged, at most 24 hours old, used once). A job that a run has
 * already started keeps being answered for, also after those 24 hours, so a restart and a person's decision can read it;
 * its content never changes between two reads.
 */
public interface ApprovedJobs {

    enum Action {
        DISABLE, ENABLE, DELETE, CREATE
    }

    /** What a person decided for a job that waits for one. */
    enum Decision {
        CONTINUE, COMMIT_AGAIN, TAKE_BACK,
        /** For an {@code UNCLEAR} job only: read and report, change nothing (contract section 4). */
        COMPARE
    }

    /**
     * @param rulebase      where the rule stands inside its target; {@code pre} or {@code post} on Panorama, the
     *                      UID of the access layer on Check Point (whose rules are found by UID, not by name)
     * @param contentDigest {@link com.securityexpert.nexus.ui2.policy.RuleComparison#digest} of the approved rule as the stored
     *                      policy knows it; for a create, of the rule that was deleted. A run fills the same from the
     *                      manager's answer
     */
    record ApprovedRule(String uid, String name, String rulebase, String contentDigest) {
        public ApprovedRule {
            Objects.requireNonNull(uid, "uid");
            Objects.requireNonNull(name, "name");
            Objects.requireNonNull(rulebase, "rulebase");
            Objects.requireNonNull(contentDigest, "contentDigest");
        }

        @Override
        public String toString() {
            return "ApprovedRule[" + rulebase + "]";
        }
    }

    /** One commit or publish: rules of one device group or domain. Numbered from 1 in the order they run. */
    record ApprovedBatch(int number, String targetName, List<ApprovedRule> rules) {
        public ApprovedBatch {
            Objects.requireNonNull(targetName, "targetName");
            rules = List.copyOf(rules);
        }

        @Override
        public String toString() {
            return "ApprovedBatch[" + number + ", rules=" + rules.size() + "]";
        }
    }

    /** @param text added to the description of a disabled rule; empty: none */
    record Settings(Optional<String> text, boolean pauseAfterBatch, Duration commitWait, int failedInRowLimit) {
        public Settings {
            Objects.requireNonNull(text, "text");
            Objects.requireNonNull(commitWait, "commitWait");
        }
    }

    /**
     * @param jobId       the rule change job (not the job engine's id)
     * @param sourceJobId the job whose rule copies an enable-again or create-again restores
     */
    record ApprovedJob(String jobId, Action action, RuleChangeVendor vendor, String managerDeviceId,
            String credentialReferenceId, Settings settings, Optional<String> sourceJobId, List<ApprovedBatch> batches) {
        public ApprovedJob {
            Objects.requireNonNull(jobId, "jobId");
            Objects.requireNonNull(action, "action");
            Objects.requireNonNull(vendor, "vendor");
            batches = List.copyOf(batches);
        }

        @Override
        public String toString() {
            return "ApprovedJob[" + action + ", batches=" + batches.size() + "]";
        }
    }

    /** The approved rule change job behind one job of the job engine; empty: nothing may run. */
    Optional<ApprovedJob> approved(String engineJobId);

    /**
     * {@link #approved} answered nothing for this job of the job engine: a job that was approved and never started goes
     * back to checked, so a person reads why and can approve again.
     */
    default void giveBack(String engineJobId) {
    }

    /**
     * Takes the decision a person made. It is marked as used and that is durably committed before this returns, so one
     * decision starts one attempt, whatever happens to the process afterwards.
     */
    Optional<Decision> takeDecision(String jobId);
}
