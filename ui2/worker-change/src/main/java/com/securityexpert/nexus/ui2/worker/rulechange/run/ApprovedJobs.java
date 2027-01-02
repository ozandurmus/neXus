package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;
import com.securityexpert.nexus.ui2.policy.RuleChangeDigest;

/**
 * The approved job as the job records give it. The implementation answers only for a job whose approval is valid
 * ({@code RULE_CHANGE_JOBS_CONTRACT} section 5: digest unchanged, at most 24 hours old, used once). A job that a run has
 * already started keeps being answered for, also after those 24 hours, so a restart and a person's decision can read it;
 * its content never changes between two reads.
 */
public interface ApprovedJobs {

    enum Action {
        DISABLE, ENABLE, DELETE, CREATE,
        /** Writes new rules from a narrowing (contract V2); the job's order is in {@link ApprovedJob#write()}. */
        WRITE,
        /**
         * Removes what a finished write job created (contract V2 section 5); the order is in
         * {@link ApprovedJob#takeBack()}. The job's record says {@code DELETE}.
         */
        TAKE_BACK
    }

    /** The reasons a write job ends {@code DONE} with (contract V2 section 4). */
    String REHEARSAL_DONE = "REHEARSAL_NOT_PUBLISHED";
    String ALREADY_THERE = "ALREADY_THERE";
    String PUBLISHED = "PUBLISHED_NOT_INSTALLED";

    /** One label, object or rule of a write job, in run order; {@code kind} is {@code LABEL}, {@code OBJECT} or {@code RULE}. */
    record WriteItem(int seq, String kind, String name) {
        @Override
        public String toString() {
            return "WriteItem[" + seq + " " + kind + "]";
        }
    }

    /**
     * What a write job was approved to do. {@code order} is what the approval digest covers: every request is built from it
     * and from the narrowed rule as read, from nothing else.
     *
     * @param rehearsal     everything up to the publish, then discard
     * @param layer         the access layer of the narrowed rule, its UID when the stored policy knew it, else its name
     * @param policyPackage the policy package the layer was listed in
     * @param requestLines  the lines the approval covers
     */
    record WriteOrder(boolean rehearsal, String layer, String policyPackage, String anchorName,
            List<RuleChangeRequestLine> requestLines, RuleChangeDigest.Write order, List<WriteItem> items) {
        public WriteOrder {
            Objects.requireNonNull(layer, "layer");
            Objects.requireNonNull(policyPackage, "policyPackage");
            Objects.requireNonNull(order, "order");
            requestLines = List.copyOf(requestLines);
            items = List.copyOf(items);
        }

        @Override
        public String toString() {
            return "WriteOrder[rehearsal=" + rehearsal + ", items=" + items.size() + "]";
        }
    }

    /**
     * What a take back of a write job was approved to do. An item keeps the number it has in the source job.
     *
     * @param layer        the access layer of the old rule as the write job ordered it
     * @param requestLines the lines the approval covers
     * @param order        what the approval digest covers: the rules to remove and the comment the source job wrote
     * @param items        the comment when the source job wrote one, the rules to remove and the objects that stay
     */
    record TakeBackOrder(String layer, String anchorName, List<RuleChangeRequestLine> requestLines,
            RuleChangeDigest.TakeBack order, List<WriteItem> items) {
        public TakeBackOrder {
            Objects.requireNonNull(layer, "layer");
            Objects.requireNonNull(order, "order");
            requestLines = List.copyOf(requestLines);
            items = List.copyOf(items);
        }

        @Override
        public String toString() {
            return "TakeBackOrder[items=" + items.size() + "]";
        }
    }

    /** What a person decided for a job that waits for one. */
    enum Decision {
        CONTINUE, COMMIT_AGAIN, TAKE_BACK,
        /** After a refused partial commit of Panorama: commit everything to the manager (contract section 6.1). */
        COMMIT_ALL,
        /** For an {@code UNCLEAR} job only: read and report, change nothing (contract section 4). */
        COMPARE,
        /** For an ended job: remove the configuration lock it left, and nothing else (contract section 6.1). */
        RELEASE_LOCK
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
     * @param sourceJobId the job whose rule copies an enable-again or create-again restores, or a take back removes
     * @param write       present exactly for {@link Action#WRITE}; such a job has one batch and no listed rule
     * @param takeBack    present exactly for {@link Action#TAKE_BACK}; the same holds
     */
    record ApprovedJob(String jobId, Action action, RuleChangeVendor vendor, String managerDeviceId,
            String credentialReferenceId, Settings settings, Optional<String> sourceJobId, List<ApprovedBatch> batches,
            Optional<WriteOrder> write, Optional<TakeBackOrder> takeBack) {
        public ApprovedJob {
            Objects.requireNonNull(jobId, "jobId");
            Objects.requireNonNull(action, "action");
            Objects.requireNonNull(vendor, "vendor");
            batches = List.copyOf(batches);
            if (write.isPresent() != (action == Action.WRITE)) {
                throw new IllegalArgumentException("only a write job has a write order");
            }
            if (takeBack.isPresent() != (action == Action.TAKE_BACK) || takeBack.isPresent() && sourceJobId.isEmpty()) {
                throw new IllegalArgumentException("only a take back has a take back order and it names its source");
            }
        }

        public ApprovedJob(String jobId, Action action, RuleChangeVendor vendor, String managerDeviceId,
                String credentialReferenceId, Settings settings, Optional<String> sourceJobId,
                List<ApprovedBatch> batches, Optional<WriteOrder> write) {
            this(jobId, action, vendor, managerDeviceId, credentialReferenceId, settings, sourceJobId, batches, write,
                    Optional.empty());
        }

        public ApprovedJob(String jobId, Action action, RuleChangeVendor vendor, String managerDeviceId,
                String credentialReferenceId, Settings settings, Optional<String> sourceJobId,
                List<ApprovedBatch> batches) {
            this(jobId, action, vendor, managerDeviceId, credentialReferenceId, settings, sourceJobId, batches,
                    Optional.empty(), Optional.empty());
        }

        /**
         * The rules of a job that has an order instead of a rule list, in a merge the old ones too; empty for a job with a
         * rule list.
         */
        public Optional<Integer> orderedRules() {
            return write.map(order -> order.order().touchedRules())
                    .or(() -> takeBack.map(order -> order.order().touchedRules()));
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

    /** Whether this engine job was enqueued by a person's decision to release the job's lock. */
    default boolean releasesLock(String engineJobId) {
        return false;
    }

    /**
     * Takes the decision a person made. It is marked as used and that is durably committed before this returns, so one
     * decision starts one attempt, whatever happens to the process afterwards.
     */
    Optional<Decision> takeDecision(String jobId);
}
