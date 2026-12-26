package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The stored rules of a batch ({@code RULE_CHANGE_JOBS_CONTRACT} section 6, "copy first"). The real implementation encrypts
 * them, keeps them one year and audits every read by a person.
 */
public interface RuleCopies {

    /**
     * @param content    the vendor's full rule
     * @param oldText    the description or comment before the change, {@code null} when the rule had none
     * @param staysAbove the name of the nearest rule above that the job does not list, {@code null} when there is none
     * @param staysBelow the name of the nearest rule below that the job does not list, {@code null} when there is none
     *
     *                   <p>On Check Point the two hold UIDs, and only the one to create the rule next to again.</p>
     */
    record RuleCopy(String ruleUid, String ruleName, String rulebase, int order, String content, String oldText,
            String staysAbove, String staysBelow) {
        public RuleCopy {
            Objects.requireNonNull(ruleUid, "ruleUid");
            Objects.requireNonNull(ruleName, "ruleName");
            Objects.requireNonNull(rulebase, "rulebase");
            Objects.requireNonNull(content, "content");
        }

        @Override
        public String toString() {
            return "RuleCopy[" + rulebase + " " + order + "]";
        }
    }

    /** One rule of a rulebase as read under the lock: identity and SHA-256 of its whole text. */
    record Seen(String uid, String name, String digest) {
        @Override
        public String toString() {
            return "Seen";
        }
    }

    /** One rulebase before the first change, in its order; the proofs compare against this. */
    record Baseline(String rulebase, List<Seen> candidate, List<Seen> running) {
        public Baseline {
            candidate = List.copyOf(candidate);
            running = List.copyOf(running);
        }
    }

    record Stored(List<RuleCopy> copies, List<Baseline> baselines) {
        public Stored {
            copies = List.copyOf(copies);
            baselines = List.copyOf(baselines);
        }
    }

    /**
     * Stores all of it or nothing, durably committed before this returns; on a throw no rule of the batch is changed. A
     * batch is stored once: a second call for it throws.
     */
    void store(String jobId, int batch, Stored stored);

    /** Exactly what {@link #store} got, lists in the same order; empty when the batch was never stored. */
    Optional<Stored> read(String jobId, int batch);

    /** The copy a job took of one rule; for enable again and create again. */
    Optional<RuleCopy> copyOf(String sourceJobId, String ruleUid);
}
