package com.securityexpert.nexus.ui2.worker.rulechange.run;

import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * The append-only ledger of changing requests ({@code RULE_CHANGE_JOBS_CONTRACT} section 6, "ledger first"): one row per
 * request, written before it and completed once after it. A failure to write or complete is thrown, never swallowed.
 */
public interface ChangeLedger {

    /**
     * On Check Point {@code COMMIT} is the publish of one domain and {@code LOCK_REMOVE} the discard of the job's own
     * session, which releases what that session locked. There is no {@code LOCK_ADD}. {@code OBJECT_CREATE} and
     * {@code RULE_COMMENT} are of a job that writes new rules; {@code OBJECT_DELETE}, {@code VALIDATE} and {@code REVERT}
     * of the one that writes them on Panorama.
     */
    enum Step {
        LOCK_ADD, RULE_DISABLE, RULE_ENABLE, RULE_REMOVE_DESCRIPTION, RULE_DELETE, RULE_CREATE, RULE_MOVE, COMMIT,
        LOCK_REMOVE, OBJECT_CREATE, RULE_COMMENT, OBJECT_DELETE, VALIDATE, REVERT
    }

    /** {@code NOT_SENT}: the client itself held the request back after the row was written; no byte of it left. */
    enum Outcome {
        ACCEPTED, REFUSED, UNCLEAR, NOT_SENT
    }

    /**
     * What makes a request the same request.
     *
     * @param ruleUid  empty for a lock or a commit
     * @param takeBack true for a request that takes a change back
     * @param round    0 for the run as approved; each decision of a person gets the next number
     */
    record Key(String jobId, int batch, String ruleUid, Step step, boolean takeBack, int round) {
        public Key {
            Objects.requireNonNull(jobId, "jobId");
            Objects.requireNonNull(ruleUid, "ruleUid");
            Objects.requireNonNull(step, "step");
        }
    }

    /**
     * @param requestSha256 SHA-256 of the request body, which holds no secret
     * @param outcome       empty: sent or about to be sent, no answer recorded
     * @param detail        a code word, an error code, the number of a commit job, a publish task id, or the UID of a rule
     *                      Check Point created
     */
    record Row(long id, Key key, String requestSha256, Optional<Outcome> outcome, String detail) {
    }

    /**
     * Writes the row (attempt 1, "may have changed something", request id = the returned number). The row is durably
     * committed in its own transaction before this returns; the caller sends only then. Throws, and writes nothing, when a
     * row with the same key exists whose outcome is not {@code NOT_SENT} (also while it has no outcome): a changing request
     * is never sent twice. The check and the insert are one atomic step.
     */
    long intent(Key key, String requestSha256);

    /** Completes a row, durably before this returns, exactly once; a second completion throws. */
    void complete(long rowId, Outcome outcome, String detail);

    /** Every committed row of a job in the order written. */
    List<Row> rows(String jobId);
}
