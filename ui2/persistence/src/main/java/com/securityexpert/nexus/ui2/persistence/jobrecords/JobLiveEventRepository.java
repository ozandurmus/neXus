package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** The append-only live lines of a job (V461). The caller redacts every text before {@link #append}. */
public final class JobLiveEventRepository {

    /** One stored line; {@code seq} counts 1, 2, 3 ... per job. */
    public record Line(long seq, OffsetDateTime at, String kind, String operation, String target, String outcome,
            Long bytes, Long durationMs, String detail) {}

    private final TransactionBoundary tx;

    public JobLiveEventRepository(TransactionBoundary tx) {
        this.tx = Objects.requireNonNull(tx, "tx");
    }

    /**
     * Appends the next line of a job. The sequence is taken from the stored lines, so a failed write leaves no hole and a
     * resumed job continues where it stopped. A job has one writer at a time (its lease holder).
     */
    public void append(String jobId, String kind, String operation, String target, String outcome, Long bytes,
            Long durationMs, String detail) {
        tx.inTransaction(db -> db.execute(
                "insert into job_live_event(job_id, seq, kind, operation, target, outcome, bytes, duration_ms, detail) "
                        + "select {0}, coalesce(max(seq), 0) + 1, {1}, {2}::text, {3}::text, {4}::text, {5}::bigint, "
                        + "{6}::bigint, {7}::text from job_live_event where job_id = {0}",
                jobId, kind, operation, target, outcome, bytes, durationMs, detail));
    }

    /** The lines with a sequence above {@code after}, oldest first, at most {@code limit}. */
    public List<Line> after(String jobId, long after, int limit) {
        return tx.inTransaction(db -> db.fetch(
                "select seq, at, kind, operation, target, outcome, bytes, duration_ms, detail from job_live_event "
                        + "where job_id = {0} and seq > {1} order by seq limit {2}", jobId, after, limit)
                .map(row -> new Line(row.get("seq", Long.class), row.get("at", OffsetDateTime.class),
                        row.get("kind", String.class), row.get("operation", String.class), row.get("target", String.class),
                        row.get("outcome", String.class), row.get("bytes", Long.class), row.get("duration_ms", Long.class),
                        row.get("detail", String.class))));
    }

    /** The job's state word, or empty when there is no such job. */
    public Optional<String> jobState(String jobId) {
        return tx.inTransaction(db -> db.fetch("select state from jobs where job_id = {0}", jobId).stream()
                .findFirst().map(row -> row.get("state", String.class)));
    }

    /** Whether the job runs a rule change: its live lines name rules, objects and layers. */
    public boolean ruleChangeJob(String jobId) {
        return tx.inTransaction(db -> !db.fetch("select 1 from jobs where job_id = {0} "
                + "and job_type in ('rule_change_pan', 'rule_change_cp')", jobId).isEmpty());
    }

    /** Removes lines older than 30 days; returns how many. */
    public long prune() {
        return tx.inTransaction(db -> db.fetchOne("select ui2_job_live_event_prune() as removed").get("removed", Long.class));
    }
}
