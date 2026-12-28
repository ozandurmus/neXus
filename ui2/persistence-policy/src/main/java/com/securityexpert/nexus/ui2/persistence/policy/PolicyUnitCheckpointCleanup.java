package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Duration;
import java.util.List;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * Removes the {@code policy_unit_checkpoint} rows of jobs that ended more than {@link #RETENTION} ago (PO 2026-12-28,
 * PO_DECISION_RECORD_2026_12_28_STORAGE_GROWTH.md section 1; not reversible).
 *
 * <p>A checkpoint is read only under its own job_id, to continue an unfinished read, and an ended job never runs again.
 * Until the row goes, the chunk generation it names is kept by {@link PolicyChunkGarbageCollector} and
 * {@link PanPolicyChunkGarbageCollector}.</p>
 *
 * <p>Which states are ended comes from the caller (the job state type). A row whose job is missing or has no
 * {@code finished_at} stays; the DELETE statement itself holds the whole condition. Batches of at most
 * {@link #MAX_BATCH_ROWS} rows, with the batch count, pause and statement timeout of the chunk collectors, and skipped
 * while a policy collection job is claimed or executing. One INFO line per run: counts, or why nothing was done. A failure
 * is logged here and not thrown, so it does not stop the chunk collectors of the same cycle.</p>
 */
public final class PolicyUnitCheckpointCleanup {

    public static final Duration RETENTION = Duration.ofDays(7);
    public static final int MAX_BATCH_ROWS = 1_000;

    public record Result(boolean skipped, long deleted, int batches, boolean failed) {}

    private static final String ENDED = "%1$s.state = any({0}::text[]) "
            + "and %1$s.finished_at < now() - ({1}::bigint * interval '1 second')";

    public static final String DELETE = "delete from policy_unit_checkpoint c using jobs j "
            + "where j.job_id = c.job_id and " + ENDED.formatted("j") + " "
            + "and (c.job_id, c.unit_ref) in (select d.job_id, d.unit_ref from policy_unit_checkpoint d "
            + "join jobs k on k.job_id = d.job_id where " + ENDED.formatted("k") + " limit {2})";

    private static final System.Logger LOG = System.getLogger(PolicyUnitCheckpointCleanup.class.getName());
    private static final String ACTOR = "system:worker";

    private final AuditedTransactionBoundary tx;
    private final PolicyChunkGarbageCollector.Settings settings;
    private final String[] endedStates;

    public PolicyUnitCheckpointCleanup(TransactionBoundary boundary, PolicyChunkGarbageCollector.Settings settings,
            List<String> endedStates) {
        this.tx = new AuditedTransactionBoundary(Objects.requireNonNull(boundary, "boundary"));
        this.settings = Objects.requireNonNull(settings, "settings");
        this.endedStates = endedStates.toArray(String[]::new);
        if (this.endedStates.length == 0) throw new IllegalArgumentException("POLICY_CHECKPOINT_CLEANUP_NO_ENDED_STATE");
    }

    public Result runOnce() {
        long deleted = 0;
        int batches = 0;
        try {
            if (policyCollectionRunning()) {
                LOG.log(System.Logger.Level.INFO, "[POLICY_CHECKPOINT_CLEANUP] skipped: a policy collection is running");
                return new Result(true, 0, 0, false);
            }
            int batchRows = Math.min(settings.batchRows(), MAX_BATCH_ROWS);
            while (batches < settings.maxBatches()) {
                int rows = deleteBatch(batchRows);
                batches++;
                deleted += rows;
                if (rows < batchRows) break;
                if (!pause()) break;
            }
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.INFO, "[POLICY_CHECKPOINT_CLEANUP] stopped by an error: deleted={0} batches={1} error={2}",
                    String.valueOf(deleted), batches, failure.getClass().getSimpleName());
            return new Result(false, deleted, batches, true);
        }
        if (deleted > 0)
            LOG.log(System.Logger.Level.INFO, "[POLICY_CHECKPOINT_CLEANUP] deleted={0} batches={1}",
                    String.valueOf(deleted), batches);
        else
            LOG.log(System.Logger.Level.INFO,
                    "[POLICY_CHECKPOINT_CLEANUP] nothing to do: no checkpoint of a job that ended more than {0} days ago",
                    RETENTION.toDays());
        return new Result(false, deleted, batches, false);
    }

    private boolean policyCollectionRunning() {
        return tx.inTransaction(ACTOR, "policy_checkpoint_cleanup_check", db -> db.fetchOne(
                "select exists(select 1 from jobs where capability_id in ('cp_policy_collect','pan_policy_collect') "
                        + "and state in ('CLAIMED','EXECUTING'))").get(0, Boolean.class));
    }

    private int deleteBatch(int batchRows) {
        long timeoutMillis = settings.statementTimeout().toMillis();
        return tx.inTransaction(ACTOR, "policy_checkpoint_cleanup_delete", db -> {
            db.fetch("select set_config('statement_timeout', {0}, true), set_config('lock_timeout', '5s', true)",
                    String.valueOf(timeoutMillis));
            return db.execute(DELETE, endedStates, RETENTION.toSeconds(), batchRows);
        });
    }

    private boolean pause() {
        if (settings.pause().isZero()) return true;
        try {
            Thread.sleep(settings.pause().toMillis());
            return true;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        }
    }
}
