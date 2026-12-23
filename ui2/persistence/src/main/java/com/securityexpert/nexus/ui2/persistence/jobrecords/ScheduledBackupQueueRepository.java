package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.ScheduledBackupWindowPolicy;

/** The scheduled fleet backup's queue: ending jobs that missed their window, and the history that orders the next run. */
public class ScheduledBackupQueueRepository {

    static final String ACTOR = "system:backup-window-sweep";
    static final String ACTION_WINDOW_MISSED = "backup_window_missed";

    private final TransactionBoundary tx;
    private final AuditedTransactionBoundary audited;

    public ScheduledBackupQueueRepository(TransactionBoundary tx) {
        this.tx = Objects.requireNonNull(tx, "tx");
        this.audited = new AuditedTransactionBoundary(tx);
    }

    /**
     * Ends every scheduler-submitted, never-claimed REQUESTED backup or MDS export job submitted before
     * {@code closedWindowEnd} (REQUESTED -> CANCELLED, {@code BACKUP_WINDOW_MISSED}). No row is deleted. A manual job
     * (any other actor, a window bypass or an event trigger) and a job that was ever claimed are not touched. The
     * database clock must also be past the boundary, so a fast service clock cannot end a still claimable job.
     *
     * @return the number of jobs ended
     */
    public int endMissedWindows(Instant closedWindowEnd) {
        Timestamp end = Timestamp.from(closedWindowEnd);
        return audited.inTransaction(ACTOR, ACTION_WINDOW_MISSED, dsl -> dsl.execute(
                "update jobs set state = 'CANCELLED', outcome = 'CANCELLED', terminal_reason = {0}, finished_at = now() "
                        + "where state = 'REQUESTED' and lease_epoch = 0 "
                        + "and window_bypass_role is null and trigger_window_exemption is null "
                        + "and ((submitted_by_actor_fingerprint = {1} and job_type = any(string_to_array({2}, ','))) "
                        + "or (submitted_by_actor_fingerprint = {3} and job_type = {4})) "
                        + "and submitted_at < {5} and clock_timestamp() >= {5}",
                ScheduledBackupWindowPolicy.WINDOW_MISSED_REASON, ScheduledBackupWindowPolicy.ACTOR,
                String.join(",", ScheduledBackupWindowPolicy.FLEET_JOB_TYPES), ScheduledBackupWindowPolicy.MDS_ACTOR,
                ScheduledBackupWindowPolicy.MDS_EXPORT, end));
    }

    /** Per device id, when its newest COMPLETED fleet backup finished; a device with none is absent. */
    public Map<String, Instant> lastSuccessfulBackups() {
        return tx.inTransaction(dsl -> {
            Map<String, Instant> out = new LinkedHashMap<>();
            dsl.fetch("select target_device_id::text as id, max(finished_at) as last from jobs "
                    + "where state = 'COMPLETED' and job_type = any(string_to_array({0}, ',')) "
                    + "and target_device_id is not null and finished_at is not null group by target_device_id",
                    String.join(",", ScheduledBackupWindowPolicy.FLEET_JOB_TYPES))
                    .forEach(r -> out.put(r.get("id", String.class), r.get("last", Timestamp.class).toInstant()));
            return out;
        });
    }
}
