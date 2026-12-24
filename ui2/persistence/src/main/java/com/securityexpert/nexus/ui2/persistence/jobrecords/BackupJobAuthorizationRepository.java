package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.util.Optional;

/**
 * The worker's read side of {@code backup_job_authorization} (the row is written by {@link JobRecordDao} in the same
 * transaction as the job). Both methods throw when they cannot read: the caller never treats that as allowed.
 */
public interface BackupJobAuthorizationRepository {

    /** The stored facts plus the job's own submitting actor. */
    record Recorded(String origin, String actorFingerprint, String authority, String bindingId) {
    }

    String HELD = "HELD";
    String ROLE_NOT_HELD = "ROLE_NOT_HELD";
    String IDENTITY_DISABLED = "IDENTITY_DISABLED";
    String IDENTITY_UNKNOWN = "IDENTITY_UNKNOWN";
    String NOT_RECORDED = "NOT_RECORDED";

    /** Empty for a job admitted before the facts were kept. */
    Optional<Recorded> find(String jobId);

    /**
     * Whether the actor still holds the authority that admitted the request: one of {@link #HELD},
     * {@link #ROLE_NOT_HELD}, {@link #IDENTITY_DISABLED}, {@link #IDENTITY_UNKNOWN} or {@link #NOT_RECORDED}.
     */
    String requesterStanding(String actorFingerprint, String authority, String bindingId);
}
