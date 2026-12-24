package com.securityexpert.nexus.ui2.jobs.admission;

import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.jobrecords.BackupJobAuthorization;

/** The persistence-facing half of admission (job-row creation only; the checks themselves are {@link JobAdmissionService}'s). */
public interface JobAdmissionRepository {

    Optional<String> createRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
            String targetDeviceId, String actionClassId, String actorFingerprint, String actionId);

    /** 14F DR-1: the discovery-run sibling of {@link #createRequestedIfAbsent}. */
    Optional<String> createRequestedIfAbsentForRun(String jobId, String idempotencyKey, String capabilityId,
            String targetRunId, String actionClassId, String actorFingerprint, String actionId);

    Optional<String> findByIdempotencyKey(String idempotencyKey);

    /** {@link #createRequestedIfAbsent} plus, atomically, what admitted the backup (BK-12); never dropped silently. */
    default Optional<String> createBackupRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
            String targetDeviceId, String actionClassId, String actorFingerprint, String actionId,
            BackupJobAuthorization authorization) {
        throw new UnsupportedOperationException("backup authorization is not stored by this admission repository");
    }

    default AdmissionResult createDiagnosticIfAllowed(String jobId, String idempotencyKey, String targetDeviceId,
            String port, String actorFingerprint, String actionId) {
        return new AdmissionResult.Refused("DIAGNOSTIC_UNSUPPORTED", "diagnostic admission is not configured");
    }
}
