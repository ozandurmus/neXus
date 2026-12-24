package com.securityexpert.nexus.ui2.persistence.jobrecords;

import java.util.Optional;

/**
 * Job-request creation (C2 §2.3, adjudication F4: "the idempotency key of
 * C2 §2.3 belongs to B1-4 and runs before a job row reaches REQUESTED").
 * {@link #insertRequestedIfAbsent} is the one and only INSERT path for a
 * new job row -- a collision on {@code idempotency_key} is de-duplication,
 * never an error surfaced to the caller (C2 §2.3: "a retried POST... creates
 * at most one job row for the same key").
 */
public interface JobRecordDao {

    record DiagnosticAdmission(String kind, String jobId) {
    }

    record DiagnosticJob(String jobId, String targetDeviceId, String port, String state,
            String statusToken, boolean statusPresent, Integer lineCount, String shapeId, String maskedOutput, String command, String actor, java.time.Instant submittedAt, Integer exitStatus, String gateId,
            java.time.Instant startedAt, java.time.Instant finishedAt) {
        public DiagnosticJob(String jobId, String targetDeviceId, String port, String state,
                String statusToken, boolean statusPresent, Integer lineCount, String shapeId, String maskedOutput,
                String command, String actor, java.time.Instant submittedAt, Integer exitStatus, String gateId) {
            this(jobId,targetDeviceId,port,state,statusToken,statusPresent,lineCount,shapeId,maskedOutput,
                command,actor,submittedAt,exitStatus,gateId,null,null);
        }
        public DiagnosticJob(String jobId, String targetDeviceId, String port, String state,
                String statusToken, boolean statusPresent, Integer lineCount, String shapeId, String maskedOutput,
                String command, String actor, java.time.Instant submittedAt, Integer exitStatus) {
            this(jobId,targetDeviceId,port,state,statusToken,statusPresent,lineCount,shapeId,maskedOutput,
                command,actor,submittedAt,exitStatus,null);
        }
    }

    /** Position among queued priority diagnostics; running jobs are not queued. */
    default Optional<Integer> diagnosticQueuePosition(String jobId) { return Optional.empty(); }

    record DiagnosticOutputRef(String reference, byte[] wrappedKey) {
        @Override public String toString() { return "DiagnosticOutputRef[redacted]"; }
    }
    record BackupTranscriptRef(String reference, byte[] wrappedKey) {
        @Override public String toString() { return "BackupTranscriptRef[redacted]"; }
    }
    default Optional<BackupTranscriptRef> backupTranscript(String jobId) { return Optional.empty(); }
    default DiagnosticAdmission insertDiagnosticRead(String jobId, String idempotencyKey, String deviceId,
            String command, String actor) { return new DiagnosticAdmission("UNSUPPORTED", null); }
    default DiagnosticAdmission insertDiagnosticRead(String jobId, String idempotencyKey, String deviceId,
            String gateId, String command, String actor) { return new DiagnosticAdmission("UNSUPPORTED", null); }
    default java.util.List<DiagnosticJob> diagnosticHistory(String deviceId, int offset) { return java.util.List.of(); }
    default java.util.List<DiagnosticJob> diagnosticHistory(String deviceId, int offset, String sort, String order) { return diagnosticHistory(deviceId, offset); }
    default Optional<DiagnosticOutputRef> diagnosticOutput(String jobId, String actor) { return Optional.empty(); }
    default boolean writeDiagnosticOutput(String jobId, String reference, byte[] key, int exitStatus, int lines) { return false; }

    /** Store the encrypted backup transcript location and its wrapped data key. */
    default boolean writeBackupTranscript(String jobId, long leaseEpoch, String reference, byte[] wrappedKey) { return false; }

    /** @return the inserted row's own {@code job_id} if this key was new, {@code empty} on a duplicate key. */
    Optional<String> insertRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
            String targetDeviceId, String actionClass, String jobType, String actorFingerprint, String actionId);

    /** A backup job and, in the same transaction, what admitted it (BK-12); the facts are never dropped silently. */
    default Optional<String> insertRequestedIfAbsent(String jobId, String idempotencyKey, String capabilityId,
            String targetDeviceId, String actionClass, String jobType, String actorFingerprint, String actionId,
            BackupJobAuthorization authorization) {
        throw new UnsupportedOperationException("backup authorization is not stored by this job record dao");
    }

    /**
     * DR-1: the discovery-run sibling of {@link #insertRequestedIfAbsent} --
     * {@code target_kind = 'discovery_run'}, {@code target_ref = targetRunId},
     * {@code target_device_id} left {@code NULL} (V14 {@code chk_jobs_target_shape}).
     *
     * @return the inserted row's own {@code job_id} if this key was new, {@code empty} on a duplicate key.
     */
    Optional<String> insertRequestedIfAbsentForRun(String jobId, String idempotencyKey, String capabilityId,
            String targetRunId, String actionClass, String jobType, String actorFingerprint, String actionId);

    Optional<String> findJobIdByIdempotencyKey(String idempotencyKey);

    Optional<JobRow> find(String jobId);

    /** GET /devices/{id}'s {@code job} field: the most recently submitted job targeting this device, if any. */
    Optional<JobRow> findMostRecentByTargetDeviceId(String targetDeviceId);

    /** Atomic target rate limit, idempotency, and typed port admission for the closed diagnostic capability. */
    default DiagnosticAdmission insertDiagnostic(String jobId, String idempotencyKey, String targetDeviceId,
            String port, String actorFingerprint, String actionId) {
        return new DiagnosticAdmission("UNSUPPORTED", null);
    }

    default Optional<DiagnosticJob> findDiagnostic(String jobId) {
        return Optional.empty();
    }

    default boolean writeDiagnosticResult(String jobId, String statusToken, int lineCount, String shapeId, String maskedOutput) {
        return false;
    }
}
