package com.securityexpert.nexus.ui2.persistence.script;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Persistence port for {@code script}, {@code script_version} (V251) and {@code script_run} (V258).
 */
public interface ScriptRepository {

    List<ScriptRecord> findAll();

    Optional<ScriptRecord> findById(String scriptId);

    Optional<ScriptRecord> findByName(String name);

    List<ScriptVersionRecord> findVersions(String scriptId);

    Optional<ScriptVersionRecord> findVersion(String scriptId, int version);

    ScriptRecord create(ScriptRecord script, ScriptVersionRecord initialVersion, String actorFingerprint, String actionId);

    ScriptRecord appendVersion(String scriptId, ScriptVersionRecord version, String actorFingerprint, String actionId);

    Optional<ScriptRecord> updateSettings(
            String scriptId,
            boolean enabled,
            Optional<String> schedule,
            int timeoutSeconds,
            List<String> egress,
            List<String> egressDeviceTargets,
            List<String> credentialRefs,
            String notifyMode,
            String runAs,
            String actorFingerprint,
            String actionId);

    /**
     * {@link #updateSettings(String, boolean, Optional, int, List, List, List, String, String, String, String)} plus the
     * V266 per-script "mail on failure only" option (meaningful with notify {@code smtp} or {@code both}).
     */
    default Optional<ScriptRecord> updateSettings(
            String scriptId,
            boolean enabled,
            Optional<String> schedule,
            int timeoutSeconds,
            List<String> egress,
            List<String> egressDeviceTargets,
            List<String> credentialRefs,
            String notifyMode,
            boolean notifyMailOnFailureOnly,
            String runAs,
            String actorFingerprint,
            String actionId) {
        return updateSettings(scriptId, enabled, schedule, timeoutSeconds, egress, egressDeviceTargets, credentialRefs,
                notifyMode, runAs, actorFingerprint, actionId);
    }

    Optional<ScriptRecord> setEnabled(String scriptId, boolean enabled, String actorFingerprint, String actionId);

    default List<String> findEnrolledDeviceIdsByEndpointHosts(List<String> hosts) {
        return List.of();
    }

    /** V458: the run targets a manager whose reads are paused (one definition: {@code ui2_job_manager_reads_paused}). */
    default boolean managerReadsPaused(String jobId) {
        return false;
    }

    default Optional<Instant> findLastScheduledSlot(String scriptId) {
        return Optional.empty();
    }

    /**
     * The actor (a gate actor fingerprint) who last set the script's schedule (V393), or empty when the script has no
     * schedule or no recorded owner. A scheduled run is held to the script_run rule for this actor at dispatch.
     */
    default Optional<String> findScheduleActor(String scriptId) {
        return Optional.empty();
    }

    default Optional<ScriptRunRecord> admitRun(
            String jobId,
            String scriptId,
            int version,
            String triggerKind,
            Optional<Instant> scheduledSlot,
            String runAs,
            List<String> egressDeclared,
            List<String> egressDeviceTargets,
            List<String> credentialRefs,
            Instant requestedAt,
            String requestedBy,
            String actionId) {
        return Optional.empty();
    }

    default Optional<ScriptRunRecord> findRunByJobId(String jobId) {
        return Optional.empty();
    }

    default List<ScriptRunRecord> findRunsByScriptId(String scriptId, int limit) {
        return List.of();
    }

    /**
     * The most recent FINISHED run of a script (a run with a recorded outcome and finish time), or empty when the
     * script has never finished a run. A queued or executing run is never returned. One bounded read, no history scan.
     */
    default Optional<ScriptRunRecord> findLastFinishedRun(String scriptId) {
        return Optional.empty();
    }

    /**
     * The lease view the service checks before it releases anything to the broker
     * ({@code SCRIPT_EXECUTION_CONTRACT.md} Amendment 2026-11-18 (b) item 4).
     */
    record RunLease(
            String jobId,
            String jobState,
            long leaseEpoch,
            String leaseWorkerId,
            String runState,
            Optional<Long> dispatchEpoch,
            Optional<String> sessionId) {
    }

    default Optional<RunLease> findRunLease(String jobId) {
        return Optional.empty();
    }

    /**
     * Marks the run RUNNING for lease epoch {@code epoch} with the new session; refused (false) when the run already
     * ended or was already dispatched for this or a later epoch.
     */
    default boolean beginDispatch(
            String jobId,
            long epoch,
            String sessionId,
            List<String> credentialRefsUsed,
            Instant startedAt,
            String actorFingerprint) {
        return false;
    }

    /** True when the {@code script_runner} broker heartbeated its module row within the last 60 seconds. */
    default boolean runnerAvailable() {
        return false;
    }

    /**
     * How many {@code script_output_download} audit rows exist for one run and when the newest was written. Counts and
     * one time only: never the actor, never a row body.
     */
    record OutputAuditReads(long count, Optional<Instant> lastAt) {
        public OutputAuditReads {
            lastAt = lastAt == null ? Optional.empty() : lastAt;
        }
    }

    /** The output-download audit rows of one run, read-only ({@code audit_log}, action {@code script_output_download}). */
    default OutputAuditReads outputAuditReads(String jobId) {
        throw new UnsupportedOperationException("outputAuditReads");
    }

    /** One audit row for an output download, before the first byte ({@code audit_script_output_download}). */
    default void auditOutputDownload(String jobId, String actorFingerprint) {
        throw new UnsupportedOperationException("auditOutputDownload");
    }

    /** A terminal run whose output is past the 30-day raw-evidence retention window. */
    record ExpiredRunOutput(String jobId, Optional<String> outputArtefactRef) {
    }

    /** Terminal runs finished (or requested) before {@code cutoff} that still hold stored output or inline tail. */
    default List<ExpiredRunOutput> findRunsWithOutputOlderThan(Instant cutoff, int limit) {
        return List.of();
    }

    /**
     * Same read as {@link #findRunsWithOutputOlderThan(Instant, int)} but never returns a run whose job id is in
     * {@code excludeJobIds}, so a pass can move past runs it already attempted. The default asks the two-argument read
     * for the limit plus the size of the exclusion set (bounded at 500, the same clamp the SQL applies) and filters the
     * excluded ids out; an empty set is exactly the two-argument read.
     */
    default List<ExpiredRunOutput> findRunsWithOutputOlderThan(Instant cutoff, Set<String> excludeJobIds, int limit) {
        if (excludeJobIds == null || excludeJobIds.isEmpty()) {
            return findRunsWithOutputOlderThan(cutoff, limit);
        }
        if (limit <= 0) {
            return List.of();
        }
        int widened = (int) Math.min(500L, (long) limit + excludeJobIds.size());
        return findRunsWithOutputOlderThan(cutoff, widened).stream()
                .filter(item -> !excludeJobIds.contains(item.jobId()))
                .limit(limit)
                .toList();
    }

    /** The stored Script Execution settings (V338), or empty when the row cannot be found. A read failure throws. */
    default Optional<ScriptExecutionSettings> readExecutionSettings() {
        return Optional.empty();
    }

    /**
     * Audited: stores any subset of the three settings in one write ({@code null} leaves a value as it is) and returns the
     * row as stored. Every given value is checked by the caller and by the table. The V338 audit trigger records the
     * change with the actor and action id.
     */
    default ScriptExecutionSettings writeExecutionSettings(Integer outputRetentionDays, Integer catchUpWindowSeconds,
            Integer defaultTimeoutSeconds, String actorFingerprint) {
        throw new UnsupportedOperationException("writeExecutionSettings");
    }

    /** Audited: stores only the output retention in days (1 to 365); see {@link #writeExecutionSettings}. */
    default ScriptExecutionSettings writeOutputRetentionDays(int days, String actorFingerprint) {
        return writeExecutionSettings(days, null, null, actorFingerprint);
    }

    /** Clears {@code output_artefact_ref}, {@code output_key_id}, {@code output_wrapped_data_key} and {@code output_tail}. */
    default boolean clearExpiredRunOutput(String jobId, String actorFingerprint) {
        return false;
    }

    default boolean completeRun(
            String jobId,
            String state,
            String outcome,
            Instant finishedAt,
            long durationMs,
            Integer exitCode,
            int stdoutBytes,
            int stderrBytes,
            boolean stdoutTruncated,
            boolean stderrTruncated,
            Optional<String> outputArtefactRef,
            Optional<String> outputKeyId,
            byte[] outputWrappedDataKey,
            Optional<String> outputSha256,
            Optional<Long> outputSizeBytes,
            Optional<String> outputTail,
            List<String> egressDeviceTargets,
            List<String> credentialRefsUsed,
            Optional<String> failureReason,
            String actorFingerprint) {
        return false;
    }
}
