package com.securityexpert.nexus.ui2.jobs.lease;

/**
 * C2 §4.1's claim statement with window, ownership and device admission.
 * Callers must acquire advisory transaction lock 294611 in a preceding
 * statement at READ COMMITTED so admission sees claims committed while waiting.
 * One literal, parameterized, atomic
 * {@code UPDATE ... WHERE ... RETURNING} -- there is deliberately no
 * separate {@code SELECT} statement anywhere for finding a claimable row
 * (the {@code SELECT} here is a correlated subquery inside the same single
 * statement, not a second round trip). {@code
 * ClaimIsAtomicNoReadThenWriteTest} (persistence) asserts, textually, that
 * {@code com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao}
 * issues exactly this text and no alternate claim path exists anywhere in
 * that class (contract §8 test 1, AC-3).
 *
 * <p>Failover execution jobs ({@link #FAILOVER_EXECUTION_JOB_TYPES}, a resume job included: it carries its run's job
 * type) are claimed ahead of every other queued job, and one of the ten global slots is kept for them: any other job
 * is claimed only while fewer than nine are active. A collection wave therefore never keeps a failover job queued
 * past its start window (live 2026-12-12). Ordering and capacity only: the job's window, its run's approval window
 * (checked again by the executor before contact), the per-device exclusion and the module owner fence are unchanged.
 *
 * <p>The scheduled MDS export ({@code system:mds-export-scheduler}) has its own step behind discovery and ahead of the
 * rest, the waiting fleet backups included: it is submitted at 02:30, behind every backup of 02:00, and was never
 * claimed before its window closed (HOST-A 2026-12-24). A manually submitted export is not moved. Ordering only.
 */
public final class ClaimStatementText {

    public static final String SQL = """
            WITH inventory_claim_lock AS (
                SELECT pg_advisory_xact_lock(294611)
            ), owner_control AS MATERIALIZED (
                SELECT m.* FROM module_runtime_control m, inventory_claim_lock
                ORDER BY m.module FOR UPDATE OF m
            )
            UPDATE jobs
            SET state = 'CLAIMED',
                lease_worker_id = {0},
                lease_epoch = lease_epoch + 1,
                lease_expires_at = now() + ({1} || ' seconds')::interval,
                last_heartbeat_at = now(),
                lease_owner_generation = (SELECT generation FROM owner_control WHERE module=ui2_job_module(jobs.capability_id)),
                admitted_window_end = CASE
                  WHEN jobs.trigger_window_exemption IS NOT NULL THEN NULL
                  WHEN jobs.resume_eligible_until IS NOT NULL AND clock_timestamp() < jobs.resume_eligible_until
                  THEN jobs.admitted_window_end
                  WHEN jobs.window_bypass_role IS NOT NULL THEN NULL
                  WHEN (jobs.submitted_by_actor_fingerprint = {7} AND jobs.capability_id = ANY(string_to_array({6}, ',')))
                    OR (jobs.submitted_by_actor_fingerprint = {8} AND jobs.capability_id = {9})
                  THEN CAST({5} AS timestamptz)
                  ELSE CAST({3} AS timestamptz) END,
                resume_eligible_until = NULL
            WHERE job_id = (
                SELECT job_id FROM jobs, inventory_claim_lock
                WHERE state = 'REQUESTED'
                  AND CASE WHEN trigger_window_exemption IS NOT NULL THEN
                    NOT (clock_timestamp() >= CAST({10} AS timestamptz) AND clock_timestamp() < CAST({11} AS timestamptz))
                    AND COALESCE((SELECT s.enabled FROM event_trigger_settings s
                      WHERE s.level = 'GLOBAL' AND s.setting_key = 'GLOBAL'), false)
                    AND COALESCE((SELECT s.enabled FROM event_trigger_settings s
                      WHERE s.level = 'VENDOR' AND s.setting_key = jobs.trigger_vendor), false)
                    AND COALESCE((SELECT s.enabled FROM event_trigger_settings s
                      WHERE s.level = 'EVENT_SOURCE' AND s.setting_key = jobs.trigger_event_source_id), false)
                  WHEN resume_eligible_until IS NOT NULL AND clock_timestamp() < resume_eligible_until THEN true
                  WHEN
                    (submitted_by_actor_fingerprint = {7} AND capability_id = ANY(string_to_array({6}, ',')))
                    OR (submitted_by_actor_fingerprint = {8} AND capability_id = {9})
                  THEN clock_timestamp() >= CAST({4} AS timestamptz)
                    AND clock_timestamp() < CAST({5} AS timestamptz)
                    AND submitted_at >= CAST({4} AS timestamptz)
                    AND submitted_at < CAST({5} AS timestamptz)
                  WHEN window_bypass_role IS NOT NULL THEN true
                  ELSE clock_timestamp() < CAST({3} AS timestamptz) END
                  AND capability_id = ANY(string_to_array({2}, ','))
                  AND job_type = ANY(string_to_array({2}, ','))
                  AND job_type = capability_id
                  AND (admission_not_before IS NULL OR admission_not_before <= now())
                  AND (jobs.target_device_id IS NULL OR NOT EXISTS (
                      SELECT 1 FROM jobs active
                      WHERE active.target_device_id = jobs.target_device_id
                        AND active.state IN ('CLAIMED', 'EXECUTING')
                        AND (active.lease_expires_at IS NULL OR active.lease_expires_at >= now())
                  ))
                  AND ((SELECT count(*) FROM jobs WHERE state IN ('CLAIMED', 'EXECUTING'))
                    + (SELECT count(*) FROM runtime_task_lease WHERE task_key='fleet.failover.execution' AND owner_role='service'))
                    < CASE WHEN capability_id <> ALL(ARRAY['cp_cluster_failover', 'pan_cluster_failover', 'fgt_cluster_failover']) THEN 9 ELSE 10 END
                  AND EXISTS (SELECT 1 FROM owner_control m JOIN owner_control r ON r.module=m.effective_owner
                    WHERE m.module=ui2_job_module(jobs.capability_id)
                      AND m.effective_owner=split_part({0}, '-', 1)
                      AND NOT m.drain_requested AND NOT r.drain_requested
                      AND (r.owner_instance IS NULL OR (r.owner_instance={0} AND r.owner_heartbeat_at>now()-interval '60 seconds')))
                  AND (capability_id <> ALL(ARRAY['cp_inventory_collect', 'pan_inventory_collect'])
                    OR (SELECT count(*) FROM jobs
                        WHERE state IN ('CLAIMED', 'EXECUTING')
                          AND capability_id = ANY(ARRAY['cp_inventory_collect', 'pan_inventory_collect'])) < 10)
                ORDER BY CASE
                    WHEN capability_id = ANY(ARRAY['cp_cluster_failover', 'pan_cluster_failover', 'fgt_cluster_failover']) THEN -1
                    WHEN capability_id = 'diagnostic_read' THEN 0
                    WHEN capability_id = ANY(ARRAY['cp_inventory_collect', 'pan_inventory_collect']) THEN 1
                    WHEN capability_id = ANY(ARRAY['cp_configuration_collect', 'pan_configuration_collect']) THEN 2
                    WHEN capability_id = ANY(ARRAY['cp_discovery_enumerate', 'pan_discovery_enumerate']) THEN 3
                    WHEN submitted_by_actor_fingerprint = {8} AND capability_id = {9} THEN 4
                    ELSE 5
                END, submitted_at, job_id
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            RETURNING job_id, lease_epoch
            """;

    /** The failover execution job types the statement sorts first and keeps a slot for (same list as its text). */
    public static final java.util.List<String> FAILOVER_EXECUTION_JOB_TYPES =
            java.util.List.of("cp_cluster_failover", "pan_cluster_failover", "fgt_cluster_failover");

    private ClaimStatementText() {
    }
}
