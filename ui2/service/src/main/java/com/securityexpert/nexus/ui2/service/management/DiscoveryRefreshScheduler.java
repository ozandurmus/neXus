package com.securityexpert.nexus.ui2.service.management;

import com.securityexpert.nexus.ui2.platform.ManagerReadsPaused;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import java.util.List;
import java.util.logging.Logger;

import org.jooq.Record;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.service.discovery.DiscoveryRunService;
import com.securityexpert.nexus.ui2.service.schedule.FamilySwitch;
import com.securityexpert.nexus.ui2.service.schedule.ScheduledJobFamily;

/**
 * Re-runs discovery against every enrolled management server (Check Point MDS, Panorama) at the shared six-hour Europe/Istanbul slots
 * (PO, 2026-09-23), so the managed-estate tree stays current and a device added on the manager shows up as "not in
 * neXus". It repeats the last finished run's own address, vendor and credential reference -- the same gated
 * management-plane reads, no new command. A manager with no earlier finished run is left alone: the first discovery
 * is an operator's decision (Import from manager).
 */
@Component
public class DiscoveryRefreshScheduler {

    private static final Logger LOG = Logger.getLogger(DiscoveryRefreshScheduler.class.getName());
    public static final String ACTOR = "system:discovery-refresh";

    private final TransactionBoundary tx;
    private final DiscoveryRunService discovery;
    private final JobWindowPolicy windows;
    private final FamilySwitch switches;

    @org.springframework.beans.factory.annotation.Autowired
    public DiscoveryRefreshScheduler(TransactionBoundary tx, DiscoveryRunService discovery, FamilySwitch switches) {
        this(tx, discovery, JobWindowPolicy.SYSTEM, switches);
    }

    DiscoveryRefreshScheduler(TransactionBoundary tx, DiscoveryRunService discovery, JobWindowPolicy windows) {
        this(tx, discovery, windows, FamilySwitch.ALWAYS_ON);
    }

    DiscoveryRefreshScheduler(TransactionBoundary tx, DiscoveryRunService discovery, JobWindowPolicy windows,
            FamilySwitch switches) {
        this.tx = tx;
        this.discovery = discovery;
        this.windows = windows;
        this.switches = switches;
    }

    @Scheduled(cron = JobWindowPolicy.CRON, zone = JobWindowPolicy.ZONE)
    public void nightly() {
        // V203: the family's switch, read at the start of every tick; off submits nothing.
        if (!switches.allows(ScheduledJobFamily.DISCOVERY_REFRESH, "DISCOVERY_REFRESH")) return;
        try {
            int started = refreshAll();
            LOG.info("[DISCOVERY_REFRESH] started " + started + " run(s)");
        } catch (RuntimeException e) {
            LOG.warning("[DISCOVERY_REFRESH] failed: " + e.getMessage());
        }
    }

    /** Failure reason for a run whose job ended (cancelled, rejected, failed) before the run itself finished. */
    static final String JOB_ENDED_REASON = "failure_reason_class:job ended before the run finished";
    static final String NO_JOB_REASON = "failure_reason_class:" + DiscoveryRunService.REASON_NO_JOB;

    /**
     * Closes discovery runs that can no longer finish: the job is already terminal (cancelled, rejected, failed) or no job
     * was ever created for the run. Such a run would otherwise stay REQUESTED or RUNNING forever and the not-exists guard
     * below would skip its manager in every later window (2026-10-21: five runs whose jobs were cancelled for a skipped
     * window stopped discovery and policy refresh for thirteen days; 2026-12-30: a refused start left a run without a job).
     * A run without {@code job_id} is closed only when no job that targets it is still open or ended within 15 minutes.
     *
     * @return the number of runs closed
     */
    int closeRunsWithEndedJobs() {
        return tx.inTransaction(dsl -> dsl.execute("update discovery_run r set state = 'FAILED', finished_at = now(), "
                + "outcome_summary = jsonb_build_object(case when r.job_id is null then {1}::text else {0}::text end, 1) "
                + "where r.finished_at is null and (exists ("
                + "select 1 from jobs j where j.job_id = r.job_id "
                + "and j.state in ('COMPLETED', 'FAILED', 'REJECTED', 'CANCELLED', 'RECONCILED') "
                + "and coalesce(j.finished_at, j.submitted_at) < now() - interval '15 minutes') "
                + "or (r.job_id is null and r.created_at < now() - interval '15 minutes' and not exists ("
                + "select 1 from jobs j where j.target_kind = 'discovery_run' and j.target_ref = r.run_id "
                + "and (j.state not in ('COMPLETED', 'FAILED', 'REJECTED', 'CANCELLED', 'RECONCILED') "
                + "or coalesce(j.finished_at, j.submitted_at) >= now() - interval '15 minutes'))))",
                JOB_ENDED_REASON, NO_JOB_REASON));
    }

    /** @return the number of runs admitted */
    public int refreshAll() {
        int closed = closeRunsWithEndedJobs();
        if (closed > 0) LOG.warning("[DISCOVERY_REFRESH] closed " + closed + " run(s) that could no longer finish");
        List<Record> targets = tx.inTransaction(dsl -> dsl.fetch(
                "select distinct on (r.vendor, r.management_address) r.vendor, r.management_address, r.credential_reference_id, "
                        + "(latest.state = 'FAILED' and latest.outcome_summary @> "
                        + "'{\"failure_reason_class:manager command timed out; stopped\":1}'::jsonb "
                        + "and (latest.finished_at at time zone 'Europe/Istanbul')::date >= "
                        + "((now() at time zone 'Europe/Istanbul')::date - 1)) as skip_timeout, "
                        + "ui2_manager_reads_paused(d.device_id, null) as reads_paused "
                        + "from discovery_run r join endpoints e on e.address_ref = r.management_address "
                        + "join devices d on d.device_id = e.device_id "
                        + "join lateral (select x.state, x.outcome_summary, x.finished_at from discovery_run x "
                        + "where x.vendor = r.vendor and x.management_address = r.management_address "
                        + "and x.finished_at is not null order by x.finished_at desc limit 1) latest on true "
                        + "where d.role = 'management_server' and d.enrollment_state = 'ENROLLED' and not d.disabled "
                        // Generic Devices (an enrolled APIC is a management_server) are never discovery managers.
                        + "and d.vendor_hint not in " + com.securityexpert.nexus.ui2.persistence.device.GenericDevices.SQL_VENDORS + " "
                        + "and r.state = 'FINISHED' "
                        + "and not exists (select 1 from discovery_run x where x.management_address = r.management_address "
                        + "and x.vendor = r.vendor and x.finished_at is null) "
                        + "order by r.vendor, r.management_address, r.finished_at desc"));
        int started = 0;
        for (Record t : targets) {
            if (!windows.isOpen()) break;
            // Switched off mid-window: stop before the next manager.
            if (!switches.isOn(ScheduledJobFamily.DISCOVERY_REFRESH)) break;
            if (Boolean.TRUE.equals(t.get("reads_paused", Boolean.class))) {
                LOG.info("[DISCOVERY_REFRESH] skipped: " + ManagerReadsPaused.CODE);
                continue;
            }
            if (Boolean.TRUE.equals(t.get("skip_timeout", Boolean.class))) {
                LOG.info("[DISCOVERY_REFRESH] skipped: previous run timed out");
                continue;
            }
            DiscoveryRunService.StartOutcome outcome = discovery.start(ACTOR, t.get("management_address", String.class),
                    t.get("vendor", String.class), t.get("credential_reference_id", String.class));
            if (outcome instanceof DiscoveryRunService.StartOutcome.Admitted) {
                started++;
            } else {
                LOG.warning("[DISCOVERY_REFRESH] " + t.get("vendor", String.class) + " run not admitted: " + outcome);
            }
        }
        return started;
    }
}
