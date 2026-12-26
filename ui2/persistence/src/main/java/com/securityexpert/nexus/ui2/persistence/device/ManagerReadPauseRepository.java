package com.securityexpert.nexus.ui2.persistence.device;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * V458: which managers have their reads paused. A manager is a {@code management_server} device that is not a Generic
 * Device (an APIC is read on its own schedule and is not a firewall manager). A row means PAUSED; resuming deletes it and
 * changes nothing else.
 */
public class ManagerReadPauseRepository {

    public static final String PAUSE_ACTION = "manager_reads_pause";
    public static final String RESUME_ACTION = "manager_reads_resume";

    /** One manager, with its pause when its reads are paused ({@code pausedAt} is null while they run). */
    public record Manager(String deviceId, String vendorHint, String observedHostname, Instant pausedAt, String pausedBy,
            String reason) {
        public boolean paused() {
            return pausedAt != null;
        }
    }

    private static final String MANAGERS = "select d.device_id, d.vendor_hint, d.observed_hostname as hostname, "
            + "p.paused_at, p.paused_by_actor_fingerprint, p.reason from devices d "
            + "left join manager_read_pause p on p.device_id = d.device_id "
            + "where d.role = 'management_server' and d.vendor_hint not in " + GenericDevices.SQL_VENDORS
            + " order by d.created_at, d.device_id";

    private final TransactionBoundary tx;
    private final AuditedTransactionBoundary audited;

    public ManagerReadPauseRepository(TransactionBoundary tx) {
        this.tx = Objects.requireNonNull(tx, "tx");
        this.audited = new AuditedTransactionBoundary(tx);
    }

    public List<Manager> managers() {
        return tx.inTransaction(db -> db.fetch(MANAGERS).map(ManagerReadPauseRepository::manager));
    }

    /** @return false when the manager's reads were already paused; the first pause's time, actor and reason stay */
    public boolean pause(String deviceId, String reason, String actor) {
        return audited.inTransaction(actor, PAUSE_ACTION, db -> db.execute(
                "insert into manager_read_pause(device_id, paused_by_actor_fingerprint, reason) values ({0}, {1}, {2}) "
                        + "on conflict (device_id) do nothing", deviceId, actor, reason) == 1);
    }

    /** @return false when the manager's reads were not paused */
    public boolean resume(String deviceId, String actor) {
        return audited.inTransaction(actor, RESUME_ACTION,
                db -> db.execute("delete from manager_read_pause where device_id = {0}", deviceId) == 1);
    }

    /**
     * The jobs of this manager that have not ended: aimed at it, reading it through a discovery run (discovery, policy
     * collection), or a script run that targets it -- the same three ways the V458 guard matches.
     */
    public List<String> openJobIds(String deviceId) {
        return tx.inTransaction(db -> db.fetch(
                "select j.job_id from jobs j where j.state in ('REQUESTED','CLAIMED','EXECUTING') and ("
                        + "j.target_device_id = {0} "
                        + "or (j.target_kind = 'discovery_run' and exists (select 1 from discovery_run r "
                        + "join devices d on d.device_id = {0} and d.vendor_hint = r.vendor "
                        + "join endpoints e on e.device_id = d.device_id "
                        + "where r.run_id = j.target_ref and ui2_address_host(e.address_ref) = ui2_address_host(r.management_address))) "
                        + "or exists (select 1 from script_run s where s.job_id = j.job_id and {0} = any(s.egress_device_targets))"
                        + ") order by j.submitted_at, j.job_id", deviceId)
                .map(r -> r.get("job_id", String.class)));
    }

    private static Manager manager(Record r) {
        OffsetDateTime at = r.get("paused_at", OffsetDateTime.class);
        return new Manager(r.get("device_id", String.class), r.get("vendor_hint", String.class),
                r.get("hostname", String.class), at == null ? null : at.toInstant(),
                r.get("paused_by_actor_fingerprint", String.class), r.get("reason", String.class));
    }
}
