package com.securityexpert.nexus.ui2.persistence.discovery;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;

import org.jooq.DSLContext;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.device.DeviceIdentityCheckRecorder;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** Mismatch admission and its durable warning commit before credentials are sent. */
public final class SshHostKeyPolicyStore {
    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public SshHostKeyPolicyStore(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    /**
     * The support bundle capabilities (PO decision 2026-11-15, about 22:30). Their jobs are class 1 only because of the BW-2
     * transient writes (a work directory removed by exact name), so a host key mismatch warns and continues for them, as it does
     * for class 0 reads. Nothing else is added: the MDS export and every other class 1 job still refuse.
     */
    static final java.util.Set<String> SUPPORT_BUNDLE_CAPABILITIES = java.util.Set.of(
            "cp_support_bundle", "pan_support_bundle", "asa_support_bundle", "fgt_support_bundle");

    public static boolean permits(String mode, String actionClass, boolean rejected, boolean failover) {
        return permits(mode, actionClass, null, rejected, failover);
    }

    public static boolean permits(String mode, String actionClass, String capabilityId, boolean rejected, boolean failover) {
        if (!"WARN".equals(mode) || rejected || failover) return false;
        if ("read".equals(actionClass)) return true;
        return "recovery-write".equals(actionClass) && capabilityId != null && SUPPORT_BUNDLE_CAPABILITIES.contains(capabilityId);
    }

    private static String lock(DSLContext db) {
        var row = db.fetchOne("SELECT mode FROM ssh_trust_settings WHERE settings_id = 'default' FOR UPDATE");
        if (row == null) throw new IllegalStateException("SSH_TRUST_SETTINGS_MISSING");
        return row.get(0, String.class);
    }

    public String mode() {
        return transactions.inTransaction(db -> {
            var row = db.fetchOne("SELECT mode FROM ssh_trust_settings WHERE settings_id = 'default'");
            if (row == null) throw new IllegalStateException("SSH_TRUST_SETTINGS_MISSING");
            return row.get(0, String.class);
        });
    }

    public void mode(String mode, String actor) {
        if (!"WARN".equals(mode) && !"STRICT".equals(mode)) throw new IllegalArgumentException("INVALID_MODE");
        audited.inTransaction(actor, "ssh_trust_mode_write", db -> {
            lock(db);
            return db.execute("UPDATE ssh_trust_settings SET mode = ? WHERE settings_id = 'default'", mode);
        });
    }

    public boolean observe(String jobId, long epoch, boolean failover, String endpointId,
            String host, int port, String algorithm, String presented, String expected) {
        String[] observedDevice = new String[1];
        boolean allowed = audited.inTransaction("system:worker", "ssh_host_key_mismatch", db -> {
            String mode = lock(db);
            var job = db.fetchOne("SELECT target_device_id, action_class, job_type, capability_id FROM jobs "
                    + "WHERE job_id = ? AND lease_epoch = ? AND state IN ('CLAIMED', 'EXECUTING')", jobId, epoch);
            String deviceId = deviceOf(db, job, endpointId);
            observedDevice[0] = deviceId;
            boolean rejected = !db.fetch("SELECT 1 FROM ssh_host_key_observation "
                    + "WHERE strict_refusal AND (device_id = ? OR (management_address = ? AND management_port = ?))",
                    deviceId, host, port).isEmpty();
            boolean allowedHere = permits(mode, job == null ? null : job.get("action_class", String.class),
                    job == null ? null : job.get("capability_id", String.class), rejected, failover);
            db.execute("INSERT INTO ssh_host_key_observation(observation_id, device_id, endpoint_id, management_address, "
                    + "management_port, key_algorithm, presented_fingerprint, expected_fingerprint, last_job_id, connection_allowed) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT "
                    + "(endpoint_id, management_address, management_port, key_algorithm, presented_fingerprint, expected_fingerprint) "
                    + "DO UPDATE SET last_seen = now(), seen_count = ssh_host_key_observation.seen_count + 1, "
                    + "last_job_id = EXCLUDED.last_job_id, connection_allowed = EXCLUDED.connection_allowed, "
                    + "status = CASE WHEN ssh_host_key_observation.status = 'ACCEPTED' THEN 'OPEN' ELSE ssh_host_key_observation.status END",
                    UUID.randomUUID().toString(), deviceId, endpointId, host, port, algorithm, presented, expected, jobId, allowedHere);
            if (allowedHere) {
                db.execute("UPDATE jobs SET ssh_identity_unverified = true WHERE job_id = ? AND lease_epoch = ?", jobId, epoch);
                if (deviceId != null) db.execute("UPDATE devices SET ssh_identity_unverified = true WHERE device_id = ?", deviceId);
            }
            return allowedHere;
        });
        recordVerdict(observedDevice[0], DeviceIdentityCheckRecorder.MISMATCH);
        return allowed;
    }

    /** The device a job's connection belongs to: the job's target, else the owner of the endpoint it dialled. */
    private static String deviceOf(DSLContext db, org.jooq.Record job, String endpointId) {
        String deviceId = job == null ? null : job.get("target_device_id", String.class);
        if (deviceId == null) {
            var endpoint = db.fetchOne("SELECT device_id FROM endpoints WHERE endpoint_id = ?", endpointId);
            if (endpoint != null) deviceId = endpoint.get(0, String.class);
        }
        return deviceId;
    }

    /**
     * The presented host key equalled the pinned one ({@code firstUse} false) or was pinned by this very connection
     * ({@code firstUse} true: nothing to compare yet, so it is not a match). Written apart from the trust decision, so
     * a failed write can never change what the connection does (PO decision 2026-10-18, V165).
     */
    public void recordPinnedComparison(String jobId, long epoch, String endpointId, boolean firstUse) {
        try {
            String deviceId = transactions.inTransaction(db -> deviceOf(db, db.fetchOne(
                    "SELECT target_device_id FROM jobs WHERE job_id = ? AND lease_epoch = ? AND state IN ('CLAIMED', 'EXECUTING')",
                    jobId, epoch), endpointId));
            recordVerdict(deviceId, firstUse ? DeviceIdentityCheckRecorder.FIRST_USE : DeviceIdentityCheckRecorder.MATCH);
        } catch (RuntimeException unavailable) {
            // A missing record leaves the screen at "Not verified yet".
        }
    }

    private void recordVerdict(String deviceId, String verdict) {
        if (deviceId == null) return;
        try {
            transactions.inTransaction(db -> {
                DeviceIdentityCheckRecorder.forDevice(db, deviceId, DeviceIdentityCheckRecorder.SSH_HOST_KEY, verdict);
                return null;
            });
        } catch (RuntimeException unavailable) {
            // A missing record leaves the screen at "Not verified yet".
        }
    }

    /** Existing discovery candidates are management-plane evidence; direct facts are not substituted. */
    public List<Map<String, Object>> observations(String deviceId) {
        return transactions.inTransaction(db -> db.fetch("SELECT o.observation_id, o.device_id, "
                + "coalesce(d.observed_hostname, c.display_name, 'Unknown device') AS hostname, "
                + "o.key_algorithm, o.presented_fingerprint, left(o.expected_fingerprint, 16) AS expected_fingerprint_prefix, "
                + "o.first_seen, o.last_seen, o.seen_count, o.status, o.strict_refusal, d.ssh_identity_unverified, "
                + "c.model, c.software_version, NULL::text AS serial_number, "
                + "CASE WHEN c.candidate_id IS NULL THEN 'UNKNOWN' ELSE 'MANAGEMENT_DISCOVERY' END AS management_source "
                + "FROM ssh_host_key_observation o LEFT JOIN devices d ON d.device_id = o.device_id "
                + "LEFT JOIN LATERAL (SELECT candidate_id, display_name, model, software_version, stable_identifier "
                + "FROM discovery_candidate c JOIN discovery_run r ON r.run_id = c.run_id WHERE (c.vendor || '|' || coalesce(c.owning_domain, '') || '|' || c.stable_identifier) = d.discovery_match_key "
                + "OR (c.vendor || '|' || c.stable_identifier) = d.discovery_match_key ORDER BY r.created_at DESC LIMIT 1) c ON true "
                + "WHERE (?::text IS NULL OR o.device_id = ?) ORDER BY o.last_seen DESC", deviceId, deviceId)
                .intoMaps());
    }

    /**
     * {@code newAlgorithm}: the change was presented under an algorithm that has no pin, so accepting adds one; otherwise
     * accepting re-enrolls (supersedes) the pin of the same algorithm.
     */
    public record Acceptance(String address, int port, String algorithm, String fingerprint, Instant seenAt,
            boolean newAlgorithm, TransactionBoundary transaction) {}

    /** The service supplies its existing independently-verified re-enrollment inside this same transaction. */
    public boolean resolve(String id, String actor, boolean accept, Function<Acceptance, Boolean> reEnroll) {
        return audited.inTransaction(actor, accept ? "ssh_host_key_accept" : "ssh_host_key_reject", db -> {
            lock(db);
            var row = db.fetchOne("SELECT * FROM ssh_host_key_observation WHERE observation_id = ? FOR UPDATE", id);
            if (row == null || "ACCEPTED".equals(row.get("status", String.class))) return false;
            if (accept) {
                var pin = db.fetchOne("SELECT fingerprint_sha256 FROM management_endpoint_ssh_trust "
                        + "WHERE management_address = ? AND management_port = ? AND key_algorithm = ? AND status = 'ACTIVE' FOR UPDATE",
                        row.get("management_address"), row.get("management_port"), row.get("key_algorithm"));
                boolean newAlgorithm = pin == null;
                if (newAlgorithm) {
                    // The endpoint's key changed to another algorithm: the pin it was compared with must still be active.
                    pin = db.fetchOne("SELECT fingerprint_sha256 FROM management_endpoint_ssh_trust "
                            + "WHERE management_address = ? AND management_port = ? AND fingerprint_sha256 = ? "
                            + "AND status = 'ACTIVE' FOR UPDATE",
                            row.get("management_address"), row.get("management_port"), row.get("expected_fingerprint"));
                }
                if (pin == null || !row.get("expected_fingerprint", String.class).equals(pin.get(0, String.class))) return false;
                TransactionBoundary sameTransaction = new TransactionBoundary() {
                    public <T> T inTransaction(Function<DSLContext, T> work) { return work.apply(db); }
                };
                if (!reEnroll.apply(new Acceptance(row.get("management_address", String.class),
                        row.get("management_port", Integer.class), row.get("key_algorithm", String.class),
                        row.get("presented_fingerprint", String.class), row.get("last_seen", Timestamp.class).toInstant(), newAlgorithm,
                        sameTransaction))) {
                    throw new IllegalStateException("SSH_TRUST_RE_ENROLL_FAILED");
                }
                // Re-enrollment sets its own audit action; restore the resolution action.
                db.execute("SELECT set_config('app.action_id', 'ssh_host_key_accept', true)");
            }
            if (accept) {
                db.execute("UPDATE ssh_host_key_observation SET strict_refusal = false WHERE strict_refusal AND "
                        + "(device_id = ? OR (management_address = ? AND management_port = ?))",
                        row.get("device_id"), row.get("management_address"), row.get("management_port"));
            }
            db.execute("UPDATE ssh_host_key_observation SET status = ?, strict_refusal = ? WHERE observation_id = ?",
                    accept ? "ACCEPTED" : "REJECTED", !accept, id);
            return true;
        });
    }
}
