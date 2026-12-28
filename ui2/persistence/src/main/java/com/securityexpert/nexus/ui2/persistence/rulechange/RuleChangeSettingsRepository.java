package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * Rule change switches, write permissions and manager certificate pins (V462; contract sections 3 and 8). The service
 * writes them for a person; the change module reads them and can only add a certificate observation.
 */
public final class RuleChangeSettingsRepository {

    public enum Acceptance { ACCEPTED, NOT_ACCEPTED, CHANGED }

    /** New rules a day per manager while nothing is stored (PO decision 2026-12-27). */
    public static final int DEFAULT_NEW_RULES_PER_DAY = 200;
    public static final int MAX_NEW_RULES_PER_DAY = 10_000;
    /** New rules one real run may write while nothing is stored; never above the changes one publish may hold. */
    public static final int DEFAULT_NEW_RULES_PER_JOB = 3;
    public static final int MAX_NEW_RULES_PER_JOB = 100;

    public record VendorSwitch(RuleChangeVendor vendor, boolean enabled, String reason, String changedBy,
            Instant changedAt) {
    }

    public record Manager(String deviceId, String label, RuleChangeVendor vendor) {
        @Override
        public String toString() {
            return "Manager[redacted]";
        }
    }

    /** One credential store entry that can be chosen for a job; never a secret or a user name. */
    public record Account(String credentialReferenceId, String displayName, String kind) {
    }

    public record TargetPermission(String managerDeviceId, String targetName, boolean allowed, String reason,
            String changedBy, Instant changedAt) {
    }

    public record AccountPermission(String credentialReferenceId, String managerDeviceId, boolean allowed,
            String reason, String changedBy, Instant changedAt) {
    }

    public record Certificate(String fingerprintSha256, String subjectCn, String issuerCn, Instant notAfter) {
        @Override
        public String toString() {
            return "Certificate[redacted]";
        }
    }

    public record CertificateEntry(String entryId, String managerDeviceId, Certificate certificate, String status) {
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public RuleChangeSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    public List<VendorSwitch> vendorSwitches() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT vendor, enabled, reason, changed_by, changed_at "
                + "FROM rule_change_vendor_switch ORDER BY vendor DESC").stream()
                .map(row -> new VendorSwitch(RuleChangeVendor.of(row.get("vendor", String.class)).orElseThrow(),
                        Boolean.TRUE.equals(row.get("enabled", Boolean.class)), row.get("reason", String.class),
                        row.get("changed_by", String.class), instant(row, "changed_at")))
                .toList());
    }

    public boolean vendorEnabled(RuleChangeVendor vendor) {
        return transactions.inTransaction(dsl -> dsl.fetchOne(
                "SELECT 1 FROM rule_change_vendor_switch WHERE vendor = ? AND enabled", vendor.value()) != null);
    }

    public void setVendorSwitch(RuleChangeVendor vendor, boolean enabled, String reason, String actor) {
        audited.inTransaction(actor, "rule_change_vendor_switch", dsl -> dsl.execute(
                "INSERT INTO rule_change_vendor_switch (vendor, enabled, reason, changed_by, changed_at) "
                        + "VALUES (?, ?, ?, ?, now()) ON CONFLICT (vendor) DO UPDATE SET enabled = excluded.enabled, "
                        + "reason = excluded.reason, changed_by = excluded.changed_by, changed_at = excluded.changed_at",
                vendor.value(), enabled, reason, actor));
    }

    /** The stored day limits of V474 by manager; a manager without one has {@link #DEFAULT_NEW_RULES_PER_DAY}. */
    public Map<String, Integer> dailyRuleLimits() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT manager_device_id, new_rules_per_day "
                + "FROM rule_change_daily_limit").stream().collect(Collectors.toMap(
                        row -> row.get("manager_device_id", String.class),
                        row -> row.get("new_rules_per_day", Integer.class))));
    }

    public int dailyRuleLimit(String managerDeviceId) {
        return dailyRuleLimits().getOrDefault(managerDeviceId, DEFAULT_NEW_RULES_PER_DAY);
    }

    public void setDailyRuleLimit(String managerDeviceId, int newRulesPerDay, String actor) {
        audited.inTransaction(actor, "rule_change_daily_limit", dsl -> dsl.execute(
                "INSERT INTO rule_change_daily_limit (manager_device_id, new_rules_per_day, changed_by, changed_at) "
                        + "VALUES (?, ?, ?, now()) ON CONFLICT (manager_device_id) DO UPDATE SET "
                        + "new_rules_per_day = excluded.new_rules_per_day, changed_by = excluded.changed_by, "
                        + "changed_at = excluded.changed_at", managerDeviceId, newRulesPerDay, actor));
    }

    public Map<String, Integer> jobRuleLimits() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT manager_device_id, new_rules_per_job "
                + "FROM rule_change_daily_limit").stream().collect(Collectors.toMap(
                        row -> row.get("manager_device_id", String.class),
                        row -> row.get("new_rules_per_job", Integer.class))));
    }

    public int jobRuleLimit(String managerDeviceId) {
        return jobRuleLimits().getOrDefault(managerDeviceId, DEFAULT_NEW_RULES_PER_JOB);
    }

    public void setJobRuleLimit(String managerDeviceId, int newRulesPerJob, String actor) {
        audited.inTransaction(actor, "rule_change_job_limit", dsl -> dsl.execute(
                "INSERT INTO rule_change_daily_limit (manager_device_id, new_rules_per_day, new_rules_per_job, "
                        + "changed_by, changed_at) VALUES (?, ?, ?, ?, now()) ON CONFLICT (manager_device_id) "
                        + "DO UPDATE SET new_rules_per_job = excluded.new_rules_per_job, "
                        + "changed_by = excluded.changed_by, changed_at = excluded.changed_at",
                managerDeviceId, DEFAULT_NEW_RULES_PER_DAY, newRulesPerJob, actor));
    }

    public boolean targetAllowed(String managerDeviceId, String targetName) {
        return transactions.inTransaction(dsl -> dsl.fetchOne("SELECT 1 FROM rule_change_target_permission "
                + "WHERE manager_device_id = ? AND target_name = ? AND allowed", managerDeviceId, targetName) != null);
    }

    public void setTargetPermission(String managerDeviceId, String targetName, boolean allowed, String reason,
            String actor) {
        audited.inTransaction(actor, "rule_change_target_permission", dsl -> dsl.execute(
                "INSERT INTO rule_change_target_permission (manager_device_id, target_name, allowed, reason, "
                        + "changed_by, changed_at) VALUES (?, ?, ?, ?, ?, now()) "
                        + "ON CONFLICT (manager_device_id, target_name) DO UPDATE SET allowed = excluded.allowed, "
                        + "reason = excluded.reason, changed_by = excluded.changed_by, changed_at = excluded.changed_at",
                managerDeviceId, targetName, allowed, reason, actor));
    }

    public List<TargetPermission> targetPermissions() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT manager_device_id, target_name, allowed, reason, "
                + "changed_by, changed_at FROM rule_change_target_permission ORDER BY manager_device_id, target_name")
                .stream().map(row -> new TargetPermission(row.get("manager_device_id", String.class),
                        row.get("target_name", String.class), Boolean.TRUE.equals(row.get("allowed", Boolean.class)),
                        row.get("reason", String.class), row.get("changed_by", String.class),
                        instant(row, "changed_at")))
                .toList());
    }

    public boolean accountAllowed(String credentialReferenceId, String managerDeviceId) {
        return transactions.inTransaction(dsl -> dsl.fetchOne("SELECT 1 FROM rule_change_account_permission "
                + "WHERE credential_reference_id = ? AND manager_device_id = ? AND allowed",
                credentialReferenceId, managerDeviceId) != null);
    }

    public void setAccountPermission(String credentialReferenceId, String managerDeviceId, boolean allowed,
            String reason, String actor) {
        audited.inTransaction(actor, "rule_change_account_permission", dsl -> dsl.execute(
                "INSERT INTO rule_change_account_permission (credential_reference_id, manager_device_id, allowed, "
                        + "reason, changed_by, changed_at) VALUES (?, ?, ?, ?, ?, now()) "
                        + "ON CONFLICT (credential_reference_id, manager_device_id) DO UPDATE SET "
                        + "allowed = excluded.allowed, reason = excluded.reason, changed_by = excluded.changed_by, "
                        + "changed_at = excluded.changed_at",
                credentialReferenceId, managerDeviceId, allowed, reason, actor));
    }

    public List<AccountPermission> accountPermissions() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT credential_reference_id, manager_device_id, "
                + "allowed, reason, changed_by, changed_at FROM rule_change_account_permission "
                + "ORDER BY manager_device_id, credential_reference_id")
                .stream().map(row -> new AccountPermission(row.get("credential_reference_id", String.class),
                        row.get("manager_device_id", String.class),
                        Boolean.TRUE.equals(row.get("allowed", Boolean.class)), row.get("reason", String.class),
                        row.get("changed_by", String.class), instant(row, "changed_at")))
                .toList());
    }

    private static final String MANAGERS = "SELECT device_id, COALESCE(observed_hostname, device_id) AS label, vendor_hint "
            + "FROM devices WHERE role = 'management_server' AND vendor_hint IN ('palo_alto', 'check_point') "
            + "AND NOT disabled";

    public List<Manager> managers() {
        return transactions.inTransaction(dsl -> dsl.fetch(MANAGERS + " ORDER BY vendor_hint DESC, label, device_id")
                .stream().map(RuleChangeSettingsRepository::manager).toList());
    }

    public Optional<Manager> manager(String deviceId) {
        return transactions.inTransaction(dsl -> dsl.fetch(MANAGERS + " AND device_id = ?", deviceId)
                .stream().map(RuleChangeSettingsRepository::manager).findFirst());
    }

    /** V458 {@code ui2_manager_reads_paused}: the switch that stops every read of a manager. */
    public boolean managerReadsPaused(String managerDeviceId) {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT ui2_manager_reads_paused(?, NULL) AS paused",
                managerDeviceId).stream().anyMatch(row -> Boolean.TRUE.equals(row.get("paused", Boolean.class))));
    }

    /** Every credential store entry: any of them may be chosen; permission is separate. */
    public List<Account> accounts() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT r.credential_reference_id, c.display_name, c.kind "
                + "FROM credentials c JOIN credential_references r ON r.backend_pointer = c.credential_id "
                + "ORDER BY c.display_name, r.credential_reference_id")
                .stream().map(row -> new Account(row.get("credential_reference_id", String.class),
                        row.get("display_name", String.class), row.get("kind", String.class)))
                .toList());
    }

    public boolean accountExists(String credentialReferenceId) {
        return transactions.inTransaction(dsl -> dsl.fetchOne("SELECT 1 FROM credential_references r "
                + "JOIN credentials c ON c.credential_id = r.backend_pointer WHERE r.credential_reference_id = ?",
                credentialReferenceId) != null);
    }

    /** The accepted fingerprint of a manager, if a person accepted one. */
    public Optional<String> pinnedFingerprint(String managerDeviceId) {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT fingerprint_sha256 FROM "
                + "rule_change_manager_certificate WHERE manager_device_id = ? AND status = 'ACTIVE'", managerDeviceId)
                .stream().map(row -> row.get("fingerprint_sha256", String.class)).findFirst());
    }

    /**
     * Records what a manager showed. Nothing is ever pinned here: a certificate that is not the accepted one waits as
     * PENDING for {@link #accept}, and the caller ends the handshake.
     */
    public Acceptance observe(String managerDeviceId, Certificate certificate, String actor) {
        return audited.inTransaction(actor, "rule_change_certificate_observe", dsl -> {
            lock(dsl, managerDeviceId);
            var active = dsl.fetchOne("SELECT fingerprint_sha256 FROM rule_change_manager_certificate "
                    + "WHERE manager_device_id = ? AND status = 'ACTIVE'", managerDeviceId);
            if (active != null && certificate.fingerprintSha256().equals(active.get(0, String.class))) {
                return Acceptance.ACCEPTED;
            }
            if (dsl.fetchOne("SELECT 1 FROM rule_change_manager_certificate WHERE manager_device_id = ? "
                    + "AND fingerprint_sha256 = ? AND status = 'PENDING'",
                    managerDeviceId, certificate.fingerprintSha256()) == null) {
                // status is not named: the module's role may not write it, the column default is PENDING
                dsl.execute("INSERT INTO rule_change_manager_certificate (entry_id, manager_device_id, "
                        + "fingerprint_sha256, subject_cn, issuer_cn, not_after) VALUES (?, ?, ?, ?, ?, ?)",
                        UUID.randomUUID().toString(), managerDeviceId, certificate.fingerprintSha256(),
                        certificate.subjectCn(), certificate.issuerCn(), Timestamp.from(certificate.notAfter()));
            }
            return active == null ? Acceptance.NOT_ACCEPTED : Acceptance.CHANGED;
        });
    }

    public List<CertificateEntry> certificates() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT entry_id, manager_device_id, fingerprint_sha256, "
                + "subject_cn, issuer_cn, not_after, status FROM rule_change_manager_certificate "
                + "WHERE status IN ('ACTIVE', 'PENDING') ORDER BY manager_device_id, first_seen_at, entry_id")
                .stream().map(row -> new CertificateEntry(row.get("entry_id", String.class),
                        row.get("manager_device_id", String.class),
                        new Certificate(row.get("fingerprint_sha256", String.class),
                                row.get("subject_cn", String.class), row.get("issuer_cn", String.class),
                                instant(row, "not_after")),
                        row.get("status", String.class)))
                .toList());
    }

    /**
     * Accepts exactly the pending observation that was displayed: the entry and its fingerprint must both match, so a
     * certificate the person did not see is never accepted.
     */
    public boolean accept(String managerDeviceId, String entryId, String fingerprintSha256, String actor) {
        return audited.inTransaction(actor, "rule_change_certificate_accept", dsl -> {
            lock(dsl, managerDeviceId);
            if (dsl.fetchOne("SELECT 1 FROM rule_change_manager_certificate WHERE entry_id = ? "
                    + "AND manager_device_id = ? AND fingerprint_sha256 = ? AND status = 'PENDING'",
                    entryId, managerDeviceId, fingerprintSha256) == null) {
                return false;
            }
            dsl.execute("UPDATE rule_change_manager_certificate SET status = 'SUPERSEDED' WHERE manager_device_id = ? "
                    + "AND status IN ('ACTIVE', 'PENDING') AND entry_id <> ?", managerDeviceId, entryId);
            dsl.execute("UPDATE rule_change_manager_certificate SET status = 'ACTIVE', authorized_by = ?, "
                    + "authorized_at = now() WHERE entry_id = ?", actor, entryId);
            return true;
        });
    }

    private static Manager manager(Record row) {
        return new Manager(row.get("device_id", String.class), row.get("label", String.class),
                RuleChangeVendor.of(row.get("vendor_hint", String.class)).orElseThrow());
    }

    private static Instant instant(Record row, String column) {
        Timestamp value = row.get(column, Timestamp.class);
        return value == null ? null : value.toInstant();
    }

    private static void lock(DSLContext dsl, String managerDeviceId) {
        dsl.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", "rule-change-cert:" + managerDeviceId);
    }
}
