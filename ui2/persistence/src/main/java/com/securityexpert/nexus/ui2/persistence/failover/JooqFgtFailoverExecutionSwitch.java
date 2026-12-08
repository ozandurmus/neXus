package com.securityexpert.nexus.ui2.persistence.failover;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;


/**
 * The database-backed FortiGate failover execution switch (the job engine's {@code FgtFailoverExecutionSwitch} reads it) (V297 {@code failover_vendor_execution_switch}, contract
 * docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2). Read on every call (one row by primary key), so
 * a change applies to the next request and the next run without a restart. Fail closed: a missing row or a failed read
 * is OFF. A change is one audited transaction under {@link #SET_ACTION}; the audit trigger records the old and new
 * values, the actor and the reason (both tier-2 redacted). The caller checks the security_admin role.
 */
public final class JooqFgtFailoverExecutionSwitch {
    public static final String SET_ACTION = "fgt_failover_execution_switch_set";
    public static final int REASON_MIN = 8, REASON_MAX = 500;
    private static final System.Logger LOG = System.getLogger(JooqFgtFailoverExecutionSwitch.class.getName());

    /** The stored setting; {@code updatedBy} is an actor fingerprint and is not shown to a masked reader. */
    public record Setting(boolean enabled, String reason, String updatedBy, Instant updatedAt) {}

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqFgtFailoverExecutionSwitch(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    /** ON only when the row says so; a missing or unreadable row is OFF. */
    public boolean enabled() {
        return read().map(Setting::enabled).orElse(false);
    }

    /** The row, or empty when it is missing or cannot be read (both mean off). */
    public Optional<Setting> read() {
        try {
            return transactions.inTransaction(dsl -> dsl.fetchOptional("select enabled, reason, updated_by, updated_at "
                + "from failover_vendor_execution_switch where vendor = 'fortinet'").map(JooqFgtFailoverExecutionSwitch::setting));
        } catch (RuntimeException unreadable) {
            LOG.log(System.Logger.Level.WARNING, "[FGT_EXECUTION_SWITCH] read failed ({0}); treated as off",
                unreadable.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    /** Sets the one row (audited). Empty when the row does not exist; the reason is checked by the caller as well. */
    public Optional<Setting> set(String actorFingerprint, boolean enabled, String reason) {
        Objects.requireNonNull(actorFingerprint, "actorFingerprint");
        String text = reason == null ? "" : reason.strip();
        if (text.length() < REASON_MIN || text.length() > REASON_MAX) throw new IllegalArgumentException("REASON_LENGTH");
        return audited.inTransaction(actorFingerprint, SET_ACTION, dsl -> dsl.fetchOptional(
            "update failover_vendor_execution_switch set enabled = {0}, reason = {1}, updated_by = {2}, updated_at = now() "
                + "where vendor = 'fortinet' returning enabled, reason, updated_by, updated_at",
            enabled, text, actorFingerprint).map(JooqFgtFailoverExecutionSwitch::setting));
    }

    private static Setting setting(Record r) {
        OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
        return new Setting(Boolean.TRUE.equals(r.get("enabled", Boolean.class)), r.get("reason", String.class),
            r.get("updated_by", String.class), at == null ? null : at.toInstant());
    }
}
