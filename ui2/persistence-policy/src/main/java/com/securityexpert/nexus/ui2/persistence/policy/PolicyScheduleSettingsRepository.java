package com.securityexpert.nexus.ui2.persistence.policy;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * The policy schedule settings row (V360): how many days ahead a schedule end counts as "expiring". One row, default 14,
 * allowed 1 to 90 (the table's CHECK is the last guard; the service validates first). A write goes through
 * {@link AuditedTransactionBoundary}, so the V360 audit trigger records the actor and the old and new value.
 */
public final class PolicyScheduleSettingsRepository {
    /** The audit action id of every write ({@code app.action_id}); the same id the action registry carries. */
    public static final String WRITE_ACTION = "policy_schedule_settings_write";
    public static final int DEFAULT_EXPIRING_HORIZON_DAYS = 14, MIN_EXPIRING_HORIZON_DAYS = 1, MAX_EXPIRING_HORIZON_DAYS = 90;

    /** {@code updatedAt} and {@code updatedBy} are null for a database that holds no row (the default then applies). */
    public record Settings(int expiringHorizonDays, Instant updatedAt, String updatedBy) {}

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public PolicyScheduleSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    public Settings read() {
        return transactions.inTransaction(PolicyScheduleSettingsRepository::select);
    }

    /** Stores the horizon (one statement; the caller has validated the range) and returns the stored row. */
    public Settings write(String actorFingerprint, int expiringHorizonDays) {
        if (expiringHorizonDays < MIN_EXPIRING_HORIZON_DAYS || expiringHorizonDays > MAX_EXPIRING_HORIZON_DAYS) {
            throw new IllegalArgumentException("expiring_horizon_days out of range");
        }
        return audited.inTransaction(actorFingerprint, WRITE_ACTION, dsl -> {
            dsl.execute("insert into policy_schedule_settings(settings_id, expiring_horizon_days, updated_at, updated_by) "
                    + "values ('default', {0}, now(), {1}) on conflict (settings_id) do update set "
                    + "expiring_horizon_days = excluded.expiring_horizon_days, updated_at = now(), "
                    + "updated_by = excluded.updated_by", expiringHorizonDays, actorFingerprint);
            return select(dsl);
        });
    }

    private static Settings select(org.jooq.DSLContext dsl) {
        return dsl.fetchOptional("select expiring_horizon_days, updated_at, updated_by from policy_schedule_settings "
                + "where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("expiring_horizon_days", Integer.class), at == null ? null : at.toInstant(),
                            r.get("updated_by", String.class));
                })
                .orElse(new Settings(DEFAULT_EXPIRING_HORIZON_DAYS, null, null));
    }
}
