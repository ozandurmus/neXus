package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventIntakeLimitStore}. A write is one {@link AuditedTransactionBoundary} transaction under
 * {@link #LIMITS_SET_ACTION}, so {@code tr_audit_event_intake_limit_setting} records the actor and the old and new values (the
 * reason and the actor are tier-2 redacted by {@code audit_redaction_policy}).
 */
public final class JooqEventIntakeLimitRepository implements EventIntakeLimitStore {

    private static final String COLUMNS = "per_source_rate_per_sec, per_source_burst, global_rate_per_sec, global_burst, "
            + "reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventIntakeLimitRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<LimitRow> readLimits() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + COLUMNS + " from event_intake_limit_setting where setting_id = 'LIMITS'")
                .map(JooqEventIntakeLimitRepository::limits));
    }

    @Override
    public LimitRow writeLimits(String actorFingerprint, int perSourceRatePerSec, int perSourceBurst, int globalRatePerSec,
            int globalBurst, String reason) {
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, LIMITS_SET_ACTION, dsl -> limits(dsl.fetchOne(
                "insert into event_intake_limit_setting (setting_id, per_source_rate_per_sec, per_source_burst, "
                        + "global_rate_per_sec, global_burst, reason, updated_by, updated_at) "
                        + "values ('LIMITS', {0}, {1}, {2}, {3}, {4}, {5}, now()) "
                        + "on conflict (setting_id) do update set per_source_rate_per_sec = excluded.per_source_rate_per_sec, "
                        + "per_source_burst = excluded.per_source_burst, global_rate_per_sec = excluded.global_rate_per_sec, "
                        + "global_burst = excluded.global_burst, reason = excluded.reason, "
                        + "updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + COLUMNS,
                perSourceRatePerSec, perSourceBurst, globalRatePerSec, globalBurst, reason, actorFingerprint)));
    }

    private static LimitRow limits(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new LimitRow(
                r.get("per_source_rate_per_sec", Integer.class),
                r.get("per_source_burst", Integer.class),
                r.get("global_rate_per_sec", Integer.class),
                r.get("global_burst", Integer.class),
                r.get("reason", String.class),
                r.get("updated_by", String.class),
                updatedAt == null ? null : updatedAt.toInstant());
    }
}
