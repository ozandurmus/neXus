package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventIntakeCounterSettingStore}. A write is one {@link AuditedTransactionBoundary} transaction under its
 * action id, so {@code tr_audit_event_intake_counter_setting} records the actor and the old and new values.
 */
public final class JooqEventIntakeCounterSettingRepository implements EventIntakeCounterSettingStore {

    private static final String COLUMNS = "counter_retention_days, reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventIntakeCounterSettingRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<SettingRow> read() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + COLUMNS + " from event_intake_counter_setting where singleton")
                .map(JooqEventIntakeCounterSettingRepository::row));
    }

    @Override
    public SettingRow writeRetentionDays(String actorFingerprint, int days, String reason) {
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, RETENTION_SET_ACTION, dsl -> row(dsl.fetchOne(
                "insert into event_intake_counter_setting (singleton, counter_retention_days, reason, updated_by, updated_at) "
                        + "values (true, {0}, {1}, {2}, now()) "
                        + "on conflict (singleton) do update set counter_retention_days = excluded.counter_retention_days, "
                        + "reason = excluded.reason, updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + COLUMNS,
                days, reason, actorFingerprint)));
    }

    private static SettingRow row(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new SettingRow(r.get("counter_retention_days", Integer.class), r.get("reason", String.class),
                r.get("updated_by", String.class), updatedAt == null ? null : updatedAt.toInstant());
    }
}
