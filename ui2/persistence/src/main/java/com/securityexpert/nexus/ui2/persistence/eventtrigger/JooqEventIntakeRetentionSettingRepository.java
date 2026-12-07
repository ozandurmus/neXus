package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventIntakeRetentionSettingStore}. A write is one {@link AuditedTransactionBoundary} transaction under
 * its action id, so {@code tr_audit_event_intake_retention_setting} records the actor and the old and new day count (the reason
 * and the actor are tier-2 redacted by {@code audit_redaction_policy}).
 */
public final class JooqEventIntakeRetentionSettingRepository implements EventIntakeRetentionSettingStore {

    private static final String COLUMNS = "event_retention_days, reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventIntakeRetentionSettingRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Row> read() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + COLUMNS + " from event_intake_retention_setting where singleton")
                .map(JooqEventIntakeRetentionSettingRepository::row));
    }

    @Override
    public Row write(String actorFingerprint, int eventRetentionDays, String reason) {
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, RETENTION_SET_ACTION, dsl -> row(dsl.fetchOne(
                "insert into event_intake_retention_setting (singleton, event_retention_days, reason, updated_by, updated_at) "
                        + "values (true, {0}, {1}, {2}, now()) "
                        + "on conflict (singleton) do update set event_retention_days = excluded.event_retention_days, "
                        + "reason = excluded.reason, updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + COLUMNS,
                eventRetentionDays, reason, actorFingerprint)));
    }

    private static Row row(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new Row(r.get("event_retention_days", Integer.class), r.get("reason", String.class),
                r.get("updated_by", String.class), updatedAt == null ? null : updatedAt.toInstant());
    }
}
