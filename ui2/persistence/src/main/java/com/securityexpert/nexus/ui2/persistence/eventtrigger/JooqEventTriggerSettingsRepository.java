package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventTriggerSettingsStore}. A change is one {@link AuditedTransactionBoundary} transaction under
 * {@link #SET_ACTION}, so {@code tr_audit_event_trigger_settings} records the actor and the old and new values (the
 * reason and the actor are tier-2 redacted by {@code audit_redaction_policy}).
 */
public final class JooqEventTriggerSettingsRepository implements EventTriggerSettingsStore {

    private static final String COLUMNS = "level, setting_key, enabled, reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventTriggerSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public List<Row> readAll() {
        return transactions.inTransaction(dsl -> dsl.fetch(
                "select " + COLUMNS + " from event_trigger_settings order by level, setting_key")
                .map(JooqEventTriggerSettingsRepository::row));
    }

    @Override
    public Optional<Row> update(String actorFingerprint, String level, String key, boolean enabled, String reason) {
        Objects.requireNonNull(level, "level");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, SET_ACTION, dsl -> dsl.fetchOptional(
                "update event_trigger_settings set enabled = {0}, reason = {1}, updated_by = {2}, updated_at = now() "
                        + "where level = {3} and setting_key = {4} returning " + COLUMNS,
                enabled, reason, actorFingerprint, level, key).map(JooqEventTriggerSettingsRepository::row));
    }

    private static Row row(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new Row(r.get("level", String.class), r.get("setting_key", String.class),
                Boolean.TRUE.equals(r.get("enabled", Boolean.class)), r.get("reason", String.class),
                r.get("updated_by", String.class), updatedAt == null ? null : updatedAt.toInstant());
    }
}
