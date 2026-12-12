package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * jOOQ-backed {@link EventTriggerSilenceSettingStore}. A write is one {@link AuditedTransactionBoundary} transaction under its
 * action id, so {@code tr_audit_event_trigger_silence_setting} records the actor and the old and new values.
 */
public final class JooqEventTriggerSilenceSettingRepository implements EventTriggerSilenceSettingStore {

    private static final String COLUMNS = "silence_days, heartbeat_window_minutes, reconnect_grace_minutes, degraded_lookback_days, reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventTriggerSilenceSettingRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<SettingRow> read() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + COLUMNS + " from event_trigger_silence_setting where singleton")
                .map(JooqEventTriggerSilenceSettingRepository::row));
    }

    @Override
    public SettingRow write(String actorFingerprint, int silenceDays, int heartbeatWindowMinutes, int reconnectGraceMinutes,
            int degradedLookbackDays, String reason) {
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, SILENCE_SET_ACTION, dsl -> row(dsl.fetchOne(
                "insert into event_trigger_silence_setting (singleton, silence_days, heartbeat_window_minutes, "
                        + "reconnect_grace_minutes, degraded_lookback_days, reason, updated_by, updated_at) "
                        + "values (true, {0}, {1}, {2}, {3}, {4}, {5}, now()) "
                        + "on conflict (singleton) do update set silence_days = excluded.silence_days, "
                        + "heartbeat_window_minutes = excluded.heartbeat_window_minutes, "
                        + "reconnect_grace_minutes = excluded.reconnect_grace_minutes, "
                        + "degraded_lookback_days = excluded.degraded_lookback_days, "
                        + "reason = excluded.reason, updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + COLUMNS,
                silenceDays, heartbeatWindowMinutes, reconnectGraceMinutes, degradedLookbackDays, reason, actorFingerprint)));
    }

    private static SettingRow row(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        return new SettingRow(r.get("silence_days", Integer.class), r.get("heartbeat_window_minutes", Integer.class),
                r.get("reconnect_grace_minutes", Integer.class), r.get("degraded_lookback_days", Integer.class), r.get("reason", String.class),
                r.get("updated_by", String.class), updatedAt == null ? null : updatedAt.toInstant());
    }
}
