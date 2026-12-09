package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;

/**
 * jOOQ-backed {@link EventTriggerTimingStore}. A write is one {@link AuditedTransactionBoundary} transaction under
 * {@link #TIMING_SET_ACTION}, so {@code trg_audit_event_trigger_timing_setting} records the actor and the old and new values (the
 * reason and the actor are tier-2 redacted by {@code audit_redaction_policy}).
 */
public final class JooqEventTriggerTimingRepository implements EventTriggerTimingStore {

    private static final String COLUMNS = "blackout_start_minute, blackout_end_minute, guard_start_minute, quiet_debounce_seconds, "
            + "max_debounce_wait_seconds, unit_cooldown_seconds, unit_hourly_cap, fleet_hourly_cap, reason, updated_by, updated_at";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqEventTriggerTimingRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<TimingRow> readTiming() {
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select " + COLUMNS + " from event_trigger_timing_setting where setting_id = 'TIMING'")
                .map(JooqEventTriggerTimingRepository::row));
    }

    @Override
    public TimingRow writeTiming(String actorFingerprint, EventTriggerTiming timing, String reason) {
        Objects.requireNonNull(timing, "timing");
        Objects.requireNonNull(reason, "reason");
        return audited.inTransaction(actorFingerprint, TIMING_SET_ACTION, dsl -> row(dsl.fetchOne(
                "insert into event_trigger_timing_setting (setting_id, blackout_start_minute, blackout_end_minute, guard_start_minute, "
                        + "quiet_debounce_seconds, max_debounce_wait_seconds, unit_cooldown_seconds, unit_hourly_cap, fleet_hourly_cap, "
                        + "reason, updated_by, updated_at) values ('TIMING', {0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}, {8}, {9}, now()) "
                        + "on conflict (setting_id) do update set blackout_start_minute = excluded.blackout_start_minute, "
                        + "blackout_end_minute = excluded.blackout_end_minute, guard_start_minute = excluded.guard_start_minute, "
                        + "quiet_debounce_seconds = excluded.quiet_debounce_seconds, "
                        + "max_debounce_wait_seconds = excluded.max_debounce_wait_seconds, "
                        + "unit_cooldown_seconds = excluded.unit_cooldown_seconds, unit_hourly_cap = excluded.unit_hourly_cap, "
                        + "fleet_hourly_cap = excluded.fleet_hourly_cap, reason = excluded.reason, "
                        + "updated_by = excluded.updated_by, updated_at = excluded.updated_at "
                        + "returning " + COLUMNS,
                timing.blackoutStartMinute(), timing.blackoutEndMinute(), timing.guardStartMinute(), timing.quietDebounceSeconds(),
                timing.maxDebounceWaitSeconds(), timing.unitCooldownSeconds(), timing.unitHourlyCap(), timing.fleetHourlyCap(),
                reason, actorFingerprint)));
    }

    private static TimingRow row(Record r) {
        OffsetDateTime updatedAt = r.get("updated_at", OffsetDateTime.class);
        EventTriggerTiming timing = new EventTriggerTiming(
                r.get("blackout_start_minute", Integer.class),
                r.get("blackout_end_minute", Integer.class),
                r.get("guard_start_minute", Integer.class),
                r.get("quiet_debounce_seconds", Integer.class),
                r.get("max_debounce_wait_seconds", Integer.class),
                r.get("unit_cooldown_seconds", Integer.class),
                r.get("unit_hourly_cap", Integer.class),
                r.get("fleet_hourly_cap", Integer.class));
        return new TimingRow(timing, r.get("reason", String.class), r.get("updated_by", String.class),
                updatedAt == null ? null : updatedAt.toInstant());
    }
}
