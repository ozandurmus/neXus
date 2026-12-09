package com.securityexpert.nexus.ui2.persistence.zonematrix;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;
import org.jooq.DSLContext;

/**
 * {@link ZoneMatrixSettingsRepository} over {@code zone_matrix_settings}. Plain, parameterised SQL like
 * {@code JooqLogDetectionRepository}; the write goes through {@link AuditedTransactionBoundary} so the audit trigger has its
 * actor and action.
 */
public final class JooqZoneMatrixSettingsRepository implements ZoneMatrixSettingsRepository {
    /** The audit action of a settings write: the action that gates the route. */
    public static final String SETTINGS_ACTION = "zone_matrix_edit";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqZoneMatrixSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Settings read() {
        return transactions.inTransaction(JooqZoneMatrixSettingsRepository::select);
    }

    @Override
    public Settings writeStalenessHours(String actorFingerprint, Integer hours) {
        return audited.inTransaction(actorFingerprint, SETTINGS_ACTION, dsl -> {
            dsl.execute("insert into zone_matrix_settings(settings_id, staleness_hours, updated_at, updated_by) "
                    + "values ('default', cast({0} as integer), now(), {1}) on conflict (settings_id) do update set "
                    + "staleness_hours = excluded.staleness_hours, updated_at = now(), updated_by = excluded.updated_by",
                    hours, actorFingerprint);
            return select(dsl);
        });
    }

    @Override
    public Settings writeResolvedWindowDays(String actorFingerprint, Integer days) {
        return audited.inTransaction(actorFingerprint, SETTINGS_ACTION, dsl -> {
            dsl.execute("insert into zone_matrix_settings(settings_id, resolved_window_days, updated_at, updated_by) "
                    + "values ('default', cast({0} as integer), now(), {1}) on conflict (settings_id) do update set "
                    + "resolved_window_days = excluded.resolved_window_days, updated_at = now(), "
                    + "updated_by = excluded.updated_by",
                    days, actorFingerprint);
            return select(dsl);
        });
    }

    @Override
    public Settings writeBoth(String actorFingerprint, Integer hours, Integer days) {
        return audited.inTransaction(actorFingerprint, SETTINGS_ACTION, dsl -> {
            dsl.execute("insert into zone_matrix_settings(settings_id, staleness_hours, resolved_window_days, updated_at, "
                    + "updated_by) values ('default', cast({0} as integer), cast({1} as integer), now(), {2}) "
                    + "on conflict (settings_id) do update set staleness_hours = excluded.staleness_hours, "
                    + "resolved_window_days = excluded.resolved_window_days, updated_at = now(), "
                    + "updated_by = excluded.updated_by",
                    hours, days, actorFingerprint);
            return select(dsl);
        });
    }

    private static Settings select(DSLContext dsl) {
        return dsl.fetchOptional("select staleness_hours, resolved_window_days, updated_at, updated_by from zone_matrix_settings "
                + "where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("staleness_hours", Integer.class), at == null ? null : at.toInstant(),
                            r.get("updated_by", String.class), r.get("resolved_window_days", Integer.class));
                })
                .orElse(new Settings(null, null, null, null));
    }
}
