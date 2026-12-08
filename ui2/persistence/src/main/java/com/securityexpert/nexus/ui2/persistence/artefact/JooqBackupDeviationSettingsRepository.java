package com.securityexpert.nexus.ui2.persistence.artefact;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link BackupDeviationSettingsRepository} over {@code backup_deviation_settings}. Plain, parameterised SQL; the write goes
 * through {@link AuditedTransactionBoundary} so the audit trigger has its actor and action.
 */
public final class JooqBackupDeviationSettingsRepository implements BackupDeviationSettingsRepository {

    /** The audit action of a settings write: the action that gates the route. */
    public static final String SETTINGS_ACTION = "backup_deviation_settings_write";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqBackupDeviationSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Settings> read() {
        return transactions.inTransaction(JooqBackupDeviationSettingsRepository::select);
    }

    @Override
    public Settings writeWindowDays(String actorFingerprint, int windowDays) {
        return audited.inTransaction(actorFingerprint, SETTINGS_ACTION, dsl -> {
            dsl.execute("insert into backup_deviation_settings(settings_id, window_days, updated_at, updated_by) "
                    + "values ('default', cast({0} as integer), now(), {1}) on conflict (settings_id) do update set "
                    + "window_days = excluded.window_days, updated_at = now(), updated_by = excluded.updated_by",
                    windowDays, actorFingerprint);
            return select(dsl).orElseThrow();
        });
    }

    private static Optional<Settings> select(DSLContext dsl) {
        return dsl.fetchOptional("select window_days, updated_at, updated_by from backup_deviation_settings "
                + "where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("window_days", Integer.class), at == null ? null : at.toInstant(),
                            r.get("updated_by", String.class));
                });
    }
}
