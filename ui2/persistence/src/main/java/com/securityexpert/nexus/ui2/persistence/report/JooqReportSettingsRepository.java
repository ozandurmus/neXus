package com.securityexpert.nexus.ui2.persistence.report;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link ReportSettingsRepository} over {@code report_settings}. Plain parameterised SQL, like the other settings
 * repositories; the write goes through {@link AuditedTransactionBoundary} so the table's audit trigger records it.
 */
public final class JooqReportSettingsRepository implements ReportSettingsRepository {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqReportSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Settings> read() {
        return transactions.inTransaction(JooqReportSettingsRepository::select);
    }

    private static Optional<Settings> select(DSLContext dsl) {
        return dsl.fetchOptional("select retention_days, updated_at, updated_by from report_settings "
                + "where settings_id = 'default'")
                .map(r -> new Settings(r.get("retention_days", Integer.class),
                        instant(r.get("updated_at", OffsetDateTime.class)),
                        r.get("updated_by", String.class)));
    }

    private static java.time.Instant instant(OffsetDateTime value) {
        return value == null ? null : value.toInstant();
    }

    @Override
    public Settings writeRetentionDays(String actorFingerprint, int retentionDays) {
        return audited.inTransaction(actorFingerprint, WRITE_ACTION, dsl -> {
            dsl.execute("insert into report_settings(settings_id, retention_days, updated_at, updated_by) "
                    + "values ('default', {0}, now(), {1}) on conflict (settings_id) do update set "
                    + "retention_days = excluded.retention_days, updated_at = now(), updated_by = excluded.updated_by",
                    retentionDays, actorFingerprint);
            return select(dsl).orElseThrow(() -> new IllegalStateException("report_settings row missing after write"));
        });
    }
}
