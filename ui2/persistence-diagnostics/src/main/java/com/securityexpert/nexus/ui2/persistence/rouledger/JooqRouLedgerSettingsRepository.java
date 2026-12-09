package com.securityexpert.nexus.ui2.persistence.rouledger;

import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link RouLedgerSettingsRepository} over {@code rou_ledger_settings}. Plain, parameterised SQL like the neighbouring
 * settings repositories; the write goes through {@link AuditedTransactionBoundary} so the audit trigger has its actor
 * and action. The action is the one that gates the route ({@value #ACTION}).
 */
public final class JooqRouLedgerSettingsRepository implements RouLedgerSettingsRepository {
    /** The audit action of a settings write: the existing ledger write action that gates the route. */
    public static final String ACTION = "policy_offline_write";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqRouLedgerSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Settings> read() {
        return transactions.inTransaction(JooqRouLedgerSettingsRepository::select);
    }

    @Override
    public Settings write(String actorFingerprint, long maxRows, long maxBytes, int valueSetRetentionDays, int removalRetentionDays,
            int unattributableToleranceBp, int valueSetMaxEntries, int minValueSetDays) {
        return audited.inTransaction(actorFingerprint, ACTION, dsl -> {
            dsl.execute("insert into rou_ledger_settings(settings_id, max_rows, max_bytes, value_set_retention_days, removal_retention_days, "
                    + "unattributable_tolerance_bp, value_set_max_entries, min_value_set_days, updated_at, updated_by) "
                    + "values ('default', cast({0} as bigint), cast({1} as bigint), cast({2} as integer), cast({3} as integer), "
                    + "cast({4} as integer), cast({5} as integer), cast({6} as integer), now(), {7}) on conflict (settings_id) do update set "
                    + "max_rows = excluded.max_rows, max_bytes = excluded.max_bytes, "
                    + "value_set_retention_days = excluded.value_set_retention_days, removal_retention_days = excluded.removal_retention_days, "
                    + "unattributable_tolerance_bp = excluded.unattributable_tolerance_bp, value_set_max_entries = excluded.value_set_max_entries, "
                    + "min_value_set_days = excluded.min_value_set_days, updated_at = now(), updated_by = excluded.updated_by",
                    maxRows, maxBytes, valueSetRetentionDays, removalRetentionDays, unattributableToleranceBp, valueSetMaxEntries,
                    minValueSetDays, actorFingerprint);
            return select(dsl).orElseThrow(() -> new IllegalStateException("rou_ledger_settings row missing after write"));
        });
    }

    private static Optional<Settings> select(DSLContext dsl) {
        return dsl.fetchOptional("select max_rows, max_bytes, value_set_retention_days, removal_retention_days, unattributable_tolerance_bp, value_set_max_entries, "
                + "min_value_set_days, updated_at, updated_by from rou_ledger_settings where settings_id = 'default'")
                .map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    return new Settings(r.get("max_rows", Long.class), r.get("max_bytes", Long.class),
                            r.get("value_set_retention_days", Integer.class), r.get("removal_retention_days", Integer.class),
                            r.get("unattributable_tolerance_bp", Integer.class), r.get("value_set_max_entries", Integer.class),
                            r.get("min_value_set_days", Integer.class), at == null ? null : at.toInstant(), r.get("updated_by", String.class));
                });
    }
}
