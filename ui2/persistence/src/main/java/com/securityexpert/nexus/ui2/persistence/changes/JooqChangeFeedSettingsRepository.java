package com.securityexpert.nexus.ui2.persistence.changes;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Objects;
import java.util.Optional;

import org.jooq.DSLContext;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/**
 * {@link ChangeFeedSettingsRepository} as plain parameterised SQL over the singleton {@code change_feed_settings}. The
 * write goes through {@link AuditedTransactionBoundary}; the table's audit trigger records the actor and the action.
 * The migration seeds the row with {@code updated_by} and {@code updated_at} unset, so a seeded row reads as "never
 * written by an operator".
 */
public final class JooqChangeFeedSettingsRepository implements ChangeFeedSettingsRepository {
    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqChangeFeedSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Settings> read() {
        return transactions.inTransaction(JooqChangeFeedSettingsRepository::select);
    }

    @Override
    public Settings write(String actorFingerprint, int staleAfterHours) {
        return audited.inTransaction(actorFingerprint, WRITE_ACTION, dsl -> {
            dsl.execute("insert into change_feed_settings(settings_id, stale_after_hours, updated_at, updated_by) "
                    + "values ('default', {0}, now(), {1}) on conflict (settings_id) do update set "
                    + "stale_after_hours = excluded.stale_after_hours, updated_at = now(), updated_by = excluded.updated_by",
                    staleAfterHours, actorFingerprint);
            return select(dsl).orElseThrow();
        });
    }

    private static Optional<Settings> select(DSLContext dsl) {
        return dsl.fetchOptional("select stale_after_hours, updated_at, updated_by from change_feed_settings "
                + "where settings_id = 'default'").map(r -> {
                    OffsetDateTime at = r.get("updated_at", OffsetDateTime.class);
                    Instant updatedAt = at == null ? null : at.toInstant();
                    return new Settings(r.get("stale_after_hours", Integer.class), updatedAt, r.get("updated_by", String.class));
                });
    }
}
