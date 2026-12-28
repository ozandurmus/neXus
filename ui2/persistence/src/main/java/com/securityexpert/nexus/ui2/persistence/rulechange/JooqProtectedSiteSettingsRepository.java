package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.sql.Timestamp;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** {@link ProtectedSiteSettingsRepository} on PostgreSQL, table {@code protected_site_settings}. */
public final class JooqProtectedSiteSettingsRepository implements ProtectedSiteSettingsRepository {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqProtectedSiteSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Stored> current() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT locations, extra_networks, revision, reason, "
                + "changed_by, changed_at FROM protected_site_settings")
                .stream().map(JooqProtectedSiteSettingsRepository::stored).findFirst());
    }

    @Override
    public boolean save(List<String> locations, List<String> extraNetworks, int readRevision, String reason,
            String actor) {
        Object[] values = {locations.toArray(String[]::new), extraNetworks.toArray(String[]::new), reason, actor};
        return audited.inTransaction(actor, "protected_site_settings_write", dsl -> {
            if (readRevision == 0) {
                return dsl.execute("INSERT INTO protected_site_settings (settings_id, locations, extra_networks, "
                        + "reason, changed_by) VALUES ('current', ?::text[], ?::text[], ?, ?) "
                        + "ON CONFLICT (settings_id) DO NOTHING", values) == 1;
            }
            Object[] bound = Arrays.copyOf(values, values.length + 1);
            bound[values.length] = readRevision;
            return dsl.execute("UPDATE protected_site_settings SET locations = ?::text[], extra_networks = ?::text[], "
                    + "reason = ?, changed_by = ?, changed_at = now(), revision = revision + 1 WHERE revision = ?",
                    bound) == 1;
        });
    }

    private static Stored stored(Record row) {
        Timestamp at = row.get("changed_at", Timestamp.class);
        return new Stored(List.of(row.get("locations", String[].class)), List.of(row.get("extra_networks", String[].class)),
                row.get("revision", Integer.class), row.get("reason", String.class),
                row.get("changed_by", String.class), at == null ? null : at.toInstant());
    }
}
