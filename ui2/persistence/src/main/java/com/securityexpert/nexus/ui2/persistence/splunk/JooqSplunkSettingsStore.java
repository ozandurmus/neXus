package com.securityexpert.nexus.ui2.persistence.splunk;

import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link SplunkSettingsStore} over {@code splunk_setting}. */
public final class JooqSplunkSettingsStore implements SplunkSettingsStore {

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqSplunkSettingsStore(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public Optional<Settings> settings() {
        return transactions.inTransaction(db -> db.fetch("select host, port, enabled, user_name, cp_index, cp_source_type, "
                + "credential_reference_id from splunk_setting where setting_id = 'splunk'").stream().findFirst()
                .map(r -> new Settings(r.get("host", String.class), r.get("port", Integer.class),
                        Boolean.TRUE.equals(r.get("enabled", Boolean.class)), r.get("user_name", String.class),
                        r.get("cp_index", String.class), r.get("cp_source_type", String.class),
                        r.get("credential_reference_id", String.class))));
    }

    @Override
    public void save(String actor, Settings s) {
        audited.inTransaction(actor, "splunk_settings", db -> db.execute(
                "insert into splunk_setting(setting_id, host, port, enabled, user_name, cp_index, cp_source_type, "
                        + "credential_reference_id, updated_by) values ('splunk', {0}, {1}, {2}, {3}, {4}, {5}, {6}, {7}) "
                        + "on conflict (setting_id) do update set host = excluded.host, port = excluded.port, "
                        + "enabled = excluded.enabled, user_name = excluded.user_name, cp_index = excluded.cp_index, "
                        + "cp_source_type = excluded.cp_source_type, "
                        + "credential_reference_id = excluded.credential_reference_id, updated_by = excluded.updated_by, "
                        + "updated_at = now()",
                s.host(), s.port(), s.enabled(), s.userName(), s.cpIndex(), s.cpSourceType(), s.credentialReferenceId(),
                actor));
    }
}
