package com.securityexpert.nexus.ui2.persistence.rulechange;

import java.sql.Timestamp;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.policyedit.EditFormats;
import com.securityexpert.nexus.ui2.platform.policyedit.NameFormats;

/** The one stored set of policy editing formats (V470). No row means {@link EditFormats#DEFAULTS}. */
public class PolicyEditFormatSettingsRepository {

    /** {@code revision} is the version a write has to name; it starts at 1. */
    public record Stored(EditFormats formats, int revision, String reason, String changedBy, Instant changedAt) {
    }

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public PolicyEditFormatSettingsRepository(TransactionBoundary transactions) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    public Optional<Stored> current() {
        return transactions.inTransaction(dsl -> dsl.fetch("SELECT host_format, network_format, service_format, "
                + "port_range_format, address_range_format, rule_name_format, label_text, passed_over, "
                + "not_existing_access, revision, reason, changed_by, changed_at FROM policy_edit_format_settings")
                .stream().map(PolicyEditFormatSettingsRepository::stored).findFirst());
    }

    /** What applies now. */
    public EditFormats effective() {
        return current().map(Stored::formats).orElse(EditFormats.DEFAULTS);
    }

    /**
     * Writes exactly what is given. {@code readRevision} is 0 when nothing was stored at the read; false means another
     * write came in between and nothing was changed.
     */
    public boolean save(EditFormats formats, int readRevision, String reason, String actor) {
        NameFormats names = formats.names();
        Object[] values = {names.host(), names.network(), names.service(), names.portRange(), names.addressRange(),
                names.ruleName(), formats.labelText(), encode(formats.passedOver()),
                encode(formats.notExistingAccess()), reason, actor};
        return audited.inTransaction(actor, "policy_edit_format_settings_write", dsl -> {
            if (readRevision == 0) {
                return dsl.execute("INSERT INTO policy_edit_format_settings (settings_id, host_format, "
                        + "network_format, service_format, port_range_format, address_range_format, "
                        + "rule_name_format, label_text, passed_over, not_existing_access, reason, changed_by) "
                        + "VALUES ('current', ?, ?, ?, ?, ?, ?, ?, ?::text[], ?::text[], ?, ?) "
                        + "ON CONFLICT (settings_id) DO NOTHING", values) == 1;
            }
            Object[] bound = Arrays.copyOf(values, values.length + 1);
            bound[values.length] = readRevision;
            return dsl.execute("UPDATE policy_edit_format_settings SET host_format = ?, network_format = ?, "
                    + "service_format = ?, port_range_format = ?, address_range_format = ?, rule_name_format = ?, "
                    + "label_text = ?, passed_over = ?::text[], not_existing_access = ?::text[], reason = ?, "
                    + "changed_by = ?, changed_at = now(), revision = revision + 1 WHERE revision = ?", bound) == 1;
        });
    }

    private static Stored stored(Record row) {
        var names = new NameFormats(row.get("host_format", String.class), row.get("network_format", String.class),
                row.get("service_format", String.class), row.get("port_range_format", String.class),
                row.get("address_range_format", String.class), row.get("rule_name_format", String.class));
        var formats = new EditFormats(names, row.get("label_text", String.class),
                decode(row.get("passed_over", String[].class)), decode(row.get("not_existing_access", String[].class)));
        Timestamp at = row.get("changed_at", Timestamp.class);
        return new Stored(formats, row.get("revision", Integer.class), row.get("reason", String.class),
                row.get("changed_by", String.class), at == null ? null : at.toInstant());
    }

    /** One list entry as {@code KIND:text}; the kind is a closed word without a colon. */
    private static String[] encode(List<EditFormats.LabelEntry> entries) {
        return entries.stream().map(e -> e.kind().name() + ":" + e.text()).toArray(String[]::new);
    }

    private static List<EditFormats.LabelEntry> decode(String[] entries) {
        return Arrays.stream(entries).map(entry -> {
            int colon = entry.indexOf(':');
            return new EditFormats.LabelEntry(EditFormats.Kind.valueOf(entry.substring(0, colon)),
                    entry.substring(colon + 1));
        }).toList();
    }
}
