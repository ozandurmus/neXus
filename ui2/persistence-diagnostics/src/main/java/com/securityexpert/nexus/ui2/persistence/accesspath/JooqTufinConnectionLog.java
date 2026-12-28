package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.OffsetDateTime;
import java.util.Locale;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link TufinConnectionLog}: the V422 audit trigger writes the row, this class only reads it back. */
public final class JooqTufinConnectionLog implements TufinConnectionLog {

    private static final String PREFIX = "access_path_event_";
    // "audit_id + 0": a plain "order by audit_id desc limit 1" lets the planner walk the primary key backwards, which reads the
    // whole audit log when no row matches. This form reads the settings row's own entries through (table_name, row_pk).
    public static final String LATEST = "select action_id, occurred_at from audit_log "
            + "where table_name = 'access_path_tufin_setting' and row_pk = 'tufin' and action_id like {0} "
            + "order by audit_id + 0 desc limit 1";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqTufinConnectionLog(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public void record(String actor, Event event) {
        // Changes no value: it exists for the audit row of its trigger.
        audited.inTransaction(actor, PREFIX + event.name().toLowerCase(Locale.ROOT), db -> db.execute(
                "update access_path_tufin_setting set setting_id = setting_id where setting_id = 'tufin'"));
    }

    @Override
    public Optional<Entry> latest() {
        return transactions.inTransaction(db -> db.fetch(LATEST, PREFIX + "%").stream().findFirst()
                .map(r -> new Entry(
                        Event.valueOf(r.get("action_id", String.class).substring(PREFIX.length()).toUpperCase(Locale.ROOT)),
                        r.get("occurred_at", OffsetDateTime.class).toInstant())));
    }
}
