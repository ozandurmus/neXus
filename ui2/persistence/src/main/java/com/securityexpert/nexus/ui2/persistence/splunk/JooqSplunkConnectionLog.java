package com.securityexpert.nexus.ui2.persistence.splunk;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.Locale;
import java.util.Optional;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link SplunkConnectionLog}: the V471 audit trigger writes the row, this class only reads it back. */
public final class JooqSplunkConnectionLog implements SplunkConnectionLog {

    private static final String PREFIX = "splunk_event_";
    // "audit_id + 0": a plain "order by audit_id desc limit 1" lets the planner walk the primary key backwards, which reads the
    // whole audit log when no row matches. This form reads the settings row's own entries through (table_name, row_pk).
    public static final String LATEST = "select action_id, occurred_at from audit_log "
            + "where table_name = 'splunk_setting' and row_pk = 'splunk' and action_id like {0} order by audit_id + 0 desc limit 1";

    private final TransactionBoundary transactions;
    private final AuditedTransactionBoundary audited;

    public JooqSplunkConnectionLog(TransactionBoundary transactions) {
        this.transactions = transactions;
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public void record(String actor, Event event) {
        // Changes no value: it exists for the audit row of its trigger.
        audited.inTransaction(actor, action(event), db -> db.execute(
                "update splunk_setting set setting_id = setting_id where setting_id = 'splunk'"));
    }

    @Override
    public Optional<Entry> latest() {
        return latest(PREFIX + "%");
    }

    @Override
    public Optional<Instant> latestRefusal() {
        return latest(action(Event.LOGIN_REFUSED)).map(Entry::at);
    }

    private Optional<Entry> latest(String actionPattern) {
        return transactions.inTransaction(db -> db.fetch(LATEST, actionPattern).stream().findFirst()
                .map(r -> new Entry(
                        Event.valueOf(r.get("action_id", String.class).substring(PREFIX.length()).toUpperCase(Locale.ROOT)),
                        r.get("occurred_at", OffsetDateTime.class).toInstant())));
    }

    private static String action(Event event) {
        return PREFIX + event.name().toLowerCase(Locale.ROOT);
    }
}
