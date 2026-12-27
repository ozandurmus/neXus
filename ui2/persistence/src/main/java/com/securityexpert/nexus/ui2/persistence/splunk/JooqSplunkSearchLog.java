package com.securityexpert.nexus.ui2.persistence.splunk;

import java.util.Locale;

import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;

/** jOOQ-backed {@link SplunkSearchLog}: the V471 audit trigger writes the row, and the action id says what it holds. */
public final class JooqSplunkSearchLog implements SplunkSearchLog, SplunkRuleSearchLog {

    private final AuditedTransactionBoundary audited;

    public JooqSplunkSearchLog(TransactionBoundary transactions) {
        this.audited = new AuditedTransactionBoundary(transactions);
    }

    @Override
    public void record(String actor, Result result, String period, int searchLength, Long rows) {
        String action = "splunk_search_" + result.name().toLowerCase(Locale.ROOT) + " period=" + period + " chars="
                + searchLength + (rows == null ? "" : " rows=" + rows);
        write(actor, action);
    }

    @Override
    public void recordRule(String actor, Result result, String ruleUid, String period, Long rows) {
        write(actor, "splunk_rule_search_" + result.name().toLowerCase(Locale.ROOT) + " rule=" + ruleUid + " period="
                + period + (rows == null ? "" : " rows=" + rows));
    }

    private void write(String actor, String action) {
        // Changes no value: it exists for the audit row of its trigger.
        audited.inTransaction(actor, action, db -> db.execute(
                "update splunk_setting set setting_id = setting_id where setting_id = 'splunk'"));
    }
}
