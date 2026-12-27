package com.securityexpert.nexus.ui2.persistence.splunk;

/** Who asked Splunk for the traffic of which rule, kept in the audit log like {@link SplunkSearchLog}: never a row. */
public interface SplunkRuleSearchLog {

    /**
     * {@code ruleUid} is the stored rule's UID, {@code -} when the rule has none that is searched; {@code period} is written
     * by the server's code; {@code rows} is null when there are none to count.
     */
    void recordRule(String actor, SplunkSearchLog.Result result, String ruleUid, String period, Long rows);
}
