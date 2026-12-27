package com.securityexpert.nexus.ui2.persistence.splunk;

/**
 * Who asked Splunk a free search, kept in the audit log on the connection row: one row before the search is sent and one
 * with its end. A row holds the actor, the time, the period, the length of the search and the result, never its text.
 */
public interface SplunkSearchLog {

    /** {@code PARTIAL}: rows came, but not provably all of them. {@code REFUSED}: the search was not sent. */
    enum Result {
        STARTED, DONE, PARTIAL, FAILED, CANCELLED, REFUSED
    }

    /** {@code period} is written by the server's code; {@code rows} is null when there are none to count. */
    void record(String actor, Result result, String period, int searchLength, Long rows);
}
