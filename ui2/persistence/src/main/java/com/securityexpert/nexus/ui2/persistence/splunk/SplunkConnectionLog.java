package com.securityexpert.nexus.ui2.persistence.splunk;

import java.time.Instant;
import java.util.Optional;

/**
 * What happened to the Splunk connection, kept in the audit log as for Tufin: each event is one audit row on the
 * connection row, with its actor and time, and the action id says what happened. No event carries an address, a user name
 * or a token.
 */
public interface SplunkConnectionLog {

    /** {@code CONNECTION_CHANGED}: address, token, user or accepted certificate changed, so an earlier test proves nothing now. */
    enum Event {
        CONNECTION_CHANGED, WORKING, WORKING_OTHER_USER, LOGIN_REFUSED, NO_PERMISSION, UNREACHABLE, TLS_REFUSED,
        UNEXPECTED_ANSWER, CERTIFICATE_NOT_ACCEPTED, CERTIFICATE_CHANGED
    }

    record Entry(Event event, Instant at) {
    }

    /** Nothing is written when there is no connection row. */
    void record(String actor, Event event);

    Optional<Entry> latest();

    /** When Splunk last refused the token, whatever happened after. */
    Optional<Instant> latestRefusal();
}
