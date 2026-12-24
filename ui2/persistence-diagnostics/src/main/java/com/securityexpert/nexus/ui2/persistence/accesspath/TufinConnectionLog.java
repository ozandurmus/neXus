package com.securityexpert.nexus.ui2.persistence.accesspath;

import java.time.Instant;
import java.util.Optional;

/**
 * What happened to the Tufin connection, kept in the audit log: each event is one audit row on the connection row, with its
 * actor and time, and the action id says what happened. V422 has no column for a test result and needs none. No event
 * carries an address, a user name or a password.
 */
public interface TufinConnectionLog {

    /** {@code CONNECTION_CHANGED}: address, login or accepted certificate changed, so an earlier test proves nothing now. */
    enum Event {
        CONNECTION_CHANGED, WORKING, LOGIN_REFUSED, NO_PERMISSION, UNREACHABLE, TLS_REFUSED, UNEXPECTED_ANSWER,
        CERTIFICATE_NOT_ACCEPTED, CERTIFICATE_CHANGED
    }

    record Entry(Event event, Instant at) {
    }

    /** Nothing is written when there is no connection row. */
    void record(String actor, Event event);

    Optional<Entry> latest();
}
