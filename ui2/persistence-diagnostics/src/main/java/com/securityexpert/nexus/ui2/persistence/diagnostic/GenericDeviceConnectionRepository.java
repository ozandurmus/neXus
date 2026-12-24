package com.securityexpert.nexus.ui2.persistence.diagnostic;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;

/**
 * The connection state of the Generic Devices (V438). The general worker picks the next due device, checks it and records
 * the closed result; the service reads the state and queues a manual check.
 */
public interface GenericDeviceConnectionRepository {

    /** How often a device is checked without anyone asking. */
    java.time.Duration INTERVAL = java.time.Duration.ofHours(1);
    /** Failed checks in a row that turn a device to {@link State#NOT_REACHABLE}. */
    int FAILURES_FOR_NOT_REACHABLE = 2;

    /** The closed result codes of one check. */
    enum Result { REACHABLE, NO_ROUTE_OR_REFUSED, NO_TLS_ANSWER, CERTIFICATE_CHANGED, NO_SSH_BANNER, TIMEOUT }

    enum State { UNKNOWN, REACHABLE, NOT_REACHABLE }

    /** One device's state as of its last check. */
    record Connection(String deviceId, Instant lastCheckedAt, Result lastResult, int consecutiveFailures, State state,
            Instant stateChangedAt) {
    }

    /** A device due for a check: where to connect, and the database time it was picked (the check's time). */
    record Due(String deviceId, String vendorHint, String addressRef, String transportKind, Instant pickedAt) {
        @Override public String toString() {
            return "Due[deviceId=" + deviceId + ", vendorHint=" + vendorHint + ", addressRef=<redacted>]";
        }
    }

    /**
     * The state after one more result: a good result is REACHABLE at once; {@value #FAILURES_FOR_NOT_REACHABLE} failures in
     * a row are NOT_REACHABLE; a single failure keeps the state the device had.
     */
    static Connection next(Optional<Connection> previous, String deviceId, Result result, Instant at) {
        boolean good = result == Result.REACHABLE;
        int failures = good ? 0 : previous.map(Connection::consecutiveFailures).orElse(0) + 1;
        State before = previous.map(Connection::state).orElse(State.UNKNOWN);
        State state = good ? State.REACHABLE : failures >= FAILURES_FOR_NOT_REACHABLE ? State.NOT_REACHABLE : before;
        Instant changed = previous.isPresent() && state == before ? previous.get().stateChangedAt() : at;
        return new Connection(deviceId, at, result, failures, state, changed);
    }

    /**
     * The one enabled Generic Device to check now: a manual request newer than its last check first, then a device never
     * checked, then the one checked longest ago and at least {@link #INTERVAL} ago.
     */
    Optional<Due> nextDue();

    void record(String deviceId, Result result, Instant checkedAt);

    /** Every checked device's state, by device id. */
    Map<String, Connection> connections();

    /** The device ids with a manual check asked for and not yet answered. */
    java.util.Set<String> pendingRequests();

    /** Queues a manual check (audited); false when one is already waiting. */
    boolean requestCheck(String deviceId, String actorFingerprint, String actionId);
}
