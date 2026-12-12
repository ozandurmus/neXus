package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Duration;

/**
 * The two windows that decide an event source's liveness state: how old a relay heartbeat may be before the source is
 * {@code HEARTBEAT_STALE}, and how long a persistent TLS source may be without an open session before it is
 * {@code DISCONNECTED} ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7.1). They are operator settings
 * ({@code event_trigger_silence_setting}, PO rule 2026-12-02 01:00 "configurable, not constant"); this class is the one
 * place for the shipped numbers (the default of every classifier and the value that applies while no operator has stored
 * another or the setting cannot be read) and for the engineering ranges the setting accepts.
 *
 * @param heartbeatMinutes      a heartbeat up to this age is {@code HEARTBEAT_OK}; older is {@code HEARTBEAT_STALE}
 * @param reconnectGraceMinutes no open session for up to this long is still inside the grace; longer is {@code DISCONNECTED}
 */
public record EventLivenessWindows(int heartbeatMinutes, int reconnectGraceMinutes) {

    /** Shipped relay heartbeat window (design §7.1: "&lt;= 15 min"). */
    public static final int SHIPPED_HEARTBEAT_MINUTES = 15;
    public static final int MIN_HEARTBEAT_MINUTES = 2;
    public static final int MAX_HEARTBEAT_MINUTES = 120;

    /** Shipped reconnect grace (design §7.1: "&gt; 5 min"). */
    public static final int SHIPPED_GRACE_MINUTES = 5;
    public static final int MIN_GRACE_MINUTES = 1;
    public static final int MAX_GRACE_MINUTES = 60;

    /** Today's behaviour: 15 minutes and 5 minutes. */
    public static final EventLivenessWindows SHIPPED =
            new EventLivenessWindows(SHIPPED_HEARTBEAT_MINUTES, SHIPPED_GRACE_MINUTES);

    public EventLivenessWindows {
        if (!heartbeatInRange(heartbeatMinutes)) {
            throw new IllegalArgumentException("heartbeatMinutes out of range");
        }
        if (!graceInRange(reconnectGraceMinutes)) {
            throw new IllegalArgumentException("reconnectGraceMinutes out of range");
        }
    }

    public static boolean heartbeatInRange(int minutes) {
        return minutes >= MIN_HEARTBEAT_MINUTES && minutes <= MAX_HEARTBEAT_MINUTES;
    }

    public static boolean graceInRange(int minutes) {
        return minutes >= MIN_GRACE_MINUTES && minutes <= MAX_GRACE_MINUTES;
    }

    public Duration heartbeat() {
        return Duration.ofMinutes(heartbeatMinutes);
    }

    public Duration reconnectGrace() {
        return Duration.ofMinutes(reconnectGraceMinutes);
    }
}
