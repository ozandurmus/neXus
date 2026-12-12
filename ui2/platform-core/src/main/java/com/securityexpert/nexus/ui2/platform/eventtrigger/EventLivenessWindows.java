package com.securityexpert.nexus.ui2.platform.eventtrigger;

import java.time.Duration;

/**
 * The windows that decide an event source's liveness state: how old a relay heartbeat may be before the source is
 * {@code HEARTBEAT_STALE}, how long a persistent TLS source may be without an open session before it is
 * {@code DISCONNECTED}, and how many days back dropped or unmatched frames still make it {@code DEGRADED}
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7.1). They are operator settings
 * ({@code event_trigger_silence_setting}, PO rule 2026-12-02 01:00 "configurable, not constant"); this class is the one
 * place for the shipped numbers (the default of every classifier and the value that applies while no operator has stored
 * another or the setting cannot be read) and for the engineering ranges the setting accepts.
 *
 * @param heartbeatMinutes      a heartbeat up to this age is {@code HEARTBEAT_OK}; older is {@code HEARTBEAT_STALE}
 * @param reconnectGraceMinutes no open session for up to this long is still inside the grace; longer is {@code DISCONNECTED}
 * @param degradedLookbackDays  dropped or unmatched frames in the stored hourly counters of this many days make a source
 *                              {@code DEGRADED} (V389); the status read clamps it to the effective counter retention
 */
public record EventLivenessWindows(int heartbeatMinutes, int reconnectGraceMinutes, int degradedLookbackDays) {

    /** Shipped relay heartbeat window (design §7.1: "&lt;= 15 min"). */
    public static final int SHIPPED_HEARTBEAT_MINUTES = 15;
    public static final int MIN_HEARTBEAT_MINUTES = 2;
    public static final int MAX_HEARTBEAT_MINUTES = 120;

    /** Shipped reconnect grace (design §7.1: "&gt; 5 min"). */
    public static final int SHIPPED_GRACE_MINUTES = 5;
    public static final int MIN_GRACE_MINUTES = 1;
    public static final int MAX_GRACE_MINUTES = 60;

    /** Shipped DEGRADED lookback (design §7.1: "last 7 days"). */
    public static final int SHIPPED_DEGRADED_LOOKBACK_DAYS = 7;
    public static final int MIN_DEGRADED_LOOKBACK_DAYS = 1;
    /** The smallest counter retention the retention setting accepts (14): the lookback never reaches past the counters that are kept. */
    public static final int MAX_DEGRADED_LOOKBACK_DAYS = 14;

    /** Today's behaviour: 15 minutes, 5 minutes and 7 days. */
    public static final EventLivenessWindows SHIPPED =
            new EventLivenessWindows(SHIPPED_HEARTBEAT_MINUTES, SHIPPED_GRACE_MINUTES, SHIPPED_DEGRADED_LOOKBACK_DAYS);

    public EventLivenessWindows {
        if (!heartbeatInRange(heartbeatMinutes)) {
            throw new IllegalArgumentException("heartbeatMinutes out of range");
        }
        if (!graceInRange(reconnectGraceMinutes)) {
            throw new IllegalArgumentException("reconnectGraceMinutes out of range");
        }
        if (!degradedLookbackInRange(degradedLookbackDays)) {
            throw new IllegalArgumentException("degradedLookbackDays out of range");
        }
    }

    /** The two liveness windows with the shipped DEGRADED lookback. */
    public EventLivenessWindows(int heartbeatMinutes, int reconnectGraceMinutes) {
        this(heartbeatMinutes, reconnectGraceMinutes, SHIPPED_DEGRADED_LOOKBACK_DAYS);
    }

    public static boolean heartbeatInRange(int minutes) {
        return minutes >= MIN_HEARTBEAT_MINUTES && minutes <= MAX_HEARTBEAT_MINUTES;
    }

    public static boolean graceInRange(int minutes) {
        return minutes >= MIN_GRACE_MINUTES && minutes <= MAX_GRACE_MINUTES;
    }

    public static boolean degradedLookbackInRange(int days) {
        return days >= MIN_DEGRADED_LOOKBACK_DAYS && days <= MAX_DEGRADED_LOOKBACK_DAYS;
    }

    public Duration heartbeat() {
        return Duration.ofMinutes(heartbeatMinutes);
    }

    public Duration reconnectGrace() {
        return Duration.ofMinutes(reconnectGraceMinutes);
    }

    public Duration degradedLookback() {
        return Duration.ofDays(degradedLookbackDays);
    }
}
