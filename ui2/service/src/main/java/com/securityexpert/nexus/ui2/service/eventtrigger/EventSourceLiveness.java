package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventLivenessWindows;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.ExporterHealth;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerStatusSource.SourceStatus;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;

/**
 * Derives the pipeline liveness state of one event source from its facts
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7.1; PO record 2026-11-26 Q4).
 *
 * <p>The closed states are {@code CONNECTED}, {@code HEARTBEAT_OK}, {@code DISCONNECTED}, {@code HEARTBEAT_STALE},
 * {@code PASSIVE_NO_HEARTBEAT}, {@code DEGRADED} and {@code UNKNOWN}. A fact that cannot be proven (missing
 * session count, a heartbeat dated in the future, a source inside its reconnect grace) gives {@code UNKNOWN}, which
 * is never healthy. A missed or never-received heartbeat is {@code HEARTBEAT_STALE}, never {@code HEARTBEAT_OK}.
 * {@code DEGRADED} overrides a healthy or passive state only when drops were observed; a source whose drop counters
 * are not measured keeps the state its transport proves.</p>
 */
public final class EventSourceLiveness {

    /** The shipped window: a relay heartbeat older than this is missed (§7.1). The default of the operator setting (V386). */
    public static final Duration HEARTBEAT_WINDOW = EventLivenessWindows.SHIPPED.heartbeat();

    /** The shipped grace: a persistent TLS source with no open session for longer than this is disconnected (§7.1). The default of the operator setting (V386). */
    public static final Duration RECONNECT_GRACE = EventLivenessWindows.SHIPPED.reconnectGrace();

    /** The sentence ending of a note whose window is the shipped default because the stored setting could not be read. */
    public static final String SETTING_UNREADABLE_NOTE = "default in use (setting unreadable)";

    private EventSourceLiveness() {
    }

    public static String derive(SourceStatus source, Instant now) {
        return derive(source, now, EventLivenessWindows.SHIPPED);
    }

    /** The liveness state at {@code now} with the operator's liveness windows. */
    public static String derive(SourceStatus source, Instant now, EventLivenessWindows windows) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(windows, "windows");
        if (source.transport() == null) {
            return "UNKNOWN";
        }
        String base = switch (source.transport()) {
            case TLS_MUTUAL -> persistentTls(source, now, windows);
            case RELAY_HTTPS, TLS_SERVER_ONLY, UDP_LEGACY -> relayOrPassive(source, now, windows);
            case TCP_PLAIN_REJECTED -> "UNKNOWN";
        };
        boolean degradable = "CONNECTED".equals(base) || "HEARTBEAT_OK".equals(base)
                || "PASSIVE_NO_HEARTBEAT".equals(base);
        if (degradable && Boolean.TRUE.equals(source.degradedLast7d())) {
            return "DEGRADED";
        }
        return base;
    }

    private static String persistentTls(SourceStatus source, Instant now, EventLivenessWindows windows) {
        Integer sessions = source.openSessions();
        if (sessions == null || sessions < 0) {
            return "UNKNOWN";
        }
        if (sessions >= 1) {
            return source.exporterHealth() == ExporterHealth.UNHEALTHY ? "HEARTBEAT_STALE" : "CONNECTED";
        }
        if (source.noSessionSince() == null) {
            return "UNKNOWN";
        }
        Duration without = Duration.between(source.noSessionSince(), now);
        if (without.isNegative()) {
            return "UNKNOWN";
        }
        return without.compareTo(windows.reconnectGrace()) > 0 ? "DISCONNECTED" : "UNKNOWN";
    }

    private static String relayOrPassive(SourceStatus source, Instant now, EventLivenessWindows windows) {
        if (source.exporterHealth() == ExporterHealth.UNHEALTHY) {
            return "HEARTBEAT_STALE";
        }
        if (!source.heartbeatConfigured()) {
            return "PASSIVE_NO_HEARTBEAT";
        }
        if (source.lastHeartbeatAt() == null) {
            return "HEARTBEAT_STALE";
        }
        Duration age = Duration.between(source.lastHeartbeatAt(), now);
        if (age.isNegative()) {
            return "UNKNOWN";
        }
        return age.compareTo(windows.heartbeat()) > 0 ? "HEARTBEAT_STALE" : "HEARTBEAT_OK";
    }

    /**
     * The sentence that names the number which decided (or bounds) the state of one source, so the operator sees which window
     * applied: "No heartbeat for 20 min, window 15 min", "Last heartbeat 3 min ago, window 15 min", "No session for 7 min,
     * reconnect grace 5 min". Every age is the age of the evidence at {@code now}. {@code null} when no window applies (a source
     * without a heartbeat, an unknown transport, a heartbeat dated in the future, an open session). {@code settingUnreadable} appends
     * that the shipped default is in use.
     */
    public static String windowNote(SourceStatus source, Instant now, EventLivenessWindows windows, boolean settingUnreadable) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(now, "now");
        Objects.requireNonNull(windows, "windows");
        if (source.transport() == null) {
            return null;
        }
        String note = switch (source.transport()) {
            case TLS_MUTUAL -> graceNote(source, now, windows);
            case RELAY_HTTPS, TLS_SERVER_ONLY, UDP_LEGACY -> heartbeatNote(source, now, windows);
            case TCP_PLAIN_REJECTED -> null;
        };
        return note == null || !settingUnreadable ? note : note + "; " + SETTING_UNREADABLE_NOTE;
    }

    private static String graceNote(SourceStatus source, Instant now, EventLivenessWindows windows) {
        Integer sessions = source.openSessions();
        if (sessions == null || sessions != 0 || source.noSessionSince() == null) {
            return null;
        }
        Duration without = Duration.between(source.noSessionSince(), now);
        if (without.isNegative()) {
            return null;
        }
        return "No session for " + without.toMinutes() + " min, reconnect grace " + windows.reconnectGraceMinutes() + " min";
    }

    private static String heartbeatNote(SourceStatus source, Instant now, EventLivenessWindows windows) {
        if (!source.heartbeatConfigured()) {
            return null;
        }
        if (source.lastHeartbeatAt() == null) {
            return "No heartbeat received, window " + windows.heartbeatMinutes() + " min";
        }
        Duration age = Duration.between(source.lastHeartbeatAt(), now);
        if (age.isNegative()) {
            return null;
        }
        return (age.compareTo(windows.heartbeat()) > 0
                ? "No heartbeat for " + age.toMinutes() + " min"
                : "Last heartbeat " + age.toMinutes() + " min ago")
                + ", window " + windows.heartbeatMinutes() + " min";
    }
}
