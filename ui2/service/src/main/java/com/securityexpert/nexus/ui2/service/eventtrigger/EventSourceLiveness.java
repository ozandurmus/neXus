package com.securityexpert.nexus.ui2.service.eventtrigger;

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

    /** A relay heartbeat older than this is missed (§7.1). */
    public static final Duration HEARTBEAT_WINDOW = Duration.ofMinutes(15);

    /** A persistent TLS source with no open session for longer than this is disconnected (§7.1). */
    public static final Duration RECONNECT_GRACE = Duration.ofMinutes(5);

    private EventSourceLiveness() {
    }

    public static String derive(SourceStatus source, Instant now) {
        Objects.requireNonNull(source, "source");
        Objects.requireNonNull(now, "now");
        if (source.transport() == null) {
            return "UNKNOWN";
        }
        String base = switch (source.transport()) {
            case TLS_MUTUAL -> persistentTls(source, now);
            case RELAY_HTTPS, TLS_SERVER_ONLY, UDP_LEGACY -> relayOrPassive(source, now);
            case TCP_PLAIN_REJECTED -> "UNKNOWN";
        };
        boolean degradable = "CONNECTED".equals(base) || "HEARTBEAT_OK".equals(base)
                || "PASSIVE_NO_HEARTBEAT".equals(base);
        if (degradable && Boolean.TRUE.equals(source.degradedLast7d())) {
            return "DEGRADED";
        }
        return base;
    }

    private static String persistentTls(SourceStatus source, Instant now) {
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
        return without.compareTo(RECONNECT_GRACE) > 0 ? "DISCONNECTED" : "UNKNOWN";
    }

    private static String relayOrPassive(SourceStatus source, Instant now) {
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
        return age.compareTo(HEARTBEAT_WINDOW) > 0 ? "HEARTBEAT_STALE" : "HEARTBEAT_OK";
    }
}
