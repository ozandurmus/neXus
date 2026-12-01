package com.securityexpert.nexus.ui2.service.eventintake.liveness;

/**
 * Closed set of transport and pipeline liveness states for an enrolled (or unenrolled)
 * policy-change event source.
 *
 * <p>Decoupled from policy-change activity silence ({@code NO_CHANGE_EVENTS_N_DAYS}) per
 * {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7.1–§7.2 and
 * {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q4.
 */
public enum EventPipelineLivenessState {
    /** Persistent {@code TLS_MUTUAL} source with an active session (or within reconnect grace). */
    CONNECTED,
    /** Relay ({@code RELAY_HTTPS} or syslog relay) whose canary heartbeat is within threshold. */
    HEARTBEAT_OK,
    /** Persistent {@code TLS_MUTUAL} source with zero open sessions past reconnect grace. */
    DISCONNECTED,
    /** Relay missed its heartbeat window, or linked CP MDS Log Exporter is stopped/stale/unreadable. */
    HEARTBEAT_STALE,
    /** One-shot webhook or {@code UDP_LEGACY} source with no heartbeat configured. */
    PASSIVE_NO_HEARTBEAT,
    /** Any 7-day degradation counter (flood fuse, drops, identity problems, missed events) is non-zero. */
    DEGRADED,
    /** No {@code event_source} is enrolled for this unit; covered by scheduled collection only. */
    NOT_ENROLLED;

    /**
     * Returns {@code true} only for states that actively confirm live pipeline health
     * ({@link #CONNECTED} or {@link #HEARTBEAT_OK}).
     */
    public boolean isHealthy() {
        return this == CONNECTED || this == HEARTBEAT_OK;
    }
}
