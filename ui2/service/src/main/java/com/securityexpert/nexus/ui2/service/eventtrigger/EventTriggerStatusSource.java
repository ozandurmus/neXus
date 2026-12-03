package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import java.time.Instant;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * What the operator status view reads from the event pipeline: the enrolled event sources, the per-unit activity
 * and the traffic counters ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7).
 *
 * <p>The default is {@link #none()}: no event source is configured. The webhook route, the TLS listener and the
 * unit scope store are not wired yet; each of them supplies its part by implementing this interface. Every method
 * is read-only, and an implementation reports a fact it cannot prove as {@code null} / empty, never as a healthy
 * value.</p>
 */
public interface EventTriggerStatusSource {

    /** Enrolled event sources; empty when none is configured. */
    List<SourceStatus> sources();

    /** Per-unit change-event activity (Domain / device group / device / cluster); empty when none is tracked. */
    List<UnitActivity> units();

    /** Traffic counters; empty when no counter source exists, which is "not measured", never zero. */
    Optional<TrafficCounters> traffic();

    /** No event source configured, nothing tracked, no counters. */
    static EventTriggerStatusSource none() {
        return new EventTriggerStatusSource() {
            @Override
            public List<SourceStatus> sources() {
                return List.of();
            }

            @Override
            public List<UnitActivity> units() {
                return List.of();
            }

            @Override
            public Optional<TrafficCounters> traffic() {
                return Optional.empty();
            }
        };
    }

    /** Linked Check Point MDS Log Exporter health, when it is monitored (design §7.1 CONNECTED / HEARTBEAT_STALE). */
    enum ExporterHealth {
        NOT_MONITORED,
        OK,
        /** Stopped, stale or unreadable. */
        UNHEALTHY
    }

    /**
     * The facts of one enrolled event source; the liveness state is derived from them
     * ({@link EventSourceLiveness#derive}), never supplied.
     *
     * @param sourceId           opaque enrolled event source id (never a key, pin or address)
     * @param openSessions       open authenticated sessions of a persistent TLS source; {@code null} = unknown
     * @param noSessionSince     since when a persistent TLS source has had no open session; {@code null} = unknown
     * @param heartbeatConfigured whether the source is expected to send a canary heartbeat
     * @param lastHeartbeatAt    newest heartbeat received; {@code null} = none received
     * @param degradedLast7d     dropped or unmatched frames in the last 7 days; {@code null} = not measured
     * @param lastEventAt        newest policy-install event received from this source; {@code null} = none
     */
    record SourceStatus(
            String sourceId,
            String vendor,
            Transport transport,
            Integer openSessions,
            Instant noSessionSince,
            boolean heartbeatConfigured,
            Instant lastHeartbeatAt,
            ExporterHealth exporterHealth,
            Boolean degradedLast7d,
            Instant lastEventAt) {

        public SourceStatus {
            Objects.requireNonNull(sourceId, "sourceId");
            Objects.requireNonNull(exporterHealth, "exporterHealth");
        }
    }

    /**
     * Traffic the listener did not turn into an event, counted since {@code countedSince} (the counters live in
     * memory and restart with the process). Unenrolled traffic is counted by address class only; no address is kept.
     */
    record TrafficCounters(
            Instant countedSince,
            long unenrolledRfc1918,
            long unenrolledOtherIpv4,
            long unenrolledIpv6,
            long refusedRateLimited,
            long refusedQueueFull,
            long refusedFloodFuse) {

        public TrafficCounters {
            Objects.requireNonNull(countedSince, "countedSince");
        }
    }
}
