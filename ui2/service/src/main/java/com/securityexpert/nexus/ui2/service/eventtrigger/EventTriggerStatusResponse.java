package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitchSummarizer.Summary;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.Projection;
import java.time.Instant;
import java.util.List;

/**
 * Body of {@code GET /api/v2/event-trigger/status}: the read-only operator view of the policy-change event trigger
 * ({@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} §7). When {@code masked} is true every unit and source
 * name in it was projected before it was built; the response carries no address, emitter key or key id.
 *
 * @param sourceStatusAvailable false when the event source status could not be read: the view then says UNKNOWN and
 *                              makes no claim about whether a source is configured
 * @param emptyStateMessage     non-null only when the status was read and no event source is configured
 * @param sources               enrolled event sources (capped); {@code sourcesMore} are left out
 * @param projection            unit rows (capped) with per-vendor coverage counted over all units; {@code unitsMore}
 *                              rows are left out
 * @param traffic               {@code null} = traffic counters are not measured
 */
public record EventTriggerStatusResponse(
        boolean masked,
        Instant generatedAt,
        Summary killSwitch,
        boolean sourceStatusAvailable,
        boolean eventSourceConfigured,
        String emptyStateMessage,
        String fallbackMessage,
        List<SourceRow> sources,
        int sourcesMore,
        Projection projection,
        int unitsMore,
        Traffic traffic) {

    public EventTriggerStatusResponse {
        sources = sources == null ? List.of() : List.copyOf(sources);
    }

    /** One enrolled event source; {@code sourceRef} is the opaque id, or a keyed token when masked. */
    public record SourceRow(
            String sourceRef,
            String vendor,
            String transport,
            String livenessState,
            boolean livenessHealthy,
            Instant lastEventAt,
            Instant lastHeartbeatAt) {
    }

    /** Counters of traffic that did not become an event, since {@code countedSince} (in memory, restarts with the pod). */
    public record Traffic(
            Instant countedSince,
            long unenrolledRfc1918,
            long unenrolledOtherIpv4,
            long unenrolledIpv6,
            long refusedRateLimited,
            long refusedQueueFull,
            long refusedFloodFuse) {
    }
}
