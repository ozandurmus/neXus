package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerKillSwitchSummarizer.Summary;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.Projection;
import java.time.Instant;
import java.util.List;
import java.util.Map;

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
 * @param receiver              the direct syslog receiver; {@code null} = the server cannot read it (UNKNOWN, never "not listening")
 * @param degradedLookbackDays  the DEGRADED lookback in days the source liveness was read with (operator setting, V389; the
 *                              shipped 7 when the setting could not be read); the wire name of the per-source flag stays
 *                              {@code degradedLast7d} on the source status record, only the number is live
 * @param degradedLookbackLimitedByRetention the stored lookback is longer than the counter retention that is kept, so the read
 *                              was cut to {@code degradedLookbackDays}; the screen says "lookback limited by counter retention"
 * @param degradedLookbackSettingUnreadable the stored setting could not be read and the shipped 7 days apply
 * @param silentTrial           counts of the silent publish trial, the same masked and unmasked; {@code null} = not known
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
        Traffic traffic,
        Receiver receiver,
        DecisionOutcomes decisionOutcomes,
        int degradedLookbackDays,
        boolean degradedLookbackLimitedByRetention,
        boolean degradedLookbackSettingUnreadable,
        List<EventTriggerStatusSource.ManagerOption> managerOptions,
        PolicyPublishTrialRepository.Summary silentTrial) {

    public EventTriggerStatusResponse {
        sources = sources == null ? List.of() : List.copyOf(sources);
        managerOptions = managerOptions == null ? List.of() : List.copyOf(managerOptions);
    }

    /** With the shipped 7-day DEGRADED lookback (a caller that predates V389). */
    public EventTriggerStatusResponse(
            boolean masked, Instant generatedAt, Summary killSwitch, boolean sourceStatusAvailable,
            boolean eventSourceConfigured, String emptyStateMessage, String fallbackMessage, List<SourceRow> sources,
            int sourcesMore, Projection projection, int unitsMore, Traffic traffic, Receiver receiver,
            DecisionOutcomes decisionOutcomes) {
        this(masked, generatedAt, killSwitch, sourceStatusAvailable, eventSourceConfigured, emptyStateMessage,
                fallbackMessage, sources, sourcesMore, projection, unitsMore, traffic, receiver, decisionOutcomes, 7, false, false,
                List.of(), null);
    }

    /** Without decision counts (not measured). */
    public EventTriggerStatusResponse(
            boolean masked, Instant generatedAt, Summary killSwitch, boolean sourceStatusAvailable,
            boolean eventSourceConfigured, String emptyStateMessage, String fallbackMessage, List<SourceRow> sources,
            int sourcesMore, Projection projection, int unitsMore, Traffic traffic, Receiver receiver) {
        this(masked, generatedAt, killSwitch, sourceStatusAvailable, eventSourceConfigured, emptyStateMessage,
                fallbackMessage, sources, sourcesMore, projection, unitsMore, traffic, receiver, null, 7, false, false, List.of(), null);
    }

    /**
     * Events per submit-decision outcome (SUBMIT, DEFERRED_BACKUP_WINDOW, DEFERRED_WINDOW_GUARD, DEFERRED_SOURCE_BUSY,
     * DEBOUNCED) in the last 24 hours, counted in memory since {@code countedSince} (restarts with the pod). Counts only; no
     * event, unit or source identity. {@code null} on the response = not measured, never zero.
     */
    public record DecisionOutcomes(Instant countedSince, Map<String, Long> last24h) {
        public DecisionOutcomes {
            last24h = last24h == null ? Map.of() : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(last24h));
        }
    }

    /**
     * One enrolled event source; {@code sourceRef} is the opaque id, or a keyed token when masked. {@code livenessWindowNote} names
     * the liveness window in use and the age of the evidence it was measured against ("No heartbeat for 20 min, window 15 min");
     * {@code null} when no window applies to the source.
     *
     * <p>{@code outcomeWindow}: the stored hourly counters of the whole DEGRADED lookback summed per closed receiver outcome word
     * ({@link EventTriggerStatusSource.OutcomeWindow}); {@code null} = not measured (the counter store is not wired or could not be
     * read), which is UNKNOWN and never zeros. It carries counts and words only, so the masked view sees it unchanged. The newest
     * hour can be short by the last flush interval (30 seconds, {@code EventIntakeCounterFlusher}).</p>
     */
    public record SourceRow(
            String sourceRef,
            String vendor,
            String transport,
            String livenessState,
            boolean livenessHealthy,
            Instant lastEventAt,
            Instant lastHeartbeatAt,
            String domainLabel,
            Map<String, Long> countsSinceStart,
            Long eventsStoredTotal24h,
            Scope scope,
            String livenessWindowNote,
            EventTriggerStatusSource.OutcomeWindow outcomeWindow,
            Instant lastReceivedAt,
            Trigger trigger) {

        /** A source row whose policy side is not known. */
        public SourceRow(
                String sourceRef,
                String vendor,
                String transport,
                String livenessState,
                boolean livenessHealthy,
                Instant lastEventAt,
                Instant lastHeartbeatAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                Long eventsStoredTotal24h,
                Scope scope,
                String livenessWindowNote,
                EventTriggerStatusSource.OutcomeWindow outcomeWindow,
                Instant lastReceivedAt) {
            this(sourceRef, vendor, transport, livenessState, livenessHealthy, lastEventAt, lastHeartbeatAt, domainLabel,
                    countsSinceStart, eventsStoredTotal24h, scope, livenessWindowNote, outcomeWindow, lastReceivedAt, null);
        }

        /** A source row without a received-frame time. */
        public SourceRow(
                String sourceRef,
                String vendor,
                String transport,
                String livenessState,
                boolean livenessHealthy,
                Instant lastEventAt,
                Instant lastHeartbeatAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                Long eventsStoredTotal24h,
                Scope scope,
                String livenessWindowNote,
                EventTriggerStatusSource.OutcomeWindow outcomeWindow) {
            this(sourceRef, vendor, transport, livenessState, livenessHealthy, lastEventAt, lastHeartbeatAt, domainLabel,
                    countsSinceStart, eventsStoredTotal24h, scope, livenessWindowNote, outcomeWindow, null);
        }

        /** A source row without an outcome window (not measured). */
        public SourceRow(
                String sourceRef,
                String vendor,
                String transport,
                String livenessState,
                boolean livenessHealthy,
                Instant lastEventAt,
                Instant lastHeartbeatAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                Long eventsStoredTotal24h,
                Scope scope,
                String livenessWindowNote) {
            this(sourceRef, vendor, transport, livenessState, livenessHealthy, lastEventAt, lastHeartbeatAt, domainLabel,
                    countsSinceStart, eventsStoredTotal24h, scope, livenessWindowNote, null);
        }

        /** A source row without a liveness window note. */
        public SourceRow(
                String sourceRef,
                String vendor,
                String transport,
                String livenessState,
                boolean livenessHealthy,
                Instant lastEventAt,
                Instant lastHeartbeatAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                Long eventsStoredTotal24h,
                Scope scope) {
            this(sourceRef, vendor, transport, livenessState, livenessHealthy, lastEventAt, lastHeartbeatAt, domainLabel,
                    countsSinceStart, eventsStoredTotal24h, scope, null);
        }

        /** A source row without durable evidence (no durable store behind the status). */
        public SourceRow(
                String sourceRef,
                String vendor,
                String transport,
                String livenessState,
                boolean livenessHealthy,
                Instant lastEventAt,
                Instant lastHeartbeatAt,
                String domainLabel,
                Map<String, Long> countsSinceStart) {
            this(sourceRef, vendor, transport, livenessState, livenessHealthy, lastEventAt, lastHeartbeatAt, domainLabel,
                    countsSinceStart, null, null, null);
        }
    }

    /**
     * The policy side of one source: what its events re-read ({@code binding} null = not bound) and the newest read one of them
     * started ({@code latestRead} null = none). Names and references are projected for the masked view; {@code null} on the row
     * = not known.
     */
    public record Trigger(EventTriggerStatusSource.Binding binding, EventTriggerStatusSource.TriggeredRead latestRead) {
    }

    /**
     * The per-source debounce scope read from the durable store. {@code state} is IDLE, DEBOUNCING or UNKNOWN; {@code reason} is a
     * closed word: why the store could not be read (UNKNOWN), else why the last change started no read, else null. {@code note}
     * says when a scope starts a read.
     */
    public record Scope(String state, Instant triggerDueAt, Instant maxDueAt, String note, String reason) {
    }

    /** A listener setting: {@code transport} is UDP, TCP or null (not set); a null transport has a null port. */
    public record ListenerSetting(String transport, Integer port) {
    }

    /**
     * The direct syslog receiver. {@code problem} is NONE, NOT_CONFIGURED, BIND_FAILED or DEDUPE_KEY_MISSING; {@code warnings}
     * holds PRIVILEGED_PORT for a configured port below 1024 (a warning, never a refusal); {@code mayWrite} is decided by the same
     * check the write routes make, so a client never reads a role token.
     */
    public record Receiver(
            ListenerSetting configured,
            ListenerSetting effective,
            boolean listening,
            String problem,
            List<String> warnings,
            boolean mayWrite) {
        public Receiver {
            warnings = warnings == null ? List.of() : List.copyOf(warnings);
        }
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
