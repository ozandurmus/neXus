package com.securityexpert.nexus.ui2.service.eventtrigger;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerOperatorProjection.UnitActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.binding.EventSourceProfile.Transport;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyPublishTrialRepository;
import java.time.Instant;
import java.util.List;
import java.util.Map;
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

    /**
     * The direct syslog receiver of this pod: the configured and the effective listener setting, whether it listens and the
     * one problem word. {@code null} (the default) = the receiver state cannot be read, which is UNKNOWN and never
     * "not listening".
     */
    default ReceiverState receiver() {
        return null;
    }

    /**
     * What the policy side holds per enrolled source id. {@code null} (the default) = it cannot be read, which is UNKNOWN and
     * never "not bound" or "no read".
     */
    default Map<String, TriggerFacts> triggerFacts() {
        return null;
    }

    /**
     * Counts of the silent publish trial (PO 2026-12-28): numbers and closed reason words only, no id. {@code null} (the
     * default) = it cannot be read, which is UNKNOWN and never zero.
     */
    default PolicyPublishTrialRepository.Summary silentTrial() {
        return null;
    }

    /** The management servers a source may be bound to; empty when none is enrolled or they cannot be read. */
    default List<ManagerOption> managerOptions() {
        return List.of();
    }

    /**
     * @param binding      the manager (and domain) the source's events re-read; {@code null} = not bound
     * @param submitReason closed word: why the last change started no read; {@code null} = none stored
     * @param latestRead   the newest read an event of the source started; {@code null} = none yet
     */
    record TriggerFacts(Binding binding, String submitReason, TriggeredRead latestRead) {
    }

    /** {@code domainRef} null = the whole manager (changed domains only); a name is null when it is no longer listed. */
    record Binding(String managerDeviceId, String managerName, String domainRef, String domainName) {
    }

    /** One event-triggered job: its id, its job state word and when it was made. */
    record TriggeredRead(String jobId, String state, Instant submittedAt) {
    }

    record ManagerOption(String managerDeviceId, String name, List<DomainOption> domains) {
    }

    record DomainOption(String domainRef, String name) {
    }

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

    /**
     * The receiver's state in closed words. {@code *Transport} is {@code UDP}, {@code TCP} or {@code null} (not set), and a
     * null transport has a null port. {@code problem} is {@code NONE}, {@code NOT_CONFIGURED}, {@code BIND_FAILED} or
     * {@code DEDUPE_KEY_MISSING}.
     */
    record ReceiverState(
            String configuredTransport,
            Integer configuredPort,
            String effectiveTransport,
            Integer effectivePort,
            boolean listening,
            String problem) {

        public ReceiverState {
            Objects.requireNonNull(problem, "problem");
        }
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
     * @param domainLabel        the operator's domain label of the source; {@code null} = none (masked for aiview by the service)
     * @param countsSinceStart   frames counted by closed outcome word since this pod started; {@code null} = not measured
     * @param durable            what the durable event store holds for this source; {@code null} = no durable store (not reported)
     * @param transportWord      the transport word the operator screen shows (the direct feed's effective transport {@code UDP} /
     *                           {@code TCP}, or {@code UNKNOWN}); {@code null} = show {@code transport}. Display only: the liveness
     *                           derivation reads {@code transport} and never this word
     * @param outcomeWindow      what the stored hourly counters of the DEGRADED lookback say per closed outcome word; {@code null} =
     *                           not measured (no counter store wired, or it could not be read), which is UNKNOWN and never zeros
     * @param lastReceivedAt     newest frame received from this source whatever its outcome, since this pod started (in memory);
     *                           {@code null} = none since then, or not measured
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
            Instant lastEventAt,
            String domainLabel,
            Map<String, Long> countsSinceStart,
            DurableEvidence durable,
            String transportWord,
            OutcomeWindow outcomeWindow,
            Instant lastReceivedAt) {

        public SourceStatus {
            Objects.requireNonNull(sourceId, "sourceId");
            Objects.requireNonNull(exporterHealth, "exporterHealth");
            countsSinceStart = countsSinceStart == null ? null : Map.copyOf(countsSinceStart);
        }

        /** A source with no received-frame time (not measured). */
        public SourceStatus(
                String sourceId,
                String vendor,
                Transport transport,
                Integer openSessions,
                Instant noSessionSince,
                boolean heartbeatConfigured,
                Instant lastHeartbeatAt,
                ExporterHealth exporterHealth,
                Boolean degradedLast7d,
                Instant lastEventAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                DurableEvidence durable,
                String transportWord,
                OutcomeWindow outcomeWindow) {
            this(sourceId, vendor, transport, openSessions, noSessionSince, heartbeatConfigured, lastHeartbeatAt,
                    exporterHealth, degradedLast7d, lastEventAt, domainLabel, countsSinceStart, durable, transportWord,
                    outcomeWindow, null);
        }

        /** A source with no outcome window (not measured). */
        public SourceStatus(
                String sourceId,
                String vendor,
                Transport transport,
                Integer openSessions,
                Instant noSessionSince,
                boolean heartbeatConfigured,
                Instant lastHeartbeatAt,
                ExporterHealth exporterHealth,
                Boolean degradedLast7d,
                Instant lastEventAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                DurableEvidence durable,
                String transportWord) {
            this(sourceId, vendor, transport, openSessions, noSessionSince, heartbeatConfigured, lastHeartbeatAt,
                    exporterHealth, degradedLast7d, lastEventAt, domainLabel, countsSinceStart, durable, transportWord, null);
        }

        /** A source whose Transport cell shows the {@code transport} token (every source but the direct syslog feed). */
        public SourceStatus(
                String sourceId,
                String vendor,
                Transport transport,
                Integer openSessions,
                Instant noSessionSince,
                boolean heartbeatConfigured,
                Instant lastHeartbeatAt,
                ExporterHealth exporterHealth,
                Boolean degradedLast7d,
                Instant lastEventAt,
                String domainLabel,
                Map<String, Long> countsSinceStart,
                DurableEvidence durable) {
            this(sourceId, vendor, transport, openSessions, noSessionSince, heartbeatConfigured, lastHeartbeatAt,
                    exporterHealth, degradedLast7d, lastEventAt, domainLabel, countsSinceStart, durable, null);
        }

        /** A source with no durable store behind it. */
        public SourceStatus(
                String sourceId,
                String vendor,
                Transport transport,
                Integer openSessions,
                Instant noSessionSince,
                boolean heartbeatConfigured,
                Instant lastHeartbeatAt,
                ExporterHealth exporterHealth,
                Boolean degradedLast7d,
                Instant lastEventAt,
                String domainLabel,
                Map<String, Long> countsSinceStart) {
            this(sourceId, vendor, transport, openSessions, noSessionSince, heartbeatConfigured, lastHeartbeatAt,
                    exporterHealth, degradedLast7d, lastEventAt, domainLabel, countsSinceStart, null);
        }

        /** A source with no domain label and no counters (every event source before the direct syslog feed). */
        public SourceStatus(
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
            this(sourceId, vendor, transport, openSessions, noSessionSince, heartbeatConfigured, lastHeartbeatAt,
                    exporterHealth, degradedLast7d, lastEventAt, null, null);
        }
    }

    /**
     * What the stored hourly receiver counters ({@code event_intake_counter_hour}) say about one source over the whole DEGRADED
     * lookback: every closed receiver outcome word summed over the stored hours, so it survives a pod restart. A word with no stored
     * row is a real 0 when {@code measured}. Words and counts only: no frame, address or free text.
     *
     * <p>Age of the evidence: the flusher stores the difference of the receiver's counters every
     * {@code EventIntakeCounterFlusher.FLUSH_INTERVAL_MS} (30 seconds) in the hour of the pass, so the newest hour can be short by
     * the frames of the last 30 seconds (and of a pod that stopped between two passes, bar the one flush at an orderly shutdown).
     * The screen says so in its caption.</p>
     *
     * @param days              the lookback in force, in days (the audited {@code degraded_lookback_days} setting)
     * @param counts            every {@code ReceiveOutcome} word of the lookback, 0 being a real 0 (never an absent word)
     * @param measured          true only when at least one flush heartbeat ({@code FLUSH_TICK}) of the lookback was stored: the
     *                          receiver was up and recording, so a 0 is a counted 0; false = nothing was recorded in the window
     * @param newestHourCounted the newest stored hour with a flush heartbeat (the age of the evidence); {@code null} = none
     */
    record OutcomeWindow(int days, Map<String, Long> counts, boolean measured, Instant newestHourCounted) {

        /** The outcome words that make a source DEGRADED by a dropped or lost frame (not by an identity problem). */
        private static final java.util.Set<String> LOSS_WORDS = java.util.Set.of(
                "FLOOD_FUSE", "RATE_LIMITED_SOURCE", "RATE_LIMITED_GLOBAL", "QUEUE_FULL", "CONNECTION_LIMIT",
                "OVERSIZE", "FRAMING_ERROR", "RECORD_FAILED");

        public OutcomeWindow {
            counts = counts == null ? Map.of() : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(counts));
        }

        /** The count of one word; 0 for a word the window holds no row for. */
        public long count(String word) {
            return counts.getOrDefault(word, 0L);
        }

        /**
         * True when the window carries an identity problem ({@code VENDOR_MISMATCH} or {@code NOT_EVALUABLE}) and no dropped or lost
         * frame: the one case in which the degraded sentence names identity alone.
         */
        public boolean identityOnly() {
            return count("VENDOR_MISMATCH") + count("NOT_EVALUABLE") > 0
                    && LOSS_WORDS.stream().mapToLong(this::count).sum() == 0;
        }
    }

    /**
     * What the durable event store (V323) holds for one source, read at status time. {@code unknownReason} is a closed word and
     * set only when the store could not be read: the other fields are then null, which is "not known", never zero.
     *
     * @param eventsStored24h stored event rows received in the last 24 hours
     * @param lastEventAt     newest stored receive time; {@code null} = no stored event
     * @param scope           the per-source debounce scope; {@code null} when the store was not readable
     */
    record DurableEvidence(Long eventsStored24h, Instant lastEventAt, ScopeView scope, String unknownReason) {

        /** The store could not be read. */
        public static DurableEvidence unreadable(String reason) {
            return new DurableEvidence(null, null, null, Objects.requireNonNull(reason, "reason"));
        }
    }

    /** The debounce scope of one source: {@code state} is IDLE or DEBOUNCING; due times are set only while debouncing. */
    record ScopeView(String state, Instant triggerDueAt, Instant maxDueAt) {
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
