package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Map;
import java.util.UUID;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;

/**
 * Durable evidence of the direct Check Point syslog feed: the accepted events ({@code policy_change_event}) and the per-source
 * debounce scope ({@code event_trigger_scope}), both written by the receiver path as a system actor
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2; {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q6).
 *
 * <p>Closed words, opaque source ids, a keyed dedupe hash and times only: no address, no label, no raw line. Recording an event
 * submits no job and starts no collection; the scope only remembers that a debounce is running.</p>
 */
public interface EventIntakeEventStore {

    /** {@code scope_kind} of a scope keyed by an enrolled event source. */
    String SCOPE_KIND_EVENT_SOURCE = "EVENT_SOURCE";

    /** The only event class and outcome that mark a scope dirty; every other pair is stored as evidence and never touches a scope. */
    String SCOPING_EVENT_CLASS = "POLICY_INSTALLED";
    String SCOPING_EVENT_OUTCOME = "SUCCEEDED";
    String FAILED_EVENT_OUTCOME = "FAILED";

    /** What the receiver accepted, in closed words. {@code dedupeKey} is {@code hmac-sha256:<hex>} or null (never a duplicate). */
    record EventRecord(
            String sourceId,
            String vendor,
            String eventClass,
            String eventOutcome,
            String dedupeKey,
            Instant receivedAt) {
    }

    /** The closed words of {@code policy_change_event.trigger_outcome}. */
    enum TriggerOutcome {
        DEBOUNCING,
        COALESCED,
        NOT_TRIGGERED_KILL_SWITCH,
        NOT_TRIGGERED_FAILED_INSTALL,
        NOT_TRIGGERED_OUTCOME_UNKNOWN
    }

    /**
     * Result of one record. A duplicate stores nothing and changes no scope: {@code eventId} and {@code triggerOutcome} are then
     * null.
     */
    record Stored(boolean duplicate, UUID eventId, TriggerOutcome triggerOutcome) {
        public static Stored duplicateEvent() {
            return new Stored(true, null, null);
        }
    }

    /** The scope of one source as stored: {@code dirty} = a debounce is running and {@code triggerDueAt} is when it matures. */
    record ScopeRow(
            boolean dirty,
            Instant firstEventAt,
            Instant lastEventAt,
            Instant triggerDueAt,
            Instant maxDueAt,
            String deferReason) {
    }

    /** What is stored for one source: the events of the last 24 hours, the newest receive time and the scope (null = no scope row). */
    record SourceSummary(String sourceId, long eventsStored24h, Instant lastEventAt, ScopeRow scope) {
    }

    /**
     * Stores one accepted event once and moves the scope, in one transaction. A key already stored for the same source within
     * the 24 hours before {@code receivedAt} is a duplicate. Throws when the database cannot be written.
     *
     * @param killSwitch the kill-switch state read by the caller for this source; a state that is not open records the event
     *                   as {@link TriggerOutcome#NOT_TRIGGERED_KILL_SWITCH} and never touches the scope
     */
    Stored record(EventRecord event, KillSwitchState killSwitch);

    /** The stored summary per source id that has events or a scope. Throws when the database cannot be read. */
    Map<String, SourceSummary> summaries(Instant now);

    /** Removes at most {@code limit} events received before {@code cutoff}; returns how many. */
    int deleteEventsBefore(Instant cutoff, int limit);

    /** Removes at most {@code limit} idle (not dirty) scopes whose newest event is before {@code cutoff}; returns how many. */
    int deleteIdleScopesBefore(Instant cutoff, int limit);
}
