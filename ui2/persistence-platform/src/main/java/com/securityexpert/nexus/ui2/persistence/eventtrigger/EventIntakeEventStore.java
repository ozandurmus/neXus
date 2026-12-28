package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;

/**
 * Durable evidence of the direct Check Point syslog feed: the accepted events ({@code policy_change_event}) and the per-source
 * debounce scope ({@code event_trigger_scope}), both written by the receiver path as a system actor
 * ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md} section 2; {@code PO_DECISION_RECORD_2026_11_26_POLICY_CHANGE_EVENT_TRIGGER.md} Q6).
 *
 * <p>Closed words, opaque source ids, a keyed dedupe hash and times only: no address, no label, no raw line. Recording an event
 * submits no job and starts no collection; the scope only remembers that a debounce is running.</p>
 *
 * <p>Publishes and the changes of their sessions ({@code policy_publish_session}, {@code policy_publish_change};
 * {@code PO_DECISION_RECORD_2026_12_28_POLICY_READ_AT_PUBLISH.md}) never touch a scope.</p>
 */
public interface EventIntakeEventStore {

    /** {@code scope_kind} of a scope keyed by an enrolled event source. */
    String SCOPE_KIND_EVENT_SOURCE = "EVENT_SOURCE";

    /** The only event class and outcome that mark a scope dirty; every other pair is stored as evidence and never touches a scope. */
    String SCOPING_EVENT_CLASS = "POLICY_INSTALLED";
    String SCOPING_EVENT_OUTCOME = "SUCCEEDED";
    String FAILED_EVENT_OUTCOME = "FAILED";
    /** The event class of a publish: not a policy install, so it is left out of the per-source install summaries. */
    String PUBLISHED_EVENT_CLASS = "POLICY_PUBLISHED";

    /** The most changes stored for one session; a change above it only marks the session as too many. */
    int MAX_CHANGES_PER_SESSION = 2_000;

    /** What the receiver accepted, in closed words. {@code dedupeKey} is {@code hmac-sha256:<hex>} or null (never a duplicate). */
    record EventRecord(
            String sourceId,
            String vendor,
            String eventClass,
            String eventOutcome,
            String dedupeKey,
            Instant receivedAt,
            String sessionUid) {

        /** An event that belongs to no session (every class but a publish). */
        public EventRecord(String sourceId, String vendor, String eventClass, String eventOutcome, String dedupeKey,
                Instant receivedAt) {
            this(sourceId, vendor, eventClass, eventOutcome, dedupeKey, receivedAt, null);
        }
    }

    /**
     * One object change of a session: opaque uids exactly as received, two closed words, the frame's time (null when it was no
     * instant) and the keyed hash of its log uid (null when it had none, then never a duplicate).
     */
    record ChangeRecord(
            String sourceId,
            String sessionUid,
            String objectUid,
            String operation,
            String objectType,
            Instant eventTime,
            String dedupeKey,
            Instant receivedAt) {
    }

    /** What a session says so far. Frames can be lost or arrive in any order, so this is read, never fixed at the publish. */
    enum SessionChanges {
        /** No publish of this session was stored. */
        NOT_PUBLISHED,
        /** Published, and not one change of it was stored: what changed is unknown. */
        NO_CHANGES_SEEN,
        CHANGES_SEEN
    }

    /**
     * One session of one source: when its publish was received (null = none), the stored changes, whether one of them carried an
     * {@code OTHER} word and whether changes above {@link #MAX_CHANGES_PER_SESSION} were not stored.
     */
    record PublishSession(Instant publishedAt, int changeCount, boolean otherSeen, boolean tooMany) {
        public SessionChanges changes() {
            if (publishedAt == null) {
                return SessionChanges.NOT_PUBLISHED;
            }
            return changeCount == 0 ? SessionChanges.NO_CHANGES_SEEN : SessionChanges.CHANGES_SEEN;
        }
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

    /**
     * Stores one change of a session once. A key already stored for the same source is a duplicate (event id and trigger outcome
     * are null in every answer: a change is no event row and moves nothing). Above {@link #MAX_CHANGES_PER_SESSION} nothing is
     * stored and the session is marked. Throws when the database cannot be written.
     */
    Stored recordChange(ChangeRecord change);

    /** The session of one source; empty when neither a change nor a publish of it was stored. */
    Optional<PublishSession> publishSession(String sourceId, String sessionUid);

    /** Removes at most {@code limit} changes of the sessions last heard of before {@code cutoff}; returns how many. */
    int deletePublishChangesBefore(Instant cutoff, int limit);

    /** Removes at most {@code limit} sessions last heard of before {@code cutoff} that hold no change row; returns how many. */
    int deletePublishSessionsBefore(Instant cutoff, int limit);

    /** Removes at most {@code limit} publish trial results of publishes before {@code cutoff}; returns how many. */
    default int deletePublishTrialsBefore(Instant cutoff, int limit) {
        return 0;
    }

    /** The stored summary per source id that has events or a scope. Throws when the database cannot be read. */
    Map<String, SourceSummary> summaries(Instant now);

    /** Removes at most {@code limit} events received before {@code cutoff}; returns how many. */
    int deleteEventsBefore(Instant cutoff, int limit);

    /** Removes at most {@code limit} idle (not dirty) scopes whose newest event is before {@code cutoff}; returns how many. */
    int deleteIdleScopesBefore(Instant cutoff, int limit);
}
