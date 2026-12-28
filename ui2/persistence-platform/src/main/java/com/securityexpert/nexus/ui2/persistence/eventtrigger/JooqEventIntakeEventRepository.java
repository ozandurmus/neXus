package com.securityexpert.nexus.ui2.persistence.eventtrigger;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;

import org.jooq.DSLContext;
import org.jooq.Record;

import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerTiming;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.DeferReason;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.MatchResult;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.ScopeState;

/**
 * jOOQ-backed {@link EventIntakeEventStore} ({@code policy_change_event}, {@code event_trigger_scope}; V323).
 *
 * <p>One event is one transaction: the 24-hour duplicate rule, the lock of the source's scope row, the pure
 * {@link EventTriggerScopeStateMachine} transition and the event row, so a pod restart never loses or repeats a debounce
 * window. Neither table has an audit trigger: both hold derived evidence written as a system actor and never carry an address, a
 * label or a line. The scope row is written only for a successful policy install while the kill switch is open; the unique
 * index on the dedupe key is the backstop for two pods recording the same event at once.</p>
 */
public final class JooqEventIntakeEventRepository implements EventIntakeEventStore {

    /** A key stored for the same source this long before the new receive time makes the new event a duplicate (design 4.1). */
    static final Duration DUPLICATE_WINDOW = Duration.ofHours(24);

    private static final String SCOPE_COLUMNS =
            "dirty, first_event_at, last_event_at, last_event_id, trigger_due_at, max_due_at, defer_reason";

    private final TransactionBoundary transactions;
    private final Supplier<EventTriggerTiming> timing;

    /** The shipped timing values. */
    public JooqEventIntakeEventRepository(TransactionBoundary transactions) {
        this(transactions, () -> EventTriggerTiming.DEFAULTS);
    }

    /**
     * @param timing the debounce values in force, read once per event (a supplier that never throws; the service layer's cached
     *     reader answers the shipped values on any read failure)
     */
    public JooqEventIntakeEventRepository(TransactionBoundary transactions, Supplier<EventTriggerTiming> timing) {
        this.transactions = Objects.requireNonNull(transactions, "transactions");
        this.timing = Objects.requireNonNull(timing, "timing");
    }

    @Override
    public Stored record(EventRecord event, KillSwitchState killSwitch) {
        Objects.requireNonNull(event, "event");
        Objects.requireNonNull(killSwitch, "killSwitch");
        UUID eventId = UUID.randomUUID();
        // Read before the transaction opens: the reader may use its own connection once a minute and must not wait for this one.
        EventTriggerTiming inForce = timingInForce();
        return transactions.inTransaction(dsl -> store(dsl, event, killSwitch, eventId, inForce));
    }

    private Stored store(DSLContext dsl, EventRecord event, KillSwitchState killSwitch, UUID eventId, EventTriggerTiming inForce) {
        Instant receivedAt = event.receivedAt();
        OffsetDateTime at = receivedAt.atOffset(ZoneOffset.UTC);
        LocalDate bucket = at.toLocalDate();
        String key = event.dedupeKey();

        if (key != null && dsl.fetchOptional(
                "select 1 from policy_change_event where event_source_id = {0} and dedupe_key = {1} "
                        + "and dedupe_bucket between {2}::date and {3}::date and received_at >= {4}::timestamptz",
                event.sourceId(), key, bucket.minusDays(1), bucket, at.minus(DUPLICATE_WINDOW)).isPresent()) {
            return Stored.duplicateEvent();
        }

        TriggerOutcome outcome;
        ScopeState next = null;
        if (!(SCOPING_EVENT_CLASS.equals(event.eventClass()) && SCOPING_EVENT_OUTCOME.equals(event.eventOutcome()))) {
            // Not an explicit successful install: evidence only, the scope is never touched.
            outcome = FAILED_EVENT_OUTCOME.equals(event.eventOutcome())
                    ? TriggerOutcome.NOT_TRIGGERED_FAILED_INSTALL : TriggerOutcome.NOT_TRIGGERED_OUTCOME_UNKNOWN;
        } else if (!killSwitch.isOpen()) {
            // The pure transition decides the word; nothing is stored in the scope while the switch is not open.
            outcome = TriggerOutcome.valueOf(EventTriggerScopeStateMachine
                    .onMatchEvent(ScopeState.idle(), eventId.toString(), receivedAt, killSwitch).outcome().name());
        } else {
            ScopeState current = lockScope(dsl, event.sourceId());
            MatchResult match = EventTriggerScopeStateMachine.onMatchEvent(
                    current, eventId.toString(), receivedAt, killSwitch, inForce);
            outcome = TriggerOutcome.valueOf(match.outcome().name());
            next = match.state();
        }

        int inserted = dsl.execute(
                "insert into policy_change_event (event_id, event_source_id, vendor, event_class, event_outcome, received_at, "
                        + "dedupe_bucket, dedupe_key, trigger_outcome) values ({0}, {1}, {2}, {3}, {4}, {5}::timestamptz, {6}::date, {7}, {8}) "
                        + "on conflict do nothing",
                eventId, event.sourceId(), event.vendor(), event.eventClass(), event.eventOutcome(), at, bucket, key, outcome.name());
        if (inserted == 0) {
            // Another pod stored the same key in the same UTC day between the check and the insert; nothing else changes.
            return Stored.duplicateEvent();
        }
        if (PUBLISHED_EVENT_CLASS.equals(event.eventClass()) && event.sessionUid() != null) {
            // The publish joins its session, which its changes may have opened already or may open later.
            dsl.execute("insert into policy_publish_session (event_source_id, session_uid, first_seen_at, last_seen_at, published_at) "
                    + "values ({0}, {1}, {2}::timestamptz, {2}::timestamptz, {2}::timestamptz) "
                    + "on conflict (event_source_id, session_uid) do update set "
                    + "published_at = coalesce(policy_publish_session.published_at, excluded.published_at), "
                    + "last_seen_at = greatest(policy_publish_session.last_seen_at, excluded.last_seen_at)",
                    event.sourceId(), event.sessionUid(), at);
        }
        if (next != null) {
            dsl.execute(
                    "update event_trigger_scope set dirty = {0}, first_event_at = {1}::timestamptz, last_event_at = {2}::timestamptz, "
                            + "last_event_id = {3}::uuid, trigger_due_at = {4}::timestamptz, max_due_at = {5}::timestamptz, "
                            + "defer_reason = {6} where scope_kind = {7} and scope_ref = {8}",
                    next.dirty(), time(next.firstEventAt()), time(next.lastEventAt()), next.lastEventId(),
                    time(next.triggerDueAt()), time(next.maxDueAt()), next.deferReason() == null ? null : next.deferReason().name(),
                    SCOPE_KIND_EVENT_SOURCE, event.sourceId());
        }
        return new Stored(false, eventId, outcome);
    }

    @Override
    public Stored recordChange(ChangeRecord change) {
        Objects.requireNonNull(change, "change");
        return transactions.inTransaction(dsl -> storeChange(dsl, change));
    }

    private static Stored storeChange(DSLContext dsl, ChangeRecord change) {
        OffsetDateTime at = time(change.receivedAt());
        // The session row is the lock: one session's duplicate check, cap and counter never race.
        dsl.execute("insert into policy_publish_session (event_source_id, session_uid, first_seen_at, last_seen_at) "
                + "values ({0}, {1}, {2}::timestamptz, {2}::timestamptz) on conflict do nothing",
                change.sourceId(), change.sessionUid(), at);
        Record session = dsl.fetchOne("select change_count from policy_publish_session where event_source_id = {0} "
                + "and session_uid = {1} for update", change.sourceId(), change.sessionUid());
        if (change.dedupeKey() != null && dsl.fetchOptional(
                "select 1 from policy_publish_change where event_source_id = {0} and dedupe_key = {1}",
                change.sourceId(), change.dedupeKey()).isPresent()) {
            return Stored.duplicateEvent();
        }
        boolean full = session.get("change_count", Integer.class) >= MAX_CHANGES_PER_SESSION;
        boolean other = "OTHER".equals(change.operation()) || "OTHER".equals(change.objectType());
        int inserted = 0;
        if (!full) {
            inserted = dsl.execute("insert into policy_publish_change (change_id, event_source_id, session_uid, object_uid, "
                    + "operation, object_type, event_time, dedupe_key, received_at) "
                    + "values ({0}, {1}, {2}, {3}, {4}, {5}, {6}::timestamptz, {7}, {8}::timestamptz) on conflict do nothing",
                    UUID.randomUUID(), change.sourceId(), change.sessionUid(), change.objectUid(), change.operation(),
                    change.objectType(), time(change.eventTime()), change.dedupeKey(), at);
            if (inserted == 0) {
                // The same log uid under another session, stored by another pod after the check above.
                return Stored.duplicateEvent();
            }
        }
        dsl.execute("update policy_publish_session set change_count = change_count + {0}, other_seen = other_seen or {1}, "
                + "too_many = too_many or {2}, last_seen_at = greatest(last_seen_at, {3}::timestamptz) "
                + "where event_source_id = {4} and session_uid = {5}",
                inserted, other, full, at, change.sourceId(), change.sessionUid());
        return new Stored(false, null, null);
    }

    @Override
    public Optional<PublishSession> publishSession(String sourceId, String sessionUid) {
        Objects.requireNonNull(sourceId, "sourceId");
        Objects.requireNonNull(sessionUid, "sessionUid");
        return transactions.inTransaction(dsl -> dsl.fetchOptional(
                "select published_at, change_count, other_seen, too_many from policy_publish_session "
                        + "where event_source_id = {0} and session_uid = {1}", sourceId, sessionUid)
                .map(r -> new PublishSession(instant(r, "published_at"), r.get("change_count", Integer.class),
                        Boolean.TRUE.equals(r.get("other_seen", Boolean.class)),
                        Boolean.TRUE.equals(r.get("too_many", Boolean.class)))));
    }

    @Override
    public int deletePublishChangesBefore(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from policy_publish_change where change_id in (select c.change_id from policy_publish_session s "
                        + "join policy_publish_change c on c.event_source_id = s.event_source_id and c.session_uid = s.session_uid "
                        + "where s.last_seen_at < {0}::timestamptz limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }

    @Override
    public int deletePublishTrialsBefore(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from policy_publish_trial where trial_id in (select trial_id from policy_publish_trial "
                        + "where last_published_at < {0}::timestamptz order by last_published_at limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }

    @Override
    public int deletePublishSessionsBefore(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from policy_publish_session where (event_source_id, session_uid) in (select s.event_source_id, s.session_uid "
                        + "from policy_publish_session s where s.last_seen_at < {0}::timestamptz and not exists (select 1 from "
                        + "policy_publish_change c where c.event_source_id = s.event_source_id and c.session_uid = s.session_uid) "
                        + "order by s.last_seen_at limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }

    private EventTriggerTiming timingInForce() {
        EventTriggerTiming read = timing.get();
        return read == null ? EventTriggerTiming.DEFAULTS : read;
    }

    /** Creates an idle scope when none exists, locks it and returns its state (job columns belong to a later lane). */
    private static ScopeState lockScope(DSLContext dsl, String sourceId) {
        dsl.execute("insert into event_trigger_scope (scope_kind, scope_ref, dirty) values ({0}, {1}, false) on conflict do nothing",
                SCOPE_KIND_EVENT_SOURCE, sourceId);
        Record row = dsl.fetchOne("select " + SCOPE_COLUMNS + " from event_trigger_scope where scope_kind = {0} and scope_ref = {1} for update",
                SCOPE_KIND_EVENT_SOURCE, sourceId);
        UUID lastEventId = row.get("last_event_id", UUID.class);
        String deferWord = row.get("defer_reason", String.class);
        return new ScopeState(
                instant(row, "first_event_at"),
                instant(row, "last_event_at"),
                lastEventId == null ? null : lastEventId.toString(),
                instant(row, "trigger_due_at"),
                instant(row, "max_due_at"),
                Boolean.TRUE.equals(row.get("dirty", Boolean.class)),
                null,
                null,
                deferWord == null ? null : DeferReason.valueOf(deferWord),
                null,
                null,
                0);
    }

    @Override
    public Map<String, SourceSummary> summaries(Instant now) {
        Objects.requireNonNull(now, "now");
        return transactions.inTransaction(dsl -> {
            Map<String, ScopeRow> scopes = new LinkedHashMap<>();
            dsl.fetch("select scope_ref, " + SCOPE_COLUMNS + " from event_trigger_scope where scope_kind = {0}", SCOPE_KIND_EVENT_SOURCE)
                    .forEach(r -> scopes.put(r.get("scope_ref", String.class), new ScopeRow(
                            Boolean.TRUE.equals(r.get("dirty", Boolean.class)),
                            instant(r, "first_event_at"), instant(r, "last_event_at"),
                            instant(r, "trigger_due_at"), instant(r, "max_due_at"), r.get("defer_reason", String.class))));
            Map<String, SourceSummary> summaries = new LinkedHashMap<>();
            dsl.fetch("select event_source_id, count(*) filter (where received_at >= {0}::timestamptz) as stored_24h, "
                            + "max(received_at) as newest from policy_change_event where event_class <> {1} group by event_source_id",
                    now.minus(Duration.ofHours(24)).atOffset(ZoneOffset.UTC), PUBLISHED_EVENT_CLASS)
                    .forEach(r -> {
                        String sourceId = r.get("event_source_id", String.class);
                        summaries.put(sourceId, new SourceSummary(sourceId, r.get("stored_24h", Long.class),
                                instant(r, "newest"), scopes.remove(sourceId)));
                    });
            scopes.forEach((sourceId, scope) -> summaries.put(sourceId, new SourceSummary(sourceId, 0L, null, scope)));
            return summaries;
        });
    }

    @Override
    public int deleteEventsBefore(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from policy_change_event where event_id in (select event_id from policy_change_event "
                        + "where received_at < {0}::timestamptz order by received_at limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }

    @Override
    public int deleteIdleScopesBefore(Instant cutoff, int limit) {
        Objects.requireNonNull(cutoff, "cutoff");
        return transactions.inTransaction(dsl -> dsl.execute(
                "delete from event_trigger_scope where (scope_kind, scope_ref) in (select scope_kind, scope_ref from event_trigger_scope "
                        + "where dirty = false and last_event_at < {0}::timestamptz order by last_event_at limit {1})",
                cutoff.atOffset(ZoneOffset.UTC), limit));
    }

    private static OffsetDateTime time(Instant instant) {
        return instant == null ? null : instant.atOffset(ZoneOffset.UTC);
    }

    private static Instant instant(Record row, String column) {
        OffsetDateTime value = row.get(column, OffsetDateTime.class);
        return value == null ? null : value.toInstant();
    }
}
