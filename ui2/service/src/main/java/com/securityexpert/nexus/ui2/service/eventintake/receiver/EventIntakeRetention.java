package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Objects;
import java.util.TreeSet;
import java.util.function.IntSupplier;

import org.springframework.scheduling.annotation.Scheduled;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;

/**
 * Retention of the durable direct-syslog evidence (design {@code POLICY_CHANGE_EVENT_TRIGGER_DESIGN_2026_11_26.md} section 4.1:
 * 90 days is the ceiling). Once an hour it removes the events received more than the effective number of days ago and the idle
 * scopes (not dirty) whose newest event is older than that, plus the publish sessions, changes and trial results of that age. A dirty scope is never removed: it is a debounce still waiting.
 *
 * <p>The number of days is a security_admin setting (PO 2026-12-02: retention days are settings), 2 to {@value #EVENT_RETENTION_DAYS},
 * read from {@link EventIntakeRetentionSettingsService}; {@value #EVENT_RETENTION_DAYS} stays the named default and ceiling and is
 * what applies when the setting cannot be read. Bounded passes: batches of {@value #BATCH} rows, one short
 * transaction each, at most {@value #MAX_BATCHES} batches per table per pass; the rest waits for the next pass. A failed
 * batch ends that table's work for the pass and is retried next hour. The log carries counts and exception class names only:
 * never a source id, a key or an address. Two replicas running a pass at once remove each row once (the delete is
 * idempotent). {@code ui2.event-intake.retention.enabled=false} switches the janitor off; the evidence stays.</p>
 */
public class EventIntakeRetention {

    public static final int EVENT_RETENTION_DAYS = 90;
    static final int BATCH = 1_000;
    static final int MAX_BATCHES = 50;
    static final String TAG = "[EVENT_INTAKE_RETENTION]";
    private static final System.Logger LOG = System.getLogger(EventIntakeRetention.class.getName());

    /**
     * One pass: events removed, idle scopes removed, publish sessions removed (their changes go with them), steps that failed
     * (retried next pass).
     */
    public record Pass(int events, int scopes, int publishSessions, int failures) {
    }

    private final EventIntakeEventStore store;
    private final Clock clock;
    private final boolean enabled;
    private final IntSupplier retentionDays;

    /** Retention with the default window ({@value #EVENT_RETENTION_DAYS} days). */
    public EventIntakeRetention(EventIntakeEventStore store, Clock clock, boolean enabled) {
        this(store, clock, enabled, () -> EVENT_RETENTION_DAYS);
    }

    /** Retention whose window is {@code retentionDays} (the stored setting); it must not throw (the service falls back to the default). */
    public EventIntakeRetention(EventIntakeEventStore store, Clock clock, boolean enabled, IntSupplier retentionDays) {
        this.store = Objects.requireNonNull(store, "store");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.enabled = enabled;
        this.retentionDays = Objects.requireNonNull(retentionDays, "retentionDays");
    }

    public boolean enabled() {
        return enabled;
    }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 900_000)
    public void tick() {
        if (enabled) {
            pass();
        }
    }

    /** The window in force: the setting when it is a valid number of days, else the default. Never throws. */
    private int days() {
        try {
            int days = retentionDays.getAsInt();
            if (days >= EventIntakeRetentionSettingsService.MIN_DAYS && days <= EVENT_RETENTION_DAYS) {
                return days;
            }
        } catch (RuntimeException failure) {
            LOG.log(System.Logger.Level.WARNING, TAG + " retention window unreadable (" + failure.getClass().getSimpleName()
                    + "); the default applies");
        }
        return EVENT_RETENTION_DAYS;
    }

    /** One bounded pass at the clock's now; never throws. */
    public Pass pass() {
        int days = days();
        Instant cutoff = clock.instant().minus(Duration.ofDays(days));
        TreeSet<String> failureClasses = new TreeSet<>();
        int events = 0;
        int scopes = 0;
        int failures = 0;
        try {
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                int removed = store.deleteEventsBefore(cutoff, BATCH);
                events += removed;
                if (removed < BATCH) {
                    break;
                }
            }
        } catch (RuntimeException failure) {
            failures++;
            failureClasses.add(failure.getClass().getSimpleName());
        }
        try {
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                int removed = store.deleteIdleScopesBefore(cutoff, BATCH);
                scopes += removed;
                if (removed < BATCH) {
                    break;
                }
            }
        } catch (RuntimeException failure) {
            failures++;
            failureClasses.add(failure.getClass().getSimpleName());
        }
        int sessions = 0;
        try {
            // The changes first, so a session row goes only when it holds none.
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                if (store.deletePublishChangesBefore(cutoff, BATCH) < BATCH) {
                    break;
                }
            }
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                int removed = store.deletePublishSessionsBefore(cutoff, BATCH);
                sessions += removed;
                if (removed < BATCH) {
                    break;
                }
            }
        } catch (RuntimeException failure) {
            failures++;
            failureClasses.add(failure.getClass().getSimpleName());
        }
        try {
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                if (store.deletePublishTrialsBefore(cutoff, BATCH) < BATCH) {
                    break;
                }
            }
        } catch (RuntimeException failure) {
            failures++;
            failureClasses.add(failure.getClass().getSimpleName());
        }
        String line = TAG + " pass: " + events + " event row(s), " + sessions + " publish session(s) and " + scopes
                + " idle scope(s) older than "
                + days + " days removed";
        if (failures == 0) {
            LOG.log(System.Logger.Level.INFO, line);
        } else {
            LOG.log(System.Logger.Level.WARNING, line + "; " + failures + " table(s) failed (" + String.join(", ", failureClasses)
                    + "), retried next pass");
        }
        return new Pass(events, scopes, sessions, failures);
    }
}
