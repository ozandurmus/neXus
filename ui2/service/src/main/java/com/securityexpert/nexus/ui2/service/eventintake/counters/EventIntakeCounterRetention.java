package com.securityexpert.nexus.ui2.service.eventintake.counters;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Objects;
import java.util.function.IntSupplier;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.springframework.scheduling.annotation.Scheduled;

/**
 * Retention of the hourly receiver counters: once an hour, rows whose hour is more than the configured number of days old are
 * removed (design section 4.1 history length). The number is the stored setting (14 to 90 days, default 90; PO rule 2026-12-02
 * 01:00), read through the supplier the service wires in; a supplier that fails ends the pass like a failed batch, and the
 * wired one never fails (it falls back to the default). Bounded: at most {@value #MAX_BATCHES} batches of {@value #BATCH_ROWS} rows per pass, the rest on the next pass. A failed
 * batch ends the pass with one WARNING (class name only) and is retried next time. {@code ui2.event-intake.counter-retention.enabled=false}
 * switches the pass off; the read side stays.
 */
public final class EventIntakeCounterRetention {

    static final int BATCH_ROWS = 5_000;
    static final int MAX_BATCHES = 20;

    private static final Logger LOG = Logger.getLogger(EventIntakeCounterRetention.class.getName());

    private final EventIntakeCounterStore store;
    private final IntSupplier retentionDays;
    private final Clock clock;
    private final boolean enabled;

    /** @param retentionDays the number of days the counters are kept now (the settings service's effective value) */
    public EventIntakeCounterRetention(EventIntakeCounterStore store, IntSupplier retentionDays, Clock clock, boolean enabled) {
        this.store = Objects.requireNonNull(store, "store");
        this.retentionDays = Objects.requireNonNull(retentionDays, "retentionDays");
        this.clock = Objects.requireNonNull(clock, "clock");
        this.enabled = enabled;
    }

    public boolean enabled() {
        return enabled;
    }

    @Scheduled(fixedDelay = 3_600_000, initialDelay = 600_000)
    public void tick() {
        if (enabled) {
            pass();
        }
    }

    /** One bounded pass; returns the number of rows removed. Never throws. */
    int pass() {
        // An hour row is kept while any part of its hour is within the retention window.
        int removed = 0;
        int days = 0;
        try {
            days = retentionDays.getAsInt();
            Instant cutoff = clock.instant().minus(Duration.ofDays(days)).truncatedTo(ChronoUnit.HOURS);
            for (int batch = 0; batch < MAX_BATCHES; batch++) {
                int n = store.deleteOlderThan(cutoff, BATCH_ROWS);
                removed += n;
                if (n < BATCH_ROWS) {
                    break;
                }
            }
        } catch (RuntimeException e) {
            LOG.log(Level.WARNING, "[EVENT_INTAKE_COUNTER_RETENTION] pass stopped after {0} row(s) removed ({1}); retried next pass",
                    new Object[] {removed, e.getClass().getSimpleName()});
            return removed;
        }
        if (removed > 0) {
            LOG.log(Level.INFO, "[EVENT_INTAKE_COUNTER_RETENTION] pass: {0} row(s) older than {1} days removed",
                    new Object[] {removed, days});
        }
        return removed;
    }
}
