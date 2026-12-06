package com.securityexpert.nexus.ui2.service.eventintake.counters;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterSettingStore;
import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeCounterStore;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventIntakeCounterSettingsService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;

class EventIntakeCounterRetentionTest {

    private static final Instant NOW = Instant.parse("2026-12-05T10:20:00Z");
    private final Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

    private static final class MutableClock extends Clock {
        Instant instant;

        MutableClock(Instant instant) {
            this.instant = instant;
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return instant;
        }
    }

    private static final class Store implements EventIntakeCounterStore {
        final List<Instant> cutoffs = new ArrayList<>();
        final List<Integer> answers = new ArrayList<>();
        boolean failing;

        @Override
        public void addHourCounts(Instant hourBucket, List<Delta> deltas) {
        }

        @Override
        public List<HourRow> readRange(Instant fromInclusive, Instant toExclusive) {
            return List.of();
        }

        @Override
        public int deleteOlderThan(Instant cutoff, int limit) {
            cutoffs.add(cutoff);
            if (failing) {
                throw new IllegalStateException("down");
            }
            return answers.isEmpty() ? 0 : answers.remove(0);
        }
    }

    @Test
    void theCutoffIsNinetyDaysBeforeNow() {
        Store store = new Store();
        new EventIntakeCounterRetention(store, () -> 90, clock, true).pass();
        assertEquals(NOW.minus(Duration.ofDays(90)).truncatedTo(java.time.temporal.ChronoUnit.HOURS), store.cutoffs.get(0));
    }

    @Test
    void theCutoffFollowsTheConfiguredNumberOfDays() {
        for (int days : new int[] {14, 30, 90}) {
            Store store = new Store();
            new EventIntakeCounterRetention(store, () -> days, clock, true).pass();
            assertEquals(NOW.minus(Duration.ofDays(days)).truncatedTo(java.time.temporal.ChronoUnit.HOURS), store.cutoffs.get(0), "days=" + days);
        }
    }

    @Test
    void theStoredSettingIsWhatThePassUsesAndAChangeTakesEffectOnTheNextPass() {
        int[] stored = {30};
        EventIntakeCounterSettingStore settingStore = new EventIntakeCounterSettingStore() {
            @Override
            public Optional<SettingRow> read() {
                return Optional.of(new SettingRow(stored[0], "synthetic reason", "actor-synthetic", NOW));
            }

            @Override
            public SettingRow writeRetentionDays(String actorFingerprint, int days, String reason) {
                throw new UnsupportedOperationException();
            }
        };
        MutableClock mutable = new MutableClock(NOW);
        EventIntakeCounterSettingsService settings = new EventIntakeCounterSettingsService(settingStore, mutable);
        Store store = new Store();
        EventIntakeCounterRetention retention = new EventIntakeCounterRetention(store, settings::effectiveDays, mutable, true);
        retention.pass();
        assertEquals(NOW.minus(Duration.ofDays(30)).truncatedTo(java.time.temporal.ChronoUnit.HOURS), store.cutoffs.get(0));
        stored[0] = 14;
        mutable.instant = NOW.plusSeconds(61);
        retention.pass();
        assertEquals(NOW.plusSeconds(61).minus(Duration.ofDays(14)).truncatedTo(java.time.temporal.ChronoUnit.HOURS), store.cutoffs.get(1));
    }

    @Test
    void aSettingsReadFailureFallsBackToNinetyDaysAndNeverFailsThePass() {
        EventIntakeCounterSettingStore failing = new EventIntakeCounterSettingStore() {
            @Override
            public Optional<SettingRow> read() {
                throw new IllegalStateException("settings down");
            }

            @Override
            public SettingRow writeRetentionDays(String actorFingerprint, int days, String reason) {
                throw new UnsupportedOperationException();
            }
        };
        EventIntakeCounterSettingsService settings = new EventIntakeCounterSettingsService(failing, clock);
        Store store = new Store();
        store.answers.add(7);
        assertEquals(7, new EventIntakeCounterRetention(store, settings::effectiveDays, clock, true).pass());
        assertEquals(NOW.minus(Duration.ofDays(90)).truncatedTo(java.time.temporal.ChronoUnit.HOURS), store.cutoffs.get(0));
    }

    @Test
    void aSupplierThatThrowsEndsThePassWithoutThrowing() {
        Store store = new Store();
        assertEquals(0, new EventIntakeCounterRetention(store, () -> {
            throw new IllegalStateException("no days");
        }, clock, true).pass());
        assertEquals(0, store.cutoffs.size());
    }

    @Test
    void aFullBatchIsFollowedByAnotherAndThePassIsBounded() {
        Store store = new Store();
        for (int i = 0; i < 40; i++) {
            store.answers.add(EventIntakeCounterRetention.BATCH_ROWS);
        }
        int removed = new EventIntakeCounterRetention(store, () -> 90, clock, true).pass();
        assertEquals(EventIntakeCounterRetention.MAX_BATCHES, store.cutoffs.size());
        assertEquals(EventIntakeCounterRetention.MAX_BATCHES * EventIntakeCounterRetention.BATCH_ROWS, removed);
    }

    @Test
    void aFailureEndsThePassWithoutThrowing() {
        Store store = new Store();
        store.failing = true;
        assertEquals(0, new EventIntakeCounterRetention(store, () -> 90, clock, true).pass());
    }

    @Test
    void theTickDoesNothingWhenSwitchedOff() {
        Store store = new Store();
        EventIntakeCounterRetention off = new EventIntakeCounterRetention(store, () -> 90, clock, false);
        off.tick();
        assertFalse(off.enabled());
        assertEquals(0, store.cutoffs.size());
    }
}
