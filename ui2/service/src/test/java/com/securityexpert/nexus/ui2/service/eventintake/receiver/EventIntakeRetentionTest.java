package com.securityexpert.nexus.ui2.service.eventintake.receiver;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.eventtrigger.EventIntakeEventStore;
import com.securityexpert.nexus.ui2.platform.eventtrigger.EventTriggerScopeStateMachine.KillSwitchState;

/** The retention pass: a 90-day cutoff from the injected clock, bounded batches, a failed table does not stop the other, and it never throws. */
class EventIntakeRetentionTest {

    private static final Instant NOW = Instant.parse("2026-12-05T12:00:00Z");

    private static final class FakeStore implements EventIntakeEventStore {
        final List<Instant> eventCutoffs = new ArrayList<>();
        final List<Instant> scopeCutoffs = new ArrayList<>();
        int eventsLeft;
        int scopesLeft;
        int changesLeft;
        int sessionsLeft;
        final List<String> publishCalls = new ArrayList<>();

        private int take(int removed, boolean changes) {
            publishCalls.add(changes ? "changes" : "sessions");
            if (changes) {
                changesLeft -= removed;
            } else {
                sessionsLeft -= removed;
            }
            return removed;
        }
        boolean eventsFail;

        @Override
        public Stored record(EventRecord event, KillSwitchState killSwitch) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Stored recordChange(ChangeRecord change) {
            throw new UnsupportedOperationException();
        }

        @Override
        public java.util.Optional<PublishSession> publishSession(String sourceId, String sessionUid) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int deletePublishChangesBefore(Instant cutoff, int limit) {
            return take(Math.min(limit, changesLeft), true);
        }

        @Override
        public int deletePublishSessionsBefore(Instant cutoff, int limit) {
            return take(Math.min(limit, sessionsLeft), false);
        }

        @Override
        public Map<String, SourceSummary> summaries(Instant now) {
            throw new UnsupportedOperationException();
        }

        @Override
        public int deleteEventsBefore(Instant cutoff, int limit) {
            eventCutoffs.add(cutoff);
            if (eventsFail) {
                throw new IllegalStateException("db down");
            }
            int removed = Math.min(limit, eventsLeft);
            eventsLeft -= removed;
            return removed;
        }

        @Override
        public int deleteIdleScopesBefore(Instant cutoff, int limit) {
            scopeCutoffs.add(cutoff);
            int removed = Math.min(limit, scopesLeft);
            scopesLeft -= removed;
            return removed;
        }
    }

    private static EventIntakeRetention retention(FakeStore store, boolean enabled) {
        return new EventIntakeRetention(store, Clock.fixed(NOW, ZoneOffset.UTC), enabled);
    }

    @Test
    void thePublishSessionsGoWithTheSameCutoffChangesFirst() {
        FakeStore store = new FakeStore();
        store.changesLeft = EventIntakeRetention.BATCH + 3;
        store.sessionsLeft = 2;
        var pass = retention(store, true).pass();
        assertEquals(2, pass.publishSessions());
        assertEquals(0, pass.failures());
        assertEquals(0, store.changesLeft);
        assertEquals(java.util.List.of("changes", "changes", "sessions"), store.publishCalls);
    }

    @Test
    void theCutoffIsNinetyDaysBeforeTheClockAndBatchesAreBounded() {
        FakeStore store = new FakeStore();
        store.eventsLeft = EventIntakeRetention.BATCH * 2 + 5;
        store.scopesLeft = 3;
        var pass = retention(store, true).pass();
        assertEquals(EventIntakeRetention.BATCH * 2 + 5, pass.events());
        assertEquals(3, pass.scopes());
        assertEquals(0, pass.failures());
        assertEquals(NOW.minus(Duration.ofDays(90)), store.eventCutoffs.get(0));
        assertEquals(NOW.minus(Duration.ofDays(90)), store.scopeCutoffs.get(0));

        FakeStore huge = new FakeStore();
        huge.eventsLeft = Integer.MAX_VALUE;
        var capped = retention(huge, true).pass();
        assertEquals(EventIntakeRetention.BATCH * EventIntakeRetention.MAX_BATCHES, capped.events(), "one pass is bounded");
    }

    @Test
    void aFailedTableIsCountedAndTheOtherStillRunsAndTheTickRespectsTheSwitch() {
        FakeStore store = new FakeStore();
        store.eventsFail = true;
        store.scopesLeft = 2;
        var pass = retention(store, true).pass();
        assertEquals(1, pass.failures());
        assertEquals(2, pass.scopes());

        FakeStore off = new FakeStore();
        retention(off, false).tick();
        assertEquals(0, off.eventCutoffs.size(), "switched off: no delete is issued");
        retention(off, true).tick();
        assertEquals(1, off.eventCutoffs.size());
    }
}
