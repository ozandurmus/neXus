package com.securityexpert.nexus.ui2.service.eventtrigger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.JobActivity;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Outcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.ScheduledMode;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.Target;
import com.securityexpert.nexus.ui2.service.eventtrigger.EventTriggerSubmitDecisionService.WindowSettings;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventClass;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.EventOutcome;
import com.securityexpert.nexus.ui2.service.eventtrigger.ParsedPolicyChangeEvent.Vendor;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.util.List;
import java.util.function.Supplier;
import org.junit.jupiter.api.Test;

class EventTriggerSubmitDecisionServiceTest {

    private static final String HEX = "a".repeat(64);
    private static final Target TARGET = new Target("src-1", "domain-token-1");

    /** Europe/Istanbul has no DST (fixed UTC+3), so the local wall time maps to one instant. */
    private static Instant istanbul(int hour, int minute) {
        return LocalDateTime.of(2026, 12, 9, hour, minute).minusHours(3).toInstant(java.time.ZoneOffset.UTC);
    }

    private static ParsedPolicyChangeEvent event(EventClass eventClass) {
        return new ParsedPolicyChangeEvent(Vendor.CHECK_POINT, eventClass, EventOutcome.SUCCEEDED, 1, "emitter-1",
                "domain-token-1", "2026-12-09T10:00:00Z", HEX);
    }

    private static final class Activity implements JobActivity {
        boolean backup;
        boolean source;
        boolean debounce;
        boolean fail;

        @Override
        public boolean backupJobNonTerminal(Target target) {
            if (fail) throw new IllegalStateException("db down");
            return backup;
        }

        @Override
        public boolean sourceJobNonTerminal(Target target) {
            if (fail) throw new IllegalStateException("db down");
            return source;
        }

        @Override
        public boolean debounceOpen(ParsedPolicyChangeEvent event, Target target, Instant now) {
            if (fail) throw new IllegalStateException("db down");
            return debounce;
        }
    }

    private static EventTriggerSubmitDecisionService service(Activity activity, EventTriggerDecisionLog log,
            Supplier<WindowSettings> windows) {
        return new EventTriggerSubmitDecisionService(activity, windows, log);
    }

    private static EventTriggerSubmitDecisionService service(Activity activity) {
        return service(activity, new EventTriggerDecisionLog(istanbul(0, 0)), () -> WindowSettings.DEFAULTS);
    }

    @Test
    void everyOutcomeIsReachableAndTheWindowBoundariesAreExact() {
        record Case(String name, int h, int m, boolean backup, boolean source, boolean debounce, Outcome expected) { }
        List<Case> cases = List.of(
                new Case("idle midday submits", 10, 0, false, false, false, Outcome.SUBMIT),
                new Case("01:44 is before the blackout", 1, 44, false, false, false, Outcome.SUBMIT),
                new Case("01:45 starts the blackout", 1, 45, false, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("02:30 inside the blackout", 2, 30, false, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("02:59 still blackout", 2, 59, false, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("03:00 still blackout", 3, 0, false, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("03:59 still blackout", 3, 59, false, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("04:00 ends the blackout", 4, 0, false, false, false, Outcome.SUBMIT),
                new Case("00:44 is before the guard", 0, 44, false, false, false, Outcome.SUBMIT),
                new Case("00:45 is not a guard minute: 01:00 is no scheduled run", 0, 45, false, false, false, Outcome.SUBMIT),
                new Case("23:44 before the midnight guard", 23, 44, false, false, false, Outcome.SUBMIT),
                new Case("23:45 guards the 00:00 run", 23, 45, false, false, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("23:59 guards the 00:00 run", 23, 59, false, false, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("05:45 guards 06:00", 5, 45, false, false, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("11:44 submits", 11, 44, false, false, false, Outcome.SUBMIT),
                new Case("11:45 guards 12:00", 11, 45, false, false, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("17:59 guards 18:00", 17, 59, false, false, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("18:00 itself is not a guard minute", 18, 0, false, false, false, Outcome.SUBMIT),
                new Case("a backup job outside the blackout", 10, 0, true, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("a busy source", 10, 0, false, true, false, Outcome.DEFERRED_SOURCE_BUSY),
                new Case("an open debounce", 10, 0, false, false, true, Outcome.DEBOUNCED),
                new Case("backup beats guard", 23, 50, true, false, false, Outcome.DEFERRED_BACKUP_WINDOW),
                new Case("guard beats busy source", 23, 50, false, true, false, Outcome.DEFERRED_WINDOW_GUARD),
                new Case("busy source beats debounce", 10, 0, false, true, true, Outcome.DEFERRED_SOURCE_BUSY));
        for (Case c : cases) {
            Activity activity = new Activity();
            activity.backup = c.backup();
            activity.source = c.source();
            activity.debounce = c.debounce();
            assertThat(service(activity).decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(c.h(), c.m())))
                    .as(c.name()).isEqualTo(c.expected());
        }
    }

    @Test
    void theWindowIsEvaluatedInIstanbulTimeNotUtc() {
        // 22:45Z is 01:45 Istanbul (fixed UTC+3, no DST); 01:45Z is 04:45 Istanbul.
        assertThat(service(new Activity()).decide(event(EventClass.POLICY_INSTALLED), TARGET,
                Instant.parse("2026-12-09T22:45:00Z"))).isEqualTo(Outcome.DEFERRED_BACKUP_WINDOW);
        assertThat(service(new Activity()).decide(event(EventClass.POLICY_INSTALLED), TARGET,
                Instant.parse("2026-07-09T22:45:00Z"))).isEqualTo(Outcome.DEFERRED_BACKUP_WINDOW);
        assertThat(service(new Activity()).decide(event(EventClass.POLICY_INSTALLED), TARGET,
                Instant.parse("2026-12-09T01:45:00Z"))).isEqualTo(Outcome.SUBMIT);
    }

    @Test
    void windowValuesComeFromTheSettingsNotConstants() {
        Supplier<WindowSettings> shifted = () -> new WindowSettings(LocalTime.of(4, 0), LocalTime.of(5, 0), 30);
        var svc = service(new Activity(), new EventTriggerDecisionLog(istanbul(0, 0)), shifted);
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(2, 0))).isEqualTo(Outcome.SUBMIT);
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(4, 30))).isEqualTo(Outcome.DEFERRED_BACKUP_WINDOW);
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(11, 30))).isEqualTo(Outcome.DEFERRED_WINDOW_GUARD);
        // unreadable settings fall back to the defaults, never to "no blackout"
        var broken = service(new Activity(), new EventTriggerDecisionLog(istanbul(0, 0)), () -> {
            throw new IllegalStateException("x");
        });
        assertThat(broken.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(2, 0))).isEqualTo(Outcome.DEFERRED_BACKUP_WINDOW);
    }

    @Test
    void anUnreadableJobStateDefersAndNeverSubmits() {
        Activity activity = new Activity();
        activity.fail = true;
        assertThat(service(activity).decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(10, 0)))
                .isEqualTo(Outcome.DEFERRED_BACKUP_WINDOW);
    }

    @Test
    void aHeartbeatIsNeverDecided() {
        assertThatThrownBy(() -> service(new Activity()).decide(event(EventClass.HEARTBEAT), TARGET, istanbul(10, 0)))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void fullStaysStickyOverChangedOnlyAndTheLatchIsTakenOnce() {
        var svc = service(new Activity());
        svc.latchScheduledRun("src-1", ScheduledMode.CHANGED_ONLY);
        assertThat(svc.pendingScheduledRun("src-1")).contains(ScheduledMode.CHANGED_ONLY);
        svc.latchScheduledRun("src-1", ScheduledMode.FULL);
        svc.latchScheduledRun("src-1", ScheduledMode.CHANGED_ONLY);
        assertThat(svc.pendingScheduledRun("src-1")).contains(ScheduledMode.FULL);
        assertThat(svc.pendingScheduledRun("src-2")).isEmpty();
        assertThat(svc.takePendingScheduledRun("src-1")).contains(ScheduledMode.FULL);
        assertThat(svc.takePendingScheduledRun("src-1")).isEmpty();
    }

    @Test
    void aLatchedScheduledRunHoldsEventsOfThatSourceOnlyUntilItIsTaken() {
        var svc = service(new Activity());
        svc.latchScheduledRun("src-1", ScheduledMode.FULL);
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(10, 0)))
                .isEqualTo(Outcome.DEFERRED_SOURCE_BUSY);
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), new Target("src-2", "t"), istanbul(10, 0)))
                .isEqualTo(Outcome.SUBMIT);
        svc.takePendingScheduledRun("src-1");
        assertThat(svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(10, 1))).isEqualTo(Outcome.SUBMIT);
    }

    @Test
    void everyDecisionIsCountedByOutcomeInTheLast24Hours() {
        var log = new EventTriggerDecisionLog(istanbul(0, 0));
        Activity activity = new Activity();
        var svc = service(activity, log, () -> WindowSettings.DEFAULTS);
        svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(2, 0));
        svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(2, 1));
        svc.decide(event(EventClass.POLICY_INSTALLED), TARGET, istanbul(10, 0));
        assertThat(log.countsLast24h(istanbul(10, 5)))
                .containsEntry("SUBMIT", 1L).containsEntry("DEFERRED_BACKUP_WINDOW", 2L)
                .containsEntry("DEFERRED_WINDOW_GUARD", 0L).containsEntry("DEFERRED_SOURCE_BUSY", 0L)
                .containsEntry("DEBOUNCED", 0L);
        // 24 h later the two blackout decisions have aged out; only the 10:00 one is left at 10:00 the next day.
        assertThat(log.countsLast24h(istanbul(10, 0).plusSeconds(24 * 3600))).containsEntry("SUBMIT", 1L)
                .containsEntry("DEFERRED_BACKUP_WINDOW", 0L);
        assertThat(log.countsLast24h(istanbul(10, 1).plusSeconds(24 * 3600))).containsEntry("SUBMIT", 0L);
    }
}
