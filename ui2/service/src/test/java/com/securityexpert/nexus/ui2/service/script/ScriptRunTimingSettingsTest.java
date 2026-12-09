package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptExecutionSettings;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.platform.RoleToken;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.CreateScriptCommand;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.Outcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.SettingsOutcome;

/**
 * The scheduler catch-up window and the default timeout of a new script are audited operator settings (the V369 columns
 * of {@code script_execution_settings}; SCRIPT_EXECUTION_CONTRACT.md sections 3.4 and 2; PO 2026-12-02 01:00
 * configurable-not-constant rule). An in-memory settings row stands in for the table; every instant comes from an
 * injected clock the test moves.
 */
class ScriptRunTimingSettingsTest {

    private static final Instant T0 = Instant.parse("2026-12-09T02:40:00Z");
    private static final String ACTOR = "actor-admin-synthetic";

    @TempDir
    Path tempDir;

    /** A clock the test moves. */
    private static final class MovableClock extends Clock {
        private final AtomicReference<Instant> now = new AtomicReference<>(T0);

        void advance(Duration by) {
            now.updateAndGet(i -> i.plus(by));
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now.get();
        }
    }

    /** The settings row: what the repository reads and writes (null row = no row). */
    private static final class Row {
        ScriptExecutionSettings value;
        int writes;
    }

    private static ScriptRepository repoWith(Row row) {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings()).thenAnswer(inv -> Optional.ofNullable(row.value));
        when(repo.writeExecutionSettings(any(), any(), any(), anyString())).thenAnswer(inv -> {
            ScriptExecutionSettings old = row.value != null ? row.value
                    : new ScriptExecutionSettings(30, 3600, 300, null, null);
            Integer days = inv.getArgument(0);
            Integer catchUp = inv.getArgument(1);
            Integer timeout = inv.getArgument(2);
            row.writes++;
            row.value = new ScriptExecutionSettings(days != null ? days : old.outputRetentionDays(),
                    catchUp != null ? catchUp : old.catchUpWindowSeconds(),
                    timeout != null ? timeout : old.defaultTimeoutSeconds(), T0, ACTOR);
            return row.value;
        });
        return repo;
    }

    private static Row rowWith(int days, int catchUp, int timeout) {
        Row row = new Row();
        row.value = new ScriptExecutionSettings(days, catchUp, timeout, T0.minusSeconds(86_400), ACTOR);
        return row;
    }

    private static ScriptExecutionService service(ScriptRepository repo, Clock clock) {
        return new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null, null, clock,
                ScriptExecutionService.MAX_SCRIPT_BYTES);
    }

    private static Map<String, Object> body(Object... pairs) {
        Map<String, Object> out = new HashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            out.put((String) pairs[i], pairs[i + 1]);
        }
        return out;
    }

    private static SettingsOutcome.Refused refused(SettingsOutcome outcome) {
        assertThat(outcome).isInstanceOf(SettingsOutcome.Refused.class);
        return (SettingsOutcome.Refused) outcome;
    }

    // ------------------------------------------------------------------ the shipped values

    @Test
    void theShippedValuesAre3600SecondsAnd300SecondsWithNoRowAndOnAFailingRead() {
        Row none = new Row();
        ScriptExecutionService noRow = service(repoWith(none), new MovableClock());
        assertThat(noRow.catchUpWindowSeconds(T0)).isEqualTo(3600);
        assertThat(noRow.defaultTimeoutSeconds(T0)).isEqualTo(300);
        assertThat(ScriptScheduler.CATCH_UP_WINDOW_SECONDS).isEqualTo(3600L);
        assertThat(ScriptExecutionService.DEFAULT_TIMEOUT_SECONDS).isEqualTo(300);

        ScriptRepository failing = mock(ScriptRepository.class);
        when(failing.readExecutionSettings()).thenThrow(new IllegalStateException("database unavailable"));
        ScriptExecutionService unreadable = service(failing, new MovableClock());
        assertThat(unreadable.catchUpWindowSeconds(T0)).isEqualTo(3600);
        assertThat(unreadable.defaultTimeoutSeconds(T0)).isEqualTo(300);
        assertThat(unreadable.settings().stored()).isFalse();
        assertThat(unreadable.settings().catchUpWindowSeconds()).isEqualTo(3600);
        assertThat(unreadable.settings().defaultTimeoutSeconds()).isEqualTo(300);
    }

    @Test
    void aStoredValueOutsideItsRangeFallsBackToItsOwnDefaultAndKeepsTheOthers() {
        Row row = rowWith(14, 5, 5000);
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        assertThat(service.outputRetentionDays(T0)).isEqualTo(14);
        assertThat(service.catchUpWindowSeconds(T0)).isEqualTo(3600);
        assertThat(service.defaultTimeoutSeconds(T0)).isEqualTo(300);
        assertThat(service.settings().stored()).isFalse();
    }

    @Test
    void theStoredValuesAreUsedAndReadAgainAfterSixtySeconds() {
        Row row = rowWith(30, 600, 120);
        MovableClock clock = new MovableClock();
        ScriptRepository repo = repoWith(row);
        ScriptExecutionService service = service(repo, clock);

        assertThat(service.catchUpWindowSeconds(clock.instant())).isEqualTo(600);
        assertThat(service.defaultTimeoutSeconds(clock.instant())).isEqualTo(120);
        verify(repo, times(1)).readExecutionSettings();

        row.value = new ScriptExecutionSettings(30, 300, 90, T0, ACTOR);
        clock.advance(Duration.ofSeconds(59));
        assertThat(service.catchUpWindowSeconds(clock.instant())).isEqualTo(600);
        clock.advance(Duration.ofSeconds(1));
        assertThat(service.catchUpWindowSeconds(clock.instant())).isEqualTo(300);
        assertThat(service.defaultTimeoutSeconds(clock.instant())).isEqualTo(90);
    }

    // ------------------------------------------------------------------ the write

    @Test
    void theCatchUpWindowIsAcceptedAtBothBoundsAndRefusedOneBelow() {
        Row row = new Row();
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        assertThat(service.updateExecutionSettings(body("catch_up_window_seconds", 60), ACTOR))
                .isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(row.value.catchUpWindowSeconds()).isEqualTo(60);
        assertThat(service.updateExecutionSettings(body("catch_up_window_seconds", 3600), ACTOR))
                .isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(row.value.catchUpWindowSeconds()).isEqualTo(3600);
        SettingsOutcome.Refused below = refused(service.updateExecutionSettings(body("catch_up_window_seconds", 59), ACTOR));
        assertThat(below.status()).isEqualTo(400);
        assertThat(below.code()).isEqualTo("INVALID_CATCH_UP_WINDOW_SECONDS");
        assertThat(below.message()).contains("60 to 3600");
        assertThat(row.writes).isEqualTo(2);
    }

    @Test
    void aCatchUpWindowAboveTheContractIsRefusedWithItsClosedCodeNotTheRangeCode() {
        Row row = rowWith(30, 3600, 300);
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        for (Object above : new Object[] {3601, 7200, 86_400L, java.math.BigInteger.valueOf(Long.MAX_VALUE)}) {
            SettingsOutcome.Refused refused = refused(service.updateExecutionSettings(
                    body("catch_up_window_seconds", above), ACTOR));
            assertThat(refused.status()).isEqualTo(400);
            assertThat(refused.code()).isEqualTo(ScriptExecutionService.CATCH_UP_WINDOW_ABOVE_CONTRACT);
            assertThat(refused.message()).contains("3600").contains("Product Owner");
        }
        assertThat(row.writes).isZero();
    }

    @Test
    void theDefaultTimeoutIsAcceptedAtBothBoundsAndRefusedOneBeyond() {
        Row row = new Row();
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        assertThat(service.updateExecutionSettings(body("default_timeout_seconds", 30), ACTOR))
                .isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(row.value.defaultTimeoutSeconds()).isEqualTo(30);
        assertThat(service.updateExecutionSettings(body("default_timeout_seconds", 3600), ACTOR))
                .isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(row.value.defaultTimeoutSeconds()).isEqualTo(3600);
        for (Object bad : new Object[] {29, 3601, 0, -1}) {
            SettingsOutcome.Refused refused = refused(service.updateExecutionSettings(
                    body("default_timeout_seconds", bad), ACTOR));
            assertThat(refused.code()).isEqualTo("INVALID_DEFAULT_TIMEOUT_SECONDS");
            assertThat(refused.message()).contains("30 to 3600");
        }
        assertThat(row.writes).isEqualTo(2);
    }

    @Test
    void aValueThatIsNotAWholeNumberIsRefusedForEveryKey() {
        Row row = new Row();
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        for (Object notWhole : new Object[] {"600", 600.5, true, null, List.of(600)}) {
            assertThat(refused(service.updateExecutionSettings(body("catch_up_window_seconds", notWhole), ACTOR)).code())
                    .isEqualTo("INVALID_CATCH_UP_WINDOW_SECONDS");
            assertThat(refused(service.updateExecutionSettings(body("default_timeout_seconds", notWhole), ACTOR)).code())
                    .isEqualTo("INVALID_DEFAULT_TIMEOUT_SECONDS");
            assertThat(refused(service.updateExecutionSettings(body("output_retention_days", notWhole), ACTOR)).code())
                    .isEqualTo("INVALID_OUTPUT_RETENTION_DAYS");
        }
        assertThat(row.writes).isZero();
    }

    @Test
    void theWholeBodyIsValidatedBeforeAnythingIsStored() {
        Row row = rowWith(30, 3600, 300);
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        assertThat(refused(service.updateExecutionSettings(
                body("output_retention_days", 7, "catch_up_window_seconds", 5000), ACTOR)).code())
                .isEqualTo("CATCH_UP_WINDOW_ABOVE_CONTRACT");
        assertThat(refused(service.updateExecutionSettings(
                body("catch_up_window_seconds", 600, "default_timeout_seconds", 5), ACTOR)).code())
                .isEqualTo("INVALID_DEFAULT_TIMEOUT_SECONDS");
        assertThat(refused(service.updateExecutionSettings(
                body("default_timeout_seconds", 120, "output_retention_days", 0), ACTOR)).code())
                .isEqualTo("INVALID_OUTPUT_RETENTION_DAYS");
        assertThat(row.writes).isZero();
        assertThat(row.value).isEqualTo(rowWith(30, 3600, 300).value);
    }

    @Test
    void aBodyNamingNoSettingIsRefusedAndNothingIsRead() {
        Row row = new Row();
        ScriptExecutionService service = service(repoWith(row), new MovableClock());

        assertThat(refused(service.updateExecutionSettings(body(), ACTOR)).code()).isEqualTo("SETTINGS_REQUIRED");
        assertThat(refused(service.updateExecutionSettings(body("other", 7), ACTOR)).code()).isEqualTo("SETTINGS_REQUIRED");
        assertThat(refused(service.updateExecutionSettings(null, ACTOR)).code()).isEqualTo("SETTINGS_REQUIRED");
        assertThat(row.writes).isZero();
    }

    @Test
    void aSubsetWritesOnlyTheNamedKeysAndTheOthersStayAsStored() {
        Row row = rowWith(14, 1800, 120);
        ScriptRepository repo = repoWith(row);
        ScriptExecutionService service = service(repo, new MovableClock());

        SettingsOutcome outcome = service.updateExecutionSettings(body("catch_up_window_seconds", 600), ACTOR);

        assertThat(outcome).isInstanceOf(SettingsOutcome.Stored.class);
        SettingsOutcome.Stored stored = (SettingsOutcome.Stored) outcome;
        assertThat(stored.changed()).isTrue();
        assertThat(stored.view().catchUpWindowSeconds()).isEqualTo(600);
        assertThat(stored.view().outputRetentionDays()).isEqualTo(14);
        assertThat(stored.view().defaultTimeoutSeconds()).isEqualTo(120);
        verify(repo).writeExecutionSettings(null, 600, null, ACTOR);
    }

    @Test
    void aWriteOfTheStoredValuesIsANoOpThatWritesNothing() {
        Row row = rowWith(14, 600, 120);
        ScriptRepository repo = repoWith(row);
        ScriptExecutionService service = service(repo, new MovableClock());

        SettingsOutcome same = service.updateExecutionSettings(
                body("catch_up_window_seconds", 600, "default_timeout_seconds", 120, "output_retention_days", 14), ACTOR);

        assertThat(same).isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(((SettingsOutcome.Stored) same).changed()).isFalse();
        verify(repo, never()).writeExecutionSettings(any(), any(), any(), any());

        // one changed key among unchanged ones is a real write
        SettingsOutcome one = service.updateExecutionSettings(
                body("catch_up_window_seconds", 600, "default_timeout_seconds", 121), ACTOR);
        assertThat(((SettingsOutcome.Stored) one).changed()).isTrue();
        verify(repo).writeExecutionSettings(null, 600, 121, ACTOR);
    }

    @Test
    void aWriteIsAppliedByThisInstanceAtOnceAndAnAnonymousWriterIsRefused() {
        Row row = rowWith(30, 3600, 300);
        MovableClock clock = new MovableClock();
        ScriptExecutionService service = service(repoWith(row), clock);
        assertThat(service.catchUpWindowSeconds(clock.instant())).isEqualTo(3600);

        assertThat(refused(service.updateExecutionSettings(body("catch_up_window_seconds", 600), " ")).status())
                .isEqualTo(403);
        service.updateExecutionSettings(body("catch_up_window_seconds", 600), ACTOR);

        assertThat(service.catchUpWindowSeconds(clock.instant())).isEqualTo(600);
    }

    @Test
    void aFailingWriteIsAClosedFiveHundred() {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.writeExecutionSettings(any(), any(), any(), anyString())).thenThrow(new IllegalStateException("down"));
        ScriptExecutionService service = service(repo, new MovableClock());

        SettingsOutcome.Refused refused = refused(service.updateExecutionSettings(body("default_timeout_seconds", 60), ACTOR));
        assertThat(refused.status()).isEqualTo(500);
        assertThat(refused.code()).isEqualTo("SETTINGS_WRITE_FAILED");
    }

    // ------------------------------------------------------------------ the scheduler

    private static ScriptRunRecord admittedRun(Instant slot) {
        return new ScriptRunRecord("job-timing-0001", "scr-timing-0001", 1, "QUEUED", Optional.empty(), "SCHEDULED",
                Optional.of(slot), "role:operator", "system:script_scheduler", T0, Optional.empty(), Optional.empty(),
                Optional.empty(), Optional.empty(), 1, 1, false, false, Optional.empty(), Optional.empty(), null,
                Optional.empty(), Optional.empty(), Optional.empty(), List.of(), List.of(), List.of(),
                Optional.empty(), Optional.empty());
    }

    private static ScriptRepository schedulerRepo(Row row) {
        ScriptRepository repo = repoWith(row);
        ScriptRecord nightly = new ScriptRecord("scr-timing-0001", "nightly-check", "sh", 1, true,
                Optional.of("0 2 * * *"), 300, List.of(), List.of(), List.of(), "none", RoleToken.OPERATOR, "admin",
                T0, T0);
        when(repo.findAll()).thenReturn(List.of(nightly));
        when(repo.findVersion("scr-timing-0001", 1)).thenReturn(Optional.of(new ScriptVersionRecord("scr-timing-0001", 1,
                "a".repeat(64), 16L, "script_body/scr-timing-0001/enc", "key-1", new byte[32], List.of(), List.of(),
                List.of(), "admin", T0)));
        when(repo.admitRun(any(), any(), org.mockito.ArgumentMatchers.anyInt(), any(), any(), any(), any(), any(), any(),
                any(), any(), any())).thenAnswer(inv -> {
                    Optional<Instant> slot = inv.getArgument(4);
                    return Optional.of(admittedRun(slot.orElseThrow()));
                });
        return repo;
    }

    @Test
    void aSlotMissedFortyMinutesAgoFiresAtTheDefaultWindowAndNotAtSixHundredSeconds() {
        MovableClock clock = new MovableClock(); // 02:40, the 02:00 slot was missed 40 minutes ago
        Row defaults = new Row();
        ScriptRepository repoDefault = schedulerRepo(defaults);
        ScriptExecutionService serviceDefault = service(repoDefault, clock);
        ScriptScheduler schedulerDefault = new ScriptScheduler(repoDefault, serviceDefault, clock, ZoneOffset.UTC);

        assertThat(schedulerDefault.evaluateAt(clock.instant())).isEqualTo(1);

        Row tight = rowWith(30, 600, 300);
        ScriptRepository repoTight = schedulerRepo(tight);
        ScriptExecutionService serviceTight = service(repoTight, clock);
        ScriptScheduler schedulerTight = new ScriptScheduler(repoTight, serviceTight, clock, ZoneOffset.UTC);

        assertThat(schedulerTight.evaluateAt(clock.instant())).isZero();
        verify(repoTight, never()).admitRun(any(), any(), org.mockito.ArgumentMatchers.anyInt(), any(), any(), any(), any(),
                any(), any(), any(), any(), any());
    }

    @Test
    void aMissInsideAShortenedWindowStillFires() {
        MovableClock clock = new MovableClock();
        clock.advance(Duration.ofMinutes(-35)); // 02:05, five minutes after the 02:00 slot
        Row tight = rowWith(30, 600, 300);
        ScriptRepository repo = schedulerRepo(tight);
        ScriptScheduler scheduler = new ScriptScheduler(repo, service(repo, clock), clock, ZoneOffset.UTC);

        assertThat(scheduler.evaluateAt(clock.instant())).isEqualTo(1);
    }

    @Test
    void theSchedulerFollowsAChangedWindowWithinAMinuteAndReadsOncePerTick() {
        MovableClock clock = new MovableClock();
        clock.advance(Duration.ofMinutes(-20)); // 02:20, the slot is 20 minutes old
        Row row = rowWith(30, 3600, 300);
        ScriptRepository repo = schedulerRepo(row);
        ScriptScheduler scheduler = new ScriptScheduler(repo, service(repo, clock), clock, ZoneOffset.UTC);

        assertThat(scheduler.evaluateAt(clock.instant())).isEqualTo(1);
        verify(repo, times(1)).readExecutionSettings();

        row.value = new ScriptExecutionSettings(30, 600, 300, T0, ACTOR);
        clock.advance(Duration.ofSeconds(60));
        assertThat(scheduler.evaluateAt(clock.instant())).isZero();
    }

    @Test
    void anUnreadableWindowNeverStopsAScheduledRun() {
        MovableClock clock = new MovableClock();
        ScriptRepository repo = schedulerRepo(new Row());
        when(repo.readExecutionSettings()).thenThrow(new IllegalStateException("database unavailable"));
        ScriptScheduler scheduler = new ScriptScheduler(repo, service(repo, clock), clock, ZoneOffset.UTC);

        assertThat(scheduler.evaluateAt(clock.instant())).isEqualTo(1);
    }

    // ------------------------------------------------------------------ the create default

    private ScriptExecutionService createService(Row row, ScriptRepository repo) {
        String key = Base64.getEncoder().encodeToString(new byte[32]);
        FileArtefactStore store = new FileArtefactStore(tempDir.resolve("artefacts"), ArtefactStoreCipher.fromBase64Key(key));
        when(repo.create(any(), any(), anyString(), anyString())).thenAnswer(inv -> inv.getArgument(0));
        return new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null, store,
                new MovableClock(), 4096);
    }

    private static CreateScriptCommand create(String fileName, Integer timeoutSeconds) {
        return new CreateScriptCommand(null, fileName, null, "echo ok\n".getBytes(StandardCharsets.UTF_8), null, false,
                timeoutSeconds, List.of(), List.of(), "none", null);
    }

    private static int createdTimeout(Outcome outcome) {
        assertThat(outcome).isInstanceOf(Outcome.Ok.class);
        return ((Outcome.Ok) outcome).details().script().timeoutSeconds();
    }

    @Test
    void aScriptCreatedWithoutATimeoutGetsTheStoredDefaultAndOneWithATimeoutKeepsItsOwn() {
        Row row = rowWith(30, 3600, 120);
        ScriptRepository repo = repoWith(row);
        ScriptExecutionService service = createService(row, repo);

        assertThat(createdTimeout(service.create(create("stored-default.sh", null), "actor-secadmin"))).isEqualTo(120);
        assertThat(createdTimeout(service.create(create("explicit.sh", 45), "actor-secadmin"))).isEqualTo(45);
        // an explicit timeout keeps its own 1..3600 validation, below the 30 s floor of the default
        assertThat(createdTimeout(service.create(create("explicit-one.sh", 1), "actor-secadmin"))).isEqualTo(1);
        assertThat(createdTimeout(service.create(create("explicit-max.sh", 3600), "actor-secadmin"))).isEqualTo(3600);
        Outcome zero = service.create(create("explicit-zero.sh", 0), "actor-secadmin");
        assertThat(zero).isInstanceOf(Outcome.Refused.class);
        assertThat(((Outcome.Refused) zero).code()).isEqualTo("INVALID_TIMEOUT");
        Outcome over = service.create(create("explicit-over.sh", 3601), "actor-secadmin");
        assertThat(((Outcome.Refused) over).code()).isEqualTo("INVALID_TIMEOUT");
    }

    @Test
    void aScriptCreatedWithoutATimeoutGetsThreeHundredWithNoRowAndOnAFailingRead() {
        ScriptRepository none = repoWith(new Row());
        assertThat(createdTimeout(createService(new Row(), none).create(create("no-row.sh", null), "actor-secadmin")))
                .isEqualTo(300);

        ScriptRepository failing = mock(ScriptRepository.class);
        when(failing.readExecutionSettings()).thenThrow(new IllegalStateException("database unavailable"));
        assertThat(createdTimeout(createService(new Row(), failing).create(create("unreadable.sh", null), "actor-secadmin")))
                .isEqualTo(300);
    }
}
