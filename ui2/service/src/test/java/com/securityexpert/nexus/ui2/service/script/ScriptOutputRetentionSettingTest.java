package com.securityexpert.nexus.ui2.service.script;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptExecutionSettings;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.OutputOutcome;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService.SettingsOutcome;

/**
 * Script output retention is an operator setting (V338; SCRIPT_EXECUTION_CONTRACT.md section 4 item 3; PO 2026-12-02
 * 01:00 configurable-not-constant rule). Expiry, the download refusal and the pruner cutoff use the stored days, the
 * default is 30, and an unreadable setting falls back to 30 without throwing. A movable injected clock; every date is
 * relative to it.
 */
class ScriptOutputRetentionSettingTest {

    private static final Instant T0 = Instant.parse("2026-12-05T09:00:00Z");
    private static final String ACTOR = "actor-admin-synthetic";
    private static final byte[] WRAPPED_KEY = "synthetic-wrapped-key".getBytes(StandardCharsets.UTF_8);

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

    private static ScriptRunRecord runFinishedDaysAgo(long days) {
        Instant finished = T0.minus(Duration.ofDays(days));
        return new ScriptRunRecord("job-ret-0001", "scr-ret-0001", 1, "COMPLETED", Optional.of("SUCCESS"), "MANUAL",
                Optional.empty(), "role:operator", "system:scheduler", finished.minusSeconds(60),
                Optional.of(finished.minusSeconds(5)), Optional.of(finished), Optional.of(5000L), Optional.of(0), 1, 1,
                false, false, Optional.of("script_output/synthetic-ref"), Optional.of("key-1"), WRAPPED_KEY,
                Optional.empty(), Optional.empty(), Optional.of("synthetic tail"), List.of(), List.of(), List.of(),
                Optional.empty(), Optional.empty());
    }

    private static ScriptExecutionSettings stored(int days) {
        return new ScriptExecutionSettings(days, T0.minus(Duration.ofDays(1)), "actor-admin-synthetic");
    }

    private static ScriptExecutionService service(ScriptRepository repo, Clock clock) {
        return new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null,
                mock(ArtefactStore.class), clock, ScriptExecutionService.MAX_SCRIPT_BYTES);
    }

    private static ScriptRepository repoWithDays(Integer days) {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings()).thenReturn(days == null ? Optional.empty() : Optional.of(stored(days)));
        return repo;
    }

    @Test
    void theDefaultIsThirtyDaysAndAThirtyOneDayOldRunIsExpiredWhileATwentyNineDayOldRunIsNot() {
        ScriptExecutionService service = service(repoWithDays(null), new MovableClock());

        assertThat(ScriptExecutionService.DEFAULT_OUTPUT_RETENTION_DAYS).isEqualTo(30);
        assertThat(service.outputRetentionDays(T0)).isEqualTo(30);
        assertThat(service.expiredByRetention(runFinishedDaysAgo(31), T0)).isTrue();
        assertThat(service.expiredByRetention(runFinishedDaysAgo(29), T0)).isFalse();
        assertThat(service.outputExpired(runFinishedDaysAgo(31))).isTrue();
    }

    @Test
    void sevenDaysExpiresAnEightDayOldRunAndMovesThePrunerCutoff() {
        ScriptRepository repo = repoWithDays(7);
        when(repo.findRunsWithOutputOlderThan(any(), anySet(), anyInt())).thenReturn(List.of());
        ScriptExecutionService service = service(repo, new MovableClock());

        assertThat(service.expiredByRetention(runFinishedDaysAgo(8), T0)).isTrue();
        assertThat(service.expiredByRetention(runFinishedDaysAgo(6), T0)).isFalse();

        service.pruneExpiredOutputs(T0);
        ArgumentCaptor<Instant> cutoff = ArgumentCaptor.forClass(Instant.class);
        verify(repo).findRunsWithOutputOlderThan(cutoff.capture(), anySet(), anyInt());
        assertThat(cutoff.getValue()).isEqualTo(T0.minus(Duration.ofDays(7)));
    }

    @Test
    void threeHundredSixtyFiveDaysKeepsATwoHundredDayOldRun() {
        ScriptExecutionService service = service(repoWithDays(365), new MovableClock());

        assertThat(service.expiredByRetention(runFinishedDaysAgo(200), T0)).isFalse();
        assertThat(service.expiredByRetention(runFinishedDaysAgo(366), T0)).isTrue();
    }

    @Test
    void theStaticHelpersTakeTimeAndDaysAsParameters() {
        assertThat(ScriptExecutionService.retentionCutoff(T0, 10)).isEqualTo(T0.minus(Duration.ofDays(10)));
        assertThat(ScriptExecutionService.expiredByRetention(runFinishedDaysAgo(10), T0, 10)).isFalse();
        assertThat(ScriptExecutionService.expiredByRetention(runFinishedDaysAgo(11), T0, 10)).isTrue();
        assertThat(ScriptExecutionService.expiredByRetention(runFinishedDaysAgo(11), null, 10)).isFalse();
    }

    @Test
    void aFailingSettingsReadFallsBackToThirtyAndNeverThrowsIntoAListOrADownload() throws Exception {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings()).thenThrow(new IllegalStateException("database unavailable"));
        ScriptRunRecord expired = runFinishedDaysAgo(31);
        when(repo.findRunByJobId(expired.jobId())).thenReturn(Optional.of(expired));
        ArtefactStore store = mock(ArtefactStore.class);
        ScriptExecutionService service = new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null,
                store, new MovableClock(), ScriptExecutionService.MAX_SCRIPT_BYTES);

        assertThat(service.outputExpired(expired)).isTrue();
        assertThat(service.outputExpired(runFinishedDaysAgo(29))).isFalse();
        assertThat(service.settings().stored()).isFalse();
        assertThat(service.settings().outputRetentionDays()).isEqualTo(30);

        OutputOutcome outcome = service.downloadRunOutput(expired.jobId(), ACTOR);
        assertThat(outcome).isInstanceOf(OutputOutcome.Refused.class);
        OutputOutcome.Refused refused = (OutputOutcome.Refused) outcome;
        assertThat(refused.status()).isEqualTo(410);
        assertThat(refused.code()).isEqualTo("SCRIPT_OUTPUT_EXPIRED");
        assertThat(refused.message()).contains("kept 30 days");
        verify(store, never()).retrieve(any(), any(), org.mockito.ArgumentMatchers.anyBoolean());
    }

    @Test
    void theDownloadRefusalNamesTheStoredDaysAndKeepsItsCodeAndShape() throws Exception {
        ScriptRepository repo = repoWithDays(7);
        ScriptRunRecord expired = runFinishedDaysAgo(8);
        when(repo.findRunByJobId(expired.jobId())).thenReturn(Optional.of(expired));
        ScriptExecutionService service = service(repo, new MovableClock());

        OutputOutcome.Refused refused = (OutputOutcome.Refused) service.downloadRunOutput(expired.jobId(), ACTOR);

        assertThat(refused.status()).isEqualTo(410);
        assertThat(refused.code()).isEqualTo(ScriptExecutionService.OUTPUT_EXPIRED_CODE);
        assertThat(refused.message()).isEqualTo("Run output is kept 7 days and this run's output has expired");
    }

    @Test
    void aRunInsideTheStoredRetentionStillDownloads() throws Exception {
        ScriptRepository repo = repoWithDays(90);
        ScriptRunRecord kept = runFinishedDaysAgo(60);
        when(repo.findRunByJobId(kept.jobId())).thenReturn(Optional.of(kept));
        ArtefactStore store = mock(ArtefactStore.class);
        when(store.retrieve(any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(new ByteArrayInputStream("synthetic output\n".getBytes(StandardCharsets.UTF_8)));
        ScriptExecutionService service = new ScriptExecutionService(repo, mock(CredentialReferenceRepository.class), null,
                store, new MovableClock(), ScriptExecutionService.MAX_SCRIPT_BYTES);

        assertThat(service.downloadRunOutput(kept.jobId(), ACTOR)).isInstanceOf(OutputOutcome.OutputReady.class);
    }

    @Test
    void anOutOfRangeStoredValueIsNotUsedAndTheDefaultApplies() {
        ScriptExecutionService zero = service(repoWithDays(0), new MovableClock());
        ScriptExecutionService huge = service(repoWithDays(9999), new MovableClock());

        assertThat(zero.outputRetentionDays(T0)).isEqualTo(30);
        assertThat(huge.outputRetentionDays(T0)).isEqualTo(30);
    }

    @Test
    void theStoredValueIsReusedForSixtySecondsThenReadAgain() {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings()).thenReturn(Optional.of(stored(7)), Optional.of(stored(14)));
        MovableClock clock = new MovableClock();
        ScriptExecutionService service = service(repo, clock);

        assertThat(service.outputRetentionDays(clock.instant())).isEqualTo(7);
        clock.advance(Duration.ofSeconds(59));
        assertThat(service.outputRetentionDays(clock.instant())).isEqualTo(7);
        verify(repo, times(1)).readExecutionSettings();
        clock.advance(Duration.ofSeconds(1));
        assertThat(service.outputRetentionDays(clock.instant())).isEqualTo(14);
        verify(repo, times(2)).readExecutionSettings();
    }

    @Test
    void aWriteDropsTheCacheSoTheNewValueApplies() {
        ScriptRepository repo = mock(ScriptRepository.class);
        when(repo.readExecutionSettings()).thenReturn(Optional.of(stored(30)));
        when(repo.writeExecutionSettings(7, null, null, ACTOR)).thenReturn(new ScriptExecutionSettings(7, T0, ACTOR));
        ScriptExecutionService service = service(repo, new MovableClock());
        assertThat(service.outputRetentionDays(T0)).isEqualTo(30);

        SettingsOutcome outcome = service.updateOutputRetentionDays(7, ACTOR);

        assertThat(outcome).isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(((SettingsOutcome.Stored) outcome).changed()).isTrue();
        when(repo.readExecutionSettings()).thenReturn(Optional.of(new ScriptExecutionSettings(7, T0, ACTOR)));
        assertThat(service.outputRetentionDays(T0)).isEqualTo(7);
    }

    @Test
    void aValueEqualToTheStoredOneIsANoOpThatWritesNothing() {
        ScriptRepository repo = repoWithDays(30);
        ScriptExecutionService service = service(repo, new MovableClock());

        SettingsOutcome outcome = service.updateOutputRetentionDays(30, ACTOR);

        assertThat(((SettingsOutcome.Stored) outcome).changed()).isFalse();
        verify(repo, never()).writeExecutionSettings(eq(30), any(), any(), any());
    }

    @Test
    void valuesOutsideOneTo365OrNotWholeNumbersAreRefusedWithTheRangeInTheWords() {
        ScriptRepository repo = repoWithDays(30);
        ScriptExecutionService service = service(repo, new MovableClock());

        for (Object bad : new Object[] {0, 366, -1, Long.MAX_VALUE, new java.math.BigInteger("99999999999999999999"), "abc", "7",
                7.5d, Boolean.TRUE, new Object[0]}) {
            SettingsOutcome outcome = service.updateOutputRetentionDays(bad, ACTOR);
            assertThat(outcome).as(String.valueOf(bad)).isInstanceOf(SettingsOutcome.Refused.class);
            SettingsOutcome.Refused refused = (SettingsOutcome.Refused) outcome;
            assertThat(refused.status()).isEqualTo(400);
            assertThat(refused.code()).isEqualTo("INVALID_OUTPUT_RETENTION_DAYS");
            assertThat(refused.message()).contains("1 to 365");
        }
        SettingsOutcome missing = service.updateOutputRetentionDays(null, ACTOR);
        assertThat(((SettingsOutcome.Refused) missing).message()).contains("required").contains("1 to 365");
        verify(repo, never()).writeExecutionSettings(any(), any(), any(), any());
        // the boundaries themselves are accepted
        when(repo.writeExecutionSettings(any(), any(), any(), any())).thenReturn(new ScriptExecutionSettings(1, T0, ACTOR));
        assertThat(service.updateOutputRetentionDays(1, ACTOR)).isInstanceOf(SettingsOutcome.Stored.class);
        assertThat(service.updateOutputRetentionDays(365L, ACTOR)).isInstanceOf(SettingsOutcome.Stored.class);
    }

    @Test
    void aFailingWriteIsRefusedWithoutThrowing() {
        ScriptRepository repo = repoWithDays(30);
        when(repo.writeExecutionSettings(any(), any(), any(), any())).thenThrow(new IllegalStateException("database unavailable"));
        ScriptExecutionService service = service(repo, new MovableClock());

        SettingsOutcome outcome = service.updateOutputRetentionDays(7, ACTOR);

        assertThat(((SettingsOutcome.Refused) outcome).status()).isEqualTo(500);
    }
}
