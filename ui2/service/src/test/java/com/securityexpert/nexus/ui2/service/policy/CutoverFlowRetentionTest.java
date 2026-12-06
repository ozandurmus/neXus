package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

import com.securityexpert.nexus.ui2.persistence.policy.CutoverRepository;
import com.securityexpert.nexus.ui2.platform.Clock;
import org.junit.jupiter.api.Test;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.stream.IntStream;

/** Q7 flow retention janitor: switch, bounds, per-pass counts, and a failure log that names no assessment. */
class CutoverFlowRetentionTest {
    static final String A = "00000000-0000-4000-8000-0000000000c1", B = "00000000-0000-4000-8000-0000000000c2";
    final CutoverRepository repository = mock(CutoverRepository.class);
    final List<String> lines = new ArrayList<>();
    final Instant[] now = {Instant.parse("2026-12-05T10:00:00Z")};
    final Clock clock = () -> now[0];

    static CutoverRepository.Settings stored(int days, boolean enabled) {
        return new CutoverRepository.Settings(days, enabled, Instant.parse("2026-12-01T08:00:00Z"), "synthetic-actor");
    }

    CutoverFlowRetention janitor(boolean enabled) { return new CutoverFlowRetention(repository, enabled, clock).withLog((level, line) -> lines.add(level + " " + line)); }

    @Test void switchedOffTheJanitorTouchesNothing() {
        janitor(false).tick();
        verifyNoInteractions(repository);
        assertTrue(lines.isEmpty());
    }

    @Test void aPassRemovesExpiredFlowsAndLogsTheCounts() {
        when(repository.expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(List.of(A, B));
        when(repository.deleteExpiredFlows(A, 90, CutoverFlowRetention.ACTOR)).thenReturn(120);
        when(repository.deleteExpiredFlows(B, 90, CutoverFlowRetention.ACTOR)).thenReturn(7);
        janitor(true).tick();
        verify(repository, never()).deleteAssessment(anyString(), anyString());
        assertEquals(List.of("INFO [CUTOVER_FLOW_RETENTION] pass: 2 assessment(s) past 90 days, 127 flow row(s) removed"), lines);
    }

    @Test void aFailureIsCountedByClassNameOnlyAndTheRestOfThePassContinues() {
        when(repository.expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(List.of(A, B));
        when(repository.deleteExpiredFlows(A, 90, CutoverFlowRetention.ACTOR))
            .thenThrow(new IllegalStateException("lock timeout on " + A + " segment SEG-ALPHA 192.0.2.9"));
        when(repository.deleteExpiredFlows(B, 90, CutoverFlowRetention.ACTOR)).thenReturn(3);
        var pass = janitor(true).pass();
        assertEquals(new CutoverFlowRetention.Pass(1, 3, 1), pass);
        assertEquals(1, lines.size());
        String line = lines.get(0);
        assertTrue(line.startsWith("WARNING [CUTOVER_FLOW_RETENTION] pass: 1 assessment(s) past 90 days, 3 flow row(s) removed; 1 assessment(s) failed (IllegalStateException)"), line);
        for (String secret : List.of(A, B, "SEG-ALPHA", "192.0.2.9", "lock timeout")) assertFalse(line.contains(secret), secret);
    }

    @Test void aFailedReadSkipsThePassWithoutIdentifiers() {
        when(repository.expiredAssessmentsWithFlows(anyInt(), anyInt())).thenThrow(new RuntimeException("relation for " + A));
        assertEquals(new CutoverFlowRetention.Pass(0, 0, 1), janitor(true).pass());
        verify(repository, never()).deleteExpiredFlows(anyString(), anyInt(), anyString());
        assertEquals(1, lines.size()); assertFalse(lines.get(0).contains(A)); assertTrue(lines.get(0).contains("RuntimeException"));
    }

    @Test void thePassStopsStartingAssessmentsOnceTheRowBoundIsReached() {
        var ids = IntStream.range(0, 5).mapToObj(i -> "00000000-0000-4000-8000-00000000000" + i).toList();
        when(repository.expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(ids);
        when(repository.deleteExpiredFlows(anyString(), eq(90), eq(CutoverFlowRetention.ACTOR))).thenReturn(30_000);
        var pass = janitor(true).pass();
        assertEquals(new CutoverFlowRetention.Pass(2, 60_000, 0), pass);
        verify(repository, times(2)).deleteExpiredFlows(anyString(), anyInt(), anyString());
    }

    @Test void anAssessmentAlreadyClearedByAnotherReplicaIsNotCounted() {
        when(repository.expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(List.of(A));
        when(repository.deleteExpiredFlows(A, 90, CutoverFlowRetention.ACTOR)).thenReturn(0);
        assertEquals(new CutoverFlowRetention.Pass(0, 0, 0), janitor(true).pass());
    }

    @Test void theReadSideAsksTheRepositoryWithTheRatifiedNinetyDays() {
        when(repository.flowsExpired(A, 90)).thenReturn(true);
        assertTrue(janitor(false).flowsExpired(A));
        assertEquals(90, CutoverFlowRetention.DEFAULT_RETENTION_DAYS);
    }

    // ---- the stored settings (V313; PO 2026-12-02 configurable-not-constant) ----

    @Test void withNothingStoredTheDefaultNinetyDaysAndOnApply() {
        var retention = janitor(true);
        assertEquals(new CutoverFlowRetention.Live(90, true, null, null, false), retention.live());
        assertEquals(90, retention.retentionDays());
    }

    @Test void aStoredThirtyDaysDrivesTheReadSideTheListAndTheDelete() {
        when(repository.settings()).thenReturn(Optional.of(stored(30, true)));
        when(repository.flowsExpired(A, 30)).thenReturn(true);
        when(repository.flowsExpired(B, 30)).thenReturn(false);
        when(repository.expiredAssessmentsWithFlows(30, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(List.of(A));
        when(repository.deleteExpiredFlows(A, 30, CutoverFlowRetention.ACTOR)).thenReturn(5);
        var retention = janitor(true);
        assertTrue(retention.flowsExpired(A));   // created 31 days before now: past 30, so its flows are gone and the word is true
        assertFalse(retention.flowsExpired(B));  // created 29 days before now: still inside
        assertEquals(30, retention.retentionDays());
        assertEquals(new CutoverFlowRetention.Pass(1, 5, 0), retention.pass());
        assertEquals(List.of("INFO [CUTOVER_FLOW_RETENTION] pass: 1 assessment(s) past 30 days, 5 flow row(s) removed"), lines);
        verify(repository, never()).flowsExpired(anyString(), eq(90));
    }

    @Test void aStoredNinetyKeepsTheThirtyOneDayOldAssessment() {
        when(repository.settings()).thenReturn(Optional.of(stored(90, true)));
        when(repository.flowsExpired(A, 90)).thenReturn(false);
        assertFalse(janitor(true).flowsExpired(A));
        verify(repository, never()).flowsExpired(anyString(), eq(30));
    }

    @Test void aFailingSettingsReadFallsBackToNinetyAndOnAndLogsOnce() {
        when(repository.settings()).thenThrow(new IllegalStateException("settings table for " + A));
        when(repository.expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS)).thenReturn(List.of());
        var retention = janitor(true);
        assertEquals(90, retention.retentionDays());
        now[0] = now[0].plus(Duration.ofSeconds(61));
        assertEquals(90, retention.retentionDays());
        assertEquals(new CutoverFlowRetention.Pass(0, 0, 0), retention.pass(), "the fallback is 'on': the pass runs at 90 days");
        verify(repository).expiredAssessmentsWithFlows(90, CutoverFlowRetention.MAX_ASSESSMENTS);
        long failures = lines.stream().filter(l -> l.contains("settings read failed")).count();
        assertEquals(1, failures, lines.toString());
        assertTrue(lines.get(0).contains("IllegalStateException")); assertFalse(lines.get(0).contains(A));
    }

    @Test void theStoredSwitchOffStopsThePassButTheReadSideStays() {
        when(repository.settings()).thenReturn(Optional.of(stored(30, false)));
        when(repository.flowsExpired(A, 30)).thenReturn(true);
        var retention = janitor(true);
        retention.tick();
        assertEquals(new CutoverFlowRetention.Pass(0, 0, 0), retention.pass());
        verify(repository, never()).expiredAssessmentsWithFlows(anyInt(), anyInt());
        verify(repository, never()).deleteExpiredFlows(anyString(), anyInt(), anyString());
        assertTrue(lines.isEmpty());
        assertTrue(retention.flowsExpired(A), "an assessment already cleared still reads as expired");
    }

    @Test void thePropertyIsTheHardOffEvenWhenTheStoredSwitchIsOn() {
        when(repository.settings()).thenReturn(Optional.of(stored(30, true)));
        janitor(false).tick();
        verify(repository, never()).expiredAssessmentsWithFlows(anyInt(), anyInt());
    }

    @Test void aChangedValueIsPickedUpAfterTheCacheTtlOnTheInjectedClock() {
        when(repository.settings()).thenReturn(Optional.of(stored(30, true)), Optional.of(stored(45, true)));
        var retention = janitor(true);
        assertEquals(30, retention.retentionDays());
        now[0] = now[0].plus(Duration.ofSeconds(59));
        assertEquals(30, retention.retentionDays(), "inside the TTL the cached value answers");
        verify(repository, times(1)).settings();
        now[0] = now[0].plus(Duration.ofSeconds(2));
        assertEquals(45, retention.retentionDays(), "past the TTL the stored value is read again");
        verify(repository, times(2)).settings();
    }

    @Test void aValueOutsideTheRangeIsNeverUsedAndTheDefaultApplies() {
        when(repository.settings()).thenReturn(Optional.of(stored(3, true)));
        assertEquals(90, janitor(true).retentionDays());
    }

    @Test void anUpdateRefreshesTheCacheAtOnce() {
        when(repository.settings()).thenReturn(Optional.of(stored(30, true)), Optional.of(stored(60, true)));
        when(repository.writeSettings(60, null, "synthetic-actor")).thenReturn(stored(60, true));
        var retention = janitor(true);
        assertEquals(30, retention.retentionDays());
        assertEquals(60, retention.update(60, null, "synthetic-actor").days());
        assertEquals(60, retention.retentionDays());
    }
}
