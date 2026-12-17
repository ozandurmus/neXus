package com.securityexpert.nexus.ui2.service.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCounterSampleRepository.Removed;
import com.securityexpert.nexus.ui2.platform.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.LongStream;
import org.junit.jupiter.api.Test;

/**
 * The counter-sample pruner (counter samples contract section 4 and CS-15, CS-16, CS-20): switch, bounds, per-pass counts, the overdue
 * warning, and a log that names no policy, key or counter. The evaluation time is the injected clock's, a fixed instant.
 */
class PolicyCounterSampleRetentionTest {
    static final Instant NOW = Instant.parse("2026-12-16T12:00:00Z");
    final PolicyCounterSampleRepository repository = mock(PolicyCounterSampleRepository.class);
    final List<String> lines = new ArrayList<>();
    final Clock clock = () -> NOW;

    PolicyCounterSampleRetention pruner(boolean enabled, int days) {
        return new PolicyCounterSampleRetention(repository, enabled, days, clock).withLog((level, line) -> lines.add(level + " " + line));
    }
    static Instant cutoff(int days) { return NOW.minus(Duration.ofDays(days)); }

    @Test void switchedOffThePrunerTouchesNothingAndTheDefaultsAreTheRatifiedOnes() {
        pruner(false, 120).tick();
        verifyNoInteractions(repository);
        assertTrue(lines.isEmpty());
        assertEquals(120, pruner(true, 0).retentionDays(), "an unreadable or non-positive value reads as the ratified 120 days");
        assertEquals(120, pruner(true, -5).retentionDays());
        assertEquals(30, pruner(true, 30).retentionDays());
    }

    @Test void aPassRemovesExpiredCollectionsWithTheirSamplesAndLogsCountsOnly() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of(11L, 12L));
        when(repository.deleteCollection(11L, cutoff(120))).thenReturn(new Removed(500, 1));
        when(repository.deleteCollection(12L, cutoff(120))).thenReturn(new Removed(40, 1));
        var pass = pruner(true, 120).pass(NOW);
        assertEquals(new PolicyCounterSampleRetention.Pass(2, 540, 0), pass);
        assertEquals(List.of("INFO [POLICY_COUNTER_SAMPLE_RETENTION] pass: 2 collection(s) past 120 days, 540 sample row(s) removed"), lines);
    }

    @Test void theCutoffFollowsTheConfiguredDaysFromTheGivenInstant() {
        when(repository.expiredCollectionIds(any(Instant.class), anyInt())).thenReturn(List.of());
        pruner(true, 30).pass(NOW);
        verify(repository).expiredCollectionIds(cutoff(30), PolicyCounterSampleRetention.MAX_COLLECTIONS);
        verify(repository).collectionsBefore(cutoff(30).minus(Duration.ofDays(PolicyCounterSampleRetention.OVERDUE_GRACE_DAYS)));
    }

    @Test void aSecondPassFindingNothingRemovesNothing() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of());
        assertEquals(new PolicyCounterSampleRetention.Pass(0, 0, 0), pruner(true, 120).pass(NOW));
        verify(repository, never()).deleteCollection(anyLong(), any(Instant.class));
    }

    @Test void aCollectionAlreadyRemovedByAnotherReplicaCountsAsNothing() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of(11L));
        when(repository.deleteCollection(11L, cutoff(120))).thenReturn(new Removed(0, 0));
        assertEquals(new PolicyCounterSampleRetention.Pass(0, 0, 0), pruner(true, 120).pass(NOW));
    }

    @Test void aFailureIsCountedByClassNameOnlyAndTheRestOfThePassContinues() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of(11L, 12L));
        when(repository.deleteCollection(11L, cutoff(120))).thenThrow(new IllegalStateException("lock timeout on policy-synthetic-1 192.0.2.9 rule uuid:abc"));
        when(repository.deleteCollection(12L, cutoff(120))).thenReturn(new Removed(3, 1));
        var pass = pruner(true, 120).pass(NOW);
        assertEquals(new PolicyCounterSampleRetention.Pass(1, 3, 1), pass);
        assertEquals(1, lines.size());
        String line = lines.get(0);
        assertTrue(line.startsWith("WARNING [POLICY_COUNTER_SAMPLE_RETENTION] pass: 1 collection(s) past 120 days, 3 sample row(s) removed; 1 collection(s) failed (IllegalStateException)"), line);
        for (String secret : List.of("policy-synthetic-1", "192.0.2.9", "uuid:abc", "lock timeout")) assertFalse(line.contains(secret), secret);
    }

    @Test void aCollectionWhoseRemovalThrewIsRetriedOnTheNextPass() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of(11L));
        when(repository.deleteCollection(11L, cutoff(120))).thenThrow(new IllegalStateException("lock timeout")).thenReturn(new Removed(8, 1));
        var pruner = pruner(true, 120);
        assertEquals(new PolicyCounterSampleRetention.Pass(0, 0, 1), pruner.pass(NOW));
        assertEquals(new PolicyCounterSampleRetention.Pass(1, 8, 0), pruner.pass(NOW), "the same collection is tried again and now goes");
        assertTrue(lines.get(0).startsWith("WARNING ") && lines.get(0).contains("1 collection(s) failed (IllegalStateException)"), lines.get(0));
        assertTrue(lines.get(1).startsWith("INFO "), lines.get(1));
    }

    @Test void aFailedReadOfTheExpiredSetSkipsThePassWithAWarningNeverSilently() {
        when(repository.expiredCollectionIds(any(Instant.class), anyInt())).thenThrow(new RuntimeException("relation for policy-synthetic-1"));
        assertEquals(new PolicyCounterSampleRetention.Pass(0, 0, 1), pruner(true, 120).pass(NOW));
        verify(repository, never()).deleteCollection(anyLong(), any(Instant.class));
        assertEquals(1, lines.size());
        assertTrue(lines.get(0).startsWith("WARNING [POLICY_COUNTER_SAMPLE_RETENTION] pass skipped"), lines.get(0));
        assertTrue(lines.get(0).contains("RuntimeException"));
        assertFalse(lines.get(0).contains("policy-synthetic-1"));
    }

    @Test void thePassStopsStartingCollectionsOnceTheRowBoundIsReached() {
        List<Long> ids = LongStream.rangeClosed(1, 5).boxed().toList();
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(ids);
        when(repository.deleteCollection(anyLong(), any(Instant.class))).thenReturn(new Removed((int) PolicyCounterSampleRetention.MAX_ROWS / 2, 1));
        var pass = pruner(true, 120).pass(NOW);
        assertEquals(new PolicyCounterSampleRetention.Pass(2, PolicyCounterSampleRetention.MAX_ROWS, 0), pass, "two collections reach the bound; the other three wait for the next pass");
        verify(repository, times(2)).deleteCollection(anyLong(), any(Instant.class));
    }

    @Test void anOverduePrunerWarnsWithACountAndNothingElse() {
        when(repository.expiredCollectionIds(cutoff(120), PolicyCounterSampleRetention.MAX_COLLECTIONS)).thenReturn(List.of());
        when(repository.collectionsBefore(cutoff(120).minus(Duration.ofDays(7)))).thenReturn(4L);
        pruner(true, 120).pass(NOW);
        assertEquals(2, lines.size());
        assertEquals("WARNING [POLICY_COUNTER_SAMPLE_RETENTION] overdue: 4 collection(s) are more than 7 days past retention; the pruner is behind", lines.get(1));
    }

}
