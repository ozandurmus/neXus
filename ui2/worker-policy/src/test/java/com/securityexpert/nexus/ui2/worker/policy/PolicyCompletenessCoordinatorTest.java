package com.securityexpert.nexus.ui2.worker.policy;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRun;
import com.securityexpert.nexus.ui2.persistence.discovery.DiscoveryRunState;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyCollectionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRevisionRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRevisionRepository.Latest;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRevisionRepository.Revision;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRevisionRepository.RuleChanges;
import com.securityexpert.nexus.ui2.platform.JobWindowPolicy;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscript;
import com.securityexpert.nexus.ui2.worker.transcript.JobTranscriptScope;

class PolicyCompletenessCoordinatorTest {
    private static final String M1 = "{\"uid\":\"s1\",\"publish_time\":\"2026-10-17T21:00:00+0300\",\"posix\":1}";
    private static final String M2 = "{\"uid\":\"s2\",\"publish_time\":\"2026-10-18T06:00:00+0300\",\"posix\":2}";
    private static final Instant START = Instant.parse("2026-10-18T03:05:00Z");
    private final DiscoveryRun run = new DiscoveryRun("run-1", "check_point", "192.0.2.10", "synthetic-ref", "synthetic-actor",
        DiscoveryRunState.FINISHED, Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty());
    private final PolicyCollectionRepository.Request request = new PolicyCollectionRepository.Request("mds-1", "", true,
        PolicyCollectionRepository.Mode.CHANGED_ONLY, "job-1", 1);
    private PolicyRevisionRecorder recorder;
    private CpShowChangesReader reader;

    @BeforeEach void setUp() {
        recorder = mock(PolicyRevisionRecorder.class);
        reader = mock(CpShowChangesReader.class);
    }

    private PolicyCompletenessCoordinator coordinator(PolicyCompletenessSettings settings) {
        return new PolicyCompletenessCoordinator(settings, new JobWindowPolicy(Clock.fixed(START, java.time.ZoneOffset.UTC), 60), recorder, reader);
    }

    private static PolicyCompletenessSettings trial(String domain) {
        return new PolicyCompletenessSettings(Optional.empty(), Optional.of(domain), Optional.empty());
    }

    @Test void nothingObservedWritesAndReadsNothing() {
        coordinator(trial("d1")).afterCollection(run, request, new PolicyObservations(), START, () -> true, true);
        verifyNoInteractions(recorder, reader);
    }

    @Test void onlyTheTrialDomainWhoseMarkerChangedIsReadAndEveryDomainGetsARevisionRow() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, M1, false, true, 10));
        observations.add(new PolicyObservations.Cp("d2", "DOM-2", M2, M1, false, true, 10));
        when(recorder.showChangesBaseline(eq("mds-1"), anyString(), eq("job-1"), any()))
            .thenReturn(Optional.of(new PolicyRevisionRecorder.DiffBaseline(M1, true)));
        var diff = new CpShowChangesReader.Result("COLLECTED", null, 1, 2, 0, 0, 1, 0);
        when(reader.read(any(), any(), eq("d1"), eq("DOM-1"), eq(M1), eq(M2), eq(START), any())).thenReturn(diff);
        coordinator(trial("d1")).afterCollection(run, request, observations, START, () -> true, true);
        verify(reader, times(1)).read(any(), any(), anyString(), anyString(), anyString(), anyString(), any(), any());
        @SuppressWarnings("unchecked") ArgumentCaptor<Map<String, CpShowChangesReader.Result>> diffs = ArgumentCaptor.forClass(Map.class);
        verify(recorder).record(eq("mds-1"), eq("job-1"), eq(START), same(observations), diffs.capture());
        assertEquals(Map.of("d1", diff), diffs.getValue());
    }

    @Test void anUnchangedReusedOrUnreadableMarkerNeverAsksTheMdsForADiff() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M1, M1, false, true, 10));   // same as baseline
        observations.add(new PolicyObservations.Cp("d2", "DOM-2", M2, M1, true, true, 10));    // reused, already diffed up to M2
        observations.add(new PolicyObservations.Cp("d3", "DOM-3", null, M1, false, true, 10)); // no signal
        when(recorder.showChangesBaseline(any(), any(), any(), any())).thenReturn(Optional.of(new PolicyRevisionRecorder.DiffBaseline(M1, true)));
        when(recorder.showChangesBaseline(any(), eq("d2"), any(), any())).thenReturn(Optional.of(new PolicyRevisionRecorder.DiffBaseline(
            "{\"posix\":2,\"uid\":\"s2\",\"publish_time\":\"2026-10-18T06:00:00+0300\"}", true)));
        for (String domain : new String[] {"d1", "d2", "d3"})
            coordinator(trial(domain)).afterCollection(run, request, observations, START, () -> true, true);
        verifyNoInteractions(reader);
        verify(recorder, times(3)).record(any(), any(), any(), any(), eq(Map.of()));
    }

    @Test void withNoEarlierMarkerThereIsNothingToDiffAgainst() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, null, false, true, 10));
        when(recorder.showChangesBaseline(any(), any(), any(), any())).thenReturn(Optional.empty());
        coordinator(trial("d1")).afterCollection(run, request, observations, START, () -> true, true);
        verifyNoInteractions(reader);
    }

    @Test void withoutASettingTheReaderIsNeverUsedButTheRevisionRowsAreStillWritten() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, M1, false, true, 10));
        coordinator(PolicyCompletenessSettings.OFF).afterCollection(run, request, observations, START, () -> true, true);
        verifyNoInteractions(reader);
        verify(recorder).record(any(), any(), any(), same(observations), eq(Map.of()));
    }

    @Test void afterAFailedCollectionOnlyTheRevisionRowsAreWritten() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, M1, false, false, 3));
        coordinator(trial("d1")).afterCollection(run, request, observations, START, () -> true, false);
        verifyNoInteractions(reader);
        verify(recorder).record(any(), any(), any(), same(observations), eq(Map.of()));
    }

    @Test void aRecordingFailureNeverFailsThePolicyJobButALostLeaseDoes() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Pan("g1", "abc", true, null, 1));
        doThrow(new IllegalStateException("synthetic database failure")).when(recorder).record(any(), any(), any(), any(), any());
        assertDoesNotThrow(() -> coordinator(PolicyCompletenessSettings.OFF).afterCollection(run, request, observations, START, () -> true, true));
        doThrow(PolicyCollectionTrace.failure("LEASE_LOST")).when(recorder).record(any(), any(), any(), any(), any());
        assertThrows(RuntimeException.class, () -> coordinator(PolicyCompletenessSettings.OFF).afterCollection(run, request, observations, START, () -> true, true));
    }

    // ---- Show-changes cursor (PO 2026-11-26 Q6 safeguard 5; design section 6.2 item 3) ----------------------------------
    // Europe/Istanbul is UTC+3: the windows 00/06/12/18 (60 min) are 21:00-21:59, 03:00-03:59, 09:00-09:59, 15:00-15:59 UTC.
    private static final Instant AT_00 = Instant.parse("2026-10-17T21:05:00Z"), AT_06 = Instant.parse("2026-10-18T03:05:00Z"),
        AT_0930 = Instant.parse("2026-10-18T06:30:00Z"), AT_12 = Instant.parse("2026-10-18T09:05:00Z"),
        AT_1330 = Instant.parse("2026-10-18T10:30:00Z"), AT_18 = Instant.parse("2026-10-18T15:05:00Z"),
        AT_00_NEXT = Instant.parse("2026-10-18T21:05:00Z");
    private static final String P0 = marker(0, "2026-10-17T22:00:00+0300"), P1 = marker(1, "2026-10-18T02:00:00+0300"),
        P2 = marker(2, "2026-10-18T08:00:00+0300"), P3 = marker(3, "2026-10-18T11:00:00+0300");
    private static final CpShowChangesReader.Result COLLECTED = new CpShowChangesReader.Result("COLLECTED", null, 1, 1, 0, 0, 1, 0);
    private final List<String> reads = new ArrayList<>();

    private static String marker(int n, String publishTime) {
        return "{\"uid\":\"p" + n + "\",\"publish_time\":\"" + publishTime + "\",\"posix\":" + n + "}";
    }

    private static String name(String markerJson) { return "P" + markerJson.replaceAll(".*\"uid\":\"p([0-9]+)\".*", "$1"); }

    /** One policy job of the trial domain d1: the reader answers {@code outcome} and logs every span it was asked for. */
    private void job(MemoryRevisions db, PolicyCompletenessSettings settings, String jobId, Instant start, String marker,
            boolean reused, CpShowChangesReader.Result outcome) {
        var mds = mock(CpShowChangesReader.class);
        when(mds.read(any(), any(), anyString(), anyString(), anyString(), anyString(), any(), any())).thenAnswer(call -> {
            reads.add(name(call.getArgument(4)) + "->" + name(call.getArgument(5)));
            return outcome;
        });
        db.clock = start.plus(Duration.ofMinutes(25));
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", marker, null, reused, true, 10));
        new PolicyCompletenessCoordinator(settings, new JobWindowPolicy(Clock.fixed(start, ZoneOffset.UTC), 60),
            new PolicyRevisionRecorder(db), mds).afterCollection(run, new PolicyCollectionRepository.Request("mds-1", "", true,
                PolicyCollectionRepository.Mode.CHANGED_ONLY, jobId, 1), observations, start, () -> true, true);
    }

    private void job(MemoryRevisions db, String jobId, Instant start, String marker, boolean reused, CpShowChangesReader.Result outcome) {
        job(db, trial("d1"), jobId, start, marker, reused, outcome);
    }

    @Test void theCursorReachesBackOneSlotBeforeTheJobsSlotAndNeverFurther() {
        var windows = new JobWindowPolicy(Clock.fixed(AT_12, ZoneOffset.UTC), 60);
        assertEquals(Instant.parse("2026-10-18T03:00:00Z"), PolicyCompletenessCoordinator.cursorSince(windows, AT_12));
        Instant latestStart = Instant.parse("2026-10-18T09:59:59Z");
        assertTrue(windows.isOpen(latestStart));
        assertEquals(Instant.parse("2026-10-18T03:00:00Z"), PolicyCompletenessCoordinator.cursorSince(windows, latestStart));
        assertTrue(Duration.between(PolicyCompletenessCoordinator.cursorSince(windows, latestStart), latestStart)
            .compareTo(PolicyCompletenessCoordinator.COLLECTION_SLOT.multipliedBy(PolicyCompletenessCoordinator.CURSOR_LOOKBACK_SLOTS)
                .plusMinutes(windows.windowMinutes())) <= 0, "one slot plus the job window at most");
        var since = ArgumentCaptor.forClass(Instant.class);
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, M1, false, true, 10));
        new PolicyCompletenessCoordinator(trial("d1"), windows, recorder, reader).afterCollection(run, request, observations, AT_12, () -> true, true);
        verify(recorder).showChangesBaseline(eq("mds-1"), eq("d1"), eq("job-1"), since.capture());
        assertEquals(Instant.parse("2026-10-18T03:00:00Z"), since.getValue());
    }

    @Test void anOutOfWindowRunIsDiffedOnceByTheNextInWindowRunEvenWhenThatRunIsReused() {
        var db = new MemoryRevisions();
        job(db, "job-00", AT_00, P0, false, COLLECTED);   // first marker: the start of the cursor, no read
        job(db, "job-06", AT_06, P1, false, COLLECTED);
        int cursorReads = db.cursorQueries;
        job(db, "job-0930", AT_0930, P2, false, COLLECTED); // out of the window: deferred
        assertEquals(cursorReads, db.cursorQueries, "out of the window the cursor is not even read");
        assertNull(db.row("job-0930").objectsAdded());
        job(db, "job-12", AT_12, P2, true, COLLECTED);      // reused: nothing published since 09:30
        job(db, "job-18", AT_18, P2, true, COLLECTED);      // normal reused in-window run
        assertEquals(List.of("P0->P1", "P1->P2"), reads);
        assertEquals(1, db.row("job-12").objectsAdded(), "the in-window catch-up is measured on the in-window row");
        assertEquals("UNCHANGED", db.row("job-12").changeState());
    }

    @Test void aPublishAfterAnOutOfWindowRunIsDiffedFromTheCursorNeverFromTheOutOfWindowMarker() {
        var db = new MemoryRevisions();
        db.seedMeasured("job-06", AT_06, P1);
        job(db, "job-0930", AT_0930, P2, false, COLLECTED);
        job(db, "job-12", AT_12, P3, false, COLLECTED);
        assertEquals(List.of("P1->P3"), reads);
    }

    @Test void aFailedReadNeverWidensTheNextAttemptAndTheGapIsUnknown() throws Exception {
        var db = new MemoryRevisions();
        db.seedMeasured("job-06", AT_06, P1);
        job(db, "job-12", AT_12, P2, false, CpShowChangesReader.Result.unknown("TIMEOUT", 0));
        assertNull(db.row("job-12").objectsAdded(), "a failed read is UNKNOWN, never a measured zero");
        job(db, "job-1330", AT_1330, P3, false, COLLECTED);
        var transcript = new JobTranscript();
        try (var ignored = JobTranscriptScope.open(transcript)) {
            job(db, "job-18", AT_18, P3, false, CpShowChangesReader.Result.unknown("READER_BUDGET_EXHAUSTED", 0));
        }
        job(db, "job-00b", AT_00_NEXT, P3, true, COLLECTED);
        // 12:05 tried P1->P2; 18:05 restarts at the failed run's marker (P2), never P1->P3; 00:05 restarts at P3: no read.
        assertEquals(List.of("P1->P2", "P2->P3"), reads);
        var text = new ByteArrayOutputStream();
        transcript.writeTo(text);
        assertTrue(text.toString(StandardCharsets.UTF_8).contains("CP_SHOW_CHANGES_CURSOR state=RESTARTED reason=NO_MEASURED_CURSOR_IN_BOUND gap=UNKNOWN"));
        assertEquals(Optional.of(P1), db.newestMeasuredCpMarker("mds-1", "d1", "none", Instant.EPOCH), "the cursor never advanced as measured");
    }

    @Test void aTruncatedReadDoesNotAdvanceTheCursor() {
        var db = new MemoryRevisions();
        db.seedMeasured("job-06", AT_06, P1);
        job(db, "job-12", AT_12, P2, false, CpShowChangesReader.Result.unknown("TRUNCATED", 40));
        assertNull(db.row("job-12").objectsAdded());
        assertNull(db.row("job-12").objectsModified());
        assertNull(db.row("job-12").objectsRemoved());
        assertEquals(Optional.of(P1), db.newestMeasuredCpMarker("mds-1", "d1", "none", Instant.EPOCH));
        job(db, "job-18", AT_18, P2, true, COLLECTED);
        assertEquals(List.of("P1->P2"), reads, "the truncated span is not retried wider; the cursor restarts at the current marker");
    }

    @Test void aQuietDomainKeepsItsCursorWithoutAGapAndWithoutAnMdsCall() throws Exception {
        var db = new MemoryRevisions();
        db.seedMeasured("job-06", AT_06, P1);
        var transcript = new JobTranscript();
        try (var ignored = JobTranscriptScope.open(transcript)) {
            job(db, "job-12", AT_12, P1, true, COLLECTED);
            job(db, "job-18", AT_18, P1, true, COLLECTED);   // the measured row is now older than the bound
        }
        assertEquals(List.of(), reads);
        var text = new ByteArrayOutputStream();
        transcript.writeTo(text);
        assertFalse(text.toString(StandardCharsets.UTF_8).contains("gap=UNKNOWN"));
        assertTrue(text.toString(StandardCharsets.UTF_8).contains("CP_SHOW_CHANGES_CURSOR state=CURRENT"));
        job(db, "job-1930", Instant.parse("2026-10-18T16:30:00Z"), P2, false, COLLECTED);
        job(db, "job-00b", AT_00_NEXT, P2, true, COLLECTED);
        assertEquals(List.of("P1->P2"), reads, "the evening change is diffed from the unchanged cursor");
    }

    @Test void aColdStartNeverDiffsHistoryOlderThanTheBound() {
        var db = new MemoryRevisions();
        db.seedMeasured("job-old-1", Instant.parse("2026-07-01T03:05:00Z"), P0);
        db.seed("job-old-2", Instant.parse("2026-09-30T09:05:00Z"), P1);
        job(db, "job-12", AT_12, P2, false, COLLECTED);   // nothing inside the bound: start at P2, no read
        assertEquals(List.of(), reads);
        job(db, "job-18", AT_18, P3, false, COLLECTED);
        assertEquals(List.of("P2->P3"), reads);
    }

    @Test void withoutASettingNoCursorIsReadAndNoReaderIsCalled() {
        var db = new MemoryRevisions();
        for (var settings : List.of(PolicyCompletenessSettings.OFF, trial("another-domain"))) {
            job(db, settings, "job-06-" + db.rows.size(), AT_06, P1, false, COLLECTED);
            job(db, settings, "job-0930-" + db.rows.size(), AT_0930, P2, false, COLLECTED);
            job(db, settings, "job-12-" + db.rows.size(), AT_12, P2, true, COLLECTED);
        }
        assertEquals(List.of(), reads);
        assertEquals(0, db.cursorQueries);
        assertEquals(6, db.rows.size(), "the revision rows are written as before");
        assertTrue(db.rows.stream().allMatch(r -> r.revision().objectsAdded() == null));
    }

    @Test void anOutOfWindowJobNeverReadsTheCursorOrTheMds() {
        var observations = new PolicyObservations();
        observations.add(new PolicyObservations.Cp("d1", "DOM-1", M2, M1, false, true, 10));
        new PolicyCompletenessCoordinator(trial("d1"), new JobWindowPolicy(Clock.fixed(AT_0930, ZoneOffset.UTC), 60), recorder, reader)
            .afterCollection(run, request, observations, AT_0930, () -> true, true);
        verifyNoInteractions(reader);
        verify(recorder, never()).showChangesBaseline(any(), any(), any(), any());
        verify(recorder).record(any(), any(), any(), same(observations), eq(Map.of()));
    }

    /**
     * {@code policy_revision} in memory, with the filters and the order of the SQL of {@link PolicyRevisionRepository}
     * (the SQL itself is proved against PostgreSQL in PolicyCompletenessSchemaTest).
     */
    private static final class MemoryRevisions extends PolicyRevisionRepository {
        record Row(Instant observedAt, long id, Revision revision) {}
        private static final Comparator<Row> ORDER = Comparator.comparing(Row::observedAt).thenComparingLong(Row::id);
        final List<Row> rows = new ArrayList<>();
        Instant clock;
        int cursorQueries;

        MemoryRevisions() { super(null); }

        private Stream<Row> cp(String sourceId, String container, String excludingJobId, Instant since) {
            return rows.stream().filter(r -> r.revision().sourceId().equals(sourceId) && r.revision().containerRef().equals(container)
                && !r.revision().jobId().equals(excludingJobId) && PolicyRevisionRecorder.CP_MARKER.equals(r.revision().markerKind())
                && !"{}".equals(r.revision().markerJson()) && !r.observedAt().isBefore(since));
        }

        @Override public Optional<Latest> latest(String sourceId, String container, String excludingJobId) {
            return rows.stream().filter(r -> r.revision().sourceId().equals(sourceId) && r.revision().containerRef().equals(container)
                && !r.revision().jobId().equals(excludingJobId)).max(ORDER)
                .map(r -> new Latest(r.revision().revisionNo(), r.revision().markerKind(), r.revision().markerJson()));
        }

        @Override public Optional<String> newestMeasuredCpMarker(String sourceId, String container, String excludingJobId, Instant since) {
            cursorQueries++;
            return cp(sourceId, container, excludingJobId, since).filter(r -> r.revision().objectsAdded() != null).max(ORDER)
                .map(r -> r.revision().markerJson());
        }

        @Override public Optional<String> oldestCpMarker(String sourceId, String container, String excludingJobId, Instant since) {
            cursorQueries++;
            return cp(sourceId, container, excludingJobId, since).min(ORDER).map(r -> r.revision().markerJson());
        }

        @Override public boolean record(Revision r) {
            if (rows.stream().anyMatch(x -> x.revision().jobId().equals(r.jobId()) && x.revision().containerRef().equals(r.containerRef()))) return false;
            return rows.add(new Row(clock, rows.size() + 1, r));
        }

        @Override public RuleChanges ruleChanges(String sourceId, String container, Instant since) { return new RuleChanges(0, 0, 0); }
        @Override public int refreshEvidenceCounts(String jobId) { return 0; }

        void seed(String jobId, Instant start, String marker) {
            clock = start.plus(Duration.ofMinutes(25));
            record(new Revision("mds-1", "check_point", "domain", "d1", jobId, 1, "UNKNOWN", "NO_PREVIOUS_MARKER",
                PolicyRevisionRecorder.CP_MARKER, marker, true, 10, null, null, null, null, null, null, null));
        }

        void seedMeasured(String jobId, Instant start, String marker) {
            clock = start.plus(Duration.ofMinutes(25));
            record(new Revision("mds-1", "check_point", "domain", "d1", jobId, 1, "UNKNOWN", "NO_PREVIOUS_MARKER",
                PolicyRevisionRecorder.CP_MARKER, marker, true, 10, null, null, null, null, 0, 0, 0));
        }

        Revision row(String jobId) {
            return rows.stream().filter(r -> r.revision().jobId().equals(jobId)).findFirst().orElseThrow().revision();
        }
    }
}
