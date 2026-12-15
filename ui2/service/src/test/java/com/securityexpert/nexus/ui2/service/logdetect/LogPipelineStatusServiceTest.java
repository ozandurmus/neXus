package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.IndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PendingChunk;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning;
import com.securityexpert.nexus.ui2.service.systemlog.LogMasking;

/**
 * The pipeline status words (design 7.4, G980-D15): off is "nothing is analysed" with no findings sentence, pending chunks give
 * an estimate that says it is one, every non-indexed status has its meaning, the unparsed share is per source and an unreadable
 * store is UNKNOWN, never zeros. Synthetic counts; the clock is pinned.
 */
class LogPipelineStatusServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-02T09:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 12, 1);
    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final LogPipelineStatusService service = new LogPipelineStatusService(repo, Clock.fixed(NOW, ZoneOffset.UTC));

    private void chunks(int n) {
        for (int i = 0; i < n; i++) repo.pending.add(new PendingChunk("c" + i, "FW-TANGO-04", "cp_messages", "job-1", DAY));
    }

    private void indexed(String chunk, String source, long lines, long matched, long unparsed) {
        state(chunk, source, "INDEXED", lines, matched, unparsed);
    }

    private void state(String chunk, String source, String status, long lines, long matched, long unparsed) {
        repo.states.put(chunk, new IndexState(chunk, LogMasking.RULE_SET, HardwareMarkers.LIST_VERSION, "FW-TANGO-04", source,
                "job-1", DAY, status, lines, matched, unparsed));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    @Test
    void switchOffSaysNothingIsAnalysedAndWritesNoFindingsSentence() {
        repo.settings = new Settings(false, null, null, null);
        chunks(10);
        Map<String, Object> s = service.status();
        assertEquals("OFF", s.get("state"));
        assertEquals("Log detection is off: nothing is analysed.", s.get("headline"));
        assertNull(s.get("findings"), "zero findings must never read as no problems");
        assertNull(s.get("findings_sentence"));
        assertNull(s.get("chunks"));
        assertNull(s.get("estimate"));
        assertEquals(false, s.get("enabled"));
        assertEquals(HardwareMarkers.LIST_VERSION, s.get("marker_list_version"));
        assertEquals(LogMasking.RULE_SET, s.get("masking_rule_set"));
    }

    @Test
    void threeOfTenPendingGivesTheEstimateSentenceLabelledAsAnEstimate() {
        chunks(10);
        for (int i = 3; i < 10; i++) indexed("c" + i, "cp_messages", 100, 5, 1);
        Map<String, Object> s = service.status();
        assertEquals("INDEXING", s.get("state"));
        Map<String, Object> chunks = map(s.get("chunks"));
        assertEquals(10L, chunks.get("stored"));
        assertEquals(7L, chunks.get("indexed"));
        assertEquals(3L, chunks.get("pending"));
        assertEquals(0L, chunks.get("not_indexed"));
        Map<String, Object> estimate = map(s.get("estimate"));
        assertEquals(1L, estimate.get("passes"));
        assertEquals(5L, estimate.get("minutes"));
        assertEquals(true, estimate.get("estimate"));
        assertEquals("Estimate: about 5 minutes for 3 waiting chunks at 40 chunks per 5-minute pass. It assumes every pass runs and "
                + "does not count chunks that are collected meanwhile.", estimate.get("sentence"));
        assertTrue(((String) s.get("headline")).contains("7 chunks of 10 stored chunks are indexed and 3 chunks are waiting"));
        String findings = (String) s.get("findings_sentence");
        assertTrue(findings.contains("so far") && findings.contains("not a complete count"), findings);
    }

    @Test
    void theMarkerListChangeBacklogIsEstimatedInHours() {
        chunks(7150);
        Map<String, Object> estimate = map(service.status().get("estimate"));
        assertEquals(179L, estimate.get("passes"));
        assertTrue(((String) estimate.get("sentence")).startsWith("Estimate: about 15 hours for 7150 waiting chunks at 40 chunks per "
                + "5-minute pass"), (String) estimate.get("sentence"));
    }

    @Test
    void aRowOfAnotherMarkerListVersionDoesNotCountAsCurrent() {
        chunks(2);
        repo.states.put("c0", new IndexState("c0", LogMasking.RULE_SET, "markers-p1-1", "FW-TANGO-04", "cp_messages", "job-1", DAY,
                "INDEXED", 50, 5, 0));
        Map<String, Object> chunks = map(service.status().get("chunks"));
        assertEquals(0L, chunks.get("indexed"));
        assertEquals(2L, chunks.get("pending"));
    }

    @Test
    void everyNonIndexedStatusIsListedWithItsCountAndMeaning() {
        chunks(8);
        String[] statuses = {"MASKING_UNAVAILABLE", "UNREADABLE", "STORE_UNAVAILABLE", "LINE_TOO_LONG", "LINE_COUNT_MISMATCH",
                "UNSUPPORTED", "PRUNED", "NOT_APPLICABLE"};
        for (int i = 0; i < statuses.length; i++) state("c" + i, "cp_messages", statuses[i], 0, 0, 0);
        Map<String, Object> s = service.status();
        assertEquals("COMPLETE", s.get("state"));
        assertTrue(((String) s.get("headline")).contains("8 chunks not indexed"), (String) s.get("headline"));
        List<Map<String, Object>> rows = list(map(s.get("chunks")).get("statuses"));
        assertEquals(List.of(statuses), rows.stream().map(r -> (String) r.get("status")).toList());
        for (Map<String, Object> r : rows) {
            assertEquals(1L, r.get("chunks"), (String) r.get("status"));
            assertFalse(((String) r.get("meaning")).isBlank(), (String) r.get("status"));
        }
        assertNull(s.get("estimate"), "nothing is waiting");
    }

    @Test
    void theUnparsedShareIsPerSourceAndFlagsTheSourceAboveTheLimit() {
        repo.pending.add(new PendingChunk("c0", "FW-TANGO-04", "cp_messages", "job-1", DAY));
        repo.pending.add(new PendingChunk("c1", "FW-JULIET-06", "pan_system", "job-2", DAY));
        indexed("c0", "cp_messages", 1000, 20, 20);
        indexed("c1", "pan_system", 400, 10, 100);
        List<Map<String, Object>> sources = list(service.status().get("sources"));
        assertEquals(2, sources.size());
        Map<String, Object> cp = sources.get(0);
        assertEquals("cp_messages", cp.get("source_key"));
        assertEquals(0.02, (double) cp.get("unparsed_share"), 1e-9);
        assertEquals(false, cp.get("over_limit"));
        Map<String, Object> pan = sources.get(1);
        assertEquals("pan_system", pan.get("source_key"));
        assertEquals(0.25, (double) pan.get("unparsed_share"), 1e-9);
        assertEquals(true, pan.get("over_limit"));
        assertTrue(((String) pan.get("sentence")).contains("100 lines of 400 indexed lines have no readable device-local time (25.0%)"),
                (String) pan.get("sentence"));
        assertTrue(((String) pan.get("sentence")).contains("not evaluated"), (String) pan.get("sentence"));
    }

    @Test
    void theLiveLimitDecidesOverLimitAndTheSentencePrintsIt() {
        repo.settings = new Settings(true, null, null, null, false, false, new Tuning(3, 1, 5, 20, 1, 300));
        repo.pending.add(new PendingChunk("c0", "FW-TANGO-04", "cp_messages", "job-1", DAY));
        repo.pending.add(new PendingChunk("c1", "FW-JULIET-06", "pan_system", "job-2", DAY));
        indexed("c0", "cp_messages", 1000, 20, 40);
        indexed("c1", "pan_system", 1000, 20, 25);
        Map<String, Object> status = service.status();
        assertEquals(300, status.get("unparsed_share_limit_bp"));
        List<Map<String, Object>> sources = list(status.get("sources"));
        Map<String, Object> cp = sources.get(0);
        assertEquals(true, cp.get("over_limit"), "4 % is over a 3 % limit");
        assertTrue(((String) cp.get("sentence")).contains("That is above the 3.0% limit"), (String) cp.get("sentence"));
        assertFalse(((String) cp.get("sentence")).contains("5.0%"), "no hard-coded 5 %");
        Map<String, Object> pan = sources.get(1);
        assertEquals(false, pan.get("over_limit"), "2.5 % is under a 3 % limit");
        assertFalse(((String) pan.get("sentence")).contains("above the"), (String) pan.get("sentence"));
    }

    @Test
    void aLimitRaisedAboveTheShareClearsOverLimitAndTheDefaultIsFivePercent() {
        repo.pending.add(new PendingChunk("c1", "FW-JULIET-06", "pan_system", "job-2", DAY));
        indexed("c1", "pan_system", 400, 10, 100);
        assertEquals(500, service.status().get("unparsed_share_limit_bp"));
        assertEquals(true, list(service.status().get("sources")).get(1).get("over_limit"), "25 % is over the default 5 %");
        repo.settings = new Settings(true, null, null, null, false, false, new Tuning(3, 1, 5, 20, 1, 3000));
        assertEquals(false, list(service.status().get("sources")).get(1).get("over_limit"), "25 % is under a 30 % limit");
    }

    @Test
    void aSourceWithoutIndexedLinesHasAnUnknownShareNotZero() {
        chunks(1);
        Map<String, Object> pan = list(service.status().get("sources")).get(1);
        assertNull(pan.get("unparsed_share"));
        assertTrue(((String) pan.get("sentence")).contains("UNKNOWN"));
    }

    @Test
    void theAgeIsTheAgeOfTheNewestIndexedChunkAtTheFixedClock() {
        chunks(1);
        indexed("c0", "cp_messages", 10, 1, 0);
        repo.indexedAt.set(NOW.minusSeconds(125 * 60));
        Map<String, Object> s = service.status();
        assertEquals(NOW.minusSeconds(125 * 60).toString(), s.get("newest_indexed_at"));
        assertEquals(125L, s.get("newest_indexed_age_minutes"));
    }

    @Test
    void noIndexedChunkMeansNoAgeNotZeroMinutes() {
        chunks(1);
        Map<String, Object> s = service.status();
        assertNull(s.get("newest_indexed_at"));
        assertNull(s.get("newest_indexed_age_minutes"));
    }

    @Test
    void emptyStoreIsNamedNotTreatedAsComplete() {
        Map<String, Object> s = service.status();
        assertEquals("NO_CHUNKS", s.get("state"));
        assertTrue(((String) s.get("headline")).contains("no device-day is evaluated"));
    }

    @Test
    void findingsAreCountedBySeverityAndDevicesWithTheShadowNote() {
        repo.settings = new Settings(true, NOW.plusSeconds(86_400), NOW, "x");
        chunks(1);
        indexed("c0", "cp_messages", 10, 1, 0);
        repo.findings.put("f1", finding("f1", "FW-TANGO-04", "CRITICAL"));
        repo.findings.put("f2", finding("f2", "FW-TANGO-04", "ATTENTION"));
        repo.findings.put("f3", finding("f3", "FW-JULIET-06", "ATTENTION"));
        Map<String, Object> s = service.status();
        Map<String, Object> findings = map(s.get("findings"));
        assertEquals(3L, findings.get("total"));
        assertEquals(2L, findings.get("devices"));
        assertEquals(Map.of("CRITICAL", 1L, "ATTENTION", 2L, "INFO", 0L, "UNKNOWN", 0L), map(findings.get("by_severity")));
        assertEquals("3 findings on 2 devices produced so far. Findings are stored, not alerting, until the shadow period ends.",
                s.get("findings_sentence"));
        assertEquals(true, s.get("shadow"));
    }

    @Test
    void anUnreadableIndexStateIsUnknownNeverZeros() {
        LogPipelineStatusService broken = new LogPipelineStatusService(new InMemoryLogDetectionRepository() {
            @Override
            public IndexProgress indexProgress(String rules, String markers) {
                throw new IllegalStateException("store unavailable");
            }
        }, Clock.fixed(NOW, ZoneOffset.UTC));
        Map<String, Object> s = broken.status();
        assertEquals("UNKNOWN", s.get("state"));
        assertNull(s.get("chunks"));
        assertNull(s.get("findings"));
        assertTrue(((String) s.get("headline")).contains("UNKNOWN"));
        assertEquals(true, s.get("enabled"), "the switch itself was readable");
    }

    @Test
    void anUnreadableSwitchIsUnknownToo() {
        LogPipelineStatusService broken = new LogPipelineStatusService(new InMemoryLogDetectionRepository() {
            @Override
            public Settings settings() {
                throw new IllegalStateException("store unavailable");
            }
        }, Clock.fixed(NOW, ZoneOffset.UTC));
        Map<String, Object> s = broken.status();
        assertEquals("UNKNOWN", s.get("state"));
        assertNull(s.get("enabled"));
        assertNull(s.get("chunks"));
    }

    private void run(String device, String source, String outcome, String reason, Instant at) {
        repo.collectionRuns.add(new InMemoryLogDetectionRepository.CollectionRun(device, source, outcome, reason, at));
    }

    @Test
    void theCollectionKeyCountsRunsAndDistinctDevicesPerOutcomeAndSourceInTheLastSevenDays() {
        Instant recent = NOW.minusSeconds(3 * 3600);
        run("FW-TANGO-04", "cp_messages", "COLLECTED", null, recent);
        run("FW-TANGO-04", "pan_system", "NO_NEW_DATA", null, NOW.minusSeconds(60));
        run("FW-JULIET-06", "cp_messages", "STORAGE_REFUSED", "ARTEFACT_VOLUME_LOW_SPACE", recent);
        run("FW-JULIET-06", "cp_fwk_elg", "STORAGE_REFUSED", "ARTEFACT_VOLUME_LOW_SPACE", recent.minusSeconds(60));
        run("FW-BRAVO-02", "cp_messages", "STORAGE_REFUSED", "SOMETHING_ELSE", recent);
        run("FW-BRAVO-02", "cp_messages", "UNKNOWN", null, NOW.minusSeconds(120));
        // Boundary: a run exactly seven days old is counted; one a second older is not.
        run("FW-ALPHA-01", "cp_messages", "ABSENT", null, NOW.minus(java.time.Duration.ofDays(7)));
        run("FW-ALPHA-01", "cp_messages", "TOO_LARGE", null, NOW.minus(java.time.Duration.ofDays(7)).minusSeconds(1));
        run("FW-ALPHA-01", "cp_messages", "GAP", null, NOW.minus(java.time.Duration.ofDays(8)));

        Map<String, Object> c = map(service.status().get("collection"));
        assertEquals(7, c.get("window_days"));
        assertEquals(7L, c.get("runs"));
        assertEquals(4L, c.get("devices"));
        assertEquals(5L, c.get("not_collected_runs"));
        assertEquals(3L, c.get("not_collected_devices"));
        Map<String, Map<String, Object>> byOutcome = new java.util.LinkedHashMap<>();
        list(c.get("by_outcome")).forEach(o -> byOutcome.put((String) o.get("outcome"), o));
        assertEquals(List.of("COLLECTED", "NO_NEW_DATA", "BACKLOG", "GAP", "ABSENT", "UNSUPPORTED", "TOO_LARGE", "STORAGE_REFUSED",
                "UNKNOWN"), List.copyOf(byOutcome.keySet()));
        assertEquals(1L, byOutcome.get("COLLECTED").get("runs"));
        assertEquals(1L, byOutcome.get("ABSENT").get("runs"), "exactly seven days old is in");
        assertEquals(0L, byOutcome.get("TOO_LARGE").get("runs"), "a second older is out");
        assertEquals(0L, byOutcome.get("GAP").get("runs"), "eight days old is out");
        assertEquals(0L, byOutcome.get("BACKLOG").get("runs"), "0 is shown as 0");
        assertEquals(0L, byOutcome.get("BACKLOG").get("devices"));
        assertEquals(3L, byOutcome.get("STORAGE_REFUSED").get("runs"));
        assertEquals(2L, byOutcome.get("STORAGE_REFUSED").get("devices"));
        assertEquals(2L, byOutcome.get("STORAGE_REFUSED").get("low_space_runs"), "another reason value is not surfaced");
        assertEquals("There was nothing new.", byOutcome.get("NO_NEW_DATA").get("meaning"));
        assertEquals("Last 7 days: 7 collection runs on 4 devices; 5 runs on 3 devices did not end COLLECTED or NO_NEW_DATA, "
                + "2 of them STORAGE_REFUSED (artefact volume low on space).", c.get("sentence"));
        assertTrue(((String) c.get("counts")).contains("count collection runs and the distinct devices"), (String) c.get("counts"));

        List<Map<String, Object>> sources = list(c.get("sources"));
        assertEquals(List.of("cp_fwk_elg", "cp_messages", "pan_system"), sources.stream().map(x -> (String) x.get("source_key")).toList());
        Map<String, Object> cp = sources.get(1);
        assertEquals(5L, cp.get("runs"));
        assertEquals(1L, map(cp.get("outcomes")).get("COLLECTED"));
        assertEquals(2L, map(cp.get("outcomes")).get("STORAGE_REFUSED"));
        assertEquals(0L, map(cp.get("outcomes")).get("BACKLOG"));
        assertEquals(1L, cp.get("low_space_runs"));
        assertEquals(NOW.minusSeconds(120).toString(), cp.get("newest_run_at"));
        assertEquals(2L, cp.get("newest_run_age_minutes"));
        assertEquals(1L, sources.get(2).get("newest_run_age_minutes"));
        assertFalse(c.toString().contains("FW-"), "no device id in the answer");
    }

    private void lowSpaceRun(String device, String source, Instant at, Integer free, Integer guard) {
        repo.collectionRuns.add(new InMemoryLogDetectionRepository.CollectionRun(device, source, "STORAGE_REFUSED",
                "ARTEFACT_VOLUME_LOW_SPACE", at, free, guard));
    }

    @Test
    void theLowestFreePercentIsTheMinimumOverTheLowSpaceRunsAndTheGuardIsTheNewestRunsOwn() {
        Instant recent = NOW.minusSeconds(3 * 3600);
        lowSpaceRun("FW-JULIET-06", "cp_messages", recent, 14, 15);
        lowSpaceRun("FW-TANGO-04", "cp_messages", recent.minusSeconds(600), 9, 15);
        lowSpaceRun("FW-BRAVO-02", "cp_messages", recent.plusSeconds(600), 21, 25);
        // An old run that did not record the keys, and a run that recorded only the guard (the volume could not be measured).
        lowSpaceRun("FW-ALPHA-01", "cp_messages", recent.minusSeconds(3600), null, null);
        lowSpaceRun("FW-JULIET-06", "pan_system", recent, null, 20);
        lowSpaceRun("FW-JULIET-06", "cp_fwk_elg", recent, null, null);
        run("FW-TANGO-04", "pan_system", "COLLECTED", null, recent);

        List<Map<String, Object>> sources = list(map(service.status().get("collection")).get("sources"));
        Map<String, Map<String, Object>> bySource = new java.util.LinkedHashMap<>();
        sources.forEach(x -> bySource.put((String) x.get("source_key"), x));
        assertEquals(9, bySource.get("cp_messages").get("lowest_free_percent"), "the minimum over the runs that recorded it");
        assertEquals(25, bySource.get("cp_messages").get("guard_percent_newest"), "the guard of the newest low-space run");
        assertEquals(4L, bySource.get("cp_messages").get("low_space_runs"), "every low-space run is still counted");
        assertNull(bySource.get("pan_system").get("lowest_free_percent"), "unreadable volume: UNKNOWN, never 0");
        assertEquals(20, bySource.get("pan_system").get("guard_percent_newest"));
        assertNull(bySource.get("cp_fwk_elg").get("lowest_free_percent"), "older runs: UNKNOWN, never 0");
        assertNull(bySource.get("cp_fwk_elg").get("guard_percent_newest"));
    }

    @Test
    void aSourceWithNoLowSpaceRunHasNoFreePercentNotZero() {
        run("FW-TANGO-04", "cp_messages", "COLLECTED", null, NOW.minusSeconds(60));
        Map<String, Object> source = list(map(service.status().get("collection")).get("sources")).get(0);
        assertTrue(source.containsKey("lowest_free_percent"));
        assertNull(source.get("lowest_free_percent"));
        assertNull(source.get("guard_percent_newest"));
        assertEquals(0L, source.get("low_space_runs"));
    }

    @Test
    void noRunInTheWindowIsNoneRecordedNotZeroProblems() {
        run("FW-TANGO-04", "cp_messages", "COLLECTED", null, NOW.minus(java.time.Duration.ofDays(9)));
        Map<String, Object> c = map(service.status().get("collection"));
        assertEquals(0L, c.get("runs"));
        assertEquals(0L, c.get("devices"));
        assertEquals(List.of(), list(c.get("sources")));
        assertTrue(((String) c.get("sentence")).startsWith("No collection run was recorded in the last 7 days"), (String) c.get("sentence"));
        assertTrue(((String) c.get("sentence")).contains("UNKNOWN"));
    }

    @Test
    void anUnreadableRunStoreIsTheUnknownObjectNotZeros() {
        repo.collectionReadFailure = new IllegalStateException("store unavailable");
        Map<String, Object> s = service.status();
        Map<String, Object> c = map(s.get("collection"));
        assertEquals("UNKNOWN", c.get("state"));
        assertTrue(((String) c.get("sentence")).startsWith("The collection run records could not be read:"), (String) c.get("sentence"));
        assertFalse(c.containsKey("runs"), "UNKNOWN is never a number");
        assertEquals("NO_CHUNKS", s.get("state"), "the indexer keys are unchanged by an unreadable run store");
    }

    @Test
    void theCollectionKeyIsPresentWhileTheSwitchIsOffAndWhenTheIndexCannotBeRead() {
        run("FW-TANGO-04", "cp_messages", "COLLECTED", null, NOW.minusSeconds(60));
        repo.settings = new Settings(false, null, null, null);
        Map<String, Object> off = service.status();
        assertEquals("OFF", off.get("state"));
        assertEquals(1L, map(off.get("collection")).get("runs"), "collection is independent of the detection switch");
        InMemoryLogDetectionRepository broken = new InMemoryLogDetectionRepository() {
            @Override
            public IndexProgress indexProgress(String rules, String markers) {
                throw new IllegalStateException("store unavailable");
            }
        };
        broken.collectionRuns.add(new InMemoryLogDetectionRepository.CollectionRun("FW-TANGO-04", "pan_system", "UNKNOWN", null,
                NOW.minusSeconds(60)));
        Map<String, Object> s = new LogPipelineStatusService(broken, Clock.fixed(NOW, ZoneOffset.UTC)).status();
        assertEquals("UNKNOWN", s.get("state"));
        assertEquals(1L, map(s.get("collection")).get("not_collected_runs"), "collection is tried on its own");
    }

    @Test
    void theExistingKeysAreUnchangedByTheCollectionKey() {
        chunks(10);
        for (int i = 3; i < 10; i++) indexed("c" + i, "cp_messages", 100, 5, 1);
        Map<String, Object> s = service.status();
        assertEquals("INDEXING", s.get("state"));
        assertEquals(7L, map(s.get("chunks")).get("indexed"));
        assertEquals("Estimate: about 5 minutes for 3 waiting chunks at 40 chunks per 5-minute pass. It assumes every pass runs and "
                + "does not count chunks that are collected meanwhile.", map(s.get("estimate")).get("sentence"));
        assertTrue(s.containsKey("collection"));
    }

    @Test
    void noSentenceClaimsHealthOrSafety() {
        chunks(3);
        indexed("c0", "cp_messages", 10, 1, 0);
        indexed("c1", "cp_messages", 10, 1, 0);
        indexed("c2", "cp_messages", 10, 1, 0);
        String all = service.status().toString().toLowerCase(java.util.Locale.ROOT);
        for (String word : new String[] {"healthy", " ok", "safe", "no problems"}) assertFalse(all.contains(word), word);
    }

    private static com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow finding(String id,
            String device, String severity) {
        Instant t = NOW;
        return new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow(id, device, "cp_messages",
                "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "", DAY, DAY.atTime(1, 0), DAY.atTime(2, 0), severity,
                "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef",
                "NOT_EVALUABLE", List.of(), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN", null, null, t, t);
    }
}
