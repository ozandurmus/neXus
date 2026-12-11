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
