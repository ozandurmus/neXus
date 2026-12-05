package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogRetentionRepository;
import com.securityexpert.nexus.ui2.service.logdetect.LogRetentionController;
import com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice;
import com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;

/**
 * The retention pass (design 8.5): its switch, its cut-offs, its bounded batches, a failed batch, and the counts-only read with its
 * route. Synthetic values only; the clock is fixed.
 */
class LogRetentionServiceTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 24);
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);

    /** A store that holds a number of rows per step and removes at most the batch size each call. */
    private static final class FakeStore implements LogRetentionRepository {
        final List<String> calls = new ArrayList<>();
        final Map<String, LocalDate> before = new java.util.LinkedHashMap<>();
        int rollRows = 5;
        int dailyRows = 0;
        int findings = 3;
        int actionsPerFinding = 2;
        int orphans = 0;
        int coverage = 0;
        int failRollOnCall = -1;
        int rollCalls;
        final Map<String, Object[]> recorded = new java.util.LinkedHashMap<>();
        boolean statesFail;
        Instant orphanBefore;

        @Override
        public Rolled rollUpEventCounts(LocalDate beforeDay, int maxRows) {
            calls.add("roll:" + maxRows);
            before.put("roll", beforeDay);
            if (++rollCalls == failRollOnCall) throw new IllegalStateException("synthetic");
            int n = Math.min(rollRows, maxRows);
            rollRows -= n;
            return new Rolled(n, n == 0 ? 0 : 1);
        }

        @Override
        public int deleteDailyBefore(String actor, LocalDate beforeDay, int maxRows) {
            assertEquals(LogRetentionService.SYSTEM_ACTOR, actor);
            before.put("daily", beforeDay);
            int n = Math.min(dailyRows, maxRows);
            dailyRows -= n;
            return n;
        }

        @Override
        public FindingsRemoved deleteFindingsBefore(String actor, LocalDate beforeDay, int maxFindings) {
            assertEquals(LogRetentionService.SYSTEM_ACTOR, actor);
            before.put("finding", beforeDay);
            int n = Math.min(findings, maxFindings);
            findings -= n;
            return new FindingsRemoved(n, n * actionsPerFinding);
        }

        @Override
        public int deleteOrphanActionsBefore(String actor, Instant before, int maxRows) {
            orphanBefore = before;
            int n = Math.min(orphans, maxRows);
            orphans -= n;
            return n;
        }

        @Override
        public int deleteCoverageBefore(String actor, LocalDate beforeDay, int maxRows) {
            assertEquals(LogRetentionService.SYSTEM_ACTOR, actor);
            before.put("coverage", beforeDay);
            int n = Math.min(coverage, maxRows);
            coverage -= n;
            return n;
        }

        @Override
        public void recordPass(String table, Instant at, long removed, long rolled, String outcome) {
            recorded.put(table, new Object[] {removed, rolled, outcome});
        }

        @Override
        public List<TableState> states() {
            if (statesFail) throw new IllegalStateException("synthetic unreadable");
            return List.of(new TableState("log_event_count", 12, TODAY.minusDays(30), NOW, 5L, 5L, "COMPLETE"),
                    new TableState("log_event_count_daily", 3, TODAY.minusDays(100), null, null, null, null),
                    new TableState("log_finding", 7, TODAY.minusDays(150), NOW, 3L, 0L, "COMPLETE"),
                    new TableState("log_finding_action", 9, null, null, null, null, null),
                    new TableState("log_coverage", 4, TODAY.minusDays(20), NOW, 0L, 0L, "PARTIAL"));
        }
    }

    private final InMemoryLogDetectionRepository settings = new InMemoryLogDetectionRepository();
    private final FakeStore store = new FakeStore();

    private LogRetentionService service(int batch) {
        return new LogRetentionService(store, settings, CLOCK, System::nanoTime, batch);
    }

    @Test
    void doesNothingWhileTheP1SwitchIsOff() {
        settings.settings = new Settings(false, null, null, null);
        var pass = service(2).runOnce(Duration.ofMinutes(1));
        assertEquals("DISABLED", pass.status());
        assertTrue(store.calls.isEmpty());
        assertTrue(store.recorded.isEmpty());
    }

    @Test
    void usesThirtyDaysForEvidenceRowsAndOneHundredEightyForTheRest() {
        store.dailyRows = 1;
        store.orphans = 1;
        store.coverage = 1;
        var pass = service(2).runOnce(Duration.ofMinutes(1));
        assertEquals("COMPLETE", pass.status());
        assertEquals(TODAY.minusDays(30), store.before.get("roll"));
        for (String key : List.of("daily", "finding", "coverage")) assertEquals(TODAY.minusDays(180), store.before.get(key), key);
        assertEquals(TODAY.minusDays(180).atStartOfDay(java.time.ZoneId.of("Europe/Istanbul")).toInstant(), store.orphanBefore);
        assertEquals(5L, pass.removed().get("log_event_count"));
        assertEquals(1L, pass.removed().get("log_event_count_daily"));
        assertEquals(3L, pass.removed().get("log_finding"));
        assertEquals(6L + 1L, pass.removed().get("log_finding_action"), "the actions of the removed findings plus the orphan");
        assertEquals(1L, pass.removed().get("log_coverage"));
    }

    @Test
    void movesRowsInBoundedBatchesAndStopsOnAnEmptyBatch() {
        service(2).runOnce(Duration.ofMinutes(1));
        // 5 rows in batches of 2: 2, 2, 1 and the empty batch that ends the step
        assertEquals(List.of("roll:2", "roll:2", "roll:2", "roll:2"), store.calls);
        assertEquals(5L, store.recorded.get("log_event_count")[0]);
        assertEquals(5L, store.recorded.get("log_event_count")[1], "rows rolled up");
        assertEquals("COMPLETE", store.recorded.get("log_event_count")[2]);
        assertEquals("COMPLETE", store.recorded.get("log_finding_action")[2]);
    }

    @Test
    void aFailedBatchEndsOnlyThatStepAndIsRecordedAsFailed() {
        store.failRollOnCall = 3;
        store.coverage = 4;
        var pass = service(2).runOnce(Duration.ofMinutes(1));
        assertEquals("FAILED", pass.status());
        assertEquals("FAILED", pass.outcomes().get("log_event_count"));
        assertEquals(4L, pass.removed().get("log_event_count"), "the two batches before the failure are counted as done");
        assertEquals("FAILED", store.recorded.get("log_event_count")[2]);
        assertEquals("COMPLETE", pass.outcomes().get("log_coverage"), "the other steps still run");
        assertEquals(4L, pass.removed().get("log_coverage"));
    }

    @Test
    void aSpentBudgetLeavesTheStepPartialNotComplete() {
        var ticks = new long[] {0};
        var service = new LogRetentionService(store, settings, CLOCK, () -> ticks[0] += Duration.ofMinutes(1).toNanos(), 2);
        var pass = service.runOnce(Duration.ofMinutes(1));
        assertEquals("PARTIAL", pass.status());
        assertEquals("PARTIAL", store.recorded.get("log_event_count")[2]);
    }

    @Test
    void theReadSaysWhatIsKeptAndCarriesCountsOnly() {
        var body = service(2).read().body();
        assertEquals("Kept: findings 180 days, event counts 30 days then daily", body.get("kept"));
        assertEquals("READ", body.get("state"));
        assertEquals(true, body.get("pass_runs"));
        @SuppressWarnings("unchecked")
        var tables = (List<Map<String, Object>>) body.get("tables");
        assertEquals(List.of("log_event_count", "log_event_count_daily", "log_finding", "log_finding_action", "log_coverage"),
                tables.stream().map(t -> t.get("store")).toList());
        var raw = tables.get(0);
        assertEquals(12L, raw.get("rows"));
        assertEquals(TODAY.minusDays(30).toString(), raw.get("oldest_day"));
        assertEquals(NOW.toString(), raw.get("last_pass_at"));
        assertEquals(5L, raw.get("rows_removed_last_pass"));
        assertEquals(null, tables.get(1).get("last_pass_at"), "a table no pass has touched has no pass time, never a made-up one");
        assertEquals("30 days, then rolled up to days", raw.get("retention"));
    }

    @Test
    void anUnreadableStoreReadsUnknownAndNeverAnEmptyTable() {
        store.statesFail = true;
        var body = service(2).read().body();
        assertEquals("UNKNOWN", body.get("state"));
        assertEquals("RETENTION_STORE_UNREADABLE", body.get("reason"));
        assertEquals(List.of(), body.get("tables"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theRouteAnswersTheSameCountsOnlyBodyForEveryCallerAndMaskingChangesNothing() {
        var controller = new LogRetentionController(service(2));
        var response = controller.retention();
        assertEquals(HttpStatus.OK, response.getStatusCode());
        assertNotNull(response.getHeaders().getCacheControl());
        Map<String, Object> raw = response.getBody();
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "retention", "mask", "key").getBytes(StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        var advice = new PrivacyMaskingResponseBodyAdvice(new SubnetPreservingIpMasker(key), new TopologyNamePseudonymizer(key));
        Map<String, Object> masked = (Map<String, Object>) advice.maskObject(raw, null);
        assertEquals(raw, masked, "the body holds no name or address, so the aiview reading is the same body");
        String text = raw.toString();
        for (String forbidden : new String[] {"device_id", "hostname", "key_token", "pointer", "chunk_id"}) {
            assertFalse(text.contains(forbidden), forbidden);
        }
    }
}
