package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogBacktestStats.Dist;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The backtest replay (design 6.2 and 6.3): an unchanged pool replays to the stored findings, a changed count shows as a
 * difference, the replay stores nothing, it never looks past the replayed day, the distribution arithmetic and the budget
 * comparison hold on a hand-computed pool, and a deadline or a device cap says {@code truncated: true}.
 */
class LogBacktestServiceTest {
    private static final Instant NOW = Instant.parse("2026-12-06T10:00:00Z");
    private static final Clock CLOCK = Clock.fixed(NOW, ZoneOffset.UTC);
    private static final LocalDate NEWEST = LocalDate.of(2026, 12, 5);
    private static final String CP = "cp_messages";
    private static final String PAN = "pan_system";
    private static final String VERSION = "cat-1";

    // ------------------------------------------------------------ the real replay on the layer B rig

    private static LayerBG1GoldenTest.Rig frozenRig(Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = new LayerBG1GoldenTest.Rig(dir);
        rig.storeTraining();
        var built = rig.catalogs().build(LayerBG1GoldenTest.ACTOR, LayerBG1GoldenTest.TRAIN_FROM,
                LayerBG1GoldenTest.TRAIN_FROM.plusDays(LayerBG1GoldenTest.TRAIN_DAYS - 1L), LogCatalogBuilder.Params.defaults());
        assertTrue(built.stored(), built.reason());
        assertTrue(rig.catalogs().freeze(LayerBG1GoldenTest.ACTOR, VERSION).frozen());
        rig.storeDay("g1-day", LayerBTestPool.TANGO, LayerBG1GoldenTest.g1DayText(), LayerBG1GoldenTest.DAY);
        assertTrue(rig.p2().runOnce(10, Duration.ofMinutes(5)).ran());
        return rig;
    }

    private static LogBacktestService backtest(LayerBG1GoldenTest.Rig rig) {
        return new LogBacktestService(rig.p1, rig.repo, rig.p2(), CLOCK);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vendor(Map<String, Object> body, String vendor) {
        for (Object o : (List<Object>) body.get("vendors")) {
            Map<String, Object> m = (Map<String, Object>) o;
            if (vendor.equals(m.get("vendor"))) return m;
        }
        throw new AssertionError("no vendor " + vendor);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    void replayOfAnUnchangedPoolReproducesTheStoredFindingsAndStoresNothing(@TempDir Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = frozenRig(dir);
        long stored = rig.p1.findings.values().stream().filter(f -> f.layerB() != null).count();
        assertTrue(stored > 0);
        Map<String, FindingRow> before = new LinkedHashMap<>(rig.p1.findings);
        Map<String, CoverageRow> coverageBefore = new LinkedHashMap<>(rig.p1.coverage);
        int countsBefore = rig.repo.counts.size();
        int statesBefore = rig.repo.states.size();
        int reopensBefore = rig.repo.reopenCount;

        Answer answer = backtest(rig).run(1, null, 500, LayerBG1GoldenTest.DAY, () -> false);

        assertTrue(answer.isOk());
        Map<String, Object> body = answer.body();
        assertEquals("OK", body.get("status"));
        assertEquals(false, body.get("truncated"));
        assertEquals(VERSION, body.get("catalog_version"));
        Map<String, Object> cmp = map(vendor(body, "CHECK_POINT").get("comparison"));
        assertEquals((int) stored, cmp.get("SAME"));
        assertEquals(0, cmp.get("REPLAY_ONLY"));
        assertEquals(0, cmp.get("STORED_ONLY"));
        assertEquals(0, cmp.get("SEVERITY_DIFFERS"));
        assertEquals(1, cmp.get("device_days_identical"));
        assertEquals(0, cmp.get("device_days_differing"));
        // nothing was written: no finding, coverage, count, index state or reopen
        assertEquals(before, rig.p1.findings);
        assertEquals(coverageBefore, rig.p1.coverage);
        assertEquals(countsBefore, rig.repo.counts.size());
        assertEquals(statesBefore, rig.repo.states.size());
        assertEquals(reopensBefore, rig.repo.reopenCount);
        assertTrue(rig.p1.acknowledgements.isEmpty(), "no audit row");
    }

    @Test
    void replayDayIsTheEvaluationOutputFieldByField(@TempDir Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = frozenRig(dir);
        List<FindingRow> replayed = rig.p2().replayDay(LayerBTestPool.TANGO, CP, LayerBG1GoldenTest.DAY);
        assertFalse(replayed.isEmpty());
        // the live pass stored exactly what evaluate returned (a new finding keeps its computed row)
        Map<String, FindingRow> storedById = new LinkedHashMap<>();
        for (FindingRow f : rig.p1.findings.values()) if (f.layerB() != null) storedById.put(f.findingId(), f);
        assertEquals(storedById.size(), replayed.size());
        for (FindingRow r : replayed) assertEquals(storedById.get(r.findingId()), r, r.findingId());
        // and it is repeatable
        assertEquals(replayed, rig.p2().replayDay(LayerBTestPool.TANGO, CP, LayerBG1GoldenTest.DAY));
    }

    @Test
    void aChangedCountRowShowsAsAReplayDifference(@TempDir Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = frozenRig(dir);
        // the evidence the findings were computed on is no longer the evidence the counts give: drop every row of one template
        List<FindingRow> storedB = rig.p1.findings.values().stream().filter(f -> f.layerB() != null).toList();
        String template = storedB.get(0).layerB().templateId();
        rig.repo.counts.removeIf(c -> c.templateId().equals(template));
        Map<String, Object> cmp = map(vendor(backtest(rig).run(1, null, 500, LayerBG1GoldenTest.DAY, () -> false).body(), "CHECK_POINT")
                .get("comparison"));
        int different = (int) cmp.get("REPLAY_ONLY") + (int) cmp.get("STORED_ONLY") + (int) cmp.get("SEVERITY_DIFFERS");
        assertTrue(different > 0, cmp.toString());
        assertEquals(0, cmp.get("device_days_identical"));
        assertEquals(1, cmp.get("device_days_differing"));
    }

    @Test
    void aStoredFindingTheReplayDoesNotGiveAndOneItGivesAreCountedByKind(@TempDir Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = frozenRig(dir);
        List<FindingRow> storedB = rig.p1.findings.values().stream().filter(f -> f.layerB() != null).toList();
        assertTrue(storedB.size() >= 3);
        // one stored finding is missing (REPLAY_ONLY), one has another severity (SEVERITY_DIFFERS), one is only stored (STORED_ONLY)
        rig.p1.findings.remove(storedB.get(0).findingId());
        FindingRow changed = storedB.get(1);
        rig.p1.findings.put(changed.findingId(), withSeverity(changed, "ATTENTION".equals(changed.severity()) ? "INFO" : "ATTENTION"));
        rig.p1.findings.put("e".repeat(32), withId(storedB.get(2), "e".repeat(32)));
        Map<String, Object> cmp = map(vendor(backtest(rig).run(1, null, 500, LayerBG1GoldenTest.DAY, () -> false).body(), "CHECK_POINT")
                .get("comparison"));
        assertEquals(1, cmp.get("REPLAY_ONLY"));
        assertEquals(1, cmp.get("STORED_ONLY"));
        assertEquals(1, cmp.get("SEVERITY_DIFFERS"));
        assertEquals(storedB.size() - 2, cmp.get("SAME"));
    }

    @Test
    void aCountRowDatedAfterTheDayDoesNotChangeThatDaysReplay(@TempDir Path dir) throws Exception {
        LayerBG1GoldenTest.Rig rig = frozenRig(dir);
        List<FindingRow> before = rig.p2().replayDay(LayerBTestPool.TANGO, CP, LayerBG1GoldenTest.DAY);
        List<CountRow> later = new ArrayList<>();
        int n = 0;
        for (CountRow c : rig.repo.counts) {
            if (!c.bucketStart().toLocalDate().equals(LayerBG1GoldenTest.DAY)) continue;
            // the same template and a template that never existed, three days later and in the middle of the baseline window
            for (int shift : new int[] {1, 3}) {
                later.add(new CountRow("late-" + n++, c.chunkId(), c.catalogVersion(), c.deviceId(), c.sourceKey(),
                        n % 2 == 0 ? c.templateId() : "tlate" + n, false, c.bucketStart().plusDays(shift), c.severityWeight(), c.markerId(),
                        c.lineCount() * 50, c.firstLineTime().plusDays(shift), c.lastLineTime().plusDays(shift), c.pointers()));
            }
        }
        assertFalse(later.isEmpty());
        rig.repo.counts.addAll(later);
        assertEquals(before, rig.p2().replayDay(LayerBTestPool.TANGO, CP, LayerBG1GoldenTest.DAY));
    }

    private static FindingRow withSeverity(FindingRow f, String severity) {
        return new FindingRow(f.findingId(), f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(), f.keyToken(),
                f.windowDay(), f.windowStart(), f.windowEnd(), severity, f.severityRule(), f.severityWeight(), f.provenance(), f.eventCount(),
                f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(), f.cohortDevices(), f.prevalenceDevices(), f.chronic(),
                f.fleetBackground(), f.labels(), f.incidentGroup(), f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(),
                f.configVersion(), f.reviewState(), f.reviewBy(), f.reviewAt(), f.firstRaisedAt(), f.updatedAt(), f.layerB());
    }

    private static FindingRow withId(FindingRow f, String id) {
        return new FindingRow(id, f.deviceId(), f.sourceKey(), f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(), f.keyToken(),
                f.windowDay(), f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(), f.provenance(), f.eventCount(),
                f.peakBucketCount(), f.historyDays(), f.baselineDays(), f.presenceDays(), f.cohortDevices(), f.prevalenceDevices(), f.chronic(),
                f.fleetBackground(), f.labels(), f.incidentGroup(), f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(),
                f.configVersion(), f.reviewState(), f.reviewBy(), f.reviewAt(), f.firstRaisedAt(), f.updatedAt(), f.layerB());
    }

    // ------------------------------------------------------------ named reasons and bounds

    @Test
    void anEmptyCatalogAnswersANamedReasonAndAWindowWithoutEvidenceAnotherOne(@TempDir Path dir) throws Exception {
        java.nio.file.Files.createDirectories(dir.resolve("empty"));
        java.nio.file.Files.createDirectories(dir.resolve("frozen"));
        LayerBG1GoldenTest.Rig empty = new LayerBG1GoldenTest.Rig(dir.resolve("empty"));
        Map<String, Object> none = backtest(empty).run(7, null, 500, NEWEST, () -> false).body();
        assertEquals("NOT_EVALUABLE", none.get("status"));
        assertEquals("NO_FROZEN_CATALOG", none.get("reason"));
        assertEquals(false, none.get("truncated"));
        assertFalse(none.containsKey("vendors"));

        LayerBG1GoldenTest.Rig rig = frozenRig(dir.resolve("frozen"));
        Map<String, Object> quiet = backtest(rig).run(7, null, 500, LayerBG1GoldenTest.DAY.minusDays(30), () -> false).body();
        assertEquals("NOT_EVALUABLE", quiet.get("status"));
        assertEquals("NO_EVIDENCE_IN_WINDOW", quiet.get("reason"));
    }

    @Test
    void daysOutsideOneToThirtyAreRefusedAndTheNewestDayIsYesterdayInTheDeviceZone() {
        Pool pool = new Pool();
        assertEquals(400, pool.service().run(31, null, 500, 20).refusal().status());
        assertEquals("DAYS_OUT_OF_RANGE", pool.service().run(0, null, 500, 20).refusal().code());
        assertEquals("BUDGET_SECONDS_OUT_OF_RANGE", pool.service().run(7, null, 500, 61).refusal().code());
        assertEquals("MAX_DEVICES_OUT_OF_RANGE", pool.service().run(7, null, 0, 20).refusal().code());
        // 2026-12-06 10:00 UTC is 13:00 in Istanbul: the newest complete day is 2026-12-05
        Map<String, Object> body = pool.service().run(7, null, 500, 20).body();
        assertEquals("2026-12-05", body.get("window_to"));
        assertEquals("2026-11-29", body.get("window_from"));
        // just after midnight in Istanbul (21:30 UTC the day before) the day is already the next one
        Clock late = Clock.fixed(Instant.parse("2026-12-05T21:30:00Z"), ZoneId.of("UTC"));
        var service = new LogBacktestService(pool.p1, pool.repo, pool::replay, late, System::nanoTime);
        assertEquals("2026-12-05", service.run(7, null, 500, 20).body().get("window_to"));
    }

    // ------------------------------------------------------------ the synthetic pool: arithmetic and the budget

    /** Ten Check Point devices over seven days, device i raises i ATTENTION and one INFO layer B finding a day; one Palo Alto device two. */
    private static class Pool {
        final InMemoryLogDetectionRepository p1;
        final InMemoryLogTemplateRepository repo;
        private int serial;

        Pool() {
            this(new InMemoryLogDetectionRepository());
        }

        Pool(InMemoryLogDetectionRepository store) {
            p1 = store;
            repo = new InMemoryLogTemplateRepository(p1);
            repo.catalogs.put(VERSION, new CatalogRow(VERSION, "FROZEN", null, "{}", "a".repeat(64), 1, "{}", NOW, NOW));
            for (int k = 0; k < 7; k++) {
                LocalDate day = NEWEST.minusDays(k);
                for (int i = 1; i <= 10; i++) index(device(i), CP, day);
                index("pan-01", PAN, day);
                // layer A (stored): device 10 has one ATTENTION a day; every window was evaluated
                for (int i = 1; i <= 10; i++) p1.coverage.put(device(i) + "|" + day, new CoverageRow(device(i), CP, "job", day, "EVALUATED", "ALL_LAYERS", 40));
                p1.coverage.put("pan-01|" + day, new CoverageRow("pan-01", PAN, "job", day, "EVALUATED", "ALL_LAYERS", 40));
                p1.findings.put("a" + day, finding("a" + day, device(10), CP, day, "ATTENTION", false));
                for (int i = 1; i <= 10; i++) for (FindingRow r : replay(VERSION, device(i), CP, day)) p1.findings.put(r.findingId(), r);
                for (FindingRow r : replay(VERSION, "pan-01", PAN, day)) p1.findings.put(r.findingId(), r);
            }
        }

        static String device(int i) {
            return String.format("dev-%02d", i);
        }

        void index(String device, String source, LocalDate day) {
            repo.counts.add(new CountRow("c-" + device + day, "chunk", VERSION, device, source, "t1", false, day.atTime(3, 0), 0.3, null, 5,
                    day.atTime(3, 0), day.atTime(3, 5), List.of(new Pointer("chunk", 1, 2))));
        }

        /** The compute step stand-in: device i raises i ATTENTION and one INFO finding a day; the Palo Alto device two ATTENTION. */
        List<FindingRow> replay(String version, String device, String source, LocalDate day) {
            List<FindingRow> out = new ArrayList<>();
            int attention = device.equals("pan-01") ? 2 : Integer.parseInt(device.substring(4));
            for (int j = 0; j < attention; j++) out.add(finding(id(device, day, "a" + j), device, source, day, "ATTENTION", true));
            if (!device.equals("pan-01")) out.add(finding(id(device, day, "i"), device, source, day, "INFO", true));
            return out;
        }

        static String id(String device, LocalDate day, String n) {
            return java.util.UUID.nameUUIDFromBytes((device + day + n).getBytes(java.nio.charset.StandardCharsets.UTF_8)).toString()
                    .replace("-", "");
        }

        FindingRow finding(String id, String device, String source, LocalDate day, String severity, boolean layerB) {
            LayerB b = layerB ? new LayerB("t1", "text", VERSION, LogTemplateNormaliser.VERSION, List.of("NEW_ON_DEVICE"), 0.5, 0.5, 20.0,
                    null, null, null, null, null) : null;
            return new FindingRow(id, device, source, layerB ? LayerBEvaluator.RULE_ID : "layer-a-severity", "p2-1", layerB ? "NEW_ON_DEVICE" : "MARKER",
                    "tpl." + source, "t1", day, day.atTime(3, 0), day.atTime(3, 5), severity, "R", 0.3, "PROVISIONAL", 5, 5, 20, 14, 0, 20,
                    0, false, false, List.of(), "0".repeat(16), "EVALUATED", List.of(new Pointer("c", 1, 2)), "logmask-v8", "markers-p1-1",
                    "p2-config-1", "OPEN", null, null, null, null, b);
        }

        LogBacktestService service() {
            return new LogBacktestService(p1, repo, this::replay, CLOCK, System::nanoTime);
        }
    }

    @Test
    void theDistributionPerVendorMatchesAHandComputedPool() {
        Pool pool = new Pool();
        Answer answer = pool.service().run(7, null, 500, NEWEST, () -> false);
        assertTrue(answer.isOk());
        Map<String, Object> body = answer.body();
        assertEquals("OK", body.get("status"));
        assertEquals(77, body.get("device_days_total"));
        assertEquals(77, body.get("device_days_evaluated"));
        assertEquals(false, body.get("truncated"));
        Map<String, Object> cp = vendor(body, "CHECK_POINT");
        assertEquals(70, cp.get("device_days_evaluated"));
        assertEquals(10, cp.get("device_weeks_evaluated"));
        Map<String, Object> b = map(cp.get("layer_b"));
        // ATTENTION per device-day: the values 1..10, seven times each: sorted position 35 is 5, 63 is 9, 67 is 10
        assertDist(b.get("per_device_day_attention_or_higher"), 70, 5, 9, 10, 10);
        // all severities: i + 1 per device-day: 2..11 seven times each
        assertDist(b.get("per_device_day_all_severities"), 70, 6, 10, 11, 11);
        // per device-week (7 days): 7, 14, ..., 70 for the ATTENTION findings; 5th is 35, 9th is 63, 10th is 70;
        // all severities 14, 21, ..., 77: 5th is 42, 9th is 70, 10th is 77
        assertDist(b.get("per_device_week_attention_or_higher"), 10, 35, 63, 70, 70);
        assertDist(b.get("per_device_week_all_severities"), 10, 42, 70, 77, 77);
        assertEquals(Map.of("NEW_ON_DEVICE", 455), b.get("by_kind"));
        assertEquals(Map.of("ATTENTION", 385, "INFO", 70), b.get("by_severity"));
        // layer A is stored, counted where its windows were evaluated: only device 10 has one a day
        Map<String, Object> a = map(cp.get("layer_a"));
        assertEquals("layer A, stored, not replayed", a.get("label"));
        assertEquals(70, a.get("device_days_counted"));
        assertEquals(0, a.get("device_days_unknown"));
        assertDist(a.get("per_device_day_attention_or_higher"), 70, 0, 0, 1, 1);
        assertDist(a.get("per_device_week_attention_or_higher"), 10, 0, 0, 7, 7);
        // the replay reproduces what is stored
        Map<String, Object> cmp = map(cp.get("comparison"));
        assertEquals(455, cmp.get("SAME"));
        assertEquals(0, cmp.get("REPLAY_ONLY"));
        // Palo Alto is counted apart from Check Point
        Map<String, Object> pan = vendor(body, "PALO_ALTO");
        assertEquals(7, pan.get("device_days_evaluated"));
        assertDist(map(pan.get("layer_b")).get("per_device_day_all_severities"), 7, 2, 2, 2, 2);
        assertDist(map(pan.get("layer_b")).get("per_device_week_attention_or_higher"), 1, 14, 14, 14, 14);
    }

    private static void assertDist(Object dist, int n, int median, int p90, int p95, int max) {
        Map<String, Object> d = map(dist);
        assertEquals(n, d.get("n"));
        assertEquals(median, d.get("median"), "median " + d);
        assertEquals(p90, d.get("p90"), "p90 " + d);
        assertEquals(p95, d.get("p95"), "p95 " + d);
        assertEquals(max, d.get("max"), "max " + d);
    }

    @Test
    @SuppressWarnings("unchecked")
    void theFleetTotalPerDayAndTheBudgetComparisonAreListedByDate() {
        Pool pool = new Pool();
        Map<String, Object> body = pool.service().run(7, null, 500, NEWEST, () -> false).body();
        List<Map<String, Object>> days = (List<Map<String, Object>>) (List<?>) body.get("fleet_days");
        assertEquals(7, days.size());
        for (Map<String, Object> d : days) {
            assertEquals(true, d.get("complete"));
            assertEquals(67, d.get("layer_b_replayed"), "55 ATTENTION + 10 INFO + 2 Palo Alto");
            assertEquals(1, d.get("layer_a_stored"));
            assertEquals(58, d.get("attention_or_higher"), "55 + 2 replayed + 1 stored ATTENTION");
            assertEquals(true, d.get("over_budget"));
        }
        Map<String, Object> budget = map(body.get("budget"));
        assertEquals("PROVISIONAL", budget.get("status"));
        assertEquals(LogFindingReadService.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK, budget.get("median_device_week"));
        assertEquals(LogFindingReadService.DEFAULT_BUDGET_P95_DEVICE_WEEK, budget.get("p95_device_week"));
        assertEquals(LogFindingReadService.DEFAULT_BUDGET_FLEET_DAY, budget.get("fleet_day"));
        assertEquals(58, budget.get("max_fleet_day_observed"));
        assertEquals(List.of("2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04", "2026-12-05"),
                budget.get("fleet_days_over_budget"));
        List<Map<String, Object>> weeks = (List<Map<String, Object>>) (List<?>) budget.get("weeks_over_budget");
        assertEquals(1, weeks.size());
        assertEquals("2026-11-29", weeks.get(0).get("from"));
        assertEquals("2026-12-05", weeks.get(0).get("to"));
        assertEquals(false, budget.get("within_budget"));
        // the answer names dates and counts only: no device id, no finding id
        String text = body.toString();
        assertFalse(text.contains("dev-0"), text);
        assertFalse(text.contains("pan-01"), text);
    }

    @Test
    void aPoolInsideTheBudgetIsWithinItAndAnUnevaluatedLayerAWindowMakesItUnknown() {
        Pool pool = new Pool() {
            @Override
            List<FindingRow> replay(String version, String device, String source, LocalDate day) {
                return List.of(); // nothing raised
            }
        };
        pool.p1.findings.clear();
        Map<String, Object> body = pool.service().run(7, null, 500, NEWEST, () -> false).body();
        assertEquals(true, map(body.get("budget")).get("within_budget"));
        assertEquals(true, map(body.get("budget")).get("basis_complete"));
        // one layer A window was never evaluated: the verdict is UNKNOWN (null), never "within"
        pool.p1.coverage.remove("dev-03|" + NEWEST);
        Map<String, Object> unknown = pool.service().run(7, null, 500, NEWEST, () -> false).body();
        assertNull(map(unknown.get("budget")).get("within_budget"));
        assertEquals(false, map(unknown.get("budget")).get("basis_complete"));
        assertEquals(1, map(vendor(unknown, "CHECK_POINT").get("layer_a")).get("device_days_unknown"));
    }

    // ------------------------------------------------------------ layer C: the scenario cards, derived from the stored layer A rows

    /** A stored layer A hw.edac.ce row of {@code lines} lines on one slot token: ten or more raise card.memory.dimm. */
    private static FindingRow ceRow(String id, String device, String source, LocalDate day, long lines) {
        return new FindingRow(id, device, source, "layer-a-severity", "p1-1", "MARKER", "hw.edac.ce", "DIMM_A1", day, day.atTime(1, 0),
                day.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", lines, 1, 30, 0, 0, 0, 0, false, false, List.of(),
                "0123456789abcdef", "EVALUATED", List.of(new Pointer("c", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", "OPEN", null,
                null, null, null, null);
    }

    private static void addCe(Pool pool, String device, String source, LocalDate day, long lines) {
        String id = Pool.id(device, day, "ce" + lines + source);
        pool.p1.findings.put(id, ceRow(id, device, source, day, lines));
    }

    private static final java.util.function.BiFunction<List<LogScenarioCards.Card>, List<FindingRow>, List<LogScenarioCards.Card>> NO_SUPPRESSION =
            (cards, rows) -> cards;

    private static LogBacktestService withCards(Pool pool, java.util.function.BiFunction<List<LogScenarioCards.Card>, List<FindingRow>,
            List<LogScenarioCards.Card>> suppress, int maxPages) {
        return new LogBacktestService(pool.p1, pool.repo, pool::replay, CLOCK, System::nanoTime, () -> LogScenarioCards.Thresholds.DEFAULTS,
                suppress, maxPages);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> byCard(Map<String, Object> layerC) {
        return (List<Map<String, Object>>) (List<?>) layerC.get("by_card");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aCardRaisedByStoredLayerARowsIsCountedPerVendorDeviceDayDeviceWeekAndFleetDay() {
        Pool pool = new Pool();
        addCe(pool, "dev-03", CP, NEWEST, 10);
        addCe(pool, "dev-03", CP, NEWEST.minusDays(1), 12);
        addCe(pool, "pan-01", PAN, NEWEST, 11);
        Map<String, Object> body = withCards(pool, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body();

        assertEquals("COUNTED", body.get("layer_c_state"));
        assertTrue(String.valueOf(body.get("layer_c")).startsWith("derived from the stored layer A input findings"));
        assertFalse(String.valueOf(body.get("counts")).contains("layer C is not part of the replay"));
        assertFalse(String.valueOf(body.get("counts")).contains("at least"));
        Map<String, Object> c = map(vendor(body, "CHECK_POINT").get("layer_c"));
        assertEquals("layer C, derived from stored layer A rows, not replayed", c.get("label"));
        assertEquals("COUNTED", c.get("state"));
        assertEquals(70, c.get("device_days_counted"));
        assertEquals(0, c.get("device_days_unknown"));
        // 68 device-days with no card and two with one: the 63rd and 67th values are 0, the maximum is 1
        assertDist(c.get("per_device_day"), 70, 0, 0, 0, 1);
        // one device had two cards in the week: ten device-weeks, nine with 0 and one with 2
        assertDist(c.get("per_device_week"), 10, 0, 0, 2, 2);
        assertEquals(List.of(Map.of("card_id", "card.memory.dimm", "name", "DIMM memory errors", "severity", "ATTENTION", "cards", 2)), byCard(c));
        // the Palo Alto card is counted under Palo Alto, not under Check Point
        Map<String, Object> pan = map(vendor(body, "PALO_ALTO").get("layer_c"));
        assertDist(pan.get("per_device_day"), 7, 0, 1, 1, 1);
        assertEquals(List.of(Map.of("card_id", "card.memory.dimm", "name", "DIMM memory errors", "severity", "ATTENTION", "cards", 1)), byCard(pan));
        // the fleet total per day: Check Point and Palo Alto cards of the day, 0 where a complete day raised none
        List<Map<String, Object>> days = (List<Map<String, Object>>) (List<?>) body.get("fleet_days");
        assertEquals(2, days.get(6).get("layer_c_cards"));
        assertEquals(1, days.get(5).get("layer_c_cards"));
        assertEquals(0, days.get(0).get("layer_c_cards"));
        // the answer still names no device
        assertFalse(body.toString().contains("dev-0"), body.toString());
    }

    @Test
    void aSuppressedCardAndABelowThresholdDayAreNotCounted() {
        Pool pool = new Pool();
        addCe(pool, "dev-03", CP, NEWEST, 10);
        addCe(pool, "dev-04", CP, NEWEST, 9);
        Map<String, Object> suppressed = withCards(pool, (cards, rows) -> cards.stream().map(card -> card.suppressedBy(Map.of())).toList(), 5)
                .run(7, null, 500, NEWEST, () -> false).body();
        Map<String, Object> c = map(vendor(suppressed, "CHECK_POINT").get("layer_c"));
        assertEquals(70, c.get("device_days_counted"), "known coverage and nothing raised is 0, not UNKNOWN");
        assertDist(c.get("per_device_day"), 70, 0, 0, 0, 0);
        assertTrue(byCard(c).isEmpty());
        // not suppressed: the ten-line day raises one card, the nine-line day none
        Map<String, Object> open = map(vendor(withCards(pool, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body(), "CHECK_POINT").get("layer_c"));
        assertDist(open.get("per_device_day"), 70, 0, 0, 0, 1);
        assertEquals(1, byCard(open).get(0).get("cards"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aDeviceDayWhoseLayerACoverageIsUnknownIsLeftOutNeverCountedAsZero() {
        Pool pool = new Pool();
        addCe(pool, "dev-03", CP, NEWEST, 10);
        pool.p1.coverage.remove("dev-03|" + NEWEST);
        Map<String, Object> body = withCards(pool, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body();
        Map<String, Object> c = map(vendor(body, "CHECK_POINT").get("layer_c"));
        assertEquals(69, c.get("device_days_counted"));
        assertEquals(1, c.get("device_days_unknown"));
        assertDist(c.get("per_device_day"), 69, 0, 0, 0, 0);
        assertTrue(byCard(c).isEmpty(), "the card sits on a device-day that is not counted");
        // the device-week holding the unknown day is not counted either
        assertDist(c.get("per_device_week"), 9, 0, 0, 0, 0);
        // the fleet day still lists the layer C cards of the days it can count (none here)
        assertEquals(0, ((List<Map<String, Object>>) (List<?>) body.get("fleet_days")).get(6).get("layer_c_cards"));
    }

    @Test
    void aReadThatHitTheBoundIsPartialAndSaysAtLeastAndAReadThatReachedTheEndIsCounted() {
        Pool pool = new Pool();
        // the card sits on the oldest day; the newest day is filled with 1000 other rows that raise nothing, so a one-page read ends first
        addCe(pool, "dev-03", CP, NEWEST.minusDays(6), 10);
        for (int i = 0; i < LogCardVolume.PAGE; i++) {
            String id = String.format("%032x", i + 1);
            pool.p1.findings.put(id, ceRow(id, "fill-" + i, CP, NEWEST, 1));
        }
        Map<String, Object> partial = withCards(pool, NO_SUPPRESSION, 1).run(7, null, 500, NEWEST, () -> false).body();
        assertEquals("PARTIAL", partial.get("layer_c_state"));
        assertTrue(String.valueOf(partial.get("counts")).contains("at least"), String.valueOf(partial.get("counts")));
        Map<String, Object> c = map(vendor(partial, "CHECK_POINT").get("layer_c"));
        assertEquals("PARTIAL", c.get("state"));
        assertTrue(String.valueOf(c.get("counts")).contains("at least"));
        assertDist(c.get("per_device_day"), 70, 0, 0, 0, 0);
        Map<String, Object> counted = withCards(pool, NO_SUPPRESSION, 2).run(7, null, 500, NEWEST, () -> false).body();
        assertEquals("COUNTED", counted.get("layer_c_state"));
        assertFalse(String.valueOf(counted.get("counts")).contains("at least"));
        assertDist(map(vendor(counted, "CHECK_POINT").get("layer_c")).get("per_device_day"), 70, 0, 0, 0, 1);
    }

    @Test
    @SuppressWarnings("unchecked")
    void aFailedCardReadIsUnknownWithNoFigureAndTheRestOfTheAnswerIsUnchanged() {
        Pool healthy = new Pool();
        addCe(healthy, "dev-03", CP, NEWEST, 10);
        Map<String, Object> reference = withCards(healthy, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body();
        InMemoryLogDetectionRepository broken = new InMemoryLogDetectionRepository() {
            @Override
            public List<FindingRow> findingsOfMarkers(java.util.Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
                throw new IllegalStateException("synthetic");
            }
        };
        Pool pool = new Pool(broken);
        addCe(pool, "dev-03", CP, NEWEST, 10); // the same stored rows as the healthy pool: only the card read differs
        Map<String, Object> body = withCards(pool, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body();
        assertEquals("UNKNOWN", body.get("layer_c_state"));
        assertTrue(String.valueOf(body.get("counts")).contains("UNKNOWN"));
        Map<String, Object> c = map(vendor(body, "CHECK_POINT").get("layer_c"));
        assertEquals("UNKNOWN", c.get("state"));
        assertNull(c.get("device_days_counted"));
        assertNull(c.get("per_device_day"));
        assertNull(c.get("per_device_week"));
        assertNull(c.get("by_card"));
        for (Map<String, Object> d : (List<Map<String, Object>>) (List<?>) body.get("fleet_days")) assertNull(d.get("layer_c_cards"));
        // a thrown tuning read or suppression read is UNKNOWN too, never 0
        Pool other = new Pool();
        var thrown = new LogBacktestService(other.p1, other.repo, other::replay, CLOCK, System::nanoTime, () -> {
            throw new IllegalStateException("synthetic");
        }, NO_SUPPRESSION, 5);
        assertEquals("UNKNOWN", thrown.run(7, null, 500, NEWEST, () -> false).body().get("layer_c_state"));
        // the budget, layers A and B and the comparison do not depend on layer C
        assertEquals(withoutLayerC(reference), withoutLayerC(body));
    }

    @Test
    void theAlertBudgetBlockIsByteIdenticalWithAndWithoutCards() {
        // the same stored rows, read twice: once with the card thresholds so high that no card is raised, once with the defaults
        Pool pool = new Pool();
        addCe(pool, "dev-03", CP, NEWEST, 10);
        addCe(pool, "dev-05", CP, NEWEST.minusDays(2), 40);
        var noCards = new LogBacktestService(pool.p1, pool.repo, pool::replay, CLOCK, System::nanoTime,
                () -> new LogScenarioCards.Thresholds(1_000_000L, 1_000_000), NO_SUPPRESSION, 5);
        Map<String, Object> without = noCards.run(7, null, 500, NEWEST, () -> false).body();
        Map<String, Object> with = withCards(pool, NO_SUPPRESSION, 5).run(7, null, 500, NEWEST, () -> false).body();
        assertDist(map(vendor(without, "CHECK_POINT").get("layer_c")).get("per_device_day"), 70, 0, 0, 0, 0);
        assertDist(map(vendor(with, "CHECK_POINT").get("layer_c")).get("per_device_day"), 70, 0, 0, 0, 1);
        assertEquals(without.get("budget").toString(), with.get("budget").toString(), "the cards are not findings: the budget is the same");
        assertEquals(false, map(with.get("budget")).get("within_budget"));
        // the two stored ATTENTION layer A rows are counted by the budget as layer A findings, as before: 58 + 1 on two days
        assertEquals(59, map(with.get("budget")).get("max_fleet_day_observed"));
        assertEquals(List.of("2026-11-29", "2026-11-30", "2026-12-01", "2026-12-02", "2026-12-03", "2026-12-04", "2026-12-05"),
                map(with.get("budget")).get("fleet_days_over_budget"));
        assertEquals(LogFindingReadService.DEFAULT_BUDGET_MEDIAN_DEVICE_WEEK, map(with.get("budget")).get("median_device_week"));
        assertEquals(withoutLayerC(without), withoutLayerC(with), "layer A, layer B, the comparison, the weeks and the fleet days do not move");
    }

    /** The answer without the layer C keys and the counts sentence: what must not move when layer C is read or fails. */
    @SuppressWarnings("unchecked")
    private static Map<String, Object> withoutLayerC(Map<String, Object> body) {
        Map<String, Object> out = new LinkedHashMap<>(body);
        out.remove("layer_c");
        out.remove("layer_c_state");
        out.remove("counts");
        List<Map<String, Object>> vendors = new ArrayList<>();
        for (Object o : (List<Object>) out.get("vendors")) {
            Map<String, Object> v = new LinkedHashMap<>((Map<String, Object>) o);
            v.remove("layer_c");
            vendors.add(v);
        }
        out.put("vendors", vendors);
        List<Map<String, Object>> days = new ArrayList<>();
        for (Object o : (List<Object>) out.get("fleet_days")) {
            Map<String, Object> d = new LinkedHashMap<>((Map<String, Object>) o);
            d.remove("layer_c_cards");
            days.add(d);
        }
        out.put("fleet_days", days);
        return out;
    }

    // ------------------------------------------------------------ bounds

    @Test
    void aDeadlineGivesTruncatedTrueWithTheDeviceDaysEvaluatedAndNoFleetTotalForAnUnfinishedDay() {
        Pool pool = new Pool();
        AtomicInteger calls = new AtomicInteger();
        Map<String, Object> body = pool.service().run(7, null, 500, NEWEST, () -> calls.incrementAndGet() > 5).body();
        assertEquals(true, body.get("truncated"));
        assertEquals("DEADLINE", body.get("truncated_reason"));
        assertEquals(5, body.get("device_days_evaluated"));
        assertEquals(77, body.get("device_days_total"));
        assertEquals(0, body.get("days_complete"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> days = (List<Map<String, Object>>) (List<?>) body.get("fleet_days");
        for (Map<String, Object> d : days) {
            assertEquals(false, d.get("complete"));
            assertNull(d.get("attention_or_higher"), "an unfinished day is UNKNOWN, not 0");
        }
        assertNull(map(body.get("budget")).get("within_budget"));
        assertEquals(0, map(body.get("weeks")).get("weeks_evaluated"));
    }

    @Test
    void aDeviceCapGivesTruncatedTrueAndNamesTheSkippedDevices() {
        Pool pool = new Pool();
        Map<String, Object> body = pool.service().run(7, null, 3, NEWEST, () -> false).body();
        assertEquals(true, body.get("truncated"));
        assertEquals("DEVICE_CAP", body.get("truncated_reason"));
        assertEquals(8, body.get("devices_skipped_by_cap"));
        assertEquals(3, body.get("max_devices"));
        assertEquals(21, body.get("device_days_evaluated"));
        assertEquals(0, body.get("days_complete"));
    }

    @Test
    void theBudgetSecondsBecomeTheDeadlineOnTheInjectedClockAndAnAggregationNeverReadsTheWallClock() {
        Pool pool = new Pool();
        AtomicLong nano = new AtomicLong();
        // the first read fixes the end (0 + 1 s); every later read is 2 s on: the deadline is already reached
        var service = new LogBacktestService(pool.p1, pool.repo, pool::replay, CLOCK, () -> nano.getAndAdd(2_000_000_000L));
        Map<String, Object> body = service.run(7, null, 500, 1).body();
        assertEquals(true, body.get("truncated"));
        assertEquals(0, body.get("device_days_evaluated"));
        // the explicit-time core consults neither clock
        Clock boom = new Clock() {
            @Override
            public ZoneId getZone() {
                throw new AssertionError("wall clock read");
            }

            @Override
            public Clock withZone(ZoneId zone) {
                throw new AssertionError("wall clock read");
            }

            @Override
            public Instant instant() {
                throw new AssertionError("wall clock read");
            }
        };
        var pure = new LogBacktestService(pool.p1, pool.repo, pool::replay, boom, () -> {
            throw new AssertionError("nano clock read");
        });
        assertEquals("OK", pure.run(7, null, 500, NEWEST, () -> false).body().get("status"));
    }

    @Test
    void aDeviceFilterReplaysOnlyThatDevice() {
        Pool pool = new Pool();
        Map<String, Object> body = pool.service().run(7, java.util.Set.of("dev-03"), 500, NEWEST, () -> false).body();
        assertEquals(7, body.get("device_days_total"));
        assertEquals(false, body.get("truncated"));
        assertDist(map(vendor(body, "CHECK_POINT").get("layer_b")).get("per_device_day_attention_or_higher"), 7, 3, 3, 3, 3);
    }

    @Test
    void aFailingDeviceDayIsCountedAndLeavesItsDayIncompleteNeverZero() {
        Pool pool = new Pool();
        var service = new LogBacktestService(pool.p1, pool.repo, (v, device, source, day) -> {
            if (device.equals("dev-02") && day.equals(NEWEST)) throw new IllegalStateException("synthetic");
            return pool.replay(v, device, source, day);
        }, CLOCK, System::nanoTime);
        Map<String, Object> body = service.run(7, null, 500, NEWEST, () -> false).body();
        assertEquals(1, body.get("device_days_failed"));
        assertEquals(76, body.get("device_days_evaluated"));
        assertEquals(6, body.get("days_complete"));
        assertEquals(1, body.get("days_incomplete"));
        assertEquals(0, map(body.get("weeks")).get("weeks_evaluated"), "the week holds an incomplete day");
    }

    // ------------------------------------------------------------ the distribution arithmetic

    @Test
    void nearestRankPercentilesAndAnEmptyListIsUnknown() {
        assertEquals(Dist.EMPTY, LogBacktestStats.of(List.of()));
        assertNull(LogBacktestStats.of(List.of()).median());
        Dist one = LogBacktestStats.of(List.of(4));
        assertEquals(4, one.median());
        assertEquals(4, one.max());
        Dist ten = LogBacktestStats.of(List.of(10, 1, 9, 2, 8, 3, 7, 4, 6, 5));
        assertEquals(5, ten.median(), "ceil(0.5 * 10) = the 5th");
        assertEquals(9, ten.p90(), "ceil(0.9 * 10) = the 9th");
        assertEquals(10, ten.p95());
        assertEquals(10, ten.max());
        assertEquals(LogFindingReadService.percentile(List.of(1, 2, 3, 4, 5, 6, 7), 95), LogBacktestStats.of(List.of(7, 6, 5, 4, 3, 2, 1)).p95(),
                "the same rule as the live budget counters");
    }
}
