package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.EventRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;

/** The chip, coverage, budget and acknowledgement answers: counts say what they count; no device is green by default. */
class LogFindingReadServiceTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final LogFindingReadService service = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC));

    private FindingRow finding(String id, String device, String marker, String severity, String state) {
        return finding(id, device, marker, severity, state, DAY);
    }

    private FindingRow finding(String id, String device, String marker, String severity, String state, LocalDate day) {
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", day, day.atTime(1, 0), day.atTime(2, 0),
                severity, "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef",
                "NOT_EVALUABLE", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1", state, null, null, NOW, NOW);
    }

    private void windows(String device, String... states) {
        int i = 0;
        for (String s : states) repo.coverage.put(device + i, new CoverageRow(device, "cp_messages", "job-" + device + i++, DAY, s, "R", 30));
    }

    @Test
    void theChipCountsOnlyAttentionAndAboveAndNamesTheWorst() {
        repo.findings.put("a".repeat(32), finding("a".repeat(32), "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.findings.put("b".repeat(32), finding("b".repeat(32), "FW-TANGO-04", "hw.mce", "CRITICAL", "OPEN"));
        repo.findings.put("c".repeat(32), finding("c".repeat(32), "FW-TANGO-04", "kern.oops", "INFO", "OPEN"));
        windows("FW-TANGO-04", "EVALUATED");
        @SuppressWarnings("unchecked")
        var chips = (List<Map<String, Object>>) service.chips().body().get("chips");
        Map<String, Object> chip = chips.get(0);
        assertEquals("FINDINGS", chip.get("state"));
        assertEquals("CRITICAL", chip.get("severity"));
        assertEquals(2, chip.get("count"), "INFO is listed, not counted");
    }

    @Test
    void aDeviceWithoutFindingsIsGreenOnlyWhenEveryRecordedWindowWasEvaluated() {
        windows("FW-SIERRA-06", "EVALUATED", "EVALUATED", "EVALUATED", "EVALUATED");
        windows("FW-BRAVO-02", "EVALUATED", "GAP", "UNSUPPORTED");
        windows("FW-JULIET-06", "NOT_EVALUABLE");
        @SuppressWarnings("unchecked")
        var chips = (List<Map<String, Object>>) service.chips().body().get("chips");
        Map<String, Map<String, Object>> byDevice = new java.util.TreeMap<>();
        for (var c : chips) byDevice.put((String) c.get("device_id"), c);
        assertEquals("NO_FINDINGS", byDevice.get("FW-SIERRA-06").get("state"));
        assertEquals("No findings; 4 of 4 recorded windows evaluated", byDevice.get("FW-SIERRA-06").get("text"));
        assertEquals("UNKNOWN", byDevice.get("FW-BRAVO-02").get("state"));
        assertTrue(byDevice.get("FW-BRAVO-02").get("text").toString().contains("2 of 3 windows UNKNOWN"));
        assertEquals("NO_FINDINGS", byDevice.get("FW-JULIET-06").get("state"), "NOT_EVALUABLE counts as evaluated by layer A, with its reason in the coverage strip");
    }

    private void windowOn(String device, int index, LocalDate day, String state) {
        repo.coverage.put(device + "-d" + index, new CoverageRow(device, "cp_messages", "job-" + device + "-d" + index, day, state, "R", 30));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> chipOf(String device) {
        for (var c : (List<Map<String, Object>>) service.chips().body().get("chips")) {
            if (device.equals(c.get("device_id"))) return c;
        }
        throw new AssertionError("no chip for " + device);
    }

    @Test
    void aDayWithNoCoverageRowOfAnySourceIsAnUnknownWindowAndTheDeviceIsNeverGreen() {
        // Today is DAY; the days 1, 2 and 4 of a 4-day span have a row, day 3 has none, yesterday (day 4) is the last counted day.
        LocalDate day1 = DAY.minusDays(4);
        windowOn("FW-TANGO-04", 1, day1, "EVALUATED");
        windowOn("FW-TANGO-04", 2, day1.plusDays(1), "EVALUATED");
        windowOn("FW-TANGO-04", 4, day1.plusDays(3), "EVALUATED");
        Map<String, Object> chip = chipOf("FW-TANGO-04");
        assertEquals("UNKNOWN", chip.get("state"), "a day that wrote no row is never health");
        assertEquals("No findings in the evaluated windows; 1 UNKNOWN (1 day(s) with no collection record)", chip.get("text"));
        @SuppressWarnings("unchecked")
        var cov = (Map<String, Object>) chip.get("coverage");
        assertEquals(1, cov.get("silent_days"));
        assertEquals(List.of(day1.plusDays(2).toString()), cov.get("silent_day_list"));
        assertEquals(3, cov.get("windows_total"));
        assertEquals(4, cov.get("windows_expected"), "windows_expected = windows_total + silent_days");
        assertEquals(3, cov.get("windows_evaluated"));
    }

    @Test
    void silentDaysAddToTheRecordedWindowsThatWereNotEvaluated() {
        windowOn("FW-TANGO-04", 1, DAY.minusDays(4), "EVALUATED");
        windowOn("FW-TANGO-04", 2, DAY.minusDays(1), "GAP");
        Map<String, Object> chip = chipOf("FW-TANGO-04");
        assertEquals("UNKNOWN", chip.get("state"));
        assertEquals("No findings in the evaluated windows; 3 UNKNOWN (2 day(s) with no collection record)", chip.get("text"));
    }

    @Test
    void aDeviceWithARowOnEveryDayUpToYesterdayIsGreenAsBefore() {
        for (int i = 0; i < 4; i++) windowOn("FW-SIERRA-06", i, DAY.minusDays(4 - i), "EVALUATED");
        Map<String, Object> chip = chipOf("FW-SIERRA-06");
        assertEquals("NO_FINDINGS", chip.get("state"));
        assertEquals("No findings; 4 of 4 recorded windows evaluated", chip.get("text"));
        @SuppressWarnings("unchecked")
        var cov = (Map<String, Object>) chip.get("coverage");
        assertEquals(0, cov.get("silent_days"));
        assertEquals(List.of(), cov.get("silent_day_list"));
        assertEquals(4, cov.get("windows_expected"));
    }

    @Test
    void todayIsNeverASilentDayAndAFirstRowOfTodayHasNone() {
        windowOn("FW-TANGO-04", 1, DAY, "EVALUATED");
        Map<String, Object> chip = chipOf("FW-TANGO-04");
        assertEquals("NO_FINDINGS", chip.get("state"));
        @SuppressWarnings("unchecked")
        var cov = (Map<String, Object>) chip.get("coverage");
        assertEquals(0, cov.get("silent_days"));
        // Yesterday's row and today's row: no day between them is missing, today itself is not counted either way.
        windowOn("FW-BRAVO-02", 1, DAY.minusDays(1), "EVALUATED");
        assertEquals("NO_FINDINGS", chipOf("FW-BRAVO-02").get("state"));
    }

    @Test
    void daysBeforeTheFirstRecordedDayAreNotSilentAndADeviceWithoutRowsKeepsTheOldAnswer() {
        windowOn("FW-TANGO-04", 1, DAY.minusDays(2), "EVALUATED");
        windowOn("FW-TANGO-04", 2, DAY.minusDays(1), "EVALUATED");
        @SuppressWarnings("unchecked")
        var cov = (Map<String, Object>) chipOf("FW-TANGO-04").get("coverage");
        assertEquals(0, cov.get("silent_days"), "an enrolment in the middle of the window is not a gap");
        var none = LogFindingReadService.chip("FW-JULIET-06", List.of(), List.of(), DAY);
        assertEquals("UNKNOWN", none.get("state"));
        assertEquals("UNKNOWN: no windows evaluated", none.get("text"));
        @SuppressWarnings("unchecked")
        var noneCov = (Map<String, Object>) none.get("coverage");
        assertEquals(0, noneCov.get("silent_days"));
        assertEquals(0, noneCov.get("windows_expected"));
    }

    @Test
    void aDeviceWithAnOpenFindingKeepsItsFindingsChipAndCarriesTheSilentDayFacts() {
        windowOn("FW-TANGO-04", 1, DAY.minusDays(3), "EVALUATED");
        windowOn("FW-TANGO-04", 2, DAY.minusDays(1), "EVALUATED");
        repo.findings.put("a".repeat(32), finding("a".repeat(32), "FW-TANGO-04", "hw.mce", "CRITICAL", "OPEN"));
        Map<String, Object> chip = chipOf("FW-TANGO-04");
        assertEquals("FINDINGS", chip.get("state"));
        @SuppressWarnings("unchecked")
        var cov = (Map<String, Object>) chip.get("coverage");
        assertEquals(1, cov.get("silent_days"));
    }

    @Test
    void theDeviceCoverageAnswerCarriesSilentDaysOnTheDeviceSummaryOnly() {
        windowOn("FW-TANGO-04", 1, DAY.minusDays(3), "EVALUATED");
        windowOn("FW-TANGO-04", 2, DAY.minusDays(1), "EVALUATED");
        var body = service.coverage("FW-TANGO-04").body();
        @SuppressWarnings("unchecked")
        var summary = (Map<String, Object>) body.get("summary");
        assertEquals(1, summary.get("silent_days"));
        assertEquals(List.of(DAY.minusDays(2).toString()), summary.get("silent_day_list"));
        assertEquals(3, summary.get("windows_expected"));
        @SuppressWarnings("unchecked")
        var source = ((List<Map<String, Object>>) body.get("sources")).get(0);
        assertFalse(source.containsKey("silent_days"), "a source can be legitimately absent: no silent days per source");
    }

    private CoverageRow learning(String source, LocalDate day, String state, String reason, int history) {
        return new CoverageRow("FW-TANGO-04", source, "job-" + source + "-" + day, day, state, reason, history);
    }

    @Test
    void historyDaysLeastIsTheSmallestHistoryOfTheNewestLearningWindowPerSource() {
        LocalDate today = DAY;
        // One source, NOT_EVALUABLE with 4 days of history.
        var one = LogFindingReadService.coverageSummary(List.of(learning("cp_messages", today.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 4)), today);
        assertEquals(4, one.get("history_days_least"));
        assertTrue(one.get("history_days_counts").toString().contains("all time"));
        // Two sources: 4 and 9 (a learning window of 7 to 13 days) give 4.
        var two = LogFindingReadService.coverageSummary(List.of(
                learning("cp_messages", today.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 4),
                learning("pan_system", today.minusDays(1), "BASELINE_LEARNING", "HISTORY_7_TO_13_DAYS", 9)), today);
        assertEquals(4, two.get("history_days_least"));
        // Only the newest window of a source counts: the older window with the smaller history is ignored.
        var newest = LogFindingReadService.coverageSummary(List.of(
                learning("cp_messages", today.minusDays(3), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 1),
                learning("cp_messages", today.minusDays(1), "BASELINE_LEARNING", "HISTORY_7_TO_13_DAYS", 8)), today);
        assertEquals(8, newest.get("history_days_least"));
        // A source whose newest window is evaluated no longer counts, whatever its older windows said.
        var graduated = LogFindingReadService.coverageSummary(List.of(
                learning("cp_messages", today.minusDays(2), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 5),
                learning("cp_messages", today.minusDays(1), "EVALUATED", "LAYER_A_ONLY", 14)), today);
        assertNull(graduated.get("history_days_least"));
        assertTrue(graduated.containsKey("history_days_least"), "the key is present and null, not absent");
    }

    @Test
    void historyDaysLeastIsNullWhenNoSourceIsLearningAndWhenAHistoryIsNotReadable() {
        var evaluated = LogFindingReadService.coverageSummary(List.of(
                learning("cp_messages", DAY.minusDays(1), "EVALUATED", "LAYER_A_ONLY", 30),
                learning("pan_system", DAY.minusDays(1), "GAP", "RUN_GAP", 3)), DAY);
        assertNull(evaluated.get("history_days_least"), "a GAP window is UNKNOWN, not learning: no history word");
        var bad = LogFindingReadService.coverageSummary(List.of(
                learning("cp_messages", DAY.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", -1),
                learning("pan_system", DAY.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 4)), DAY);
        assertNull(bad.get("history_days_least"));
        assertTrue(bad.get("history_days_counts").toString().startsWith("UNKNOWN"));
    }

    @Test
    void historyDaysLeastLeavesTheExistingSummaryKeysUnchangedAndIsCarriedPerSource() {
        windowOn("FW-TANGO-04", 1, DAY.minusDays(3), "EVALUATED");
        repo.coverage.put("learn", new CoverageRow("FW-TANGO-04", "pan_system", "job-learn", DAY.minusDays(1), "NOT_EVALUABLE", "HISTORY_UNDER_7_DAYS", 4));
        var body = service.coverage("FW-TANGO-04").body();
        @SuppressWarnings("unchecked")
        var summary = (Map<String, Object>) body.get("summary");
        assertEquals(2, summary.get("windows_total"));
        assertEquals(2, summary.get("windows_evaluated"));
        assertEquals(1, summary.get("silent_days"));
        assertEquals(3, summary.get("windows_expected"));
        assertEquals(4, summary.get("history_days_least"));
        @SuppressWarnings("unchecked")
        var sources = (List<Map<String, Object>>) body.get("sources");
        for (var s : sources) {
            if ("pan_system".equals(s.get("source_key"))) assertEquals(4, s.get("history_days_least"));
            else assertNull(s.get("history_days_least"));
        }
    }

    @Test
    void coverageListsEveryWindowAndTheStateCounts() {
        windows("FW-TANGO-04", "EVALUATED", "UNSUPPORTED");
        var body = service.coverage("FW-TANGO-04").body();
        @SuppressWarnings("unchecked")
        var summary = (Map<String, Object>) body.get("summary");
        assertEquals(2, summary.get("windows_total"));
        assertEquals(1, summary.get("windows_evaluated"));
        assertEquals(2, ((List<?>) body.get("windows")).size());
        assertEquals(400, service.coverage("../x").refusal().status());
    }

    @Test
    void budgetCountsAttentionAndAboveAgainstTheProvisionalNumbers() {
        windows("FW-TANGO-04", "EVALUATED");
        windows("FW-SIERRA-06", "EVALUATED");
        repo.findings.put("a".repeat(32), finding("a".repeat(32), "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.findings.put("b".repeat(32), finding("b".repeat(32), "FW-TANGO-04", "hw.mce", "ATTENTION", "OPEN"));
        var body = service.budget().body();
        assertEquals(2, body.get("devices_with_coverage"));
        assertEquals(2, body.get("max_fleet_day"));
        assertEquals(true, body.get("evaluable"));
        assertEquals(true, body.get("within_budget"), "median 0, p95 2 <= 5, fleet day 2 <= 20");
    }

    @Test
    void budgetCountsTodayInTheLastWeekOfTheWindow() {
        windows("FW-TANGO-04", "EVALUATED");
        for (int i = 0; i < 6; i++) {
            String id = String.format("%032x", i + 1);
            repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN")); // all on today (DAY)
        }
        var body = service.budget().body();
        assertEquals(6, body.get("p95_device_week"), "today's findings are in the device-week counts, not left out of the window");
        assertEquals(6, body.get("max_fleet_day"));
        assertEquals(false, body.get("within_budget"), "p95 6 > 5");
    }

    @Test
    void budgetWindowIsExactlyFourWeeksEndingToday() {
        windows("FW-TANGO-04", "EVALUATED");
        // 27 days ago is the first day of week 0; 28 days ago is outside the window.
        String inside = "a".repeat(32);
        String outside = "b".repeat(32);
        repo.findings.put(inside, finding(inside, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN", DAY.minusDays(27)));
        repo.findings.put(outside, finding(outside, "FW-TANGO-04", "hw.mce", "ATTENTION", "OPEN", DAY.minusDays(28)));
        var body = service.budget().body();
        assertEquals(1, body.get("max_fleet_day"));
        assertEquals(1, body.get("p95_device_week"), "only the finding inside the four weeks is counted, in week 0");
    }

    @Test
    void chipsPageThroughEveryOpenFindingSoACountIsNeverSilentlyCut() {
        windows("FW-TANGO-04", "EVALUATED");
        for (int i = 0; i < 2500; i++) {
            String id = String.format("%032x", i + 1);
            repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        }
        var body = service.chips().body();
        @SuppressWarnings("unchecked")
        var chips = (List<Map<String, Object>>) body.get("chips");
        assertEquals(2500, chips.get(0).get("count"), "all pages are read");
        assertEquals(false, body.get("truncated"));
    }

    @Test
    void chipsSayWhenTheReadBoundIsReached() {
        windows("FW-TANGO-04", "EVALUATED");
        int bound = LogFindingReadService.CHIP_MAX_PAGES * LogFindingReadService.CHIP_PAGE;
        for (int i = 0; i < bound + 1; i++) {
            String id = String.format("%032x", i + 1);
            repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        }
        var body = service.chips().body();
        assertEquals(true, body.get("truncated"));
        assertTrue(body.get("truncated_note").toString().contains("partial"));
    }

    @Test
    void budgetWithoutCoverageIsNotEvaluableNeverWithinBudget() {
        var body = service.budget().body();
        assertEquals(false, body.get("evaluable"));
        assertEquals(false, body.get("within_budget"));
    }

    @Test
    void acknowledgeRecordsAndRefusesAnUnknownFindingOrAMissingActor() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        var ok = service.acknowledge("actor", id, "known");
        assertTrue(ok.isOk());
        @SuppressWarnings("unchecked")
        var f = (Map<String, Object>) ok.body().get("finding");
        assertEquals("ACKNOWLEDGED", f.get("review_state"));
        assertEquals(404, service.acknowledge("actor", "f".repeat(32), null).refusal().status());
        assertEquals(403, service.acknowledge(null, id, null).refusal().status());
        assertEquals(400, service.acknowledge("actor", "nope", null).refusal().status());
        assertEquals(400, service.acknowledge("actor", id, "x".repeat(501)).refusal().status());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> ackOf(Map<String, Object> finding) {
        return (Map<String, Object>) finding.get("acknowledgement");
    }

    @SuppressWarnings("unchecked")
    private Map<String, Map<String, Object>> listed() {
        Map<String, Map<String, Object>> byId = new java.util.TreeMap<>();
        for (Map<String, Object> f : (List<Map<String, Object>>) service.findings("FW-TANGO-04", null, null, 7, 50).body().get("findings")) {
            byId.put((String) f.get("finding_id"), f);
        }
        return byId;
    }

    @Test
    void anAcknowledgedFindingCarriesWhoWhenAndTheNoteAndAnOpenOneCarriesNone() {
        String withNote = "a".repeat(32);
        String withoutNote = "b".repeat(32);
        String open = "c".repeat(32);
        repo.findings.put(withNote, finding(withNote, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.findings.put(withoutNote, finding(withoutNote, "FW-TANGO-04", "hw.mce", "CRITICAL", "OPEN"));
        repo.findings.put(open, finding(open, "FW-TANGO-04", "kern.oops", "ATTENTION", "OPEN"));
        repo.acknowledgeAt = Instant.parse("2026-11-24T10:15:00Z");
        service.acknowledge("operator-1", withNote, "  DIMM swap ordered, ticket 42  ");
        repo.acknowledgeAt = Instant.parse("2026-11-24T11:00:00Z");
        service.acknowledge("operator-2", withoutNote, null);

        var byId = listed();
        Map<String, Object> noted = ackOf(byId.get(withNote));
        assertEquals("2026-11-24T10:15:00Z", noted.get("at"));
        assertEquals("operator-1", noted.get("by"));
        assertEquals("DIMM swap ordered, ticket 42", noted.get("note"), "the note is stored trimmed");
        assertEquals(java.util.Set.of("at", "by", "note"), noted.keySet());
        Map<String, Object> bare = ackOf(byId.get(withoutNote));
        assertEquals("operator-2", bare.get("by"));
        assertNull(bare.get("note"), "the note is optional: none written reads as null, never as an empty text");
        assertTrue(byId.get(open).containsKey("acknowledgement") && byId.get(open).get("acknowledgement") == null);
    }

    @Test
    void aListReadsTheAcknowledgementsInOneBatchAndTheDetailRouteCarriesTheSameObject() {
        for (char c : new char[] {'a', 'b', 'c'}) {
            String id = String.valueOf(c).repeat(32);
            repo.findings.put(id, finding(id, "FW-TANGO-04", "hw." + c, "ATTENTION", "OPEN"));
            service.acknowledge("operator-1", id, "note " + c);
        }
        int before = repo.acknowledgementReads;
        assertEquals(3, listed().size());
        assertEquals(before + 1, repo.acknowledgementReads, "one batched read for three findings, not one per finding");
        @SuppressWarnings("unchecked")
        var detail = (Map<String, Object>) service.finding("b".repeat(32)).body().get("finding");
        assertEquals("note b", ackOf(detail).get("note"));
    }

    @Test
    void aListWithoutAcknowledgedFindingsMakesNoAcknowledgementRead() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        listed();
        assertEquals(0, repo.acknowledgementReads);
    }

    @Test
    void aReopenedFindingShowsNoOldNoteAndAFreshAcknowledgementShowsTheNewOne() {
        String id = "a".repeat(32);
        FindingRow row = finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN");
        repo.findings.put(id, row);
        service.acknowledge("operator-1", id, "first note");
        assertEquals("first note", ackOf(listed().get(id)).get("note"));

        repo.reopenFinding("system:log-detection", row, "score doubled");
        var reopened = listed().get(id);
        assertEquals("OPEN", reopened.get("review_state"));
        assertNull(reopened.get("acknowledgement"), "the old note is not shown once the finding is open again");

        service.acknowledge("operator-2", id, "second note");
        var again = ackOf(listed().get(id));
        assertEquals("second note", again.get("note"));
        assertEquals("operator-2", again.get("by"));
    }

    @Test
    void theAcknowledgeAnswerCarriesTheAcknowledgementItJustRecorded() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        @SuppressWarnings("unchecked")
        var f = (Map<String, Object>) service.acknowledge("operator-1", id, "known").body().get("finding");
        assertEquals("known", ackOf(f).get("note"));
        assertEquals("operator-1", ackOf(f).get("by"));
    }

    @Test
    void theFindingShapeCarriesNoLineTextAndSaysThatRarityAndChangeArriveLater() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        @SuppressWarnings("unchecked")
        var f = (Map<String, Object>) service.finding(id).body().get("finding");
        @SuppressWarnings("unchecked")
        var score = (Map<String, Object>) f.get("score");
        assertEquals(0.8, score.get("s"));
        assertNull(score.get("r"));
        assertNull(score.get("score"));
        assertEquals("DEVICE_LOCAL", f.get("time_basis"));
        assertFalse(f.toString().contains("memory read error"));
        assertEquals(1, ((List<?>) f.get("evidence_pointers")).size());
    }

    @Test
    void theSwitchValidatesItsBodyAndStartsTheShadowPeriodNow() {
        assertEquals(400, service.updateSettings("actor", Map.of()).refusal().status());
        assertEquals(400, service.updateSettings("actor", Map.of("enabled", "yes")).refusal().status());
        assertEquals(400, service.updateSettings("actor", Map.of("enabled", true, "shadow_days", 91)).refusal().status());
        assertEquals(400, service.updateSettings("actor", Map.of("enabled", true, "other", 1)).refusal().status());
        var ok = service.updateSettings("actor", Map.of("enabled", true, "shadow_days", 14));
        assertTrue(ok.isOk());
        assertEquals(true, ok.body().get("shadow"));
        assertEquals(NOW.plusSeconds(14L * 86400).toString(), ok.body().get("shadow_until"));
        assertEquals(403, service.updateSettings(null, Map.of("enabled", true)).refusal().status());
    }

    @Test
    void theCriticalNotificationSwitchIsOffByDefaultRoundTripsAndAMissingFieldKeepsTheStoredValue() {
        assertEquals(false, service.settings().get("notify_critical"), "off by default");
        var on = service.updateSettings("actor", Map.of("notify_critical", true));
        assertTrue(on.isOk());
        assertEquals(true, on.body().get("notify_critical"));
        assertEquals(true, service.settings().get("notify_critical"));
        // A later write that does not name the field keeps it (the patch field is optional), for every write shape.
        assertEquals(true, service.updateSettings("actor", Map.of("enabled", true)).body().get("notify_critical"));
        assertEquals(true, service.updateSettings("actor", Map.of("enabled", true, "shadow_days", 3)).body().get("notify_critical"));
        assertEquals(true, service.updateSettings("actor", Map.of("p2_enabled", false)).body().get("notify_critical"));
        // The notification switch does not move the P1 or P2 switch.
        var off = service.updateSettings("actor", Map.of("notify_critical", false));
        assertEquals(false, off.body().get("notify_critical"));
        assertEquals(true, off.body().get("enabled"));
        assertEquals(false, off.body().get("p2_enabled"));
    }

    @Test
    void aNonBooleanCriticalNotificationSwitchIsRefusedWithTheExistingValidationWordsAndWritesNothing() {
        for (Object bad : new Object[] {"yes", 1, "true", 0.5}) {
            var refused = service.updateSettings("actor", Map.of("notify_critical", bad)).refusal();
            assertEquals(400, refused.status());
            assertEquals("LOG_DETECTION_SETTINGS_INVALID", refused.code());
            assertEquals("notify_critical: must be true or false", refused.message());
        }
        assertEquals(false, service.settings().get("notify_critical"));
        assertEquals(403, service.updateSettings(null, Map.of("notify_critical", true)).refusal().status());
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDetailCarriesThePeerLineAndTheListDoesNot() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "dev-self", "hw.edac.ce", "ATTENTION", "OPEN"));
        var port = new LogFindingPeer.Port() {
            @Override
            public java.util.Optional<LogFindingPeer.Cluster> clusterOf(String deviceId) {
                return deviceId.equals("dev-self") ? java.util.Optional.of(new LogFindingPeer.Cluster("CLS-ROMEO-01",
                        List.of(new LogFindingPeer.Member("dev-peer", "FW-TANGO-04")))) : java.util.Optional.empty();
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay markerDay(String p, String s,
                    String m, LocalDate d) {
                return new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay(12, 2, true, List.of("EVALUATED"));
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay templateDay(String p, String s,
                    String t, String c, LocalDate d) {
                throw new IllegalStateException("not a layer B finding");
            }
        };
        var withPeer = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC), new LogFindingPeer(port));
        var detail = (Map<String, Object>) withPeer.finding(id).body().get("finding");
        var peer = (Map<String, Object>) detail.get("peer");
        assertEquals("COUNT", peer.get("state"));
        assertEquals(12L, peer.get("lines"));
        assertEquals("dev-peer", peer.get("device_ref"));
        var listed = (List<Map<String, Object>>) withPeer.findings("dev-self", null, null, 7, 10).body().get("findings");
        assertFalse(listed.get(0).containsKey("peer"), "the list route stays one query: the peer is the detail route only");

        // A device that is no cluster member gets no peer field, not an UNKNOWN one.
        String other = "b".repeat(32);
        repo.findings.put(other, finding(other, "dev-solo", "hw.edac.ce", "ATTENTION", "OPEN"));
        assertFalse(((Map<String, Object>) withPeer.finding(other).body().get("finding")).containsKey("peer"));
        // Without a registry wired the field is absent too.
        assertFalse(((Map<String, Object>) service.finding(id).body().get("finding")).containsKey("peer"));
    }

    // ------------------------------------------------------------ the device timeline's boot anchors

    private void boot(String device, String marker, LocalDateTime at) {
        repo.events.add(new EventRow("e-" + device + marker + at, "c-" + at, device, "cp_messages", marker, "", at, 0.1, 1, at, at,
                List.of(new Pointer("c1", 1, 2))));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> anchors(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("boot_anchors");
    }

    @Test
    void theCoverageAnswerCarriesSortedBootAnchorsOfThisDeviceOnly() {
        windows("FW-TANGO-04", "EVALUATED");
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 23, 23, 59, 59));
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 20, 3, 0, 0));
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 20, 3, 0, 0)); // same second on a second source: one anchor
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 1, 3, 0, 0)); // before the window
        boot("FW-TANGO-04", "hw.mce", LocalDateTime.of(2026, 11, 21, 4, 0, 0)); // not a boot
        boot("FW-BRAVO-02", "kern.boot", LocalDateTime.of(2026, 11, 22, 5, 0, 0)); // another device
        var body = service.coverage("FW-TANGO-04").body();
        assertEquals(List.of(Map.of("at", "2026-11-20T03:00:00", "day", "2026-11-20"),
                Map.of("at", "2026-11-23T23:59:59", "day", "2026-11-23")), anchors(body));
        assertEquals(false, body.get("boot_anchors_truncated"));
        assertEquals("DEVICE_LOCAL", body.get("time_basis"));
        assertTrue(String.valueOf(body.get("boot_anchors_counts")).contains("kern.boot anchors seen in stored evidence for the last 7 days"));
        assertTrue(String.valueOf(body.get("boot_anchors_counts")).contains("a boot with no stored evidence is not shown"));
        assertEquals(1, ((List<?>) body.get("windows")).size(), "the existing keys are unchanged");
    }

    private void chunk(String device, String source, String job, LocalDateTime first, LocalDateTime last) {
        repo.chunkLineTimes.add(new InMemoryLogDetectionRepository.ChunkLineTimes(device, source, job, first, last));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> window(Map<String, Object> body, String source, String job) {
        for (Object o : (List<?>) body.get("windows")) {
            Map<String, Object> w = (Map<String, Object>) o;
            if (w.get("source_key").equals(source) && w.get("job_id").equals(job)) return w;
        }
        throw new AssertionError("no window " + source + "/" + job);
    }

    @Test
    void everyNonEvaluatedWindowCarriesTheSentenceOfItsStoredReasonWordAndTheExistingKeysAreUnchanged() {
        repo.coverage.put("a", new CoverageRow("FW-TANGO-04", "cp_messages", "job-a", DAY, "NOT_COLLECTED", "RUN_STORAGE_REFUSED", 30));
        repo.coverage.put("b", new CoverageRow("FW-TANGO-04", "cp_messages", "job-b", DAY, "NOT_COLLECTED", "NO_RUN_RECORD", 30));
        repo.coverage.put("c", new CoverageRow("FW-TANGO-04", "cp_messages", "job-c", DAY, "GAP", "GAP_ROTATED_AWAY", 30));
        repo.coverage.put("d", new CoverageRow("FW-TANGO-04", "cp_messages", "job-d", DAY, "GAP", "A_WORD_NOBODY_WROTE", 30));
        var body = service.coverage("FW-TANGO-04").body();
        var a = window(body, "cp_messages", "job-a");
        assertEquals(LogCoverageReasonWords.sentence("RUN_STORAGE_REFUSED", 500), a.get("reason_sentence"));
        assertTrue(String.valueOf(a.get("reason_sentence")).contains("free-space guard"));
        assertEquals("no run outcome was recorded for this source and collection job", window(body, "cp_messages", "job-b").get("reason_sentence"));
        assertTrue(String.valueOf(window(body, "cp_messages", "job-c").get("reason_sentence")).contains("rotated away"));
        assertNull(window(body, "cp_messages", "job-d").get("reason_sentence"), "a word the class does not know has no sentence, never a guess");
        // pinned: the keys and values of the window answer other than the sentence do not change
        assertEquals(List.of("source_key", "job_id", "window_day", "window_start", "window_end", "state", "reason", "history_days", "reason_sentence"),
                List.copyOf(a.keySet()));
        assertEquals("NOT_COLLECTED", a.get("state"));
        assertEquals("RUN_STORAGE_REFUSED", a.get("reason"));
        assertEquals(30, a.get("history_days"));
        @SuppressWarnings("unchecked")
        var summary = (Map<String, Object>) body.get("summary");
        assertEquals(4, summary.get("windows_total"));
        assertEquals(0, summary.get("windows_evaluated"));
    }

    @Test
    void aWindowCarriesTheFirstAndLastStoredLineTimeOfItsChunksAndAWindowWithoutChunksCarriesNullKeys() {
        repo.coverage.put("a", new CoverageRow("FW-TANGO-04", "cp_messages", "job-a", DAY, "EVALUATED", "R", 30));
        repo.coverage.put("b", new CoverageRow("FW-TANGO-04", "cp_messages", "job-b", DAY, "GAP", "GAP_ROTATED_AWAY", 30));
        chunk("FW-TANGO-04", "cp_messages", "job-a", LocalDateTime.of(2026, 11, 24, 3, 15, 0), LocalDateTime.of(2026, 11, 24, 5, 0, 7));
        chunk("FW-TANGO-04", "cp_messages", "job-a", LocalDateTime.of(2026, 11, 24, 1, 30, 30), LocalDateTime.of(2026, 11, 24, 4, 0, 0));
        var body = service.coverage("FW-TANGO-04").body();
        var a = window(body, "cp_messages", "job-a");
        assertEquals("2026-11-24T01:30:30", a.get("window_start"), "the earliest first line time");
        assertEquals("2026-11-24T05:00:07", a.get("window_end"), "the latest last line time");
        var b = window(body, "cp_messages", "job-b");
        assertTrue(b.containsKey("window_start") && b.containsKey("window_end"), "the keys are always present");
        assertNull(b.get("window_start"));
        assertNull(b.get("window_end"));
        assertEquals(1, repo.windowSpanReads, "one grouped read for the whole answer");
        assertTrue(String.valueOf(body.get("windows_counts")).contains("first and last stored line time of the window's chunks"));
        assertTrue(String.valueOf(body.get("windows_counts")).contains("not the time of collection"));
    }

    @Test
    void windowsOfTwoSourcesOfOneJobAndTwoJobsOfOneSourceDoNotMixTheirSpans() {
        LocalDateTime d = LocalDateTime.of(2026, 11, 24, 0, 0, 0);
        repo.coverage.put("1", new CoverageRow("FW-TANGO-04", "cp_messages", "job-1", DAY, "EVALUATED", "R", 30));
        repo.coverage.put("2", new CoverageRow("FW-TANGO-04", "cp_fwd_elg", "job-1", DAY, "EVALUATED", "R", 30));
        repo.coverage.put("3", new CoverageRow("FW-TANGO-04", "cp_messages", "job-2", DAY, "EVALUATED", "R", 30));
        chunk("FW-TANGO-04", "cp_messages", "job-1", d.plusHours(1), d.plusHours(2));
        chunk("FW-TANGO-04", "cp_fwd_elg", "job-1", d.plusHours(10), d.plusHours(11));
        chunk("FW-TANGO-04", "cp_messages", "job-2", d.plusHours(20), d.plusHours(21));
        chunk("FW-BRAVO-02", "cp_messages", "job-1", d.plusHours(5), d.plusHours(6)); // another device with the same job id
        var body = service.coverage("FW-TANGO-04").body();
        assertEquals("2026-11-24T01:00:00", window(body, "cp_messages", "job-1").get("window_start"));
        assertEquals("2026-11-24T02:00:00", window(body, "cp_messages", "job-1").get("window_end"));
        assertEquals("2026-11-24T10:00:00", window(body, "cp_fwd_elg", "job-1").get("window_start"));
        assertEquals("2026-11-24T11:00:00", window(body, "cp_fwd_elg", "job-1").get("window_end"));
        assertEquals("2026-11-24T20:00:00", window(body, "cp_messages", "job-2").get("window_start"));
        assertEquals("2026-11-24T21:00:00", window(body, "cp_messages", "job-2").get("window_end"));
    }

    @Test
    void aWindowWhoseChunksHaveNoLineTimeOrAHalfPairHasNoSpanAndNeverFallsBackToAProcessingTime() {
        repo.coverage.put("1", new CoverageRow("FW-TANGO-04", "cp_messages", "job-1", DAY, "EVALUATED", "R", 30));
        repo.coverage.put("2", new CoverageRow("FW-TANGO-04", "cp_messages", "job-2", DAY, "EVALUATED", "R", 30));
        chunk("FW-TANGO-04", "cp_messages", "job-1", null, null);
        chunk("FW-TANGO-04", "cp_messages", "job-2", LocalDateTime.of(2026, 11, 24, 3, 0, 0), null);
        var body = service.coverage("FW-TANGO-04").body();
        assertNull(window(body, "cp_messages", "job-1").get("window_start"));
        assertNull(window(body, "cp_messages", "job-1").get("window_end"));
        assertNull(window(body, "cp_messages", "job-2").get("window_start"), "a span needs both ends");
        assertNull(window(body, "cp_messages", "job-2").get("window_end"));
    }

    @Test
    void aSpanThatRunsBackwardsIsNotASpan() {
        repo.coverage.put("1", new CoverageRow("FW-TANGO-04", "cp_messages", "job-1", DAY, "EVALUATED", "R", 30));
        chunk("FW-TANGO-04", "cp_messages", "job-1", LocalDateTime.of(2026, 11, 24, 9, 0, 0), LocalDateTime.of(2026, 11, 24, 8, 0, 0));
        assertNull(window(service.coverage("FW-TANGO-04").body(), "cp_messages", "job-1").get("window_start"));
    }

    @Test
    void aDeviceWithoutCoverageRowsKeepsTodaysShapePlusEmptyAnchors() {
        var body = service.coverage("FW-TANGO-04").body();
        assertEquals(List.of(), anchors(body));
        assertEquals(false, body.get("boot_anchors_truncated"));
        assertEquals(List.of(), body.get("windows"));
        assertEquals(0, ((Map<?, ?>) body.get("summary")).get("windows_total"));
    }

    @Test
    void aSecondAnchorKeepsItsSecondEvenWhenTheSecondsAreZero() {
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 22, 6, 30, 0));
        assertEquals("2026-11-22T06:30:00", anchors(service.coverage("FW-TANGO-04").body()).get(0).get("at"));
    }

    @Test
    void theAnchorListIsCappedAtTheNewestAndSaysSo() {
        LocalDateTime first = LocalDateTime.of(2026, 11, 18, 0, 0, 0);
        for (int i = 0; i < LogDetectionRepository.BOOT_ANCHOR_LIMIT + 5; i++) boot("FW-TANGO-04", "kern.boot", first.plusSeconds(i));
        var body = service.coverage("FW-TANGO-04").body();
        var list = anchors(body);
        assertEquals(LogDetectionRepository.BOOT_ANCHOR_LIMIT, list.size());
        assertEquals(true, body.get("boot_anchors_truncated"));
        assertEquals(first.plusSeconds(5).toString(), list.get(0).get("at"), "the oldest five are dropped, the newest kept");
        assertEquals(first.plusSeconds(LogDetectionRepository.BOOT_ANCHOR_LIMIT + 4).toString(), list.get(list.size() - 1).get("at"));
    }

    @Test
    void theCoverageRefusalIsUnchanged() {
        var refused = service.coverage("../x");
        assertEquals(400, refused.refusal().status());
        assertEquals("DEVICE_ID_INVALID", refused.refusal().code());
        assertEquals("DEVICE_ID_INVALID", service.coverage(null).refusal().code());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aFailedPeerReadIsAnUnknownWithItsOwnReasonNotARegistryFact() {
        String id = "c".repeat(32);
        repo.findings.put(id, finding(id, "dev-self", "hw.edac.ce", "ATTENTION", "OPEN"));
        var port = new LogFindingPeer.Port() {
            @Override
            public java.util.Optional<LogFindingPeer.Cluster> clusterOf(String deviceId) {
                throw new IllegalStateException("registry read failed");
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay markerDay(String p, String s,
                    String m, LocalDate d) {
                throw new IllegalStateException("unused");
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay templateDay(String p, String s,
                    String t, String c, LocalDate d) {
                throw new IllegalStateException("unused");
            }
        };
        var withPeer = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC), new LogFindingPeer(port));
        var answer = withPeer.finding(id);
        assertNull(answer.refusal());
        var peer = (Map<String, Object>) ((Map<String, Object>) answer.body().get("finding")).get("peer");
        assertEquals("UNKNOWN", peer.get("state"));
        assertEquals("PEER_READ_FAILED", peer.get("reason"));
        assertFalse(peer.containsKey("lines"));
        assertTrue(LogFindingPeer.REASONS.contains("PEER_READ_FAILED"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theAiviewProjectionPassesTheAnchorsAsWrittenAndTheyCarryOnlyTwoTimestampStrings() {
        windows("FW-TANGO-04", "EVALUATED");
        chunk("FW-TANGO-04", "cp_messages", "job-FW-TANGO-040", LocalDateTime.of(2026, 11, 23, 1, 0, 0), LocalDateTime.of(2026, 11, 23, 2, 0, 0));
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 23, 8, 5, 9));
        var raw = service.coverage("FW-TANGO-04").body();
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "timeline", "mask", "key").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        var advice = new com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice(
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(key),
                new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(key));
        Map<String, Object> masked = (Map<String, Object>) advice.maskObject(raw, null);
        assertEquals(raw.keySet(), masked.keySet(), "aiview gets the same closed keys");
        assertEquals(anchors(raw), anchors(masked), "the anchors pass as written");
        var rawWindow = ((List<Map<String, Object>>) raw.get("windows")).get(0);
        var maskedWindow = ((List<Map<String, Object>>) masked.get("windows")).get(0);
        assertEquals("2026-11-23T01:00:00", rawWindow.get("window_start"));
        assertEquals(rawWindow.get("window_start"), maskedWindow.get("window_start"), "the window times pass as written");
        assertEquals(rawWindow.get("window_end"), maskedWindow.get("window_end"));
        assertEquals(raw.get("windows_counts"), masked.get("windows_counts"));
        assertEquals(raw.get("boot_anchors_counts"), masked.get("boot_anchors_counts"));
        assertEquals(raw.get("boot_anchors_truncated"), masked.get("boot_anchors_truncated"));
        for (Map<String, Object> a : anchors(masked)) {
            assertEquals(java.util.Set.of("at", "day"), a.keySet());
            assertTrue(((String) a.get("at")).matches("\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}"));
            assertTrue(((String) a.get("day")).matches("\\d{4}-\\d{2}-\\d{2}"));
        }
    }

    // ------------------------------------------------------------ overflow counts (design 7.2, alert budget)

    private void severities(String device, int critical, int attention, int unknown, int info) {
        int i = 0;
        for (String[] spec : new String[][] {{"CRITICAL", "" + critical}, {"ATTENTION", "" + attention}, {"UNKNOWN", "" + unknown}, {"INFO", "" + info}}) {
            for (int n = 0; n < Integer.parseInt(spec[1]); n++) {
                String id = String.format("%032x", ++i + device.hashCode() * 1000L + 0x1000000L).substring(0, 32);
                repo.findings.put(id, finding(id, device, "m" + i, spec[0], "OPEN"));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> overflowOf(Map<String, Object> body) {
        return (Map<String, Object>) body.get("overflow_by_severity");
    }

    @Test
    void aListUnderTheBoundLeftNothingOutAndRunsNoCountQuery() {
        severities("FW-TANGO-04", 1, 2, 0, 0);
        var body = service.findings("FW-TANGO-04", null, null, 7, 10).body();
        assertEquals(false, body.get("truncated"));
        assertEquals(3, body.get("total_matching"));
        assertEquals(0, body.get("overflow_total"));
        assertEquals(Map.of(), overflowOf(body));
        assertEquals(0, repo.findingCountCalls);
        assertTrue(body.get("overflow_counts").toString().contains("beyond the read limit"));
    }

    @Test
    void aListOverTheBoundCountsWhatItLeftOutPerSeverityInListOrder() {
        severities("FW-TANGO-04", 1, 6, 2, 3);
        var body = service.findings("FW-TANGO-04", null, null, 7, 4).body();
        // the 4 returned rows are the most severe: 1 CRITICAL then 3 ATTENTION
        assertEquals(4, ((List<?>) body.get("findings")).size());
        assertEquals(true, body.get("truncated"));
        assertEquals(12, body.get("total_matching"));
        assertEquals(8, body.get("overflow_total"));
        assertEquals(List.of("ATTENTION", "UNKNOWN", "INFO"), List.copyOf(overflowOf(body).keySet()));
        assertEquals(Map.of("ATTENTION", 3, "UNKNOWN", 2, "INFO", 3), overflowOf(body));
        assertEquals(1, repo.findingCountCalls);
    }

    @Test
    void aLeftOutCriticalIsCountedAmongTheOverflow() {
        severities("FW-TANGO-04", 3, 2, 0, 0);
        var body = service.findings("FW-TANGO-04", null, null, 7, 2).body();
        assertEquals(Map.of("CRITICAL", 1, "ATTENTION", 2), overflowOf(body));
        assertEquals(List.of("CRITICAL", "ATTENTION"), List.copyOf(overflowOf(body).keySet()));
    }

    @Test
    void aListThatExactlyFillsTheBoundIsNotTruncated() {
        severities("FW-TANGO-04", 1, 3, 0, 0);
        var body = service.findings("FW-TANGO-04", null, null, 7, 4).body();
        assertEquals(4, ((List<?>) body.get("findings")).size());
        assertEquals(false, body.get("truncated"));
        assertEquals(0, body.get("overflow_total"));
        assertEquals(Map.of(), overflowOf(body));
        assertEquals(4, body.get("total_matching"));
        assertEquals(1, repo.findingCountCalls, "the bound was reached, so the count decided it");
    }

    @Test
    void theCountFollowsTheSeverityStateDeviceAndDayFilters() {
        severities("FW-TANGO-04", 0, 5, 0, 2);
        severities("FW-JULIET-06", 0, 9, 0, 0);
        String closed = "c".repeat(32);
        repo.findings.put(closed, finding(closed, "FW-TANGO-04", "hw.mce", "ATTENTION", "CLOSED"));
        String old = "d".repeat(32);
        repo.findings.put(old, finding(old, "FW-TANGO-04", "hw.old", "ATTENTION", "OPEN", DAY.minusDays(40)));
        var sev = service.findings("FW-TANGO-04", "ATTENTION", null, 7, 2).body();
        assertEquals(Map.of("ATTENTION", 4), overflowOf(sev), "the INFO rows, the other device, and the old day are not counted");
        assertEquals(5 + 1, sev.get("total_matching"), "5 open + 1 closed ATTENTION of the device in the window");
        var open = service.findings("FW-TANGO-04", null, "OPEN", 7, 2).body();
        assertEquals(7, open.get("total_matching"));
        assertEquals(Map.of("ATTENTION", 3, "INFO", 2), overflowOf(open));
        var wide = service.findings("FW-TANGO-04", "ATTENTION", "OPEN", 180, 2).body();
        assertEquals(6, wide.get("total_matching"), "the day window is part of the count");
        var all = service.findings(null, "ATTENTION", "OPEN", 7, 2).body();
        assertEquals(14, all.get("total_matching"), "no device filter counts every device");
    }

    @Test
    void anUnreadableCountIsUnknownKeepsTheBoundFlagAndStillAnswersTheList() {
        severities("FW-TANGO-04", 0, 3, 0, 0);
        repo.findingCountFailure = new IllegalStateException("synthetic");
        var body = service.findings("FW-TANGO-04", null, null, 7, 2).body();
        assertEquals(2, ((List<?>) body.get("findings")).size());
        assertEquals(true, body.get("truncated"));
        assertTrue(body.containsKey("overflow_total") && body.get("overflow_total") == null);
        assertTrue(body.containsKey("overflow_by_severity") && body.get("overflow_by_severity") == null);
        assertEquals("UNKNOWN: the count of the findings left out could not be read", body.get("overflow_counts"));
        assertFalse(body.containsKey("total_matching"));
    }

    // ------------------------------------------------------------ layer C cards (design section 5)

    @Test
    @SuppressWarnings("unchecked")
    void theListCarriesCardsAdditivelyAndAFilterNeverRemovesTheirEvidence() {
        String ce = "a".repeat(32);
        String mce = "b".repeat(32);
        repo.findings.put(ce, finding(ce, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.findings.put(mce, finding(mce, "FW-TANGO-04", "hw.mce", "INFO", "OPEN"));
        boot("FW-TANGO-04", "kern.boot", LocalDateTime.of(2026, 11, 24, 8, 5, 9));
        var body = service.findings("FW-TANGO-04", null, null, 7, 50).body();
        assertTrue(body.containsKey("findings") && body.containsKey("enabled"), "the existing envelope is unchanged");
        var cards = (List<Map<String, Object>>) body.get("cards");
        assertEquals(1, cards.size());
        assertEquals("card.memory.dimm", cards.get(0).get("card_id"));
        assertEquals("RAISED", cards.get(0).get("state"));
        assertEquals(true, body.get("cards_complete"));
        var evidence = (List<Map<String, Object>>) cards.get(0).get("evidence");
        assertTrue(evidence.stream().anyMatch(l -> l.get("label").toString().startsWith("Reboots") && "1".equals(l.get("value"))), evidence.toString());
        assertTrue(evidence.stream().anyMatch(l -> l.get("label").toString().startsWith("Machine check") && "45".equals(l.get("value"))));
        assertTrue(evidence.stream().anyMatch(l -> "peer: see the finding detail".equals(l.get("value"))));
        // a state or severity filter narrows the findings, never the evidence a card counts
        var filtered = service.findings("FW-TANGO-04", "INFO", null, 7, 50).body();
        assertEquals(1, ((List<?>) filtered.get("findings")).size());
        assertEquals(1, ((List<?>) filtered.get("cards")).size());
        assertEquals(List.of(), service.findings("FW-JULIET-06", null, null, 7, 50).body().get("cards"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theCardsFollowTheLiveCardThresholdsOfTheSettingsRow() {
        String ce = "a".repeat(32);
        repo.findings.put(ce, finding(ce, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.settings = new LogDetectionRepository.Settings(true, null, null, null, false, false,
                new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 1000, 3));
        assertEquals(List.of(), service.findings("FW-TANGO-04", null, null, 7, 50).body().get("cards"),
                "a threshold above the stored line count raises nothing");
        var fresh = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC));
        repo.settings = new LogDetectionRepository.Settings(true, null, null, null, false, false,
                new LogDetectionRepository.Tuning(3, 1, 5, 20, 1, 500, 2, 3));
        var cards = (List<Map<String, Object>>) fresh.findings("FW-TANGO-04", null, null, 7, 50).body().get("cards");
        assertEquals(1, cards.size());
        assertEquals(LogScenarioCards.RULE_CE_THRESHOLD, cards.get(0).get("severity_rule"));
        assertEquals(List.of(LogScenarioCards.THRESHOLD_CHANGED_LABEL), cards.get(0).get("labels"));
        var evidence = (List<Map<String, Object>>) cards.get(0).get("evidence");
        assertTrue(evidence.stream().anyMatch(l -> "threshold 2".equals(l.get("value"))), evidence.toString());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aDeviceWithoutCardEvidenceGetsAnEmptyCardsArrayNotMissingAndNotAnOkWord() {
        var body = service.findings(null, null, null, 7, 50).body();
        assertEquals(List.of(), body.get("cards"));
        assertFalse(body.toString().toLowerCase().contains("healthy"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void aTruncatedReadSaysTheCardsMayBePartial() {
        String a = "a".repeat(32);
        String b = "b".repeat(32);
        repo.findings.put(a, finding(a, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        repo.findings.put(b, finding(b, "FW-TANGO-04", "hw.mce", "ATTENTION", "OPEN"));
        var body = service.findings("FW-TANGO-04", null, null, 7, 2).body();
        assertEquals(false, body.get("cards_complete"));
        assertTrue(body.get("cards_counts").toString().contains("may be missing"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theDetailCarriesTheCardsOfItsDeviceDayWithThePeerCount() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "dev-self", "hw.edac.ce", "ATTENTION", "OPEN"));
        String other = "c".repeat(32);
        repo.findings.put(other, finding(other, "dev-self", "hw.edac.ce", "ATTENTION", "OPEN", DAY.minusDays(1)));
        var port = new LogFindingPeer.Port() {
            @Override
            public java.util.Optional<LogFindingPeer.Cluster> clusterOf(String deviceId) {
                return java.util.Optional.of(new LogFindingPeer.Cluster("CLS-ROMEO-01", List.of(new LogFindingPeer.Member("dev-peer", "FW-TANGO-04"))));
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay markerDay(String p, String s,
                    String m, LocalDate d) {
                return new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay(12, 2, true, List.of("EVALUATED"));
            }

            @Override
            public com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.PeerDay templateDay(String p, String s,
                    String t, String c, LocalDate d) {
                throw new IllegalStateException("not a layer B finding");
            }
        };
        var withPeer = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC), new LogFindingPeer(port));
        var body = withPeer.finding(id).body();
        assertTrue(body.containsKey("finding"), "the existing field stays");
        var cards = (List<Map<String, Object>>) body.get("cards");
        assertEquals(1, cards.size(), "the cards of this device-day only");
        assertEquals(DAY.toString(), cards.get(0).get("window_day"));
        var evidence = (List<Map<String, Object>>) cards.get(0).get("evidence");
        assertTrue(evidence.stream().anyMatch(l -> l.get("value").toString().contains("12") && l.get("value").toString().contains("not corroboration")),
                evidence.toString());
        // without a registry the peer line is UNKNOWN, never "no peer"
        var plain = (List<Map<String, Object>>) service.finding(id).body().get("cards");
        assertTrue(((List<Map<String, Object>>) plain.get(0).get("evidence")).stream()
                .anyMatch(l -> "peer: UNKNOWN (PEER_NOT_RESOLVED)".equals(l.get("value"))));
    }

    @Test
    @SuppressWarnings("unchecked")
    void theCardsPassTheAiviewMaskingWithTheSameClosedKeys() {
        String id = "a".repeat(32);
        repo.findings.put(id, finding(id, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        var raw = service.findings("FW-TANGO-04", null, null, 7, 50).body();
        byte[] key = new byte[32];
        byte[] seed = String.join("-", "synth", "cards", "mask", "key").getBytes(java.nio.charset.StandardCharsets.UTF_8);
        System.arraycopy(seed, 0, key, 0, seed.length);
        var advice = new com.securityexpert.nexus.ui2.service.privacy.PrivacyMaskingResponseBodyAdvice(
                new com.securityexpert.nexus.ui2.service.privacy.SubnetPreservingIpMasker(key),
                new com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer(key));
        Map<String, Object> masked = (Map<String, Object>) advice.maskObject(raw, null);
        assertEquals(raw.keySet(), masked.keySet());
        var card = ((List<Map<String, Object>>) masked.get("cards")).get(0);
        assertEquals(((List<Map<String, Object>>) raw.get("cards")).get(0).keySet(), card.keySet());
        // The card has one identity field and it takes the same masking path as the finding's; evidence lines hold counts and
        // closed-vocabulary tokens only, never a device name.
        for (Map<String, Object> line : (List<Map<String, Object>>) card.get("evidence")) {
            assertFalse(line.toString().contains("FW-"), "no device name in an evidence line: " + line);
        }
        assertEquals(card.get("device_id"), ((List<Map<String, Object>>) masked.get("findings")).get(0).get("device_id"));
    }

    // ------------------------------------------------------------ evidence state (design 8.5)

    private static final String EXP = "e".repeat(32);

    private static LogFindingReadService withFacts(InMemoryLogDetectionRepository base, Map<String, LogDetectionRepository.EvidenceFacts> facts,
            RuntimeException failure) {
        var repo = new InMemoryLogDetectionRepository() {
            @Override
            public Map<String, EvidenceFacts> evidenceFacts(List<FindingRow> findings) {
                if (failure != null) throw failure;
                return facts;
            }
        };
        repo.findings.putAll(base.findings);
        return new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void anExpiredEvidenceKeepsItsNumbersAndSaysSoWhileAnUnreadableStoreSaysUnknown() {
        repo.findings.put(EXP, finding(EXP, "FW-TANGO-04", "hw.edac.ce", "ATTENTION", "OPEN"));
        // rows rolled up to days and no stored chunk: expired, with the stored counts as they were
        var expired = withFacts(repo, Map.of(EXP, new LogDetectionRepository.EvidenceFacts(0, 1, 1, 0)), null).finding(EXP).body();
        @SuppressWarnings("unchecked")
        var finding = (Map<String, Object>) expired.get("finding");
        assertEquals("EXPIRED", finding.get("evidence_state"));
        assertEquals("Evidence expired; the counts above are kept", finding.get("evidence_note"));
        @SuppressWarnings("unchecked")
        var counts = (Map<String, Object>) finding.get("counts");
        assertEquals(45L, counts.get("lines"), "the finding keeps its numbers");
        assertEquals(1, ((List<?>) finding.get("evidence_pointers")).size(), "and its pointers");

        // an unreadable store is UNKNOWN for every finding, never expired
        var broken = withFacts(repo, Map.of(), new IllegalStateException("synthetic")).findings(null, null, null, 7, 10).body();
        @SuppressWarnings("unchecked")
        var listed = (List<Map<String, Object>>) broken.get("findings");
        assertEquals("UNKNOWN", listed.get(0).get("evidence_state"));
        assertFalse(listed.get(0).get("evidence_note").toString().contains("expired;"));
    }

    @Test
    void evidenceStateIsExpiredOnlyOnPositiveProof() {
        var f = LogEvidenceState.class;
        assertEquals("AVAILABLE", LogEvidenceState.of(new LogDetectionRepository.EvidenceFacts(2, 0, 1, 1)));
        assertEquals("AVAILABLE", LogEvidenceState.of(new LogDetectionRepository.EvidenceFacts(2, 0, 0, 0)), "no pointer: nothing to lose");
        assertEquals("EXPIRED", LogEvidenceState.of(new LogDetectionRepository.EvidenceFacts(2, 0, 3, 0)), "every pointed chunk was removed");
        assertEquals("EXPIRED", LogEvidenceState.of(new LogDetectionRepository.EvidenceFacts(0, 1, 0, 0)), "rolled up and no raw row left");
        assertEquals("UNKNOWN", LogEvidenceState.of(new LogDetectionRepository.EvidenceFacts(0, 0, 0, 0)), "neither rows nor a roll-up: not proof of expiry");
        assertEquals("UNKNOWN", LogEvidenceState.of(null), "a finding the store did not answer for");
        assertTrue(f.getSimpleName().length() > 0);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> p2Status(LogFindingReadService svc) {
        return (Map<String, Object>) svc.findings("FW-TANGO-04", null, null, 7, 50).body().get("p2_status");
    }

    @Test
    void p2StatusSaysWhyLayerBIsOffAndNeverCarriesATemplateOrALine() {
        var withTemplates = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC)).withTemplates(new InMemoryLogTemplateRepository(repo));
        Map<String, Object> off = p2Status(withTemplates);
        assertEquals(true, off.get("p1_enabled"));
        assertEquals(false, off.get("p2_enabled"));
        assertEquals("P2_SWITCH_OFF", off.get("p2_reason"));
        assertEquals(null, off.get("frozen_catalog_version"));
        assertEquals(0, off.get("template_count"));
        assertEquals(java.util.Set.of("cp_messages", "pan_system"), new java.util.HashSet<>((java.util.Collection<?>) off.get("analysed_sources")));

        repo.settings = new LogDetectionRepository.Settings(true, null, null, null, true);
        assertEquals("NO_FROZEN_CATALOG", p2Status(withTemplates).get("p2_reason"));
        // A reading without the catalog store never invents a catalog.
        assertEquals("NO_FROZEN_CATALOG", p2Status(service).get("p2_reason"));

        repo.settings = new LogDetectionRepository.Settings(false, null, null, null, true);
        assertEquals("P1_SWITCH_OFF", p2Status(withTemplates).get("p2_reason"));
    }

    @Test
    void p2StatusIsActiveOnlyWithBothSwitchesAndAFrozenCatalog() {
        var templates = new InMemoryLogTemplateRepository(repo);
        templates.catalogs.put("cat-1", new com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow(
                "cat-1", "FROZEN", null, "{}", "d", 42, "{}", NOW, NOW));
        var svc = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC)).withTemplates(templates);
        repo.settings = new LogDetectionRepository.Settings(true, null, null, null, true);
        Map<String, Object> on = p2Status(svc);
        assertEquals("ACTIVE", on.get("p2_reason"));
        assertEquals("cat-1", on.get("frozen_catalog_version"));
        assertEquals(42, on.get("template_count"));
    }
}
