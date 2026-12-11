package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.DeviceStatRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;
import com.securityexpert.nexus.ui2.service.logdetect.LogFleetFindingReadService.DeviceFact;

/**
 * The fleet log findings view on synthetic data (FW-TANGO-NN devices): the provisional threshold of 3 devices of one vendor
 * within the neighbouring day, the vendor and learning exclusions that are reported and never dropped silently, every state
 * word, the caps and the closed fields of a row.
 */
class LogFleetFindingReadServiceTest {
    /** 2026-11-20 in Europe/Istanbul: the window is the two closed days 2026-11-18 and 2026-11-19. */
    private static final Instant NOW = Instant.parse("2026-11-20T09:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 20);
    private static final LocalDate D18 = TODAY.minusDays(2);
    private static final LocalDate D19 = TODAY.minusDays(1);
    private static final String CP = LogEvidenceExtractor.SOURCE_MESSAGES;
    private static final String PAN = LogEvidenceExtractor.SOURCE_PAN_SYSTEM;
    private static final String VERSION = "cat-1";
    private static final Set<String> ROW_FIELDS = Set.of("template_id", "template_text", "source_key", "vendor", "provenance",
            "template_class", "severity_weight", "devices", "cohort_devices", "first_day", "last_day", "lines", "trend", "max_score",
            "models", "device_list", "devices_total", "devices_more", "devices_more_text");

    private final InMemoryLogDetectionRepository p1 = new InMemoryLogDetectionRepository();
    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(p1);
    private final Map<String, DeviceFact> facts = new HashMap<>();
    private final LogFleetFindingReadService service = new LogFleetFindingReadService(p1, repo,
            ids -> {
                Map<String, String> names = new TreeMap<>();
                for (String id : ids) names.put(id, "FW-TANGO-" + id.substring(4));
                return names;
            },
            ids -> {
                Map<String, DeviceFact> out = new HashMap<>();
                for (String id : ids) if (facts.containsKey(id)) out.put(id, facts.get(id));
                return out;
            }, Clock.fixed(NOW, ZoneOffset.UTC));

    private static String dev(int n) {
        return String.format("dev-%03d", n);
    }

    private static String tid(int n) {
        return "t" + String.format("%031x", n);
    }

    private static String pid(int n) {
        return "p" + String.format("%031x", n);
    }

    private void freeze() {
        repo.catalogs.put(VERSION, new CatalogRow(VERSION, "FROZEN", null, "{}", "d".repeat(8), 0, "{}", NOW, NOW));
        p1.settings = new Settings(true, null, null, null, true);
    }

    /** {@code devices} devices with an indexed chunk on each of {@code days} days before today, all Check Point with a model. */
    private void indexed(String source, int devices, int days, String vendor) {
        for (int d = 1; d <= devices; d++) {
            for (int i = 1; i <= days; i++) {
                LocalDate day = TODAY.minusDays(i);
                String chunk = "c-" + source + "-" + d + "-" + day;
                repo.states.put(chunk, new TemplateIndexState(chunk, VERSION, "logmask-v8", LogTemplateNormaliser.VERSION, dev(d), source,
                        "job-" + day, day, "INDEXED", 10, 10, 0, 0));
            }
            facts.putIfAbsent(dev(d), new DeviceFact(vendor, d % 2 == 0 ? "model-B" : "model-A"));
        }
    }

    private void catalogTemplate(int n, String source) {
        repo.templates.computeIfAbsent(VERSION, k -> new ArrayList<>()).add(new TemplateRow(VERSION, tid(n), source,
                "update service <*> failed " + n, "m" + n, 4, null, 0.3, "UNCLASSED", "PROVISIONAL", 100, 1, 20, null));
    }

    private void count(String source, String templateId, int device, LocalDate day, int lines) {
        repo.counts.add(new CountRow("cnt-" + source + "-" + templateId + "-" + device + "-" + day, "c-" + source + "-" + device + "-" + day,
                VERSION, dev(device), source, templateId, templateId.startsWith("p"), day.atTime(3, 0), 0.3, null, lines, day.atTime(3, 0),
                day.atTime(3, 5), List.of(new Pointer("c", 1, 2))));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Answer a) {
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        return (List<Map<String, Object>>) a.body().get("fleet_findings");
    }

    private static List<String> ids(Answer a) {
        return rows(a).stream().map(r -> (String) r.get("template_id")).toList();
    }

    private void ready() {
        freeze();
        indexed(CP, 12, 19, "check_point");
    }

    // ------------------------------------------------------------------ the rule

    @Test
    void twoDevicesAreNotAFindingAndThreeOnTheSameDayAre() {
        ready();
        catalogTemplate(1, CP);
        count(CP, tid(1), 1, D19, 4);
        count(CP, tid(1), 2, D19, 4);
        assertTrue(rows(service.findings(null, null)).isEmpty());
        count(CP, tid(1), 3, D19, 4);
        Answer a = service.findings(null, null);
        assertEquals(List.of(tid(1)), ids(a));
        Map<String, Object> row = rows(a).get(0);
        assertEquals(3, row.get("devices"));
        assertEquals(12, row.get("cohort_devices"));
        assertEquals("check_point", row.get("vendor"));
        assertEquals(D19.toString(), row.get("first_day"));
        assertEquals(12L, row.get("lines"));
        assertEquals(ROW_FIELDS, row.keySet());
        assertEquals("update service <*> failed 1", row.get("template_text"));
        assertEquals("PROVISIONAL", a.body().get("thresholdState"));
        assertEquals(LogFleetFindingReadService.thresholdLabel(3, false), ((Map<?, ?>) a.body().get("threshold")).get("label"));
        assertEquals("3 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review",
                ((Map<?, ?>) a.body().get("threshold")).get("label"));
        assertEquals(3, ((Map<?, ?>) a.body().get("threshold")).get("min_devices"));
        assertEquals("DEFAULT", ((Map<?, ?>) a.body().get("threshold")).get("source"));
        assertEquals(1, a.body().get("total"));
        assertNull(a.body().get("more_text"));
    }

    /** A clock the test moves; the day stays 2026-11-20 in Europe/Istanbul for every move the tests make. */
    private static final class MovableClock extends Clock {
        private Instant now = NOW;

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return Clock.fixed(now, zone);
        }

        @Override
        public Instant instant() {
            return now;
        }

        void advance(java.time.Duration d) {
            now = now.plus(d);
        }
    }

    private LogFleetFindingReadService serviceOn(Clock clock) {
        return new LogFleetFindingReadService(p1, repo, ids -> {
            Map<String, String> names = new TreeMap<>();
            for (String id : ids) names.put(id, "FW-TANGO-" + id.substring(4));
            return names;
        }, ids -> {
            Map<String, DeviceFact> out = new HashMap<>();
            for (String id : ids) if (facts.containsKey(id)) out.put(id, facts.get(id));
            return out;
        }, clock);
    }

    private void withTuning(int fleetMin) {
        withTuning(fleetMin, 1);
    }

    private void withTuning(int fleetMin, int spreadDays) {
        Settings s = p1.settings;
        p1.settings = new Settings(s.enabled(), s.shadowUntil(), s.updatedAt(), s.updatedBy(), s.p2Enabled(), s.notifyCritical(),
                new com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning(fleetMin, 1, 5, 20, spreadDays, 500));
    }

    /** Three devices that first counted template 1 on days 4, 2 and 1 before today: the first and the last are 3 days apart. */
    private void threeDevicesThreeDaysApart() {
        ready();
        catalogTemplate(1, CP);
        count(CP, tid(1), 1, TODAY.minusDays(4), 4);
        count(CP, tid(1), 2, TODAY.minusDays(2), 4);
        count(CP, tid(1), 3, TODAY.minusDays(1), 4);
    }

    @Test
    void atTheDefaultSpreadTheWindowTheLabelAndTheNoteAreTodaysAndDevicesThreeDaysApartAreNoFinding() {
        threeDevicesThreeDaysApart();
        Answer a = serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null);
        assertTrue(rows(a).isEmpty(), "at 1 day the same data does not form a cluster");
        Map<?, ?> window = (Map<?, ?>) a.body().get("window");
        assertEquals(2, window.get("days"));
        assertEquals(TODAY.minusDays(2).toString(), window.get("from"));
        Map<?, ?> threshold = (Map<?, ?>) a.body().get("threshold");
        assertEquals(1, threshold.get("spread_days"));
        assertEquals(24, threshold.get("window_hours"));
        assertEquals("DEFAULT", threshold.get("source"));
        assertEquals("3 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review", threshold.get("label"));
        assertEquals("The data is per device-local day, so within 24 hours is read as the same or the neighbouring day.",
                threshold.get("window_note"));
        assertEquals(LogFleetFindingReadService.WINDOW_NOTE, threshold.get("window_note"));
        assertEquals(LogFleetFindingReadService.thresholdLabel(3, false), threshold.get("label"));
    }

    @Test
    void atASpreadOfThreeDaysDevicesThreeDaysApartAreOneFindingTheWindowCoversFourDaysAndTheNumberIsPrinted() {
        threeDevicesThreeDaysApart();
        withTuning(3, 3);
        Answer a = serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null);
        assertEquals(List.of(tid(1)), ids(a));
        assertEquals(3, rows(a).get(0).get("devices"));
        assertEquals(TODAY.minusDays(4).toString(), rows(a).get(0).get("first_day"));
        Map<?, ?> window = (Map<?, ?>) a.body().get("window");
        assertEquals(4, window.get("days"), "spread + 1 closed days");
        assertEquals(TODAY.minusDays(4).toString(), window.get("from"));
        Map<?, ?> threshold = (Map<?, ?>) a.body().get("threshold");
        assertEquals(3, threshold.get("spread_days"));
        assertEquals(72, threshold.get("window_hours"));
        assertEquals("OPERATOR", threshold.get("source"));
        assertEquals("3 devices, 3 days, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review; set by an operator",
                threshold.get("label"));
        assertEquals("The data is per device-local day, so within 3 days is read as first days at most 3 days apart.",
                threshold.get("window_note"));
    }

    @Test
    void aSpreadOfTwoDaysIsNotEnoughForDevicesThreeDaysApart() {
        threeDevicesThreeDaysApart();
        withTuning(3, 2);
        Answer a = serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null);
        assertTrue(rows(a).isEmpty(), "the first day lies outside a 3 day window and the others are only 2 devices");
        assertEquals(3, ((Map<?, ?>) a.body().get("window")).get("days"));
        assertEquals("3 devices, 2 days, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review; set by an operator",
                ((Map<?, ?>) a.body().get("threshold")).get("label"));
    }

    @Test
    void aStoredSpreadAtTheDefaultSaysNothingAboutAnOperatorAndAFailingReadFallsBackToOneDay() {
        threeDevicesThreeDaysApart();
        withTuning(3, 1);
        Map<?, ?> stored = (Map<?, ?>) serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null).body().get("threshold");
        assertEquals("DEFAULT", stored.get("source"));
        assertFalse(((String) stored.get("label")).contains("set by an operator"));
        withTuning(3, 5);
        p1.failNextSettingsReads = 1;
        Map<?, ?> failed = (Map<?, ?>) serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null).body().get("threshold");
        assertEquals(1, failed.get("spread_days"), "the contract default stands in, not the stored 5");
        assertEquals("DEFAULT", failed.get("source"));
    }

    @Test
    void theClusterUsesTheGivenSpread() {
        Map<String, LocalDate> days = new TreeMap<>();
        days.put("a", D18.minusDays(2));
        days.put("b", D18);
        days.put("c", D19);
        assertEquals(Set.of("b", "c"), LogFleetFindingReadService.bestCluster(days).keySet());
        assertEquals(Set.of("b", "c"), LogFleetFindingReadService.bestCluster(days, 1).keySet());
        assertEquals(Set.of("a", "b", "c"), LogFleetFindingReadService.bestCluster(days, 3).keySet());
    }

    @Test
    void theStoredThresholdDecidesTwoCarryingDevicesAreAFindingAtTwoAndNotAtThreeAndSaysWhoSetIt() {
        ready();
        catalogTemplate(1, CP);
        count(CP, tid(1), 1, D19, 4);
        count(CP, tid(1), 2, D19, 4);
        withTuning(2);
        Answer two = serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null);
        assertEquals(List.of(tid(1)), ids(two), "2 devices meet a stored threshold of 2");
        Map<?, ?> threshold = (Map<?, ?>) two.body().get("threshold");
        assertEquals(2, threshold.get("min_devices"));
        assertEquals("OPERATOR", threshold.get("source"));
        assertEquals("PROVISIONAL", threshold.get("state"));
        assertEquals("2 devices, 24 h, one vendor; PO 2026-12-01; revisited at the 2026-12-09 shadow review; set by an operator",
                threshold.get("label"));
        withTuning(3);
        Answer three = serviceOn(Clock.fixed(NOW, ZoneOffset.UTC)).findings(null, null);
        assertTrue(rows(three).isEmpty(), "2 devices do not meet 3");
        assertEquals("DEFAULT", ((Map<?, ?>) three.body().get("threshold")).get("source"));
    }

    @Test
    void aChangedThresholdIsPickedUpOnlyAfterTheSixtySecondCache() {
        ready();
        catalogTemplate(1, CP);
        count(CP, tid(1), 1, D19, 4);
        count(CP, tid(1), 2, D19, 4);
        MovableClock clock = new MovableClock();
        LogFleetFindingReadService live = serviceOn(clock);
        assertTrue(rows(live.findings(null, null)).isEmpty());
        withTuning(2);
        clock.advance(java.time.Duration.ofSeconds(59));
        assertTrue(rows(live.findings(null, null)).isEmpty(), "inside the cache time the old number stands");
        clock.advance(java.time.Duration.ofSeconds(2));
        assertEquals(List.of(tid(1)), ids(live.findings(null, null)), "after 60 s the stored number is read");
    }

    @Test
    void aFailingReadFallsBackToThreeAndFlagsDefaultThenRecoversAfterTheCacheTime() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 3; d++) count(CP, tid(1), d, D19, 4);
        withTuning(4);
        p1.failNextSettingsReads = 1; // the tuning read is the first settings read of an answer
        MovableClock clock = new MovableClock();
        LogFleetFindingReadService live = serviceOn(clock);
        Answer a = live.findings(null, null);
        Map<?, ?> threshold = (Map<?, ?>) a.body().get("threshold");
        assertEquals(3, threshold.get("min_devices"), "the contract default stands in, not the stored 4");
        assertEquals("DEFAULT", threshold.get("source"));
        assertEquals(List.of(tid(1)), ids(a), "three devices meet the default");
        assertEquals(List.of(tid(1)), ids(live.findings(null, null)), "the fallback is cached for the cache time");
        clock.advance(java.time.Duration.ofSeconds(61));
        Answer b = live.findings(null, null);
        assertEquals(4, ((Map<?, ?>) b.body().get("threshold")).get("min_devices"));
        assertEquals("OPERATOR", ((Map<?, ?>) b.body().get("threshold")).get("source"));
        assertTrue(rows(b).isEmpty(), "three devices do not meet the stored 4");
    }

    @Test
    void firstDaysOnTheNeighbouringDaysAreGroupedButAFirstDayOutsideTheWindowIsNot() {
        ready();
        catalogTemplate(1, CP);
        catalogTemplate(2, CP);
        count(CP, tid(1), 1, D18, 1);
        count(CP, tid(1), 2, D18, 1);
        count(CP, tid(1), 3, D19, 1);
        assertEquals(List.of(tid(1)), ids(service.findings(null, null)), "same or neighbouring day is within 24 hours");
        // three devices over three days: the first of them counted the template before the window, so it is not new there
        count(CP, tid(2), 1, TODAY.minusDays(4), 1);
        count(CP, tid(2), 1, D19, 1);
        count(CP, tid(2), 2, D18, 1);
        count(CP, tid(2), 3, D19, 1);
        assertEquals(List.of(tid(1)), ids(service.findings(null, null)), "a device that knew the template earlier is not a new carrier");
    }

    @Test
    void aTemplateInTheDeviceCatalogBaselineIsNotNewOnThatDevice() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 3; d++) count(CP, tid(1), d, D19, 2);
        repo.stats.computeIfAbsent(VERSION, k -> new ArrayList<>()).add(new DeviceStatRow(VERSION, dev(1), CP, tid(1), "ALL",
                TODAY.minusDays(30), TODAY.minusDays(25), 5, 2, 10, 0.2, 0, 0, 0, 1));
        assertTrue(rows(service.findings(null, null)).isEmpty(), "two new carriers only");
    }

    @Test
    void threeDevicesOfTwoVendorsAreNotAFindingAndTheForeignOnesAreReported() {
        ready();
        indexed(PAN, 12, 19, "palo_alto");
        catalogTemplate(1, CP);
        catalogTemplate(2, PAN);
        count(CP, tid(1), 1, D19, 1);
        count(CP, tid(1), 2, D19, 1);
        facts.put(dev(3), new DeviceFact("palo_alto", "model-A")); // dev-003 carries the Check Point template but is a Palo Alto device
        count(CP, tid(1), 3, D19, 1);
        Answer a = service.findings(null, null);
        assertTrue(rows(a).isEmpty());
        assertEquals(1, a.body().get("unknown_devices"));
        assertTrue(String.valueOf(a.body().get("unknown_text")).startsWith("UNKNOWN: 1 devices not counted"));
        assertTrue(String.valueOf(a.body().get("summary")).contains("UNKNOWN: 1 devices not counted"), String.valueOf(a.body().get("summary")));
        assertFalse(String.valueOf(a.body().get("summary")).equals("No template meets the provisional fleet threshold in the window"));
    }

    @Test
    void aDeviceWithoutAReadableVendorIsCountedInTheUnknownLineAndNotInN() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 4; d++) count(CP, tid(1), d, D19, 1);
        facts.remove(dev(4));
        Answer a = service.findings(null, null);
        assertEquals(3, rows(a).get(0).get("devices"));
        assertEquals(1, a.body().get("unknown_devices"));
        facts.put(dev(3), new DeviceFact(null, "model-A"));
        Answer b = service.findings(null, null);
        assertTrue(rows(b).isEmpty(), "two confirmed devices are left");
        assertEquals(2, b.body().get("unknown_devices"));
    }

    @Test
    void aDeviceStillLearningIsNotCountedAndIsSaid() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 3; d++) count(CP, tid(1), d, D19, 1);
        // dev-013 has only two indexed days: every template is new to it
        for (int i = 1; i <= 2; i++) {
            LocalDate day = TODAY.minusDays(i);
            repo.states.put("c-new-" + day, new TemplateIndexState("c-new-" + day, VERSION, "logmask-v8", LogTemplateNormaliser.VERSION,
                    dev(13), CP, "job", day, "INDEXED", 10, 10, 0, 0));
        }
        facts.put(dev(13), new DeviceFact("check_point", "model-A"));
        count(CP, tid(1), 13, D19, 1);
        Answer a = service.findings(null, null);
        assertEquals(3, rows(a).get(0).get("devices"));
        assertEquals(1, a.body().get("learning_devices"));
    }

    @Test
    void modelsAreCountedPerModelAndAnUnknownModelSaysSo() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 4; d++) count(CP, tid(1), d, D19, 1);
        facts.put(dev(4), new DeviceFact("check_point", null));
        Answer a = service.findings(null, null);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> models = (List<Map<String, Object>>) rows(a).get(0).get("models");
        Map<String, Object> byModel = new TreeMap<>();
        for (Map<String, Object> m : models) byModel.put((String) m.get("model"), m.get("devices"));
        assertEquals(Map.of("model-A", 2, "model-B", 1, "model unknown", 1), byModel);
    }

    @Test
    void aProvisionalTemplateShowsItsVocabularyFormAndAnUnlistedOneIsUnknown() {
        ready();
        repo.provisional.put(pid(1), new com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ProvisionalTemplate(
                pid(1), CP, "unit <*> restarted", D19));
        for (int d = 1; d <= 3; d++) {
            count(CP, pid(1), d, D19, 1);
            count(CP, pid(2), d, D19, 1);
        }
        Map<String, Map<String, Object>> byId = new TreeMap<>();
        for (Map<String, Object> r : rows(service.findings(null, null))) byId.put((String) r.get("template_id"), r);
        assertEquals("unit <*> restarted", byId.get(pid(1)).get("template_text"));
        assertEquals("PROVISIONAL", byId.get(pid(1)).get("provenance"));
        assertNull(byId.get(pid(2)).get("template_text"));
        assertEquals("UNKNOWN", byId.get(pid(2)).get("provenance"));
    }

    // ------------------------------------------------------------------ states

    @Test
    void p2OffAndNoCatalogAreUnknownReasonsNotNone() {
        Answer off = service.findings(null, null);
        assertEquals("P2_OFF", off.body().get("state"));
        assertTrue(rows(off).isEmpty());
        assertTrue(String.valueOf(off.body().get("summary")).startsWith("Not evaluated: "), String.valueOf(off.body().get("summary")));
        p1.settings = new Settings(true, null, null, null, true);
        Answer none = service.findings(null, null);
        assertEquals("NO_FROZEN_CATALOG", none.body().get("state"));
        assertTrue(String.valueOf(none.body().get("summary")).startsWith("Not evaluated: "));
        assertEquals("PROVISIONAL", none.body().get("thresholdState"));
    }

    @Test
    void aNotEvaluatedStateHasNullCountsNotAZero() {
        Answer off = service.findings(null, null);
        assertEquals("P2_OFF", off.body().get("state"));
        assertNull(off.body().get("unknown_devices"));
        assertNull(off.body().get("learning_devices"));
        assertNull(off.body().get("unknown_text"));
        assertNull(off.body().get("learning_text"));
        assertTrue(String.valueOf(off.body().get("summary")).startsWith("Not evaluated: "));
    }

    @Test
    void anOkStateKeepsItsRealCountsInTheTexts() {
        ready();
        catalogTemplate(1, CP);
        for (int d = 1; d <= 3; d++) count(CP, tid(1), d, D19, 1);
        facts.remove(dev(4));
        count(CP, tid(1), 4, D19, 1);
        Answer a = service.findings(null, null);
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        assertEquals(1, a.body().get("unknown_devices"));
        assertEquals("UNKNOWN: 1 devices not counted (vendor not confirmed by the inventory)", a.body().get("unknown_text"));
        assertEquals(0, a.body().get("learning_devices"));
        assertEquals("0 devices not counted (fewer than " + LogSeverity.MIN_BASELINE_DAYS
                + " indexed days: every template is new to them)", a.body().get("learning_text"));
    }

    @Test
    void anEmptyListIsNoneOnlyWhenEverySourceIsJudged() {
        ready();
        Answer one = service.findings(CP, null);
        assertEquals("No template meets the provisional fleet threshold in the window", one.body().get("summary"));
        Answer both = service.findings(null, null);
        assertEquals("OK", both.body().get("state"));
        assertTrue(String.valueOf(both.body().get("summary")).startsWith("Not evaluated: "), String.valueOf(both.body().get("summary")));
        assertFalse(((List<?>) both.body().get("coverage_notes")).isEmpty());
        Answer notEnough = service.findings(PAN, null);
        assertEquals("NOT_ENOUGH_COVERAGE", notEnough.body().get("state"));
        assertTrue(String.valueOf(notEnough.body().get("summary")).startsWith("Not evaluated: "));
    }

    // ------------------------------------------------------------------ caps and refusals

    @Test
    void theListIsCappedWithAMoreWordAndTheDevicesToo() {
        ready();
        for (int t = 1; t <= 3; t++) {
            catalogTemplate(t, CP);
            for (int d = 1; d <= 3 + t; d++) count(CP, tid(t), d, D19, 1);
        }
        Answer a = service.findings(null, 2);
        assertEquals(2, rows(a).size());
        assertEquals(3, a.body().get("total"));
        assertEquals(1, a.body().get("more"));
        assertEquals("+1 more", a.body().get("more_text"));
        assertEquals(List.of(tid(3), tid(2)), ids(a), "most devices first");
    }

    @Test
    void theDeviceListIsCappedAtFiftyWithAMoreWord() {
        freeze();
        indexed(CP, 60, 19, "check_point");
        catalogTemplate(1, CP);
        for (int d = 1; d <= 55; d++) count(CP, tid(1), d, D19, 1);
        Map<String, Object> row = rows(service.findings(null, null)).get(0);
        assertEquals(55, row.get("devices"));
        assertEquals(55, row.get("devices_total"));
        assertEquals(LogFleetFindingReadService.MAX_DEVICES_SHOWN, ((List<?>) row.get("device_list")).size());
        assertEquals("+5 more", row.get("devices_more_text"));
    }

    @Test
    void badInputIsRefusedWithAClosedCodeThatEchoesNothing() {
        assertEquals("SOURCE_INVALID", service.findings("<script>", null).refusal().code());
        assertFalse(service.findings("<script>", null).refusal().message().contains("script"));
        assertEquals("LIMIT_INVALID", service.findings(null, 0).refusal().code());
        assertEquals("LIMIT_INVALID", service.findings(null, 201).refusal().code());
    }

    @Test
    void theClusterIsTheLargestSetWithinOneDay() {
        Map<String, LocalDate> days = new TreeMap<>();
        days.put("a", D18);
        days.put("b", D19);
        days.put("c", D19);
        days.put("d", D18.minusDays(3));
        assertEquals(Set.of("a", "b", "c"), LogFleetFindingReadService.bestCluster(days).keySet());
        assertEquals(Set.of("b", "c"), LogFleetFindingReadService.bestCluster(Map.of("b", D19, "c", D19, "d", D19.minusDays(2))).keySet());
    }
}
