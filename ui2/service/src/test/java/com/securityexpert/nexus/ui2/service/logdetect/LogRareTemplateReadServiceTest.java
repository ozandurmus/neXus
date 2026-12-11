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
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Settings;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CountRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.ProvisionalTemplate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateDayRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateExamplePointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateIndexState;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogFindingReadService.Answer;

/**
 * The fleet rare-events read side on synthetic data (FW-TANGO-NN devices): the rarity boundary at the engine's own 5 %, the
 * cohort bound, provisional templates, trend words, ordering, caps, every state word and the closed fields of a row.
 */
class LogRareTemplateReadServiceTest {
    /** 2026-11-20 in Europe/Istanbul: the window of 7 days is 2026-11-13 to 2026-11-19. */
    private static final Instant NOW = Instant.parse("2026-11-20T09:00:00Z");
    private static final LocalDate TODAY = LocalDate.of(2026, 11, 20);
    private static final String SRC = LogEvidenceExtractor.SOURCE_MESSAGES;
    private static final String VERSION = "cat-1";
    private static final Set<String> ROW_FIELDS = Set.of("template_id", "template_text", "source_key", "provenance", "severity_weight",
            "template_class", "devices", "cohort_devices", "fleet_first_seen", "fleet_first_seen_basis", "first_counted_day", "lines",
            "trend", "max_score");

    private final InMemoryLogDetectionRepository p1 = new InMemoryLogDetectionRepository();
    private final InMemoryLogTemplateRepository repo = new InMemoryLogTemplateRepository(p1);
    private final LogRareTemplateReadService service = new LogRareTemplateReadService(p1, repo,
            ids -> {
                Map<String, String> names = new TreeMap<>();
                for (String id : ids) names.put(id, "FW-TANGO-" + id.substring(4));
                return names;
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

    /** {@code devices} devices with an indexed chunk on each of {@code days} days up to 2026-11-19. */
    private void indexed(int devices, int days) {
        for (int d = 1; d <= devices; d++) {
            for (int i = 1; i <= days; i++) {
                LocalDate day = TODAY.minusDays(i);
                String chunk = "c-" + d + "-" + day;
                repo.states.put(chunk, new TemplateIndexState(chunk, VERSION, "logmask-v8", LogTemplateNormaliser.VERSION, dev(d), SRC,
                        "job-" + day, day, "INDEXED", 10, 10, 0, 0));
            }
        }
    }

    private void catalogTemplate(int n, double weight, String templateClass, LocalDate fleetFirstSeen) {
        repo.templates.computeIfAbsent(VERSION, k -> new ArrayList<>()).add(new TemplateRow(VERSION, tid(n), SRC,
                "kernel: <*> link is down " + n, "m" + n, 4, null, weight, templateClass, "PROVISIONAL", 100, 1, 20, fleetFirstSeen));
    }

    private void count(String templateId, int device, LocalDate day, int lines) {
        boolean provisional = templateId.startsWith("p");
        repo.counts.add(new CountRow("cnt-" + templateId + "-" + device + "-" + day, "c-" + device + "-" + day, VERSION, dev(device), SRC,
                templateId, provisional, day.atTime(3, 0), 0.3, null, lines, day.atTime(3, 0), day.atTime(3, 5), List.of(new Pointer("c", 1, 2))));
    }

    /** The template on devices {@code 1..devices}, every day of the 7-day window, {@code lines} each. */
    private void carried(String templateId, int devices, int lines) {
        for (int d = 1; d <= devices; d++) {
            for (int i = 1; i <= 7; i++) count(templateId, d, TODAY.minusDays(i), lines);
        }
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Answer a) {
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        return (List<Map<String, Object>>) a.body().get("templates");
    }

    private static List<String> ids(Answer a) {
        return rows(a).stream().map(r -> (String) r.get("template_id")).toList();
    }

    // ------------------------------------------------------------------ the rule

    @Test
    void rareAtTheExactFleetRareShareBoundaryAndNotAboveIt() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        catalogTemplate(2, 0.3, "UNCLASSED", null);
        catalogTemplate(3, 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 5); // 0 other devices of 20
        carried(tid(2), 2, 5); // 1 other of 20 = exactly 5 %: rare
        carried(tid(3), 3, 5); // 2 others of 20 = 10 %: not rare
        Answer a = service.rare(true, 7, null, null);
        assertEquals("OK", a.body().get("state"));
        assertEquals(List.of(tid(1), tid(2)), ids(a), "fewer devices first at the same S and no score");
        assertEquals(2, a.body().get("total"));
        assertEquals(1, rows(a).get(0).get("devices"));
        assertEquals(20, rows(a).get(0).get("cohort_devices"));
        // the same definition as the engine's FLEET_RARE kind
        assertTrue(LayerBEvaluator.fleetRare(20, 1));
        assertFalse(LayerBEvaluator.fleetRare(20, 2));
        assertFalse(LayerBEvaluator.fleetRare(9, 0), "a cohort under MIN_COHORT never judges");
        assertTrue(LayerBEvaluator.fleetRare(10, 0));
        assertEquals(2, LogRareTemplateReadService.maxCarriers(20));
        assertEquals(1, LogRareTemplateReadService.maxCarriers(10));
    }

    @Test
    void aCohortOfNineIsNotEnoughAndACohortOfTenIsJudged() {
        freeze();
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        indexed(9, 19);
        carried(tid(1), 1, 5);
        Answer nine = service.rare(true, 7, null, null);
        assertEquals("NOT_ENOUGH_COVERAGE", nine.body().get("state"));
        assertTrue(rows(nine).isEmpty());
        assertTrue(((String) nine.body().get("summary")).contains("9 devices"), String.valueOf(nine.body().get("summary")));
        assertTrue(((String) nine.body().get("summary")).contains("at least " + LogSeverity.MIN_COHORT + " needed"));
        indexed(10, 19);
        Answer ten = service.rare(true, 7, null, null);
        assertEquals("OK", ten.body().get("state"));
        assertEquals(List.of(tid(1)), ids(ten));
    }

    @Test
    void aDeviceWithUnderSevenIndexedDaysIsNotInTheCohort() {
        freeze();
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        indexed(9, 19);
        indexed(11, 3); // devices 10 and 11 have 3 indexed days only
        carried(tid(1), 1, 5);
        Answer a = service.rare(true, 7, null, null);
        assertEquals("NOT_ENOUGH_COVERAGE", a.body().get("state"));
    }

    @Test
    void aProvisionalTemplateIsRareWithItsFormAndFirstCountedDay() {
        freeze();
        indexed(12, 19);
        repo.provisional.put(pid(7), new ProvisionalTemplate(pid(7), SRC, "update service failed code <NUM>", LocalDate.of(2026, 11, 15)));
        count(pid(7), 1, LocalDate.of(2026, 11, 15), 4);
        count(pid(7), 1, LocalDate.of(2026, 11, 16), 9);
        count(pid(7), 1, LocalDate.of(2026, 11, 17), 12);
        Map<String, Object> row = rows(service.rare(true, 7, null, null)).get(0);
        assertEquals(pid(7), row.get("template_id"));
        assertEquals("update service failed code <NUM>", row.get("template_text"));
        assertEquals("PROVISIONAL", row.get("provenance"));
        assertEquals("UNCLASSED", row.get("template_class"));
        assertEquals("2026-11-15", row.get("fleet_first_seen"));
        assertEquals("PROVISIONAL_FIRST_COUNT", row.get("fleet_first_seen_basis"));
        assertEquals("NEW", row.get("trend"));
        assertEquals(25L, row.get("lines"));
    }

    @Test
    void aCatalogTemplateWithoutAFleetFirstSeenSaysUnknownNotADay() {
        freeze();
        indexed(12, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 5);
        Map<String, Object> row = rows(service.rare(true, 7, null, null)).get(0);
        assertNull(row.get("fleet_first_seen"));
        assertEquals("UNKNOWN", row.get("fleet_first_seen_basis"));
        assertEquals("FLAT", row.get("trend"));
    }

    // ------------------------------------------------------------------ trend words

    private static List<TemplateDayRow> daily(long... lines) {
        List<TemplateDayRow> out = new ArrayList<>();
        LocalDate from = TODAY.minusDays(lines.length);
        for (int i = 0; i < lines.length; i++) if (lines[i] > 0) out.add(new TemplateDayRow(tid(1), from.plusDays(i), 1, lines[i]));
        return out;
    }

    @Test
    void trendWordsFromTheDailyCounts() {
        LocalDate from = TODAY.minusDays(7);
        LocalDate old = LocalDate.of(2026, 1, 1);
        assertEquals("UNKNOWN", LogRareTemplateReadService.trend(daily(5, 5, 0, 0, 0, 0, 0), 7, from, old), "two counted days");
        assertEquals("UNKNOWN", LogRareTemplateReadService.trend(daily(), 7, from, old));
        assertEquals("NEW", LogRareTemplateReadService.trend(daily(1, 2, 3, 0, 0, 0, 0), 7, from, from.plusDays(1)));
        assertEquals("RISING", LogRareTemplateReadService.trend(daily(1, 1, 1, 1, 3, 3, 3), 7, from, old));
        assertEquals("FALLING", LogRareTemplateReadService.trend(daily(3, 3, 3, 1, 1, 1, 1), 7, from, old));
        assertEquals("FLAT", LogRareTemplateReadService.trend(daily(2, 2, 2, 2, 2, 2, 2), 7, from, old));
        assertEquals("FLAT", LogRareTemplateReadService.trend(daily(2, 2, 2, 0, 3, 2, 2), 7, from, old), "3/2 not reached: 6 against 7");
        assertEquals("RISING", LogRareTemplateReadService.trend(daily(2, 2, 2, 0, 3, 3, 3), 7, from, old), "9 against 6 is exactly 3/2");
        assertEquals("UNKNOWN", LogRareTemplateReadService.trend(daily(1, 1), 2, TODAY.minusDays(2), old));
    }

    // ------------------------------------------------------------------ ordering, caps, closed fields

    private FindingRow finding(String id, int device, String templateId, double score, String state) {
        LocalDate day = TODAY.minusDays(2);
        LayerB b = new LayerB(templateId, "text", VERSION, LogTemplateNormaliser.VERSION, List.of("NEW_ON_DEVICE"), 0.5, 0.5, score, null,
                null, null, null, null);
        return new FindingRow(id, dev(device), SRC, LayerBEvaluator.RULE_ID, LayerBEvaluator.RULE_VERSION, "NEW_ON_DEVICE", "tpl." + SRC,
                templateId, day, day.atTime(3, 0), day.atTime(3, 5), "ATTENTION", "B_FLEET_RARE_S_AT_LEAST_0_3", 0.3, "PROVISIONAL", 5, 5, 20,
                14, 0, 20, 0, false, false, List.of(), "0".repeat(16), "EVALUATED", List.of(new Pointer("c", 1, 2)), "logmask-v8",
                HardwareMarkers.LIST_VERSION, LayerBEvaluator.CONFIG_VERSION, state, null, null, NOW, NOW, b);
    }

    @Test
    void orderedByScoreThenSeverityWeightThenFewerDevicesThenTemplateId() {
        freeze();
        indexed(20, 19);
        for (int n = 1; n <= 5; n++) catalogTemplate(n, n == 4 ? 0.8 : 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 5);
        carried(tid(2), 2, 5);
        carried(tid(3), 1, 5);
        carried(tid(4), 2, 5);
        carried(tid(5), 1, 5);
        p1.findings.put("f1", finding("f1", 1, tid(2), 40.0, "OPEN"));
        p1.findings.put("f2", finding("f2", 2, tid(2), 12.5, "OPEN"));
        p1.findings.put("f3", finding("f3", 1, tid(5), 55.5, "OPEN"));
        // tid(5) 55.5, tid(2) 40, then no score: S 0.8 (tid(4)) before S 0.3, then fewer devices, then id
        assertEquals(List.of(tid(5), tid(2), tid(4), tid(1), tid(3)), ids(service.rare(true, 7, null, null)));
        Map<String, Object> top = rows(service.rare(true, 7, null, null)).get(0);
        assertEquals(55.5, top.get("max_score"));
        assertEquals(40.0, rows(service.rare(true, 7, null, null)).get(1).get("max_score"), "the highest score of its findings");
        assertNull(rows(service.rare(true, 7, null, null)).get(2).get("max_score"));
    }

    @Test
    void aCappedListSaysHowManyAreNotShown() {
        freeze();
        indexed(20, 19);
        for (int n = 1; n <= 5; n++) {
            catalogTemplate(n, 0.3, "UNCLASSED", null);
            carried(tid(n), 1, n);
        }
        Answer a = service.rare(true, 7, null, 2);
        assertEquals(5, a.body().get("total"));
        assertEquals(2, a.body().get("shown"));
        assertEquals(3, a.body().get("more"));
        assertEquals("+3 more", a.body().get("more_text"));
        assertEquals(2, rows(a).size());
        Answer all = service.rare(true, 7, null, 200);
        assertEquals(0, all.body().get("more"));
        assertNull(all.body().get("more_text"));
    }

    @Test
    void aRowCarriesOnlyTheClosedFieldsAndTheVocabularyForm() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", LocalDate.of(2026, 10, 1));
        carried(tid(1), 1, 5);
        Answer a = service.rare(true, 7, null, null);
        for (Map<String, Object> row : rows(a)) {
            assertEquals(ROW_FIELDS, row.keySet());
            assertEquals("kernel: <*> link is down 1", row.get("template_text"));
        }
        assertEquals(Set.of("state", "p2_enabled", "catalog_version", "window", "time_basis", "coverage", "cohort_devices",
                "indexed_days", "newest_indexed_day", "counts", "total", "shown", "more", "more_text", "templates", "summary"),
                a.body().keySet());
        assertEquals("cat-1", a.body().get("catalog_version"));
        assertEquals("2026-11-19", a.body().get("newest_indexed_day"));
        assertEquals("DEVICE_LOCAL", a.body().get("time_basis"));
        assertTrue(a.body().get("counts").toString().contains("devices ="), "every count says what it counts");
    }

    // ------------------------------------------------------------------ the state words

    @Test
    void p2OffWhenTheSwitchIsOffAndNothingIsStored() {
        Answer a = service.rare(true, 7, null, null);
        assertEquals("P2_OFF", a.body().get("state"));
        assertEquals(false, a.body().get("p2_enabled"));
        assertTrue(rows(a).isEmpty());
        assertTrue(((String) a.body().get("summary")).contains("switched off"));
        // a frozen catalog but no counts yet, switch still off: still P2_OFF
        repo.catalogs.put(VERSION, new CatalogRow(VERSION, "FROZEN", null, "{}", "d".repeat(8), 0, "{}", NOW, NOW));
        assertEquals("P2_OFF", service.rare(true, 7, null, null).body().get("state"));
    }

    @Test
    void noFrozenCatalogWhenTheSwitchIsOnButNoCatalogIsFrozen() {
        p1.settings = new Settings(true, null, null, null, true);
        repo.catalogs.put(VERSION, new CatalogRow(VERSION, "DRAFT", null, "{}", "d".repeat(8), 0, "{}", NOW, null));
        assertEquals("NO_FROZEN_CATALOG", service.rare(true, 7, null, null).body().get("state"));
    }

    @Test
    void storedCountsAreStillReadWhenTheSwitchIsOffAndNotEnoughCoverageSaysHowMany() {
        freeze();
        p1.settings = new Settings(true, null, null, null, false);
        indexed(12, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 5);
        Answer a = service.rare(true, 7, null, null);
        assertEquals("OK", a.body().get("state"));
        assertEquals(false, a.body().get("p2_enabled"));
        assertEquals(List.of(tid(1)), ids(a));
        // the engine switched on but only 4 devices have indexed anything: not enough, with the numbers
        repo.states.clear();
        indexed(4, 19);
        Answer few = service.rare(true, 7, null, null);
        assertEquals("NOT_ENOUGH_COVERAGE", few.body().get("state"));
        assertTrue(rows(few).isEmpty());
        @SuppressWarnings("unchecked")
        Map<String, Object> coverage = ((List<Map<String, Object>>) few.body().get("coverage")).get(0);
        assertEquals(4, coverage.get("cohort_devices"));
        assertEquals(10, coverage.get("cohort_devices_needed"));
        assertEquals(7, coverage.get("indexed_days"));
        assertEquals(false, coverage.get("judged"));
    }

    @Test
    void anEmptyAnswerAlwaysCarriesTheCoverageCounts() {
        freeze();
        indexed(20, 19);
        Answer a = service.rare(true, 7, null, null);
        assertEquals("OK", a.body().get("state"));
        assertEquals(0, a.body().get("total"));
        assertEquals("No rare templates; 20 devices over 7 indexed days", a.body().get("summary"));
    }

    @Test
    void aSourceWithNothingIndexedInTheWindowIsNotJudged() {
        freeze();
        indexed(20, 19);
        Answer pan = service.rare(true, 7, LogEvidenceExtractor.SOURCE_PAN_SYSTEM, null);
        assertEquals("NOT_ENOUGH_COVERAGE", pan.body().get("state"));
    }

    // ------------------------------------------------------------------ refusals

    @Test
    void closedRefusalsForAnInvalidQuery() {
        assertEquals("DAYS_INVALID", service.rare(true, 0, null, null).refusal().code());
        assertEquals("DAYS_INVALID", service.rare(true, 29, null, null).refusal().code());
        assertEquals("LIMIT_INVALID", service.rare(true, 7, null, 0).refusal().code());
        assertEquals("LIMIT_INVALID", service.rare(true, 7, null, 201).refusal().code());
        assertEquals("SOURCE_INVALID", service.rare(true, 7, "../x", null).refusal().code());
        assertEquals("RARE_VIEW_ONLY", service.rare(false, 7, null, null).refusal().code());
        assertEquals("TEMPLATE_ID_INVALID", service.template("../x", 7).refusal().code());
        assertEquals("TEMPLATE_ID_INVALID", service.template("t123", 7).refusal().code());
        assertEquals("DAYS_INVALID", service.template(tid(1), 40).refusal().code());
    }

    // ------------------------------------------------------------------ one template

    @Test
    @SuppressWarnings("unchecked")
    void oneTemplateWithPerDayCountsCappedDevicesAndTheFindingsThatCiteIt() {
        freeze();
        indexed(100, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", LocalDate.of(2026, 10, 1));
        carried(tid(1), 60, 2); // 59 other devices of 100: not rare
        p1.findings.put("f1", finding("f1", 3, tid(1), 31.5, "OPEN"));
        p1.findings.put("f2", finding("f2", 4, tid(1), 12.0, "ACKNOWLEDGED"));
        Answer a = service.template(tid(1), 7);
        assertEquals("OK", a.body().get("state"));
        Map<String, Object> t = (Map<String, Object>) a.body().get("template");
        assertEquals(false, t.get("rare"));
        assertEquals(59, t.get("other_devices"));
        assertEquals(60, t.get("devices"));
        assertEquals(100, t.get("cohort_devices"));
        assertEquals(60, t.get("devices_total"));
        assertEquals(10, t.get("devices_more"));
        assertEquals("+10 more", t.get("devices_more_text"));
        List<Map<String, Object>> devices = (List<Map<String, Object>>) t.get("device_list");
        assertEquals(50, devices.size());
        assertEquals(Set.of("device_id", "hostname"), devices.get(0).keySet());
        assertEquals("FW-TANGO-001", devices.get(0).get("hostname"));
        List<Map<String, Object>> perDay = (List<Map<String, Object>>) t.get("daily");
        assertEquals(7, perDay.size());
        assertEquals(120L, perDay.get(0).get("lines"));
        assertEquals(60, perDay.get(0).get("devices"));
        assertEquals(true, perDay.get(0).get("indexed"));
        List<Map<String, Object>> findings = (List<Map<String, Object>>) t.get("findings");
        assertEquals(2, findings.size());
        assertEquals("f1", findings.get(0).get("finding_id"));
        assertEquals(31.5, findings.get(0).get("score"));
        assertEquals("ACKNOWLEDGED", findings.get(1).get("review_state"));
        assertEquals(Set.of("finding_id", "device_id", "hostname", "severity", "score", "review_state", "window_day"), findings.get(0).keySet());
        assertEquals(2, t.get("findings_total"));
        assertEquals(31.5, t.get("max_score"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void oneRareTemplateIsMarkedRareAndAnUnknownIdIsRefused() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        carried(tid(1), 2, 2);
        Map<String, Object> t = (Map<String, Object>) service.template(tid(1), 7).body().get("template");
        assertEquals(true, t.get("rare"));
        assertEquals(1, t.get("other_devices"));
        assertEquals(404, service.template(tid(9), 7).refusal().status());
        assertEquals("TEMPLATE_NOT_FOUND", service.template(pid(9), 7).refusal().code());
        // a catalog template nobody carried in the window: not rare, said as a reason
        catalogTemplate(2, 0.3, "UNCLASSED", null);
        Map<String, Object> none = (Map<String, Object>) service.template(tid(2), 7).body().get("template");
        assertNull(none.get("rare"));
        assertEquals("NOT_CARRIED_IN_WINDOW", none.get("rare_reason"));
        assertEquals(0, none.get("devices"));
    }

    @Test
    void oneTemplateAnswersWithoutACatalogByItsState() {
        Answer a = service.template(tid(1), 7);
        assertTrue(a.isOk());
        assertEquals("P2_OFF", a.body().get("state"));
        assertNull(a.body().get("template"));
    }

    // ------------------------------------------------------------------ "Show an example" (design sections 8.3 and 9)

    private void pointerCount(String templateId, int device, LocalDate day, int hour, String chunk, long offset) {
        repo.counts.add(new CountRow("cnt-" + templateId + "-" + device + "-" + day + "-" + hour, chunk, VERSION, dev(device), SRC,
                templateId, templateId.startsWith("p"), day.atTime(hour, 0), 0.3, null, 2, day.atTime(hour, 0), day.atTime(hour, 5),
                List.of(new Pointer(chunk, offset, 40), new Pointer(chunk, offset + 100, 41))));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> detail(String templateId) {
        Answer a = service.template(templateId, 7);
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        return (Map<String, Object>) a.body().get("template");
    }

    @Test
    @SuppressWarnings("unchecked")
    void threeDevicesGiveThreeExamplesNewestFirstOneEachAndNoText() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        pointerCount(tid(1), 1, TODAY.minusDays(5), 4, "chunk-a", 10);
        pointerCount(tid(1), 2, TODAY.minusDays(2), 4, "chunk-b", 20);
        pointerCount(tid(1), 3, TODAY.minusDays(3), 4, "chunk-c", 30);
        pointerCount(tid(1), 4, TODAY.minusDays(6), 4, "chunk-d", 40);
        Map<String, Object> t = detail(tid(1));
        assertEquals("OK", t.get("examples_state"));
        List<Map<String, Object>> examples = (List<Map<String, Object>>) t.get("examples");
        assertEquals(3, examples.size());
        assertEquals(List.of("chunk-b", "chunk-c", "chunk-a"), examples.stream().map(e -> e.get("chunk_id")).toList());
        assertEquals(List.of("FW-TANGO-002", "FW-TANGO-003", "FW-TANGO-001"), examples.stream().map(e -> e.get("device")).toList());
        assertEquals(TODAY.minusDays(2).toString(), examples.get(0).get("day"));
        assertEquals(SRC, examples.get(0).get("source"));
        assertEquals(20L, examples.get(0).get("offset"));
        assertEquals(40, examples.get(0).get("length"));
        for (Map<String, Object> e : examples) {
            assertEquals(Set.of("device", "source", "day", "chunk_id", "offset", "length"), e.keySet(), "pointers only, no text field");
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void aDeviceWithTwoPointersOnDifferentDaysContributesItsNewestOnly() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        pointerCount(tid(1), 1, TODAY.minusDays(6), 4, "chunk-old", 10);
        pointerCount(tid(1), 1, TODAY.minusDays(1), 4, "chunk-new", 11);
        pointerCount(tid(1), 2, TODAY.minusDays(3), 4, "chunk-two", 12);
        List<Map<String, Object>> examples = (List<Map<String, Object>>) detail(tid(1)).get("examples");
        assertEquals(List.of("chunk-new", "chunk-two"), examples.stream().map(e -> e.get("chunk_id")).toList());
        assertEquals(2, examples.stream().map(e -> e.get("device")).distinct().count());
    }

    @Test
    @SuppressWarnings("unchecked")
    void aCountedTemplateWithoutAStoredPointerIsNoStoredPointerAndNotMeasuredIsNeverAnEmptyList() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        repo.counts.add(new CountRow("cnt-nop", "c-1", VERSION, dev(1), SRC, tid(1), false, TODAY.minusDays(2).atTime(3, 0), 0.3, null, 1,
                TODAY.minusDays(2).atTime(3, 0), TODAY.minusDays(2).atTime(3, 1), List.of()));
        Map<String, Object> t = detail(tid(1));
        assertEquals("NO_STORED_POINTER", t.get("examples_state"));
        assertEquals(List.of(), t.get("examples"));
        assertEquals(1, t.get("devices"), "the template is counted");
    }

    @Test
    @SuppressWarnings("unchecked")
    void aFailingPointerReadIsNotMeasuredAndTheRestOfTheAnswerStays() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        pointerCount(tid(1), 1, TODAY.minusDays(2), 4, "chunk-a", 10);
        InMemoryLogTemplateRepository failing = new InMemoryLogTemplateRepository(p1) {
            @Override
            public List<TemplateExamplePointer> templateExamplePointers(String version, String sourceKey, String templateId,
                    LocalDate from, LocalDate toExclusive, int limit) {
                throw new IllegalStateException("database unavailable");
            }
        };
        failing.catalogs.putAll(repo.catalogs);
        failing.templates.putAll(repo.templates);
        failing.states.putAll(repo.states);
        failing.counts.addAll(repo.counts);
        LogRareTemplateReadService broken = new LogRareTemplateReadService(p1, failing, ids -> Map.of(dev(1), "FW-TANGO-001"),
                Clock.fixed(NOW, ZoneOffset.UTC));
        Answer a = broken.template(tid(1), 7);
        assertTrue(a.isOk());
        Map<String, Object> t = (Map<String, Object>) a.body().get("template");
        assertEquals("NOT_MEASURED", t.get("examples_state"));
        assertEquals(List.of(), t.get("examples"));
        assertEquals(1, t.get("devices"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void examplesAreTakenFromTheWindowOnlyAndTheListRouteCarriesNone() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        pointerCount(tid(1), 1, TODAY.minusDays(8), 4, "chunk-outside", 10); // before the 7-day window
        pointerCount(tid(1), 2, TODAY.minusDays(7), 4, "chunk-edge", 11); // the first day of the window
        List<Map<String, Object>> examples = (List<Map<String, Object>>) detail(tid(1)).get("examples");
        assertEquals(List.of("chunk-edge"), examples.stream().map(e -> e.get("chunk_id")).toList());
        carried(tid(1), 1, 1);
        assertFalse(rows(service.rare(true, 7, null, null)).stream().anyMatch(r -> r.containsKey("examples") || r.containsKey("examples_state")));
    }

    // ------------------------------------------------------------------ one device: "Templates seen"

    private static final Set<String> DEVICE_ROW_FIELDS = Set.of("template_id", "template_text", "source_key", "provenance",
            "template_class", "lines", "days_seen", "first_seen", "last_seen", "rare", "rare_reason", "fleet_devices", "cohort_devices",
            "evidence", "evidence_finding_id");

    @SuppressWarnings("unchecked")
    private static Map<String, Object> deviceOf(Answer a) {
        return (Map<String, Object>) a.body().get("device");
    }

    @Test
    void aDeviceListsItsOwnTemplatesWithCountsTheRareFlagAndTheEvidenceIdAndNeverAnotherDevicesRows() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        catalogTemplate(2, 0.3, "UNCLASSED", null);
        catalogTemplate(3, 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 5); // only dev-001: 7 days x 5 lines, rare
        carried(tid(3), 3, 2); // dev-001..003: two other devices of 20 = 10 %, not rare
        count(tid(2), 2, TODAY.minusDays(1), 9); // dev-002 only: never in dev-001's list
        p1.findings.put("f1", finding("f1", 1, tid(1), 40.0, "OPEN"));
        p1.findings.put("f2", finding("f2", 2, tid(3), 12.5, "OPEN"));
        Answer a = service.deviceTemplates(dev(1), 7, null, null);
        assertTrue(a.isOk(), String.valueOf(a.refusal()));
        assertEquals("OK", a.body().get("state"));
        assertEquals("OK", a.body().get("device_state"));
        assertEquals(dev(1), deviceOf(a).get("device_id"));
        assertEquals("FW-TANGO-001", deviceOf(a).get("hostname"));
        assertEquals(2, a.body().get("total"));
        assertEquals(2, a.body().get("shown"));
        assertEquals(0, a.body().get("more"));
        assertNull(a.body().get("more_text"));
        assertEquals(7, a.body().get("indexed_days_of_device"), "the indexed days of the device inside the window");
        List<Map<String, Object>> rows = rows(a);
        assertEquals(List.of(tid(1), tid(3)), ids(a), "rare first, then the others by lines");
        Map<String, Object> rare = rows.get(0);
        assertEquals(DEVICE_ROW_FIELDS, rare.keySet(), "a closed row: ids, vocabulary form, counts and words, no line text");
        assertEquals(35L, rare.get("lines"));
        assertEquals(7, rare.get("days_seen"));
        assertEquals(TODAY.minusDays(7).atTime(3, 0).toString(), rare.get("first_seen"));
        assertEquals(TODAY.minusDays(1).atTime(3, 5).toString(), rare.get("last_seen"));
        assertEquals(true, rare.get("rare"));
        assertNull(rare.get("rare_reason"));
        assertEquals(1, rare.get("fleet_devices"));
        assertEquals(20, rare.get("cohort_devices"));
        assertEquals("kernel: <*> link is down 1", rare.get("template_text"));
        assertEquals(true, rare.get("evidence"));
        assertEquals("f1", rare.get("evidence_finding_id"));
        Map<String, Object> common = rows.get(1);
        assertEquals(14L, common.get("lines"));
        assertEquals(false, common.get("rare"));
        assertEquals(3, common.get("fleet_devices"));
        assertEquals(false, common.get("evidence"), "the finding of dev-002 is not evidence of dev-001");
        assertNull(common.get("evidence_finding_id"));
        assertFalse(a.body().toString().contains(tid(2)), "no row of another device");
    }

    @Test
    void anEmptyWindowOfASuccessfulReadSaysNoTemplatesAnUnindexedDeviceAndAnUnreadableReadAreUnknown() {
        freeze();
        indexed(20, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        carried(tid(1), 2, 1);
        Answer none = service.deviceTemplates(dev(5), 7, null, null);
        assertEquals("NO_TEMPLATES_IN_WINDOW", none.body().get("device_state"));
        assertEquals(List.of(), rows(none));
        assertEquals(0, none.body().get("total"));
        assertTrue(String.valueOf(none.body().get("summary")).startsWith("No templates in the window"), String.valueOf(none.body().get("summary")));

        Answer unindexed = service.deviceTemplates(dev(99), 7, null, null);
        assertEquals("NOT_INDEXED", unindexed.body().get("device_state"));
        assertEquals(List.of(), rows(unindexed));
        assertTrue(String.valueOf(unindexed.body().get("summary")).startsWith("UNKNOWN"), String.valueOf(unindexed.body().get("summary")));

        InMemoryLogTemplateRepository failing = new InMemoryLogTemplateRepository(p1) {
            @Override
            public List<CountRow> counts(String version, String deviceId, String sourceKey, LocalDate from, LocalDate toExclusive) {
                throw new IllegalStateException("database unavailable");
            }
        };
        failing.catalogs.putAll(repo.catalogs);
        failing.templates.putAll(repo.templates);
        failing.states.putAll(repo.states);
        failing.counts.addAll(repo.counts);
        LogRareTemplateReadService broken = new LogRareTemplateReadService(p1, failing, ids -> Map.of(), Clock.fixed(NOW, ZoneOffset.UTC));
        Answer unreadable = broken.deviceTemplates(dev(1), 7, null, null);
        assertTrue(unreadable.isOk());
        assertEquals("NOT_MEASURED", unreadable.body().get("device_state"));
        assertEquals("NOT_MEASURED", unreadable.body().get("state"));
        assertNull(unreadable.body().get("total"), "an unreadable read has no count, not zero");
        assertTrue(String.valueOf(unreadable.body().get("summary")).startsWith("UNKNOWN"));
        assertFalse(unreadable.body().toString().contains("database unavailable"), "the failure text is not echoed");
    }

    @Test
    void theDeviceListIsCappedAndPrintsHowManyAreNotShown() {
        freeze();
        indexed(20, 19);
        for (int n = 1; n <= 5; n++) {
            catalogTemplate(n, 0.3, "UNCLASSED", null);
            carried(tid(n), 1, n);
        }
        Answer a = service.deviceTemplates(dev(1), 7, null, 2);
        assertEquals(5, a.body().get("total"));
        assertEquals(2, a.body().get("shown"));
        assertEquals(3, a.body().get("more"));
        assertEquals("+3 more", a.body().get("more_text"));
        assertEquals(List.of(tid(5), tid(4)), ids(a), "all rare: the most lines first");
        assertEquals(5, ids(service.deviceTemplates(dev(1), 7, null, 200)).size());
    }

    @Test
    void withoutEnoughCoverageTheRareFlagIsUnknownAndWithoutAnEngineThereIsNothingToList() {
        freeze();
        indexed(3, 19);
        catalogTemplate(1, 0.3, "UNCLASSED", null);
        carried(tid(1), 1, 1);
        Answer a = service.deviceTemplates(dev(1), 7, null, null);
        assertEquals("NOT_ENOUGH_COVERAGE", a.body().get("state"));
        assertEquals("OK", a.body().get("device_state"));
        assertNull(rows(a).get(0).get("rare"), "an unjudged source is UNKNOWN, never not rare");
        assertEquals("NOT_ENOUGH_COVERAGE", rows(a).get(0).get("rare_reason"));
        assertNull(rows(a).get(0).get("fleet_devices"));

        repo.catalogs.clear();
        p1.settings = new Settings(false, null, null, null, false);
        Answer off = service.deviceTemplates(dev(1), 7, null, null);
        assertEquals("P2_OFF", off.body().get("device_state"));
        assertEquals(List.of(), rows(off));
    }

    @Test
    void theDeviceReadRefusesAMalformedDeviceIdDaysLimitOrSourceWithAClosedCode() {
        freeze();
        assertEquals("DEVICE_ID_INVALID", service.deviceTemplates("../x", 7, null, null).refusal().code());
        assertEquals("DEVICE_ID_INVALID", service.deviceTemplates(null, 7, null, null).refusal().code());
        assertEquals("DAYS_INVALID", service.deviceTemplates(dev(1), 0, null, null).refusal().code());
        assertEquals("DAYS_INVALID", service.deviceTemplates(dev(1), 29, null, null).refusal().code());
        assertEquals("LIMIT_INVALID", service.deviceTemplates(dev(1), 7, null, 201).refusal().code());
        assertEquals("SOURCE_INVALID", service.deviceTemplates(dev(1), 7, "<script>", null).refusal().code());
    }
}
