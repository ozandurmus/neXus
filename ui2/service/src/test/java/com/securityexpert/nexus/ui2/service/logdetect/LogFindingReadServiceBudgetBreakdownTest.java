package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Pointer;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * The budget card's breakdown (design section 6.2 item 2): per vendor, layer, kind, severity and day over a window of 7, 14
 * or 28 days, with the three existing counters and {@code within_budget} unchanged. The clock is pinned.
 */
class LogFindingReadServiceBudgetBreakdownTest {
    private static final Instant NOW = Instant.parse("2026-11-24T12:00:00Z");
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String TANGO = "FW-TANGO-04";
    private static final String SIERRA = "FW-SIERRA-06";
    private static final String JULIET = "FW-JULIET-06";
    private static final String BRAVO = "FW-BRAVO-02";
    private final InMemoryLogDetectionRepository repo = new InMemoryLogDetectionRepository();
    private final LogFindingReadService service = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC));
    private int seq = 0;

    private FindingRow finding(String device, String marker, String kind, String severity, LocalDate day, LayerB layerB) {
        String id = String.format("%032x", ++seq);
        return new FindingRow(id, device, "cp_messages", layerB == null ? "layer-a-severity" : "layer-b-statistics", "p1-1", kind, marker, "", day,
                day.atTime(1, 0), day.atTime(2, 0), severity, "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0, false, false,
                List.of(), "0123456789abcdef", "NOT_EVALUABLE", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1",
                "OPEN", null, null, NOW, NOW, layerB);
    }

    private FindingRow put(String device, String marker, String severity, LocalDate day) {
        return put(finding(device, marker, "MARKER", severity, day, null));
    }

    private FindingRow put(FindingRow f) {
        repo.findings.put(f.findingId(), f);
        return f;
    }

    private void layerB(String device, List<String> kinds, LocalDate day) {
        LayerB b = new LayerB("t1", "kernel: <*> link is down", "cat-1", "norm-v1", kinds, 0.5, 0.5, 40.0, null, null, null, null, null);
        put(finding(device, "tpl.cp_messages", kinds.get(0), "ATTENTION", day, b));
    }

    private void covered(String device) {
        repo.coverage.put(device, new CoverageRow(device, "cp_messages", "job-" + device, DAY, "EVALUATED", "R", 30));
    }

    /** Two Check Point devices, one Palo Alto device and one device with no devices row, over 28 days. */
    private void pool() {
        repo.vendors.put(TANGO, "check_point");
        repo.vendors.put(SIERRA, "check_point");
        repo.vendors.put(JULIET, "palo_alto");
        for (String d : List.of(TANGO, SIERRA, JULIET, BRAVO)) covered(d);
        for (int i = 0; i < 3; i++) put(TANGO, "hw.edac.ce", "ATTENTION", DAY);
        put(TANGO, "hw.mce", "CRITICAL", DAY.minusDays(3));
        put(TANGO, "hw.mce", "ATTENTION", DAY.minusDays(3));
        put(TANGO, "hw.edac.ce", "ATTENTION", DAY.minusDays(10));
        put(TANGO, "hw.edac.ce", "ATTENTION", DAY.minusDays(20));
        layerB(SIERRA, List.of("NEW_ON_DEVICE", "FLEET_RARE"), DAY);
        put(JULIET, "hw.edac.ce", "ATTENTION", DAY.minusDays(1));
        put(JULIET, "hw.edac.ce", "ATTENTION", DAY.minusDays(1));
        put(BRAVO, "hw.edac.ce", "ATTENTION", DAY);
        put(TANGO, "kern.oops", "INFO", DAY); // listed, never counted
        // an active suppression holds this one: it is not counted anywhere
        FindingRow held = put(TANGO, "hw.held", "ATTENTION", DAY);
        InMemoryLogSuppressionRepository store = new InMemoryLogSuppressionRepository();
        store.now = () -> NOW;
        store.vendors.putAll(repo.vendors);
        store.create("actor", new SuppressionRow("s1", "MARKER", "hw.held", "DEVICES", List.of(TANGO), null, null, "known", "actor",
                NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(5)), null, null, null));
        repo.suppressions = store;
        assertTrue(store.holds(held));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vendor(Map<String, Object> body, String vendor) {
        for (Object o : (List<Object>) body.get("by_vendor")) {
            Map<String, Object> m = (Map<String, Object>) o;
            if (vendor.equals(m.get("vendor"))) return m;
        }
        throw new AssertionError("no vendor " + vendor + " in " + body.get("by_vendor"));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> m(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private static List<String> vendorOrder(Map<String, Object> body) {
        return list(body.get("by_vendor")).stream().map(v -> (String) v.get("vendor")).toList();
    }

    @Test
    void theThreeExistingNumbersAndWithinBudgetAreTheSameForEveryWindow() {
        pool();
        for (int window : new int[] {7, 14, 28}) {
            var body = service.budget(window).body();
            assertEquals(28, body.get("window_days"), "the three counters always cover the four weeks");
            assertEquals(4, body.get("devices_with_coverage"));
            assertEquals(0, body.get("median_device_week"));
            assertEquals(5, body.get("p95_device_week"));
            assertEquals(5, body.get("max_fleet_day"));
            assertEquals(1, body.get("critical_total"));
            assertEquals(true, body.get("within_budget"), "median 0 <= 1, p95 5 <= 5, fleet day 5 <= 20");
            assertEquals(true, body.get("evaluable"));
            assertEquals(Map.of("median_device_week", 1, "p95_device_week", 5, "fleet_day", 20, "status", "PROVISIONAL", "source", "DEFAULT"), body.get("budget"));
        }
        assertEquals(service.budget().body().get("p95_device_week"), service.budget("28").body().get("p95_device_week"));
    }

    @Test
    void perVendorMedianP90AndMaximumPerDeviceDayAndWeekOverTwentyEightDays() {
        pool();
        var body = service.budget("28").body();
        assertEquals(28, body.get("breakdown_window_days"));
        assertEquals(11, body.get("breakdown_findings"));
        assertEquals(List.of("check_point", "palo_alto", "UNKNOWN"), vendorOrder(body));

        // Check Point: 2 devices x 28 days = 56 cells, five of them above 0 (3, 2, 1, 1, 1): median 0, p90 (51st of 56) 0, max 3.
        // Device-weeks: TANGO 0,1,1,5 and SIERRA 0,0,0,1: sorted 0,0,0,0,1,1,1,5: median 0, p90 (8th) 5, max 5.
        var cp = vendor(body, "check_point");
        assertEquals("Check Point", cp.get("label"));
        assertEquals("EVALUABLE", cp.get("state"));
        assertEquals(2, cp.get("devices_with_coverage"));
        assertEquals(8, cp.get("findings"));
        assertEquals(72.7, cp.get("share_percent"));
        assertEquals(Map.of("median", 0, "p90", 0, "max", 3), cp.get("per_device_day"));
        assertEquals(Map.of("median", 0, "p90", 5, "max", 5), cp.get("per_device_week"));

        var pa = vendor(body, "palo_alto");
        assertEquals("Palo Alto", pa.get("label"));
        assertEquals(1, pa.get("devices_with_coverage"));
        assertEquals(2, pa.get("findings"));
        assertEquals(18.2, pa.get("share_percent"));
        assertEquals(Map.of("median", 0, "p90", 0, "max", 2), pa.get("per_device_day"));
        assertEquals(Map.of("median", 0, "p90", 2, "max", 2), pa.get("per_device_week"));

        var unknown = vendor(body, "UNKNOWN");
        assertEquals("EVALUABLE", unknown.get("state"), "a device with no devices row is counted as UNKNOWN, never as a guessed vendor");
        assertEquals(1, unknown.get("findings"));
        assertEquals(9.1, unknown.get("share_percent"));
        assertEquals(Map.of("median", 0, "p90", 0, "max", 1), unknown.get("per_device_day"));
        assertEquals(Map.of("median", 0, "p90", 1, "max", 1), unknown.get("per_device_week"));
    }

    @Test
    void layerSeverityAndKindSplitCountATwoKindLayerBFindingOncePerKindAndOnceInTheTotals() {
        pool();
        var body = service.budget("28").body();
        var layers = list(body.get("by_layer"));
        assertEquals(List.of("A", "B", "C"), layers.stream().map(l -> l.get("layer")).toList());
        assertEquals(10, layers.get(0).get("findings"));
        assertEquals(1, layers.get(1).get("findings"), "one layer B finding, once, although it carries two kinds");
        // the pool's CE rows (45 lines on an unlabelled slot, device-local days) raise one DIMM card per device-day: five of them
        assertEquals("COUNTED", layers.get(2).get("state"));
        assertEquals(5, layers.get(2).get("findings"), "layer C counts derived cards, not findings");
        assertEquals(List.of(Map.of("card_id", "card.memory.dimm", "name", "DIMM memory errors", "severity", "ATTENTION", "cards", 5)),
                list(body.get("by_card")));

        var severity = list(body.get("by_severity"));
        assertEquals(1, severity.get(0).get("findings"));
        assertEquals("CRITICAL", severity.get(0).get("severity"));
        assertEquals(10, severity.get(1).get("findings"));

        var kinds = list(body.get("by_kind"));
        assertEquals(List.of("MARKER", "FLEET_RARE", "NEW_ON_DEVICE"), kinds.stream().map(k -> k.get("kind")).toList());
        assertEquals(List.of(10, 1, 1), kinds.stream().map(k -> k.get("findings")).toList());
        assertEquals("B", kinds.get(1).get("layer"));
        assertEquals(3, body.get("kinds_total"));
        assertNull(body.get("other_kinds"));
        assertEquals(12, kinds.stream().mapToInt(k -> (Integer) k.get("findings")).sum(), "kinds add up to more than the 11 findings");
        assertEquals(11, body.get("breakdown_findings"));
        assertTrue(body.get("by_kind_counts").toString().contains("once under each of its kinds"));
    }

    @Test
    void suppressedAndInfoFindingsAreNeverCounted() {
        pool();
        var body = service.budget("28").body();
        assertEquals(11, body.get("breakdown_findings"), "the held ATTENTION finding and the INFO finding are not in the 11");
        assertEquals(3, ((List<?>) body.get("by_kind")).size());
    }

    @Test
    void theWindowChoosesWhichDaysTheBreakdownCountsAndTheFleetDaySeries() {
        pool();
        var w7 = service.budget("7").body();
        assertEquals(7, w7.get("breakdown_window_days"));
        assertEquals(DAY.minusDays(6).toString(), w7.get("breakdown_since"));
        assertEquals(DAY.toString(), w7.get("breakdown_until"));
        assertEquals(9, w7.get("breakdown_findings"), "today, yesterday and three days ago only");
        assertEquals(7, list(w7.get("fleet_per_day")).size());
        assertEquals(DAY.minusDays(6).toString(), list(w7.get("fleet_per_day")).get(0).get("day"), "oldest first");
        assertEquals(DAY.toString(), list(w7.get("fleet_per_day")).get(6).get("day"));
        assertEquals(5, list(w7.get("fleet_per_day")).get(6).get("findings"));
        // Check Point in 7 days: one device-week each, TANGO 5 and SIERRA 1 -> sorted 1, 5: median 1, p90 5.
        assertEquals(Map.of("median", 1, "p90", 5, "max", 5), vendor(w7, "check_point").get("per_device_week"));

        var w14 = service.budget("14").body();
        assertEquals(14, w14.get("breakdown_window_days"));
        assertEquals(10, w14.get("breakdown_findings"), "the finding ten days ago is in, the one twenty days ago is not");
        assertEquals(14, list(w14.get("fleet_per_day")).size());

        var w28 = service.budget(null).body();
        assertEquals(28, w28.get("breakdown_window_days"), "no window means 28");
        assertEquals(28, list(w28.get("fleet_per_day")).size());
    }

    @Test
    void aWindowOutsideSevenFourteenOrTwentyEightIsARefusal() {
        for (String bad : new String[] {"5", "0", "-7", "29", "abc", "7.0", "1e1"}) {
            var answer = service.budget(bad);
            assertFalse(answer.isOk(), bad);
            assertEquals(400, answer.refusal().status(), bad);
            assertEquals("BUDGET_WINDOW_INVALID", answer.refusal().code(), bad);
        }
        assertEquals(400, service.budget(5).refusal().status());
        assertTrue(service.budget("14").isOk());
        assertTrue(service.budget(" 7 ").isOk());
        assertTrue(service.budget("").isOk(), "an empty parameter is no parameter");
    }

    @Test
    void aVendorWithNoCoverageIsNotEvaluableNeverZero() {
        repo.vendors.put(TANGO, "check_point");
        repo.vendors.put(JULIET, "palo_alto");
        covered(TANGO);
        put(TANGO, "hw.edac.ce", "ATTENTION", DAY);
        put(JULIET, "hw.edac.ce", "ATTENTION", DAY); // findings, but no device of this vendor has coverage
        var body = service.budget("28").body();
        var pa = vendor(body, "palo_alto");
        assertEquals("NOT_EVALUABLE", pa.get("state"));
        assertEquals(0, pa.get("devices_with_coverage"));
        assertNull(m(pa.get("per_device_day")).get("median"));
        assertNull(m(pa.get("per_device_week")).get("max"));
        assertEquals(1, pa.get("findings"), "the stored findings are still counted and shown");
        assertEquals("EVALUABLE", vendor(body, "check_point").get("state"));

        var empty = new LogFindingReadService(new InMemoryLogDetectionRepository(), Clock.fixed(NOW, ZoneOffset.UTC)).budget("28").body();
        assertEquals(List.of("check_point", "palo_alto"), vendorOrder(empty));
        assertEquals("NOT_EVALUABLE", vendor(empty, "check_point").get("state"));
        assertNull(vendor(empty, "check_point").get("share_percent"), "no findings at all: no share");
        assertEquals(false, empty.get("evaluable"));
        assertEquals(false, empty.get("within_budget"));
        assertEquals(List.of(), empty.get("days_over_budget"));
    }

    @Test
    void anotherVendorWordIsListedAfterTheTwoKnownVendorsAndBeforeUnknown() {
        repo.vendors.put(TANGO, "zeta_vendor");
        covered(TANGO);
        covered(BRAVO);
        put(TANGO, "hw.edac.ce", "ATTENTION", DAY);
        put(BRAVO, "hw.edac.ce", "ATTENTION", DAY);
        var body = service.budget("28").body();
        assertEquals(List.of("check_point", "palo_alto", "zeta_vendor", "UNKNOWN"), vendorOrder(body));
        assertEquals("zeta_vendor", vendor(body, "zeta_vendor").get("label"));
    }

    @Test
    void daysOverBudgetListsExactlyTheDaysAboveTheFleetDayBudget() {
        repo.vendors.put(TANGO, "check_point");
        covered(TANGO);
        for (int i = 0; i < 21; i++) put(TANGO, "hw.edac.ce", "ATTENTION", DAY.minusDays(2));
        for (int i = 0; i < 20; i++) put(TANGO, "hw.edac.ce", "ATTENTION", DAY.minusDays(5)); // exactly the budget: not over
        put(TANGO, "hw.edac.ce", "ATTENTION", DAY.minusDays(40)); // outside every window
        var body = service.budget("14").body();
        assertEquals(List.of(DAY.minusDays(2).toString()), body.get("days_over_budget"));
        var perDay = list(body.get("fleet_per_day"));
        assertEquals(true, perDay.get(11).get("over_budget"));
        assertEquals(21, perDay.get(11).get("findings"));
        assertEquals(false, perDay.get(8).get("over_budget"));
        assertEquals(20, perDay.get(8).get("findings"));
        assertEquals(21, body.get("max_fleet_day"));
        assertEquals(false, body.get("within_budget"));
        assertEquals(List.of(DAY.minusDays(2).toString()), service.budget("7").body().get("days_over_budget"));
    }

    @Test
    void theKindListShowsTheTenLargestAndSumsTheRestAsOtherKinds() {
        repo.vendors.put(TANGO, "check_point");
        covered(TANGO);
        for (int k = 1; k <= 12; k++) {
            for (int i = 0; i < k; i++) put(finding(TANGO, "m" + k, String.format("KIND_%02d", k), "ATTENTION", DAY.minusDays(i % 20), null));
        }
        var body = service.budget("28").body();
        var kinds = list(body.get("by_kind"));
        assertEquals(10, kinds.size());
        assertEquals("KIND_12", kinds.get(0).get("kind"));
        assertEquals("KIND_03", kinds.get(9).get("kind"));
        assertEquals(12, body.get("kinds_total"));
        var other = m(body.get("other_kinds"));
        assertEquals("other kinds (2)", other.get("label"));
        assertEquals(2, other.get("kinds"));
        assertEquals(3, other.get("findings"));
    }

    @Test
    void everyListSaysWhatItCounts() {
        pool();
        var body = service.budget("28").body();
        for (String key : List.of("by_vendor_counts", "by_layer_counts", "by_severity_counts", "by_kind_counts", "fleet_per_day_counts")) {
            assertTrue(body.get(key).toString().contains("findings of ATTENTION or higher (not suppressed)"), key);
        }
    }

    // ------------------------------------------------------------------ layer C: the derived scenario cards

    private FindingRow cardInput(String device, String marker, String token, long lines, int peak, LocalDate day) {
        String id = String.format("%032x", ++seq);
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, token, day, day.atTime(1, 0),
                day.atTime(3, 0), "ATTENTION", "WEIGHT_AT_LEAST_0_5", 0.8, "PROVISIONAL", lines, peak, 30, 0, 0, 0, 0, false, false,
                List.of(), "0123456789abcdef", "EVALUATED", List.of(new Pointer("c1", 1, 2)), "logmask-v8", "markers-p1-1", "p1-config-1",
                "OPEN", null, null, NOW, NOW, null);
    }

    /** Two DIMM device-days and one disk device-day when {@code lines} is 12; 9 CE lines raise no card, and neither does 2 peak. */
    private void seedCardInputs(InMemoryLogDetectionRepository r, long lines, int peak) {
        for (String d : List.of(TANGO, JULIET)) {
            r.coverage.put(d, new CoverageRow(d, "cp_messages", "job-" + d, DAY, "EVALUATED", "R", 30));
            r.vendors.put(d, "check_point");
        }
        for (FindingRow f : List.of(
                cardInput(TANGO, "hw.edac.ce", "DIMM_A1", lines, 2, DAY),
                cardInput(JULIET, "hw.edac.ce", "DIMM_B2", lines, 2, DAY.minusDays(1)),
                cardInput(TANGO, "io.error", "sda", 4, peak, DAY.minusDays(2)),
                // outside the 7-day window, inside 14
                cardInput(JULIET, "hw.edac.ce", "DIMM_B2", lines, 2, DAY.minusDays(10)))) {
            r.findings.put(f.findingId(), f);
        }
    }

    @Test
    void layerCCountsTheDerivedCardsPerCardIdAndSeverityOverTheWindow() {
        seedCardInputs(repo, 12, 3);
        var w7 = service.budget("7").body();
        var c = list(w7.get("by_layer")).get(2);
        assertEquals("C", c.get("layer"));
        assertEquals("COUNTED", c.get("state"));
        assertEquals(3, c.get("findings"), "two DIMM device-days and one disk device-day in the last 7 days");
        assertEquals(List.of(
                Map.of("card_id", "card.disk", "name", "Disk I/O errors or read-only filesystem", "severity", "ATTENTION", "cards", 1),
                Map.of("card_id", "card.memory.dimm", "name", "DIMM memory errors", "severity", "ATTENTION", "cards", 2)),
                list(w7.get("by_card")), "sorted by card id then severity");
        assertEquals(4, list(service.budget("14").body().get("by_layer")).get(2).get("findings"), "the DIMM card ten days ago is inside 14 days");
        var sentence = w7.get("by_layer_counts").toString();
        assertTrue(sentence.contains("layer C counts derived scenario cards"));
        assertTrue(sentence.contains("without a reboot or peer lookup"));
    }

    @Test
    void aSuppressedCardIsNotCounted() {
        seedCardInputs(repo, 12, 3);
        InMemoryLogSuppressionRepository store = new InMemoryLogSuppressionRepository();
        store.now = () -> NOW;
        store.vendors.putAll(repo.vendors);
        store.create("actor", new SuppressionRow("00000000-0000-0000-0000-0000000000c1", "MARKER", "card.memory.dimm", List.of(TANGO), "known slot",
                "actor", NOW.minus(Duration.ofDays(1)), NOW.plus(Duration.ofDays(5)), null, null, null));
        repo.suppressions = store;
        var withStore = new LogFindingReadService(repo, Clock.fixed(NOW, ZoneOffset.UTC), store).budget("7").body();
        assertEquals(2, list(withStore.get("by_layer")).get(2).get("findings"), "the TANGO DIMM card is held; JULIET's DIMM card and the disk card stay");
        assertEquals(List.of("card.disk", "card.memory.dimm"), list(withStore.get("by_card")).stream().map(e -> e.get("card_id")).toList());
        assertEquals(1, list(withStore.get("by_card")).get(1).get("cards"));
    }

    @Test
    void aWindowWithNoCardIsCountedAsZeroWithAnEmptyList() {
        repo.vendors.put(TANGO, "check_point");
        covered(TANGO);
        put(cardInput(TANGO, "hw.edac.ce", "DIMM_A1", 9, 1, DAY)); // 9 CE lines: below the threshold of 10
        var body = service.budget("28").body();
        var c = list(body.get("by_layer")).get(2);
        assertEquals("COUNTED", c.get("state"), "the read succeeded: 0 is a real count here");
        assertEquals(0, c.get("findings"));
        assertEquals(List.of(), body.get("by_card"));
    }

    @Test
    void aFailedReadIsUnknownWithNoNumberAndNoCardList() {
        InMemoryLogDetectionRepository failing = new InMemoryLogDetectionRepository() {
            @Override
            public List<FindingRow> findingsOfMarkers(java.util.Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
                throw new IllegalStateException("synthetic read failure");
            }
        };
        failing.vendors.put(TANGO, "check_point");
        failing.coverage.put(TANGO, new CoverageRow(TANGO, "cp_messages", "job-" + TANGO, DAY, "EVALUATED", "R", 30));
        var body = new LogFindingReadService(failing, Clock.fixed(NOW, ZoneOffset.UTC)).budget("28").body();
        var c = list(body.get("by_layer")).get(2);
        assertEquals("UNKNOWN", c.get("state"));
        assertNull(c.get("findings"), "UNKNOWN is never 0");
        assertFalse(body.containsKey("by_card"));
        assertEquals(true, body.get("evaluable"), "the three counters do not depend on the card read");
        assertEquals("COUNTED", list(body.get("by_layer")).get(0).get("state"));
    }

    @Test
    void reachingThePageBoundIsPartialAndSaysAtLeast() {
        InMemoryLogDetectionRepository full = new InMemoryLogDetectionRepository() {
            @Override
            public List<FindingRow> findingsOfMarkers(java.util.Collection<String> markerIds, LocalDate sinceDay, int limit, int offset) {
                FindingRow one = cardInput(TANGO, "io.error", "sda", 4, 3, DAY);
                return java.util.Collections.nCopies(limit, one);
            }
        };
        full.vendors.put(TANGO, "check_point");
        full.coverage.put(TANGO, new CoverageRow(TANGO, "cp_messages", "job-" + TANGO, DAY, "EVALUATED", "R", 30));
        var body = new LogFindingReadService(full, Clock.fixed(NOW, ZoneOffset.UTC)).budget("28").body();
        var c = list(body.get("by_layer")).get(2);
        assertEquals("PARTIAL", c.get("state"));
        assertEquals(1, c.get("findings"), "the cards counted so far: at least 1");
        assertEquals(1, list(body.get("by_card")).size());
        assertTrue(body.get("by_layer_counts").toString().contains("at least"));
    }

    @Test
    void theCardCountsChangeNoFindingTotalNoBudgetCounterAndNotWithinBudget() {
        InMemoryLogDetectionRepository withCards = new InMemoryLogDetectionRepository();
        InMemoryLogDetectionRepository noCards = new InMemoryLogDetectionRepository();
        seedCardInputs(withCards, 12, 3);
        seedCardInputs(noCards, 9, 2);
        var a = new LogFindingReadService(withCards, Clock.fixed(NOW, ZoneOffset.UTC)).budget("28").body();
        var b = new LogFindingReadService(noCards, Clock.fixed(NOW, ZoneOffset.UTC)).budget("28").body();
        assertEquals(0, list(b.get("by_layer")).get(2).get("findings"));
        assertEquals(4, list(a.get("by_layer")).get(2).get("findings"));
        for (String key : List.of("median_device_week", "p95_device_week", "max_fleet_day", "critical_total", "devices_with_coverage",
                "within_budget", "evaluable", "breakdown_findings", "by_vendor", "by_severity", "by_kind", "fleet_per_day", "days_over_budget",
                "budget")) {
            assertEquals(b.get(key), a.get(key), key);
        }
        assertEquals(list(b.get("by_layer")).subList(0, 2), list(a.get("by_layer")).subList(0, 2), "layers A and B read as before");
        assertEquals(4, a.get("breakdown_findings"), "the four stored findings, not the cards");
    }
}
