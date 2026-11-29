package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.Baseline;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.DayInput;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.ExpectedWindow;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.Prevalence;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.TemplateDay;

/** Layer-B kinds, gates and severity (design 4.3, 7.1, 7.4) as a pure function. Synthetic template ids only. */
class LayerBEvaluatorTest {
    private static final LocalDate DAY = LocalDate.of(2026, 11, 24);
    private static final String COMMON = "t" + "1".repeat(31);
    private static final String RARE = "t" + "2".repeat(31);
    private static final String PANIC = "t" + "3".repeat(31);
    private static final String PERIODIC = "t" + "4".repeat(31);

    private static TemplateDay day(String id, double s, String marker, long lines, int peak) {
        LocalDateTime t = DAY.atTime(2, 0);
        return new TemplateDay(id, false, "kernel: <W> state", s, marker, lines, peak, t, t.plusHours(4), List.of());
    }

    private static DayInput input(int history, boolean fullyEvaluated, List<TemplateDay> templates, Set<String> known,
            Map<String, Baseline> baselines) {
        Map<String, Prevalence> prevalence = Map.of(COMMON, new Prevalence(57, 40), RARE, new Prevalence(57, 1),
                PANIC, new Prevalence(57, 0), PERIODIC, new Prevalence(57, 50));
        return new DayInput("dev-tango", "cp_messages", DAY, "cat-1", history, templates, known, 20, false, baselines, prevalence,
                false, Map.of(), Map.of(), fullyEvaluated, fullyEvaluated ? "EVALUATED" : "GAP", DAY.atTime(0, 0), DAY.atTime(23, 0),
                false);
    }

    private static FindingRow only(List<FindingRow> rows, String id) {
        return rows.stream().filter(f -> f.layerB().templateId().equals(id)).findFirst().orElseThrow(() -> new AssertionError(id));
    }

    @Test
    void aStatisticalFindingIsNeverCriticalEvenForAnSOneTemplate() {
        // a new, fleet-rare, spiking kern.panic-weight template: every kind holds, S = 1.0
        var rows = LayerBEvaluator.evaluate(input(30, true, List.of(day(PANIC, 1.0, "kern.panic", 400, 300)), Set.of(),
                Map.of()));
        FindingRow f = only(rows, PANIC);
        assertEquals("ATTENTION", f.severity());
        assertEquals(List.of("FLEET_RARE", "RATE_SPIKE", "NEW_ON_DEVICE"), f.layerB().kinds());
        assertEquals("FLEET_RARE", f.kind());
        assertEquals("B", f.layerB() == null ? "A" : "B");
        assertEquals(100.0, f.layerB().score(), 1e-9);
        String[] floored = LayerBEvaluator.floor(new String[] {"CRITICAL", "ANY"});
        assertEquals("ATTENTION", floored[0]);
        assertEquals("B_STATISTICAL_FLOOR", floored[1]);
    }

    @Test
    void aWindowWithAGapGivesNoRateOrSilenceFindingButNoveltyStillCounts() {
        Baseline periodic = new Baseline(PERIODIC, 1, 0, 1.0, 20, "crond: job <NUM> started", 0.3, null);
        Baseline common = new Baseline(COMMON, 1, 0, 1.0, 20, "x", 0.3, null);
        List<TemplateDay> templates = List.of(day(COMMON, 0.5, null, 500, 400), day(RARE, 0.8, "hw.edac.ce", 45, 12));
        var gap = LayerBEvaluator.evaluate(input(30, false, templates, Set.of(COMMON, PERIODIC), Map.of(COMMON, common, PERIODIC, periodic)));
        assertTrue(gap.stream().noneMatch(f -> f.layerB().kinds().contains("RATE_SPIKE") || f.layerB().kinds().contains("SILENCE")));
        assertEquals("GAP", only(gap, RARE).coverageState());
        assertTrue(only(gap, RARE).layerB().kinds().contains("NEW_ON_DEVICE"));
        assertTrue(only(gap, RARE).layerB().z() == null, "no rate judgement without full coverage");
        var full = LayerBEvaluator.evaluate(input(30, true, templates, Set.of(COMMON, PERIODIC), Map.of(COMMON, common, PERIODIC, periodic)));
        assertTrue(only(full, COMMON).layerB().kinds().contains("RATE_SPIKE"));
        assertEquals("ATTENTION", only(full, COMMON).severity());
        FindingRow silence = only(full, PERIODIC);
        assertEquals("SILENCE", silence.kind());
        assertEquals("INFO", silence.severity(), "not classed as periodic health output in catalog v1");
        assertEquals(0, silence.eventCount());
        assertTrue(silence.labels().contains("HA_ROLE_UNKNOWN"));
    }

    @Test
    void underSevenDaysNothingIsRaisedAndBelowFourteenOnlyNoveltyAndRarity() {
        List<TemplateDay> templates = List.of(day(COMMON, 0.5, null, 500, 400), day(RARE, 0.8, "hw.edac.ce", 45, 12));
        Map<String, Baseline> base = Map.of(COMMON, new Baseline(COMMON, 1, 0, 1.0, 5, "x", 0.5, null));
        assertTrue(LayerBEvaluator.evaluate(input(6, true, templates, Set.of(COMMON), base)).isEmpty());
        var learning = LayerBEvaluator.evaluate(input(10, true, templates, Set.of(COMMON), base));
        assertEquals(1, learning.size(), "the known common template's spike waits for the baseline");
        assertEquals(RARE, learning.get(0).layerB().templateId());
        assertTrue(learning.get(0).labels().contains("BASELINE_LEARNING"));
        assertEquals(3, LayerBEvaluator.evaluate(input(14, true, templates, Set.of(COMMON), base)).size() + 1,
                "from 14 days: the spike and the novelty (no periodic template here)");
    }

    @Test
    void novelFleetCommonTemplatesAreInfoAndLowWeightIsInfo() {
        var rows = LayerBEvaluator.evaluate(input(30, true, List.of(day(COMMON, 0.5, null, 3, 1), day(RARE, 0.15, null, 1, 1)),
                Set.of(), Map.of()));
        assertEquals("INFO", only(rows, COMMON).severity());
        assertEquals("B_NEW_ON_DEVICE_FLEET_COMMON", only(rows, COMMON).severityRule());
        assertEquals("INFO", only(rows, RARE).severity());
        assertEquals("B_WEIGHT_BELOW_0_3", only(rows, RARE).severityRule());
    }

    @Test
    void theSameInputGivesTheSameFindingsInTheSameOrder() {
        List<TemplateDay> templates = List.of(day(RARE, 0.8, "hw.edac.ce", 45, 12), day(COMMON, 0.5, null, 3, 1));
        var a = LayerBEvaluator.evaluate(input(30, true, templates, Set.of(), Map.of()));
        var b = LayerBEvaluator.evaluate(input(30, true, List.of(templates.get(1), templates.get(0)), Set.of(), Map.of()));
        assertEquals(a, b);
        assertEquals(RARE, a.get(0).layerB().templateId(), "highest score first");
        assertNotEquals(a.get(0).findingId(), a.get(1).findingId());
        assertTrue(a.get(0).findingId().matches("[0-9a-f]{32}"));
        assertEquals("tpl.cp_messages", a.get(0).markerId());
        assertEquals(RARE, a.get(0).keyToken());
    }

    @Test
    void markersOffWeighsMarkerTemplatesAtTheDefault() {
        assertEquals(0.3, LayerBEvaluator.weight(0.8, "hw.edac.ce", true), 1e-9);
        assertEquals(0.8, LayerBEvaluator.weight(0.8, "hw.edac.ce", false), 1e-9);
        assertEquals(0.5, LayerBEvaluator.weight(0.5, null, true), 1e-9);
        assertFalse(LayerBEvaluator.weight(0.0, null, false) < 0.05);
    }

    // ------------------------------------------------------------ expected windows (design 4.6, failover run ledger)

    private static DayInput withWindows(DayInput in, List<ExpectedWindow> windows) {
        return new DayInput(in.deviceId(), in.sourceKey(), in.day(), in.catalogVersion(), in.historyDays(), in.templates(),
                in.knownOnDevice(), in.baselineDays(), in.baselineFromCatalog(), in.baselines(), in.prevalence(),
                in.prevalenceFromCatalog(), in.deviceFirstSeen(), in.fleetFirstSeen(), in.dayFullyEvaluated(), in.coverageState(),
                in.spanStart(), in.spanEnd(), in.markersOff(), windows);
    }

    private static ExpectedWindow window(String device, String run, int fromHour, int toHour) {
        return new ExpectedWindow(device, run, DAY.atTime(fromHour, 0), DAY.atTime(toHour, 0));
    }

    /** The day-templates of these tests span 02:00 to 06:00. */
    private static List<FindingRow> run(List<TemplateDay> templates, List<ExpectedWindow> windows) {
        return LayerBEvaluator.evaluate(withWindows(input(30, true, templates, Set.of(), Map.of()), windows));
    }

    @Test
    void aFindingInsideTheFailoverRunOfAMemberIsLabelledAndCappedAtInfoWithTheRuleAsTheReason() {
        var rows = run(List.of(day(RARE, 0.8, null, 45, 12)), List.of(window("dev-tango", "run-g2", 1, 7)));
        FindingRow f = only(rows, RARE);
        assertEquals("INFO", f.severity());
        assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", f.severityRule());
        assertEquals(LayerBEvaluator.EXPECTED_WINDOW_RULE, f.severityRule());
        assertTrue(f.labels().contains("EXPECTED_WINDOW"), f.labels().toString());
        // the same input without the ledger row: ATTENTION and no label
        FindingRow plain = only(run(List.of(day(RARE, 0.8, null, 45, 12)), List.of()), RARE);
        assertEquals(plain.layerB().kinds(), f.layerB().kinds(), "the statistics are not touched, only the severity");
        assertTrue(f.layerB().kinds().contains("FLEET_RARE"));
        assertEquals("ATTENTION", plain.severity());
        assertEquals("B_FLEET_RARE_S_AT_LEAST_0_3", plain.severityRule());
        assertFalse(plain.labels().contains("EXPECTED_WINDOW"));
        assertEquals(plain.layerB().score(), f.layerB().score(), 1e-12, "ordering score is unchanged");
    }

    @Test
    void theWholeObservedSpanMustLieInsideTheWindowAndTheBoundsCount() {
        List<TemplateDay> templates = List.of(day(RARE, 0.8, null, 45, 12)); // 02:00 .. 06:00
        for (var w : List.of(window("dev-tango", "r", 3, 7), window("dev-tango", "r", 1, 5), window("dev-tango", "r", 3, 5))) {
            FindingRow f = only(run(templates, List.of(w)), RARE);
            assertEquals("ATTENTION", f.severity(), "a finding that sticks out of the window on either side is not labelled");
            assertFalse(f.labels().contains("EXPECTED_WINDOW"));
        }
        FindingRow exact = only(run(templates, List.of(window("dev-tango", "r", 2, 6))), RARE);
        assertEquals("INFO", exact.severity(), "start and end on the window bounds are inside (no margin)");
        assertEquals(Duration.ZERO, LayerBEvaluator.EXPECTED_WINDOW_MARGIN);
        // one second outside is outside: no margin
        var in = withWindows(input(30, true, templates, Set.of(), Map.of()),
                List.of(new ExpectedWindow("dev-tango", "r", DAY.atTime(2, 0).plusSeconds(1), DAY.atTime(6, 0))));
        assertEquals("ATTENTION", only(LayerBEvaluator.evaluate(in), RARE).severity());
    }

    @Test
    void anotherDeviceOrAnUnnamedMemberOrNoLedgerRowGivesNoLabel() {
        List<TemplateDay> templates = List.of(day(RARE, 0.8, null, 45, 12));
        for (var windows : List.of(
                List.of(window("dev-partner", "run-g3", 0, 23)),
                List.of(new ExpectedWindow(null, "run-g3", DAY.atTime(0, 0), DAY.atTime(23, 0))),
                List.of(new ExpectedWindow("DEV-TANGO", "run-g3", DAY.atTime(0, 0), DAY.atTime(23, 0))),
                List.<ExpectedWindow>of())) {
            FindingRow f = only(run(templates, windows), RARE);
            assertEquals("ATTENTION", f.severity(), windows.toString());
            assertFalse(f.labels().contains("EXPECTED_WINDOW"));
        }
    }

    @Test
    void anAlreadyInfoFindingStaysInfoAndGetsTheLabelWhileAHardwareMarkerOfSAtLeast0Point8IsNeverCapped() {
        var windows = List.of(window("dev-tango", "run-g4", 0, 23));
        FindingRow low = only(run(List.of(day(COMMON, 0.15, null, 1, 1)), windows), COMMON);
        assertEquals("INFO", low.severity());
        assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", low.severityRule());
        assertTrue(low.labels().contains("EXPECTED_WINDOW"));
        // a hardware marker template of S 0.8 or more keeps its severity: a DIMM does not fail because of a failover
        FindingRow marker = only(run(List.of(day(RARE, 0.8, "hw.edac.ce", 45, 12)), windows), RARE);
        assertEquals("ATTENTION", marker.severity());
        assertFalse(marker.labels().contains("EXPECTED_WINDOW"));
        FindingRow panic = only(run(List.of(day(PANIC, 1.0, "kern.panic", 400, 300)), windows), PANIC);
        assertEquals("ATTENTION", panic.severity());
        assertFalse(panic.labels().contains("EXPECTED_WINDOW"));
        // a marker template below 0.8 is a statistical finding like any other
        FindingRow mild = only(run(List.of(day(RARE, 0.5, "hw.some", 45, 12)), windows), RARE);
        assertEquals("INFO", mild.severity());
        assertTrue(mild.labels().contains("EXPECTED_WINDOW"));
    }

    @Test
    void aSilenceFindingSpansTheWholeObservedDayAndIsOnlyLabelledByAWindowThatCoversIt() {
        Baseline periodic = new Baseline(PERIODIC, 1, 0, 1.0, 20, "crond: job <NUM> started", 0.3, null);
        DayInput base = input(30, true, List.of(day(COMMON, 0.5, null, 3, 1)), Set.of(COMMON, PERIODIC), Map.of(PERIODIC, periodic));
        assertEquals("INFO", only(LayerBEvaluator.evaluate(base), PERIODIC).severity());
        FindingRow shortWindow = only(LayerBEvaluator.evaluate(withWindows(base, List.of(window("dev-tango", "r", 1, 7)))), PERIODIC);
        assertFalse(shortWindow.labels().contains("EXPECTED_WINDOW"), "00:00 to 23:00 does not lie inside 01:00 to 07:00");
        FindingRow wide = only(LayerBEvaluator.evaluate(withWindows(base, List.of(window("dev-tango", "r", 0, 23)))), PERIODIC);
        assertTrue(wide.labels().contains("EXPECTED_WINDOW"));
    }
}
