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
import com.securityexpert.nexus.ui2.service.logdetect.LayerBEvaluator.VersionSegment;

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

    // ------------------------------------------------------------ expected windows after an event (30 minutes, PO 2026-11-30)

    /** A template whose whole observed span is {@code from .. to} on the test day. */
    private static TemplateDay spanDay(String id, double s, String marker, LocalDateTime from, LocalDateTime to) {
        return new TemplateDay(id, false, "kernel: <W> state", s, marker, 45, 12, from, to, List.of());
    }

    private static List<FindingRow> runShort(TemplateDay t, List<ExpectedWindow> windows) {
        return LayerBEvaluator.evaluate(withWindows(input(30, true, List.of(t), Set.of(), Map.of()), windows));
    }

    private static ExpectedWindow after(String device, ExpectedWindow.Kind kind, LocalDateTime event) {
        return ExpectedWindow.afterEvent(device, "ref-1", event, kind);
    }

    @Test
    void theWindowAfterAnEventLastsTheSettingFromTheEventAndThirtyMinutesByDefault() {
        assertEquals(Duration.ofMinutes(30), LayerBEvaluator.DEFAULT_EXPECTED_WINDOW_AFTER_EVENT);
        assertEquals(30, com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Tuning.DEFAULT_EXPECTED_WINDOW_MINUTES);
        ExpectedWindow sixty = ExpectedWindow.afterEvent("dev-tango", "ref-1", DAY.atTime(2, 0), ExpectedWindow.Kind.UPGRADE,
                Duration.ofMinutes(60));
        assertEquals(DAY.atTime(3, 0), sixty.end(), "the live setting is the length");
        ExpectedWindow w = after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0));
        assertEquals(DAY.atTime(2, 0), w.start());
        assertEquals(DAY.atTime(2, 30), w.end());
        assertEquals(ExpectedWindow.Kind.FAILOVER_RUN, window("dev-tango", "r", 1, 2).kind(), "the 4-argument form is the failover window");
    }

    @Test
    void aFindingInsideTheUpgradeWindowIsCappedAtInfoWithItsOwnReason() {
        FindingRow f = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 5), DAY.atTime(2, 25)),
                List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0)))), RARE);
        assertEquals("INFO", f.severity());
        assertEquals("B_EXPECTED_WINDOW_UPGRADE", f.severityRule());
        assertEquals(LayerBEvaluator.EXPECTED_WINDOW_UPGRADE_RULE, f.severityRule());
        assertTrue(f.labels().contains("EXPECTED_WINDOW"));
        assertTrue(f.layerB().kinds().contains("FLEET_RARE"), "the statistics are not touched");
        FindingRow p = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 5), DAY.atTime(2, 25)),
                List.of(after("dev-tango", ExpectedWindow.Kind.POLICY_INSTALL, DAY.atTime(2, 0)))), RARE);
        assertEquals("INFO", p.severity());
        assertEquals("B_EXPECTED_WINDOW_POLICY_INSTALL", p.severityRule());
        assertTrue(p.labels().contains("EXPECTED_WINDOW"));
    }

    @Test
    void aFindingThirtyOneMinutesAfterBeforeTheEventOrOnAnotherDeviceIsNotCapped() {
        // the window is 02:00 to 02:30: ends at 02:31 sticks out, starts at 01:59 sticks out, another device is not a member
        for (var span : List.of(new LocalDateTime[] {DAY.atTime(2, 10), DAY.atTime(2, 31)},
                new LocalDateTime[] {DAY.atTime(1, 59), DAY.atTime(2, 20)},
                new LocalDateTime[] {DAY.atTime(2, 31), DAY.atTime(2, 45)},
                new LocalDateTime[] {DAY.atTime(1, 0), DAY.atTime(1, 30)})) {
            FindingRow f = only(runShort(spanDay(RARE, 0.8, null, span[0], span[1]),
                    List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0)))), RARE);
            assertEquals("ATTENTION", f.severity(), span[0] + " " + span[1]);
            assertFalse(f.labels().contains("EXPECTED_WINDOW"));
        }
        FindingRow other = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 5), DAY.atTime(2, 25)),
                List.of(after("dev-partner", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0)))), RARE);
        assertEquals("ATTENTION", other.severity());
        assertFalse(other.labels().contains("EXPECTED_WINDOW"));
        // the last second is inside
        FindingRow edge = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 10), DAY.atTime(2, 30)),
                List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0)))), RARE);
        assertEquals("INFO", edge.severity());
    }

    private static ExpectedWindow after(String device, ExpectedWindow.Kind kind, LocalDateTime event, int minutes) {
        return ExpectedWindow.afterEvent(device, "ref-1", event, kind, Duration.ofMinutes(minutes));
    }

    @Test
    void theExpectedWindowSettingDecidesWhichFindingsAreCappedForAPolicyInstallAndAnUpgrade() {
        for (var kind : List.of(ExpectedWindow.Kind.POLICY_INSTALL, ExpectedWindow.Kind.UPGRADE)) {
            LocalDateTime event = DAY.atTime(2, 0);
            TemplateDay at25 = spanDay(RARE, 0.8, null, DAY.atTime(2, 25), DAY.atTime(2, 28));
            TemplateDay at40 = spanDay(RARE, 0.8, null, DAY.atTime(2, 40), DAY.atTime(2, 45));
            // the default of 30: 25 minutes after is capped INFO with the window label, 40 minutes after is a full finding
            FindingRow inside = only(runShort(at25, List.of(after("dev-tango", kind, event, 30))), RARE);
            assertEquals("INFO", inside.severity(), kind.name());
            assertEquals(kind.severityRule(), inside.severityRule());
            assertTrue(inside.labels().contains("EXPECTED_WINDOW"));
            FindingRow outside = only(runShort(at40, List.of(after("dev-tango", kind, event, 30))), RARE);
            assertEquals("ATTENTION", outside.severity(), kind.name());
            assertFalse(outside.labels().contains("EXPECTED_WINDOW"));
            // widened to 60 the later one is capped as well; narrowed to 20 the earlier one is not
            FindingRow widened = only(runShort(at40, List.of(after("dev-tango", kind, event, 60))), RARE);
            assertEquals("INFO", widened.severity(), kind.name());
            assertEquals(kind.severityRule(), widened.severityRule());
            assertTrue(widened.labels().contains("EXPECTED_WINDOW"));
            FindingRow narrowed = only(runShort(at25, List.of(after("dev-tango", kind, event, 20))), RARE);
            assertEquals("ATTENTION", narrowed.severity(), kind.name());
            assertFalse(narrowed.labels().contains("EXPECTED_WINDOW"));
        }
    }

    @Test
    void theEndOfTheWindowIsInclusiveAtEveryLengthOfTheSetting() {
        for (int minutes : new int[] {1, 30, 240}) {
            LocalDateTime event = DAY.atTime(2, 0);
            LocalDateTime end = event.plusMinutes(minutes);
            FindingRow atEnd = only(runShort(spanDay(RARE, 0.8, null, end.minusMinutes(1), end),
                    List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, event, minutes))), RARE);
            assertEquals("INFO", atEnd.severity(), "a span ending exactly at the end is inside, setting " + minutes);
            FindingRow pastEnd = only(runShort(spanDay(RARE, 0.8, null, end.minusMinutes(1), end.plusSeconds(1)),
                    List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, event, minutes))), RARE);
            assertEquals("ATTENTION", pastEnd.severity(), "a span one second past the end sticks out, setting " + minutes);
        }
    }

    @Test
    void aMarkerOfSAtLeast0Point8IsNeverCappedAtAnyLengthOfTheSettingAndAFailoverWindowIgnoresIt() {
        for (int minutes : new int[] {1, 30, 240}) {
            for (var kind : List.of(ExpectedWindow.Kind.UPGRADE, ExpectedWindow.Kind.POLICY_INSTALL)) {
                FindingRow f = only(runShort(spanDay(RARE, 0.8, "hw.edac.ce", DAY.atTime(2, 0), DAY.atTime(2, 1)),
                        List.of(after("dev-tango", kind, DAY.atTime(2, 0), minutes))), RARE);
                assertEquals("ATTENTION", f.severity(), kind + " " + minutes);
                assertFalse(f.labels().contains("EXPECTED_WINDOW"));
            }
        }
        // the failover-run window is the run's own start and end: the setting never lengthens or shortens it
        ExpectedWindow run = new ExpectedWindow("dev-tango", "run", DAY.atTime(2, 0), DAY.atTime(2, 10));
        assertEquals(DAY.atTime(2, 10), run.end());
        FindingRow later = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 20), DAY.atTime(2, 25)), List.of(run)), RARE);
        assertEquals("ATTENTION", later.severity(), "a finding after the run's end is not expected, whatever the setting");
        FindingRow during = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 2), DAY.atTime(2, 9)), List.of(run)), RARE);
        assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", during.severityRule());
    }

    @Test
    void anEventWindowOfNoLengthIsNoWindow() {
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", DAY.atTime(2, 0), ExpectedWindow.Kind.UPGRADE, Duration.ZERO));
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", DAY.atTime(2, 0), ExpectedWindow.Kind.UPGRADE,
                Duration.ofMinutes(-5)));
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", DAY.atTime(2, 0), ExpectedWindow.Kind.UPGRADE, null));
    }

    @Test
    void aMarkerOfSAtLeast0Point8IsNeverCappedByAnEventWindow() {
        for (var kind : List.of(ExpectedWindow.Kind.UPGRADE, ExpectedWindow.Kind.POLICY_INSTALL)) {
            FindingRow f = only(runShort(spanDay(RARE, 0.8, "hw.edac.ce", DAY.atTime(2, 5), DAY.atTime(2, 25)),
                    List.of(after("dev-tango", kind, DAY.atTime(2, 0)))), RARE);
            assertEquals("ATTENTION", f.severity());
            assertFalse(f.labels().contains("EXPECTED_WINDOW"));
        }
    }

    @Test
    void whenTwoKindsCoverOneFindingTheFailoverWindowWinsThenUpgradeThenPolicyInstall() {
        TemplateDay t = spanDay(RARE, 0.8, null, DAY.atTime(2, 5), DAY.atTime(2, 25));
        var failover = new ExpectedWindow("dev-tango", "run", DAY.atTime(1, 0), DAY.atTime(3, 0));
        var upgrade = after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0));
        var policy = after("dev-tango", ExpectedWindow.Kind.POLICY_INSTALL, DAY.atTime(2, 0));
        // any input order gives the same answer
        assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", only(runShort(t, List.of(policy, upgrade, failover)), RARE).severityRule());
        assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", only(runShort(t, List.of(failover, policy, upgrade)), RARE).severityRule());
        assertEquals("B_EXPECTED_WINDOW_UPGRADE", only(runShort(t, List.of(policy, upgrade)), RARE).severityRule());
        assertEquals("B_EXPECTED_WINDOW_UPGRADE", only(runShort(t, List.of(upgrade, policy)), RARE).severityRule());
        assertEquals("B_EXPECTED_WINDOW_POLICY_INSTALL", only(runShort(t, List.of(policy)), RARE).severityRule());
        // a window that does not cover the finding does not take part in the precedence
        var late = after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(5, 0));
        assertEquals("B_EXPECTED_WINDOW_POLICY_INSTALL", only(runShort(t, List.of(late, policy)), RARE).severityRule());
    }

    @Test
    void aNullOrUnreadableEventTimeGivesNoWindow() {
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", null, ExpectedWindow.Kind.UPGRADE));
        assertEquals(null, ExpectedWindow.afterEvent(null, "ref", DAY.atTime(2, 0), ExpectedWindow.Kind.UPGRADE));
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", DAY.atTime(2, 0), null));
        assertEquals(null, ExpectedWindow.afterEvent("dev-tango", "ref", DAY.atTime(2, 0), ExpectedWindow.Kind.FAILOVER_RUN),
                "a failover window is never built from an event time");
        // a window record with a missing time is skipped by the evaluator, never read as an open window
        var broken = new ExpectedWindow("dev-tango", "ref", null, null, ExpectedWindow.Kind.UPGRADE);
        FindingRow f = only(runShort(spanDay(RARE, 0.8, null, DAY.atTime(2, 5), DAY.atTime(2, 25)), List.of(broken)), RARE);
        assertEquals("ATTENTION", f.severity());
    }

    // ------------------------------------------------------------ upgrade novelty (design 6.4, PO 2026-11-30 B19)

    private static DayInput withSegment(DayInput in, VersionSegment segment) {
        return new DayInput(in.deviceId(), in.sourceKey(), in.day(), in.catalogVersion(), in.historyDays(), in.templates(),
                in.knownOnDevice(), in.baselineDays(), in.baselineFromCatalog(), in.baselines(), in.prevalence(),
                in.prevalenceFromCatalog(), in.deviceFirstSeen(), in.fleetFirstSeen(), in.dayFullyEvaluated(), in.coverageState(),
                in.spanStart(), in.spanEnd(), in.markersOff(), in.expectedWindows(), segment);
    }

    /** A learning segment of 3 days with a version cohort of 12 devices and {@code onVersion} of them carrying {@link #RARE}. */
    private static VersionSegment segment(int usableDays, int cohort, int onVersion) {
        return new VersionSegment("v-two|", usableDays, cohort, Map.of(RARE, onVersion));
    }

    private static List<FindingRow> novelty(TemplateDay t, VersionSegment segment, Map<String, Baseline> baselines) {
        return LayerBEvaluator.evaluate(withSegment(input(30, true, List.of(t), Set.of(), baselines), segment));
    }

    @Test
    void aTemplateNewAfterAnUpgradeAndCommonOnThatVersionIsUpgradeNoveltyAtInfo() {
        TemplateDay t = day(RARE, 0.5, null, 10, 2);
        FindingRow before = only(novelty(t, null, Map.of()), RARE);
        assertEquals("ATTENTION", before.severity());
        assertEquals(List.of("FLEET_RARE", "NEW_ON_DEVICE"), before.layerB().kinds());
        FindingRow f = only(novelty(t, segment(3, 12, 6), Map.of()), RARE);
        assertEquals(List.of("NEW_ON_DEVICE"), f.layerB().kinds());
        assertEquals("NEW_ON_DEVICE", f.kind());
        assertTrue(f.labels().contains("UPGRADE_NOVELTY"));
        assertEquals("INFO", f.severity());
        assertEquals("B_UPGRADE_NOVELTY", f.severityRule());
        assertEquals(LayerBEvaluator.UPGRADE_NOVELTY_RULE, f.severityRule());
        assertFalse(f.labels().contains("EXPECTED_WINDOW"));
    }

    @Test
    void aTemplateRareOnTheVersionCohortStaysFleetRareAttention() {
        TemplateDay t = day(RARE, 0.5, null, 10, 2);
        List<FindingRow> same = novelty(t, null, Map.of());
        assertEquals(same, novelty(t, segment(3, 12, 0), Map.of()), "0 of 12 on the version: rare, nothing changes");
        FindingRow f = only(novelty(t, segment(3, 12, 0), Map.of()), RARE);
        assertEquals("ATTENTION", f.severity());
        assertTrue(f.layerB().kinds().contains("FLEET_RARE"));
        assertFalse(f.labels().contains("UPGRADE_NOVELTY"));
    }

    @Test
    void aVersionCohortUnderTheMinimumOrASegmentThatIsNotLearningChangesNothing() {
        TemplateDay t = day(RARE, 0.5, null, 10, 2);
        List<FindingRow> today = novelty(t, null, Map.of());
        assertEquals(today, novelty(t, segment(3, LogSeverity.MIN_COHORT - 1, LogSeverity.MIN_COHORT - 1), Map.of()),
                "a version cohort of 9 gives no judgement");
        assertEquals(today, novelty(t, segment(LogSeverity.MIN_BASELINE_DAYS, 12, 6), Map.of()), "7 usable days: no longer learning");
        assertEquals(today, novelty(t, segment(20, 12, 6), Map.of()));
        assertEquals(today, novelty(t, new VersionSegment(null, 3, 12, Map.of(RARE, 6)), Map.of()), "no version key, no judgement");
    }

    @Test
    void aMarkerTemplateOfSAtLeast0Point8IsNotSoftenedByAnUpgrade() {
        TemplateDay t = day(RARE, 0.8, "hw.edac.ce", 10, 2);
        List<FindingRow> today = novelty(t, null, Map.of());
        assertEquals(today, novelty(t, segment(3, 12, 6), Map.of()));
        FindingRow f = only(novelty(t, segment(3, 12, 6), Map.of()), RARE);
        assertEquals("ATTENTION", f.severity());
        assertTrue(f.layerB().kinds().contains("FLEET_RARE"));
        assertFalse(f.labels().contains("UPGRADE_NOVELTY"));
        // a marker below 0.8 is softened like any other template
        FindingRow low = only(novelty(day(RARE, 0.7, "hw.edac.ce", 10, 2), segment(3, 12, 6), Map.of()), RARE);
        assertEquals("B_UPGRADE_NOVELTY", low.severityRule());
    }

    @Test
    void aRateSpikeOfAnUpgradeNoveltyTemplateStillStands() {
        Baseline b = new Baseline(RARE, 1, 0, 0.2, 20, "x", 0.5, null);
        TemplateDay t = day(RARE, 0.5, null, 500, 400);
        FindingRow before = only(novelty(t, null, Map.of(RARE, b)), RARE);
        assertEquals(List.of("FLEET_RARE", "RATE_SPIKE", "NEW_ON_DEVICE"), before.layerB().kinds());
        FindingRow f = only(novelty(t, segment(3, 12, 6), Map.of(RARE, b)), RARE);
        assertEquals(List.of("RATE_SPIKE", "NEW_ON_DEVICE"), f.layerB().kinds());
        assertEquals("RATE_SPIKE", f.kind());
        assertEquals("ATTENTION", f.severity());
        assertEquals("B_RATE_SPIKE_S_AT_LEAST_0_3", f.severityRule());
        assertTrue(f.labels().contains("UPGRADE_NOVELTY"), "the label is kind independent");
    }

    @Test
    void anExpectedWindowWinsTheLabelOverUpgradeNovelty() {
        TemplateDay t = spanDay(RARE, 0.5, null, DAY.atTime(2, 5), DAY.atTime(2, 25));
        DayInput in = withSegment(withWindows(input(30, true, List.of(t), Set.of(), Map.of()),
                List.of(after("dev-tango", ExpectedWindow.Kind.UPGRADE, DAY.atTime(2, 0)))), segment(3, 12, 6));
        FindingRow f = only(LayerBEvaluator.evaluate(in), RARE);
        assertTrue(f.labels().contains("EXPECTED_WINDOW"));
        assertFalse(f.labels().contains("UPGRADE_NOVELTY"));
        assertEquals("B_EXPECTED_WINDOW_UPGRADE", f.severityRule());
        assertTrue(f.layerB().kinds().contains("FLEET_RARE"), "the statistics are those without a segment");
    }

    @Test
    void aTemplateThatIsNotNewOnTheDeviceIsNeverUpgradeNovelty() {
        TemplateDay t = day(RARE, 0.5, null, 10, 2);
        DayInput in = withSegment(input(30, true, List.of(t), Set.of(RARE), Map.of()), segment(3, 12, 6));
        assertEquals(List.of(), LayerBEvaluator.evaluate(in), "known and unchanged: no finding, as before");
    }

    /** Two layer-B findings of one device: RARE from 02:00 to 02:05 and PANIC starting {@code secondsAfterFirstEnd} after 02:05. */
    private static DayInput twoTemplates(long secondsAfterFirstEnd) {
        LocalDateTime second = DAY.atTime(2, 5).plusSeconds(secondsAfterFirstEnd);
        return input(30, true, List.of(spanDay(RARE, 0.5, null, DAY.atTime(2, 0), DAY.atTime(2, 5)),
                spanDay(PANIC, 0.5, null, second, second.plusMinutes(5))), Set.of(), Map.of());
    }

    private static boolean oneIncident(List<FindingRow> rows) {
        assertEquals(2, rows.size());
        return only(rows, RARE).incidentGroup().equals(only(rows, PANIC).incidentGroup());
    }

    @Test
    void theIncidentGapIsTheSettingTwelveMinutesApartAreTwoIncidentsAtTenAndOneAtFifteen() {
        assertFalse(oneIncident(LayerBEvaluator.evaluate(twoTemplates(12 * 60), Duration.ofMinutes(10))),
                "today's behaviour: 12 minutes is more than the 10 minute gap");
        assertTrue(oneIncident(LayerBEvaluator.evaluate(twoTemplates(12 * 60), Duration.ofMinutes(15))));
        assertFalse(oneIncident(LayerBEvaluator.evaluate(twoTemplates(12 * 60))), "the one-argument form is the contract default of 10 minutes");
    }

    @Test
    void aGapOfExactlyTheSettingStaysOneIncidentAndOneSecondMoreSplitsIt() {
        // The boundary of the code: a finding starts a new incident only when its window starts AFTER the incident end plus the gap.
        assertTrue(oneIncident(LayerBEvaluator.evaluate(twoTemplates(10 * 60), Duration.ofMinutes(10))), "exactly the gap apart: one incident");
        assertFalse(oneIncident(LayerBEvaluator.evaluate(twoTemplates(10 * 60 + 1), Duration.ofMinutes(10))), "one second more: two incidents");
        assertFalse(oneIncident(LayerBEvaluator.evaluate(twoTemplates(10 * 60), Duration.ofMinutes(1))));
        assertTrue(oneIncident(LayerBEvaluator.evaluate(twoTemplates(10 * 60 + 1), Duration.ofMinutes(240))), "the widest setting of 240 minutes");
    }

    @Test
    void theSameInputIsRegroupedOnlyByTheEvaluationThatReceivesTheNewGap() {
        DayInput in = twoTemplates(12 * 60);
        var before = LayerBEvaluator.evaluate(in, Duration.ofMinutes(10));
        var after = LayerBEvaluator.evaluate(in, Duration.ofMinutes(15));
        assertFalse(oneIncident(before), "rows evaluated earlier keep their groups: grouping is a property of the evaluation, not of a stored setting");
        assertTrue(oneIncident(after));
        assertNotEquals(only(before, PANIC).incidentGroup(), only(after, PANIC).incidentGroup());
    }
}
