package com.securityexpert.nexus.ui2.service.logdetect;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FailoverWindow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.service.logdetect.LayerBG1GoldenTest.Rig;

/**
 * Golden cases G2 to G4 of LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 10 for layer B and the window source of 4.6 that
 * this build reads (the failover run ledger): three failover runs Overwatch ran on a pair give EXPECTED_WINDOW findings on
 * both members inside them, and everything else on the same pair -- a burst outside any run, a burst that sticks out of a
 * run, and the same burst on a device that is not a member -- is left alone. Synthetic masked state only: the pair is
 * {@code FW-TANGO-04} and a partner, the third run has no end yet (it ends at the evaluation time).
 */
class LayerBExpectedWindowGoldenTest {
    private static final LocalDate DAY = LayerBG1GoldenTest.DAY;
    private static final String PARTNER = "dev-01";
    private static final String OUTSIDER = "dev-02";
    private static final String ALPHA = "clusterd[311]: state transition alpha complete";
    private static final String BRAVO = "clusterd[311]: state transition bravo complete";
    private static final String CHARLIE = "clusterd[311]: state transition charlie complete";
    private static final String DELTA = "clusterd[311]: state transition delta complete";
    private static final String ECHO = "clusterd[311]: state transition echo complete";

    private static Instant at(int hour, int minute) {
        return DAY.atTime(hour, minute).atZone(LogDetectionP2Service.DEVICE_ZONE).toInstant();
    }

    private static String dayText(String device, List<Burst> bursts) {
        StringBuilder sb = new StringBuilder();
        List<String[]> lines = new java.util.ArrayList<>();
        for (int h = 0; h < 24; h++) {
            LocalDateTime t = DAY.atTime(h, 5);
            lines.add(new String[] {t.toString(), LayerBTestPool.SSHD});
            lines.add(new String[] {t.plusMinutes(20).toString(), LayerBTestPool.CROND});
            if (device.equals(LayerBTestPool.TANGO)) lines.add(new String[] {t.plusMinutes(30).toString(), LayerBTestPool.ROUTED});
        }
        for (Burst burst : bursts) {
            for (int i = 0; i < 5; i++) lines.add(new String[] {burst.from().plusMinutes(4L * i).toString(), burst.text()});
        }
        lines.sort(Comparator.comparing(a -> a[0]));
        for (String[] l : lines) sb.append(LayerBTestPool.raw(LocalDateTime.parse(l[0]), l[1])).append('\n');
        return sb.toString();
    }

    /** Five lines of one text, four minutes apart. */
    private record Burst(LocalDateTime from, String text) {
    }

    private static Burst burst(int hour, int minute, String text) {
        return new Burst(DAY.atTime(hour, minute), text);
    }

    private static List<FindingRow> findings(Rig rig, String device) {
        return rig.p1.findings.values().stream().filter(f -> f.layerB() != null && f.deviceId().equals(device) && f.windowDay().equals(DAY))
                .sorted(Comparator.comparing(FindingRow::windowStart)).toList();
    }

    /** The finding of the burst that starts at this device-local time (the burst words are variable tokens in vocabulary form). */
    private static Optional<FindingRow> byStart(List<FindingRow> rows, int hour, int minute) {
        return rows.stream().filter(f -> f.windowStart().equals(DAY.atTime(hour, minute))).findFirst();
    }

    @Test
    void threeFailoverRunsLabelTheFindingsOfBothMembersInsideThemAndNothingElse(@TempDir Path dir) throws Exception {
        Rig rig = new Rig(dir);
        rig.storeTraining();
        var built = rig.catalogs().build(LayerBG1GoldenTest.ACTOR, LayerBG1GoldenTest.TRAIN_FROM,
                LayerBG1GoldenTest.TRAIN_FROM.plusDays(LayerBG1GoldenTest.TRAIN_DAYS - 1L), LogCatalogBuilder.Params.defaults());
        assertTrue(built.stored(), built.reason());
        assertTrue(rig.catalogs().freeze(LayerBG1GoldenTest.ACTOR, "cat-1").frozen());

        // G2, G3, G4: three runs of the pair (the third has no finished_at yet); both members are named by device id
        for (String member : List.of(LayerBTestPool.TANGO, PARTNER)) {
            rig.p1.failoverWindows.add(new FailoverWindow(member, "run-g2", at(2, 0), at(2, 30)));
            rig.p1.failoverWindows.add(new FailoverWindow(member, "run-g3", at(6, 0), at(6, 30)));
            rig.p1.failoverWindows.add(new FailoverWindow(member, "run-g4", at(10, 0), null));
        }
        // a run of some other pair that is not this one
        rig.p1.failoverWindows.add(new FailoverWindow("dev-03", "run-other", at(0, 0), at(23, 0)));

        // the bursts: one per run (inside), one at 14:00 outside any run, one straddling the end of run g3 (06:25 to 06:41)
        List<Burst> member = List.of(burst(2, 5, ALPHA), burst(6, 5, BRAVO), burst(10, 5, CHARLIE), burst(14, 0, DELTA), burst(6, 25, ECHO));
        rig.storeDay("day-tango", LayerBTestPool.TANGO, dayText(LayerBTestPool.TANGO, member), DAY);
        rig.storeDay("day-partner", PARTNER, dayText(PARTNER, member), DAY);
        // the same first burst on a device that is not a member of any run
        rig.storeDay("day-outsider", OUTSIDER, dayText(OUTSIDER, List.of(burst(2, 5, ALPHA))), DAY);

        Clock clock = Clock.fixed(at(10, 40), ZoneOffset.UTC);
        var service = new LogDetectionP2Service(rig.p1, rig.repo, rig.fixture.service(), rig.markers, rig.normaliser, rig.ids, rig.keyed,
                System::nanoTime, clock);
        var pass = service.runOnce(10, Duration.ofMinutes(5));
        assertTrue(pass.ran(), pass.reason());
        assertEquals(3, pass.chunksIndexed());

        for (String device : List.of(LayerBTestPool.TANGO, PARTNER)) {
            List<FindingRow> rows = findings(rig, device);
            for (int[] inside : new int[][] {{2, 5}, {6, 5}, {10, 5}}) { // alpha, bravo, charlie
                FindingRow f = byStart(rows, inside[0], inside[1]).orElseThrow(() -> new AssertionError(device + " " + inside[0] + " " + rows));
                assertEquals("INFO", f.severity(), device + " " + inside[0]);
                assertEquals("B_EXPECTED_WINDOW_FAILOVER_RUN", f.severityRule());
                assertTrue(f.labels().contains("EXPECTED_WINDOW"), f.labels().toString());
                assertTrue(f.layerB().kinds().contains("NEW_ON_DEVICE"), "the statistics are kept: " + f.layerB().kinds());
            }
            // a failover that Overwatch did not run is not labelled; nor is a burst that sticks out of a run
            for (int[] outside : new int[][] {{14, 0}, {6, 25}}) { // delta, echo
                FindingRow f = byStart(rows, outside[0], outside[1]).orElseThrow(() -> new AssertionError(device + " " + outside[0] + " " + rows));
                assertEquals("ATTENTION", f.severity(), device + " " + outside[0]);
                assertFalse(f.labels().contains("EXPECTED_WINDOW"), device + " " + outside[0]);
                assertFalse("B_EXPECTED_WINDOW_FAILOVER_RUN".equals(f.severityRule()));
            }
        }
        FindingRow outsider = byStart(findings(rig, OUTSIDER), 2, 5).orElseThrow();
        assertEquals("ATTENTION", outsider.severity(), "the run was of another pair: a device that is not a member is not labelled");
        assertFalse(outsider.labels().contains("EXPECTED_WINDOW"));
        assertTrue(rig.p1.findings.values().stream().filter(f -> f.labels().contains("EXPECTED_WINDOW"))
                .allMatch(f -> f.layerB() != null && "INFO".equals(f.severity())), "only layer-B rows are labelled, all at INFO");
    }

    @Test
    void aRunWhoseEndLiesBeforeItsStartLabelsNothing(@TempDir Path dir) throws Exception {
        Rig rig = new Rig(dir);
        rig.storeTraining();
        assertTrue(rig.catalogs().build(LayerBG1GoldenTest.ACTOR, LayerBG1GoldenTest.TRAIN_FROM,
                LayerBG1GoldenTest.TRAIN_FROM.plusDays(LayerBG1GoldenTest.TRAIN_DAYS - 1L), LogCatalogBuilder.Params.defaults()).stored());
        assertTrue(rig.catalogs().freeze(LayerBG1GoldenTest.ACTOR, "cat-1").frozen());
        rig.p1.failoverWindows.add(new FailoverWindow(PARTNER, "run-backwards", at(5, 0), at(4, 0)));
        rig.storeDay("day-partner", PARTNER, dayText(PARTNER, List.of(burst(4, 10, ALPHA))), DAY);
        var service = new LogDetectionP2Service(rig.p1, rig.repo, rig.fixture.service(), rig.markers, rig.normaliser, rig.ids, rig.keyed,
                System::nanoTime, Clock.fixed(at(23, 30), ZoneOffset.UTC));
        assertTrue(service.runOnce(10, Duration.ofMinutes(5)).ran());
        FindingRow f = byStart(findings(rig, PARTNER), 4, 10).orElseThrow();
        assertEquals("ATTENTION", f.severity());
        assertFalse(f.labels().contains("EXPECTED_WINDOW"));
    }
}
