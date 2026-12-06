package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.Breakdown;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.BreakdownKind;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.BreakdownTotal;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * The budget breakdown query against PostgreSQL: it joins {@code devices} for the vendor (a device with no row reads
 * UNKNOWN), counts a layer B finding once per kind and once in the totals, and never counts a suppressed finding.
 */
class LogBudgetBreakdownRepositoryTest {
    private static final LocalDate DAY = LocalDate.now();
    private static final String TEMPLATE = "t" + "0123456789abcdef0123456789abcde";

    private static String id(char c) {
        return String.valueOf(c).repeat(32);
    }

    private static FindingRow layerA(String id, String device, String marker, boolean critical, LocalDate day) {
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", day, day.atTime(0, 30), day.atTime(4, 54),
                critical ? "CRITICAL" : "ATTENTION", critical ? "WEIGHT_1" : "WEIGHT_AT_LEAST_0_5", critical ? 1.0 : 0.8, "PROVISIONAL", 45, 10, 1, 0, 0, 0,
                0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null,
                null, null);
    }

    private static FindingRow layerB(String id, String device, List<String> kinds, String severity) {
        LayerB b = new LayerB(TEMPLATE, "tpl <NUM> synthetic", "cat-1", "norm-1", kinds, 0.5, 0.5, 20, null, null, null, DAY, DAY);
        return new FindingRow(id, device, "cp_messages", "layer-b", "p2-1", kinds.get(0), "tpl.01234567", "", DAY, DAY.atTime(1, 0), DAY.atTime(2, 0),
                severity, "SCORE", 0.5, "PROVISIONAL", 5, 2, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(),
                "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null, null, null, b);
    }

    private static void device(Connection db, String id, String vendor) throws SQLException {
        String credential = com.securityexpert.nexus.ui2.integration.support.Ui2Rows.insertCredentialReference(db);
        db.setAutoCommit(false);
        try (var st = db.createStatement()) {
            st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'device_seed_by_test', true)");
            st.execute(com.securityexpert.nexus.ui2.integration.support.Ui2Rows.insertDeviceSql(id, credential, "ENROLLED")
                    .replace("'harness-vendor'", "'" + vendor + "'"));
            db.commit();
        } finally {
            db.setAutoCommit(true);
        }
    }

    private static int total(Breakdown b, String vendor, String layer, String severity) {
        return b.totals().stream().filter(t -> t.vendor().equals(vendor) && t.layer().equals(layer) && t.severity().equals(severity))
                .mapToInt(BreakdownTotal::findings).sum();
    }

    private static int kind(Breakdown b, String vendor, String kind) {
        return b.kinds().stream().filter(k -> k.vendor().equals(vendor) && k.kind().equals(kind)).mapToInt(BreakdownKind::findings).sum();
    }

    @Test
    void theBreakdownJoinsTheVendorCountsKindsOnceEachAndSkipsSuppressedFindings() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_budget_breakdown")) {
            fixture.runFlyway();
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            var findings = new JooqLogDetectionRepository(tx);
            var templates = new JooqLogTemplateRepository(tx);
            var suppressions = new JooqLogSuppressionRepository(tx);
            try (var db = fixture.migrateConnection()) {
                device(db, "FW-TANGO-04", "check_point");
                device(db, "FW-JULIET-06", "palo_alto");
                // FW-ECHO-09 has no devices row: its vendor is UNKNOWN, never a guess
            }
            findings.upsertFinding(layerA(id('1'), "FW-TANGO-04", "hw.edac.ce", false, DAY));
            findings.upsertFinding(layerA(id('2'), "FW-TANGO-04", "hw.mce", true, DAY));
            findings.upsertFinding(layerA(id('3'), "FW-TANGO-04", "hw.edac.ce", false, DAY.minusDays(2)));
            findings.upsertFinding(layerA(id('4'), "FW-JULIET-06", "hw.edac.ce", false, DAY));
            findings.upsertFinding(layerA(id('5'), "FW-ECHO-09", "hw.edac.ce", false, DAY));
            findings.upsertFinding(layerA(id('6'), "FW-TANGO-04", "hw.edac.ce", false, DAY.minusDays(40))); // outside the window
            templates.upsertLayerBFinding(layerB(id('7'), "FW-TANGO-04", List.of("NEW_ON_DEVICE", "FLEET_RARE"), "ATTENTION"));
            templates.upsertLayerBFinding(layerB(id('8'), "FW-JULIET-06", List.of("RATE_SPIKE"), "ATTENTION"));

            Breakdown b = findings.attentionBreakdown(DAY.minusDays(27));
            assertEquals(7, b.totals().stream().mapToInt(BreakdownTotal::findings).sum(), "seven findings, each once, in the totals");
            assertEquals(2, total(b, "check_point", "A", "ATTENTION"), "the finding 40 days back is outside the window");
            assertEquals(1, total(b, "check_point", "A", "CRITICAL"));
            assertEquals(1, total(b, "check_point", "B", "ATTENTION"), "a two-kind layer B finding is one finding in the totals");
            assertEquals(1, total(b, "palo_alto", "A", "ATTENTION"));
            assertEquals(1, total(b, "palo_alto", "B", "ATTENTION"));
            assertEquals(1, total(b, "UNKNOWN", "A", "ATTENTION"), "a device with no devices row is UNKNOWN");
            assertEquals(0, b.totals().stream().filter(t -> t.vendor().equals("check_point") && t.day().isBefore(DAY.minusDays(27))).count());

            assertEquals(3, kind(b, "check_point", "MARKER"));
            assertEquals(1, kind(b, "check_point", "NEW_ON_DEVICE"), "once under each kind it carries");
            assertEquals(1, kind(b, "check_point", "FLEET_RARE"));
            assertEquals(1, kind(b, "palo_alto", "RATE_SPIKE"));
            assertEquals(0, kind(b, "palo_alto", "NEW_ON_DEVICE"));
            assertEquals(8, b.kinds().stream().mapToInt(BreakdownKind::findings).sum(), "seven findings, the two-kind layer B finding counted under both of its kinds");

            // the three existing budget numbers read the same findings
            int old = findings.attentionCounts(DAY.minusDays(27)).stream().mapToInt(r -> r.findings()).sum();
            assertEquals(old, b.totals().stream().mapToInt(BreakdownTotal::findings).sum(), "the breakdown and the old counters agree on the total");

            assertEquals(Map.of("FW-TANGO-04", "check_point", "FW-JULIET-06", "palo_alto"),
                    findings.deviceVendors(List.of("FW-TANGO-04", "FW-JULIET-06", "FW-ECHO-09", "bad id;")));

            Instant now = Instant.now();
            suppressions.create("actor-synthetic", new SuppressionRow(UUID.randomUUID().toString(), "MARKER", "hw.mce", "DEVICES",
                    List.of("FW-TANGO-04"), null, null, "known noise, reviewed twice", "actor-synthetic", now.minus(Duration.ofHours(1)),
                    now.plus(Duration.ofDays(5)), null, null, null));
            Breakdown held = findings.attentionBreakdown(DAY.minusDays(27));
            // a layer A finding of weight 1.0 is never held, whatever a row says (design 7.3): the CRITICAL one stays
            assertEquals(1, total(held, "check_point", "A", "CRITICAL"));
            suppressions.create("actor-synthetic", new SuppressionRow(UUID.randomUUID().toString(), "MARKER", "hw.edac.ce", "DEVICES",
                    List.of("FW-TANGO-04"), null, null, "known noise, reviewed twice", "actor-synthetic", now.minus(Duration.ofHours(1)),
                    now.plus(Duration.ofDays(5)), null, null, null));
            Breakdown held2 = findings.attentionBreakdown(DAY.minusDays(27));
            assertEquals(0, total(held2, "check_point", "A", "ATTENTION"), "the suppressed findings are not counted");
            assertEquals(1, kind(held2, "check_point", "MARKER"), "only the never-held CRITICAL layer A finding is left under MARKER");
            assertEquals(1, total(held2, "check_point", "B", "ATTENTION"), "a marker suppression never holds the layer B finding");
        }
    }
}
