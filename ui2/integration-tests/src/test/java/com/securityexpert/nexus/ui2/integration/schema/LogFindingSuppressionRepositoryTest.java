package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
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
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingQuery;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogSuppressionRules;

/**
 * Suppression of a finding rule (V282, design section 7.3) on PostgreSQL: the SQL that derives a finding's reading from the
 * suppression row agrees with the pure rules; a suppression applies to a finding raised before it and one raised after it;
 * expiry and revoke change the next read at once, with no job; the table is audited with the reason redacted and is insert-only
 * but for the one revoke. Synthetic values only.
 */
class LogFindingSuppressionRepositoryTest {
    private static final LocalDate DAY = LocalDate.now();
    private static final String TEMPLATE = "t" + "0123456789abcdef0123456789abcde";
    private static final String OTHER_TEMPLATE = "t" + "fedcba9876543210fedcba987654321";

    private record Repos(JooqLogDetectionRepository findings, JooqLogTemplateRepository templates, JooqLogSuppressionRepository suppressions) {
        static Repos of(Ui2PostgresFixture fixture) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            return new Repos(new JooqLogDetectionRepository(tx), new JooqLogTemplateRepository(tx), new JooqLogSuppressionRepository(tx));
        }
    }

    private static String id(char c) {
        return String.valueOf(c).repeat(32);
    }

    private static FindingRow layerA(String id, String device, String marker, double weight) {
        return layerA(id, device, marker, weight, DAY);
    }

    private static FindingRow layerA(String id, String device, String marker, double weight, LocalDate day) {
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", day, day.atTime(0, 30), day.atTime(4, 54),
                weight >= 1.0 ? "CRITICAL" : "ATTENTION", weight >= 1.0 ? "WEIGHT_1" : "WEIGHT_AT_LEAST_0_5", weight, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0,
                false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null,
                null, null);
    }

    private static FindingRow layerB(String id, String device, String template) {
        LayerB b = new LayerB(template, "tpl <NUM> synthetic", "cat-1", "norm-1", List.of("NEW_ON_DEVICE"), 0.5, 0.5, 20, null, null, null, DAY, DAY);
        return new FindingRow(id, device, "cp_messages", "layer-b", "p2-1", "NEW_ON_DEVICE", "tpl." + template.substring(1, 9), "", DAY, DAY.atTime(1, 0), DAY.atTime(2, 0),
                "ATTENTION", "SCORE", 0.5, "PROVISIONAL", 5, 2, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(),
                "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null, null, null, b);
    }

    private static SuppressionRow row(String kind, String key, List<String> devices, Instant created, Instant expires) {
        return new SuppressionRow(UUID.randomUUID().toString(), kind, key, devices, "known noise, reviewed twice", "actor-synthetic", created, expires,
                null, null, null);
    }

    private static SuppressionRow marker(String key, List<String> devices, Duration fromNow) {
        Instant now = Instant.now();
        return row("MARKER", key, devices, now.minus(Duration.ofHours(1)), now.plus(fromNow));
    }

    private static String state(Repos r, String findingId) {
        return r.findings().finding(findingId).orElseThrow().reviewState();
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V282__log_finding_suppression.sql"));
            try (var db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                try (var st = db.createStatement()) {
                    st.execute(sql);
                    st.execute(sql);
                } finally {
                    db.rollback();
                    db.setAutoCommit(true);
                }
            }
        }
    }

    @Test
    void aSuppressionAppliesToAFindingRaisedBeforeItAndOneRaisedAfterIt() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_apply")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('b'), "FW-TANGO-04", "hw.mce", 0.8));
            r.findings().upsertFinding(layerA(id('c'), "FW-BRAVO-02", "hw.edac.ce", 0.8));
            assertEquals("OPEN", state(r, id('a')));

            r.suppressions().create("actor-synthetic", marker("hw.edac.ce", List.of("FW-TANGO-04"), Duration.ofDays(14)));

            assertEquals("SUPPRESSED", state(r, id('a')), "raised before the suppression: reads suppressed");
            assertEquals("OPEN", state(r, id('b')), "another marker");
            assertEquals("OPEN", state(r, id('c')), "another device");
            // a second finding of the same rule on the same device on the day before, raised after the suppression
            r.findings().upsertFinding(layerA(id('d'), "FW-TANGO-04", "hw.edac.ce", 0.8, DAY.minusDays(1)));
            assertEquals("SUPPRESSED", state(r, id('d')), "raised after the suppression: reads suppressed too");

            var suppressed = r.findings().findings(new FindingQuery(null, null, "SUPPRESSED", DAY.minusDays(1), 50));
            assertEquals(2, suppressed.size());
            var open = r.findings().findings(new FindingQuery(null, null, "OPEN", DAY.minusDays(1), 50));
            assertEquals(List.of(id('b'), id('c')), open.stream().map(FindingRow::findingId).sorted().toList());
            assertEquals(4, r.findings().findings(new FindingQuery(null, null, null, DAY.minusDays(1), 50)).size(), "nothing is dropped");
            // the budget counts open ATTENTION findings only: the two suppressed ones are out
            int counted = r.findings().attentionCounts(DAY.minusDays(1)).stream().mapToInt(b -> b.findings()).sum();
            assertEquals(2, counted);
        }
    }

    @Test
    void aTemplateSuppressionHoldsLayerBFindingsOfThatTemplateOnTheListedDevices() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_template")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.templates().upsertLayerBFinding(layerB(id('1'), "FW-TANGO-04", TEMPLATE));
            r.templates().upsertLayerBFinding(layerB(id('2'), "FW-TANGO-04", OTHER_TEMPLATE));
            r.templates().upsertLayerBFinding(layerB(id('3'), "FW-BRAVO-02", TEMPLATE));
            r.findings().upsertFinding(layerA(id('4'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            Instant now = Instant.now();
            r.suppressions().create("actor-synthetic", row("TEMPLATE", TEMPLATE, List.of("FW-TANGO-04"), now.minusSeconds(60), now.plus(Duration.ofDays(5))));
            assertEquals("SUPPRESSED", state(r, id('1')));
            assertEquals("OPEN", state(r, id('2')), "another template");
            assertEquals("OPEN", state(r, id('3')), "another device");
            assertEquals("OPEN", state(r, id('4')), "a template key never names a layer-A finding");
        }
    }

    @Test
    void expiryAndRevokeReopenTheReadingAtOnceWithNoJob() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_expiry")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('b'), "FW-TANGO-04", "hw.mce", 0.8));
            Instant now = Instant.now();
            // already expired when written (created 3 days ago, expired 1 day ago): never holds
            r.suppressions().create("actor-synthetic", row("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), now.minus(Duration.ofDays(3)),
                    now.minus(Duration.ofDays(1))));
            assertEquals("OPEN", state(r, id('a')), "an expired suppression holds nothing");
            // active, then revoked: the very next read is open
            var active = r.suppressions().create("actor-synthetic", marker("hw.mce", List.of("FW-TANGO-04"), Duration.ofDays(30)));
            assertEquals("SUPPRESSED", state(r, id('b')));
            var revoked = r.suppressions().revoke("actor-synthetic", active.suppressionId(), "no longer noise", Instant.now()).orElseThrow();
            assertEquals("REVOKED", revoked.state(Instant.now()));
            assertEquals("OPEN", state(r, id('b')), "revoked: the next read is open again");
            assertTrue(r.suppressions().revoke("actor-synthetic", active.suppressionId(), "again", Instant.now()).isEmpty(), "a revoke is once");
            assertEquals(List.of(), r.suppressions().list(false, Instant.now()), "no active suppression is left");
            assertEquals(2, r.suppressions().list(true, Instant.now()).size(), "with include expired: the expired and the revoked one");
        }
    }

    @Test
    void aWeightOneFindingIsNeverHeldEvenWithAForcedRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_weight_one")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ue", 1.0));
            r.suppressions().create("actor-synthetic", marker("hw.edac.ue", List.of("FW-TANGO-04"), Duration.ofDays(30)));
            assertEquals("OPEN", state(r, id('a')));
            assertEquals(1, r.findings().findings(new FindingQuery(null, null, "OPEN", DAY.minusDays(1), 10)).size());
            assertEquals(0, r.findings().findings(new FindingQuery(null, null, "SUPPRESSED", DAY.minusDays(1), 10)).size());
        }
    }

    @Test
    void aStoredSuppressedStateWithNoSuppressionBehindItReadsOpen() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_stored_state")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            try (Connection db = fixture.migrateConnection(); var st = db.createStatement()) {
                st.execute("update log_finding set review_state = 'SUPPRESSED' where finding_id = '" + id('a') + "'");
            }
            assertEquals("OPEN", state(r, id('a')), "a finding is never hidden for ever by a state that no suppression row backs");
        }
    }

    @Test
    void acknowledgeAndSuppressAreIndependentAndTheReferenceNamesBoth() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_ack")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('b'), "FW-TANGO-04", "hw.mce", 0.8));
            var s = r.suppressions().create("actor-synthetic", marker("hw.edac.ce", List.of("FW-TANGO-04"), Duration.ofDays(10)));
            assertEquals("SUPPRESSED", r.findings().acknowledge("actor-synthetic", id('a'), "seen").orElseThrow().reviewState(),
                    "acknowledged and suppressed reads suppressed");
            var refs = r.suppressions().referencesFor(List.of(id('a'), id('b')));
            assertEquals(1, refs.size());
            assertEquals(s.suppressionId(), refs.get(id('a')).suppressionId());
            assertTrue(refs.get(id('a')).acknowledged());
            assertEquals("known noise, reviewed twice", refs.get(id('a')).reason());
            r.suppressions().revoke("actor-synthetic", s.suppressionId(), "done", Instant.now());
            assertEquals("ACKNOWLEDGED", state(r, id('a')), "the acknowledgement was untouched by the suppression");
            assertEquals("ACKNOWLEDGED", r.findings().acknowledge("actor-synthetic", id('b'), null).orElseThrow().reviewState());
        }
    }

    /** The SQL and the pure rules decide the same for every combination of the matrix: rule kind, device, layer, weight and date. */
    @Test
    void theSqlReadingAgreesWithThePureRulesAcrossAMatrix() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_matrix")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            char[] ids = "0123456789abcdef".toCharArray();
            int i = 0;
            for (String device : List.of("FW-TANGO-04", "FW-BRAVO-02", "FW-JULIET-06")) {
                r.findings().upsertFinding(layerA(id(ids[i++]), device, "hw.edac.ce", 0.8));
                r.findings().upsertFinding(layerA(id(ids[i++]), device, "hw.edac.ue", 1.0));
                r.templates().upsertLayerBFinding(layerB(id(ids[i++]), device, TEMPLATE));
                r.templates().upsertLayerBFinding(layerB(id(ids[i++]), device, OTHER_TEMPLATE));
                if (i > 14) break;
            }
            Instant now = Instant.now();
            Duration day = Duration.ofDays(1);
            var rows = List.of(
                    row("MARKER", "hw.edac.ce", List.of("FW-TANGO-04", "FW-BRAVO-02"), now.minus(day), now.plus(day)),
                    row("MARKER", "hw.edac.ue", List.of("FW-TANGO-04", "FW-BRAVO-02", "FW-JULIET-06"), now.minus(day), now.plus(day)),
                    row("TEMPLATE", TEMPLATE, List.of("FW-JULIET-06"), now.minus(day), now.plus(day)),
                    row("TEMPLATE", OTHER_TEMPLATE, List.of("FW-TANGO-04"), now.minus(day).minus(day), now.minus(day)),
                    row("MARKER", "hw.mce", List.of("FW-TANGO-04"), now.minus(day), now.plus(day)));
            for (var s : rows) r.suppressions().create("actor-synthetic", s);
            var stored = r.suppressions().list(true, now);
            assertEquals(5, stored.size());
            int held = 0;
            for (FindingRow f : r.findings().findings(new FindingQuery(null, null, null, DAY.minusDays(1), 100))) {
                boolean expected = stored.stream().anyMatch(s -> LogSuppressionRules.holds(s, f, now));
                assertEquals(expected, "SUPPRESSED".equals(f.reviewState()), f.deviceId() + " " + f.markerId() + " layer-B=" + (f.layerB() != null));
                if (expected) held++;
            }
            assertEquals(3, held, "two marker findings and one template finding are held; the weight-one findings never are");
        }
    }

    @Test
    void theTableIsAuditedWithTheReasonRedactedAndInsertOnlyButForTheRevoke() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_audit")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            var s = r.suppressions().create("actor-synthetic", marker("hw.edac.ce", List.of("FW-TANGO-04"), Duration.ofDays(10)));
            r.suppressions().revoke("actor-synthetic", s.suppressionId(), "the reason it was revoked", Instant.now());
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                int inserts = 0;
                int updates = 0;
                try (ResultSet rs = st.executeQuery("select operation, action_id, after_state::text from audit_log "
                        + "where table_name = 'log_finding_suppression' order by 1")) {
                    while (rs.next()) {
                        String after = rs.getString(3);
                        assertFalse(after.contains("known noise"), "operator free text never reaches the audit log in clear");
                        assertFalse(after.contains("the reason it was revoked"));
                        if (rs.getString(1).equals("INSERT")) {
                            inserts++;
                            assertEquals("log_finding_suppress", rs.getString(2));
                        } else if (rs.getString(1).equals("UPDATE")) {
                            updates++;
                            assertEquals("log_finding_unsuppress", rs.getString(2));
                        }
                    }
                }
                assertEquals(1, inserts, "the creation is audited");
                assertEquals(1, updates, "the revoke is audited");
                // the guard: nothing but the one revoke may change a row, and nothing may delete it
                assertGuard(db, "update log_finding_suppression set reason = 'edited' where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "update log_finding_suppression set expires_at = expires_at + interval '1 day' where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "update log_finding_suppression set revoke_reason = 'again' where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "delete from log_finding_suppression where suppression_id = '" + s.suppressionId() + "'");
            }
            // the application role has no DELETE grant at all
            try (Connection app = fixture.appDataSource().getConnection(); var st = app.createStatement()) {
                var e = assertThrows(SQLException.class, () -> st.execute("delete from log_finding_suppression"));
                assertTrue(e.getMessage().contains("permission denied"), e.getMessage());
            }
        }
    }

    private static void assertGuard(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try (var st = db.createStatement()) {
            var e = assertThrows(SQLException.class, () -> st.execute(sql), sql);
            assertTrue(e.getMessage().contains("LOG_FINDING_SUPPRESSION_IMMUTABLE"), e.getMessage());
        } finally {
            db.rollback();
            db.setAutoCommit(true);
        }
    }

    @Test
    void theDatabaseHoldsTheBoundsOfASuppression() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_bounds")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            Instant now = Instant.now();
            List<String> twentyOne = new ArrayList<>();
            for (int i = 0; i < 21; i++) twentyOne.add("FW-TANGO-" + i);
            List<String> twenty = twentyOne.subList(0, 20);
            r.suppressions().create("a", row("MARKER", "hw.edac.ce", twenty, now, now.plus(Duration.ofDays(90))));
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", row("MARKER", "hw.edac.ce", twentyOne, now, now.plus(Duration.ofDays(5)))),
                    "21 devices");
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", row("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), now,
                    now.plus(Duration.ofDays(91)))), "91 days");
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", row("MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), now, now)),
                    "no expiry after creation");
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", row("MARKER", "hw.edac.ce", List.of(), now, now.plusSeconds(60))),
                    "no device");
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", row("TEMPLATE", "hw.edac.ce", List.of("FW-TANGO-04"), now,
                    now.plusSeconds(60))), "a template kind with a marker key");
            var empty = new SuppressionRow(UUID.randomUUID().toString(), "MARKER", "hw.edac.ce", List.of("FW-TANGO-04"), "", "a", now, now.plusSeconds(60),
                    null, null, null);
            assertThrows(RuntimeException.class, () -> r.suppressions().create("a", empty), "an empty reason");
            assertEquals(1, r.suppressions().list(true, now).size());
            assertEquals(Map.of(), r.suppressions().referencesFor(List.of()));
        }
    }
}
