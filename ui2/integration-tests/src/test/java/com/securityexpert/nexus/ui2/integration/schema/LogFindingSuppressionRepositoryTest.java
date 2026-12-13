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
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.CoverageRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingQuery;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;
import com.securityexpert.nexus.ui2.service.logdetect.LogSuppressionRules;

/**
 * Suppression of a finding rule (V282 and the cohort scope of V304, design section 7.3) on PostgreSQL: the SQL that derives a finding's reading from the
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

    // ------------------------------------------------------------------------------------------- the cohort scope (V304)

    private static SuppressionRow cohortRow(String key, String vendor, String source, Duration fromNow) {
        Instant now = Instant.now();
        return SuppressionRow.cohort(UUID.randomUUID().toString(), "MARKER", key, vendor, source, "known noise on the whole vendor",
                "actor-synthetic", now.minus(Duration.ofHours(1)), now.plus(fromNow), null, null, null);
    }

    private static FindingRow onSource(FindingRow f, String source) {
        return new FindingRow(f.findingId(), f.deviceId(), source, f.ruleId(), f.ruleVersion(), f.kind(), f.markerId(), f.keyToken(), f.windowDay(),
                f.windowStart(), f.windowEnd(), f.severity(), f.severityRule(), f.severityWeight(), f.provenance(), f.eventCount(), f.peakBucketCount(),
                f.historyDays(), f.baselineDays(), f.presenceDays(), f.cohortDevices(), f.prevalenceDevices(), f.chronic(), f.fleetBackground(), f.labels(),
                f.incidentGroup(), f.coverageState(), f.pointers(), f.maskingRuleSet(), f.markerListVersion(), f.configVersion(), f.reviewState(),
                f.reviewBy(), f.reviewAt(), f.firstRaisedAt(), f.updatedAt());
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

    @Test
    void theCohortMigrationRunsTwiceInOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_cohort_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V304__log_finding_suppression_cohort.sql"));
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
    void theCohortMigrationAppliesOnTopOfV282RowsWhichStayDevicesAndTheShapeIsChecked() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_cohort_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("287").load().migrate();
            String existing = UUID.randomUUID().toString();
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'log_finding_suppress', true)");
                st.execute("insert into log_finding_suppression(suppression_id, rule_kind, rule_key, device_ids, reason, created_by, created_at, expires_at) "
                        + "values ('" + existing + "', 'MARKER', 'hw.edac.ce', '{FW-TANGO-04,FW-JULIET-06}', 'older row', 'actor-synthetic', now(), now() + interval '10 days')");
                db.commit();
            }
            fixture.runFlyway();
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                try (ResultSet rs = st.executeQuery("select scope, cohort_vendor, cohort_source_key, cardinality(device_ids) from log_finding_suppression where suppression_id = '" + existing + "'")) {
                    assertTrue(rs.next());
                    assertEquals("DEVICES", rs.getString(1), "an existing row stays DEVICES");
                    assertEquals(null, rs.getString(2));
                    assertEquals(null, rs.getString(3));
                    assertEquals(2, rs.getInt(4));
                }
                String head = "insert into log_finding_suppression(suppression_id, rule_kind, rule_key, scope, device_ids, cohort_vendor, cohort_source_key, "
                        + "reason, created_by, created_at, expires_at) values ('" + UUID.randomUUID() + "', 'MARKER', 'hw.edac.ce', ";
                String tail = ", 'r', 'actor-synthetic', now(), now() + interval '5 days')";
                // a COHORT row with real device ids or without cohort words, a DEVICES row with cohort words or the placeholder, and
                // malformed cohort words are refused
                assertShape(db, head + "'COHORT', '{FW-TANGO-04}', 'check_point', 'cp_messages'" + tail);
                assertShape(db, head + "'COHORT', '{*}', null, null" + tail);
                assertShape(db, head + "'COHORT', '{*}', 'Check Point', 'cp_messages'" + tail);
                assertShape(db, head + "'COHORT', '{*}', 'check_point', 'cp messages'" + tail);
                assertShape(db, head + "'DEVICES', '{FW-TANGO-04}', 'check_point', 'cp_messages'" + tail);
                assertShape(db, head + "'DEVICES', '{*}', null, null" + tail);
                assertShape(db, head + "'WORLD', '{*}', 'check_point', 'cp_messages'" + tail);
                // the well-formed ones are accepted
                db.setAutoCommit(false);
                st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'log_finding_suppress', true)");
                st.execute(head + "'COHORT', '{*}', 'check_point', 'cp_messages'" + tail);
                st.execute(head.replace(head.substring(head.indexOf('\'') + 1, head.indexOf('\'') + 37), UUID.randomUUID().toString())
                        + "'DEVICES', '{FW-TANGO-04}', null, null" + tail);
                db.rollback();
                db.setAutoCommit(true);
            }
        }
    }

    private static void assertShape(Connection db, String sql) throws SQLException {
        db.setAutoCommit(false);
        try (var st = db.createStatement()) {
            st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), set_config('app.action_id', 'log_finding_suppress', true)");
            var e = assertThrows(SQLException.class, () -> st.execute(sql), sql);
            assertTrue(e.getMessage().contains("log_finding_suppression_scope_shape") || e.getMessage().contains("scope_check"), e.getMessage());
        } finally {
            db.rollback();
            db.setAutoCommit(true);
        }
    }

    @Test
    void aCohortSuppressionHoldsSameVendorSameSourceFindingsAndTheSqlAgreesWithThePureRules() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_cohort_matrix")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            try (var db = fixture.migrateConnection()) {
                device(db, "FW-TANGO-04", "check_point");
                device(db, "FW-JULIET-06", "check_point");
                device(db, "FW-BRAVO-02", "palo_alto");
                // FW-ECHO-09 has no devices row: no stored vendor
            }
            var vendors = Map.of("FW-TANGO-04", "check_point", "FW-JULIET-06", "check_point", "FW-BRAVO-02", "palo_alto");
            for (String d : List.of("FW-TANGO-04", "FW-JULIET-06", "FW-BRAVO-02")) {
                r.findings().upsertCoverage(new CoverageRow(d, "cp_messages", "job-" + d, DAY, "EVALUATED", "WINDOW_EVALUATED", 30));
            }
            r.findings().upsertFinding(layerA(id('1'), "FW-TANGO-04", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('2'), "FW-JULIET-06", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('3'), "FW-BRAVO-02", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(layerA(id('4'), "FW-ECHO-09", "hw.edac.ce", 0.8));
            r.findings().upsertFinding(onSource(layerA(id('5'), "FW-TANGO-04", "hw.edac.ce", 0.8, DAY.minusDays(1)), "pan_system"));
            r.findings().upsertFinding(layerA(id('6'), "FW-TANGO-04", "hw.mce", 0.8));
            r.findings().upsertFinding(layerA(id('7'), "FW-TANGO-04", "hw.edac.ue", 1.0));
            r.templates().upsertLayerBFinding(layerB(id('8'), "FW-JULIET-06", TEMPLATE));

            assertEquals(2, r.suppressions().cohortDevices("check_point", "cp_messages"));
            assertEquals(1, r.suppressions().cohortDevices("palo_alto", "cp_messages"));
            assertEquals(0, r.suppressions().cohortDevices("check_point", "pan_system"), "no coverage of that source");
            assertEquals(0, r.suppressions().cohortDevices("fortinet", "cp_messages"));
            assertEquals(Map.of("check_point", 2, "palo_alto", 1), r.suppressions().cohortVendors("cp_messages"),
                    "one grouped read: each stored vendor of the source with its distinct devices");
            assertTrue(r.suppressions().cohortVendors("pan_system").isEmpty(), "no coverage of that source");
            assertEquals("check_point", r.suppressions().deviceVendor("FW-TANGO-04").orElseThrow());
            assertTrue(r.suppressions().deviceVendor("FW-ECHO-09").isEmpty());

            var cohortMarker = r.suppressions().create("actor-synthetic", cohortRow("hw.edac.ce", "check_point", "cp_messages", Duration.ofDays(14)));
            assertEquals("COHORT", cohortMarker.scope());
            assertEquals(List.of(), cohortMarker.deviceIds());
            assertEquals("check_point", cohortMarker.cohortVendor());
            Instant now = Instant.now();
            r.suppressions().create("actor-synthetic", SuppressionRow.cohort(UUID.randomUUID().toString(), "MARKER", "hw.edac.ue", "check_point", "cp_messages",
                    "forced weight-one row", "actor-synthetic", now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(3)), null, null, null));
            r.suppressions().create("actor-synthetic", SuppressionRow.cohort(UUID.randomUUID().toString(), "TEMPLATE", TEMPLATE, "check_point", "cp_messages",
                    "template noise", "actor-synthetic", now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(3)), null, null, null));

            assertEquals("SUPPRESSED", state(r, id('1')));
            assertEquals("SUPPRESSED", state(r, id('2')), "another device of the cohort");
            assertEquals("OPEN", state(r, id('3')), "another vendor");
            assertEquals("OPEN", state(r, id('4')), "no stored vendor: the finding stays visible");
            assertEquals("OPEN", state(r, id('5')), "another source");
            assertEquals("OPEN", state(r, id('6')), "another rule");
            assertEquals("OPEN", state(r, id('7')), "a weight-one marker is never held, even by a forced cohort row");
            assertEquals("SUPPRESSED", state(r, id('8')), "a template cohort suppression holds a layer-B finding");
            // a device that joins the cohort later is covered at the next read
            try (var db = fixture.migrateConnection()) {
                device(db, "FW-NOVEMBER-11", "check_point");
            }
            r.findings().upsertFinding(layerA(id('9'), "FW-NOVEMBER-11", "hw.edac.ce", 0.8));
            assertEquals("SUPPRESSED", state(r, id('9')), "a device that joins later is covered too");
            assertEquals(9, r.findings().findings(new FindingQuery(null, null, null, DAY.minusDays(1), 100)).size(), "findings are still created and counted");

            var stored = r.suppressions().list(true, now);
            assertEquals(3, stored.size());
            var allVendors = new java.util.HashMap<>(vendors);
            allVendors.put("FW-NOVEMBER-11", "check_point");
            for (FindingRow f : r.findings().findings(new FindingQuery(null, null, null, DAY.minusDays(1), 100))) {
                boolean expected = stored.stream().anyMatch(s -> LogSuppressionRules.holds(s, f, allVendors.get(f.deviceId()), now));
                assertEquals(expected, "SUPPRESSED".equals(f.reviewState()), f.deviceId() + " " + f.markerId() + " " + f.sourceKey());
            }
            var refs = r.suppressions().referencesFor(List.of(id('1'), id('3')));
            assertEquals(1, refs.size());
            assertEquals(cohortMarker.suppressionId(), refs.get(id('1')).suppressionId());
            // read-back of the list carries the scope
            assertTrue(stored.stream().allMatch(SuppressionRow::isCohort));
        }
    }

    @Test
    void aCohortSuppressionIsAuditedAndGuardedLikeADeviceOne() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_suppression_cohort_audit")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            var s = r.suppressions().create("actor-synthetic", cohortRow("hw.edac.ce", "check_point", "cp_messages", Duration.ofDays(10)));
            r.suppressions().revoke("actor-synthetic", s.suppressionId(), "the reason it was revoked", Instant.now());
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                int rows = 0;
                try (ResultSet rs = st.executeQuery("select operation, action_id, after_state::text from audit_log where table_name = 'log_finding_suppression' order by 1")) {
                    while (rs.next()) {
                        rows++;
                        assertFalse(rs.getString(3).contains("known noise"), "operator free text never reaches the audit log in clear");
                    }
                }
                assertEquals(2, rows, "the creation and the revoke are audited");
                assertGuard(db, "update log_finding_suppression set cohort_vendor = 'palo_alto' where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "update log_finding_suppression set cohort_source_key = 'pan_system' where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "update log_finding_suppression set scope = 'DEVICES', cohort_vendor = null, cohort_source_key = null, device_ids = '{FW-TANGO-04}' "
                        + "where suppression_id = '" + s.suppressionId() + "'");
                assertGuard(db, "delete from log_finding_suppression where suppression_id = '" + s.suppressionId() + "'");
            }
        }
    }
}
