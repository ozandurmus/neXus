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
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogDetectionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogReviewSampleRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogSuppressionRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.FindingRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogDetectionRepository.LayerB;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.Candidate;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.ItemRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.LabelOutcome;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogReviewSampleRepository.SampleRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogSuppressionRepository.SuppressionRow;

/**
 * The review sample tables of V331 (design section 6.2 item 5) on PostgreSQL: the migration applies twice in one rolled-back
 * transaction, the pool carries the ordering key and leaves out suppressed findings and other periods, the sample and its items
 * are insert-only, a label is one of four words with one row per (sample, finding, labeller) and changes only under its own
 * labeller, a third labeller is refused, and the audit log holds no labeller or log text in clear. Synthetic values only.
 */
class LogReviewSampleRepositoryTest {
    private static final LocalDate DAY = LocalDate.parse("2026-12-01");
    private static final String TEMPLATE = "t" + "0123456789abcdef0123456789abcde";

    private record Repos(JooqLogDetectionRepository findings, JooqLogTemplateRepository templates, JooqLogSuppressionRepository suppressions,
            JooqLogReviewSampleRepository samples) {
        static Repos of(Ui2PostgresFixture fixture) {
            var tx = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
            return new Repos(new JooqLogDetectionRepository(tx), new JooqLogTemplateRepository(tx), new JooqLogSuppressionRepository(tx),
                    new JooqLogReviewSampleRepository(tx));
        }
    }

    private static String id(char c) {
        return String.valueOf(c).repeat(32);
    }

    private static FindingRow layerA(String id, String device, String marker, double weight, LocalDate day) {
        return new FindingRow(id, device, "cp_messages", "layer-a-severity", "p1-1", "MARKER", marker, "", day, day.atTime(0, 30), day.atTime(4, 54),
                weight >= 1.0 ? "CRITICAL" : "ATTENTION", weight >= 1.0 ? "WEIGHT_1" : "WEIGHT_AT_LEAST_0_5", weight, "PROVISIONAL", 45, 10, 1, 0, 0, 0, 0,
                false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(), "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null,
                null, null);
    }

    private static FindingRow layerB(String id, String device, String template, double score) {
        LayerB b = new LayerB(template, "tpl <NUM> synthetic", "cat-1", "norm-1", List.of("NEW_ON_DEVICE"), 0.5, 0.5, score, null, null, null, DAY, DAY);
        return new FindingRow(id, device, "cp_messages", "layer-b", "p2-1", "NEW_ON_DEVICE", "tpl." + template.substring(1, 9), "", DAY, DAY.atTime(1, 0), DAY.atTime(2, 0),
                "ATTENTION", "SCORE", 0.5, "PROVISIONAL", 5, 2, 1, 0, 0, 0, 0, false, false, List.of(), "0123456789abcdef", "EVALUATED", List.of(),
                "logmask-v8", "markers-p1-2", "p1-config-1", "OPEN", null, null, null, null, b);
    }

    private static SampleRow sample(String sampleId, int poolSize, int itemCount) {
        return new SampleRow(sampleId, DAY.minusDays(27), DAY, 42L, "LAYER_B_SCORE_OR_LAYER_A_SEVERITY_WEIGHT_X100", poolSize,
                "ignored-by-the-insert", Instant.now(), itemCount, null);
    }

    private static List<ItemRow> items() {
        return List.of(new ItemRow(id('a'), "TOP_DECILE", 1, 100.0), new ItemRow(id('b'), "RANDOM", 1, 50.0),
                new ItemRow(id('c'), "BOTTOM_HALF", 1, 5.0));
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_review_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(Ui2PostgresFixture.migrationDirectory().resolve("V331__log_review_sample.sql"));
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
    void thePoolCarriesTheOrderingKeyAndLeavesOutSuppressedFindingsAndOtherPeriods() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_review_pool")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            r.findings().upsertFinding(layerA(id('a'), "FW-TANGO-04", "hw.edac.ce", 1.0, DAY));
            r.findings().upsertFinding(layerA(id('b'), "FW-TANGO-04", "hw.mce", 0.8, DAY));
            r.templates().upsertLayerBFinding(layerB(id('c'), "FW-BRAVO-02", TEMPLATE, 37.25));
            r.findings().upsertFinding(layerA(id('d'), "FW-JULIET-06", "hw.edac.ce", 0.6, DAY.minusDays(40)));
            Instant now = Instant.now();
            // suppress the hw.mce marker on FW-TANGO-04: finding b is held
            r.suppressions().create("actor-synthetic", new SuppressionRow(UUID.randomUUID().toString(), "MARKER", "hw.mce",
                    List.of("FW-TANGO-04"), "known noise", "actor-synthetic", now.minus(Duration.ofHours(1)), now.plus(Duration.ofDays(5)), null, null, null));
            Map<String, Candidate> pool = r.samples().pool(DAY.minusDays(27), DAY).stream().collect(Collectors.toMap(Candidate::findingId, c -> c));
            assertEquals(java.util.Set.of(id('a'), id('c')), pool.keySet(), "the suppressed finding and the other period are out");
            assertEquals(100.0, pool.get(id('a')).keyValue(), 0.001, "layer A: severity weight x 100");
            assertEquals("A", pool.get(id('a')).layer());
            assertEquals("CRITICAL", pool.get(id('a')).severity());
            assertEquals(37.25, pool.get(id('c')).keyValue(), 0.001, "layer B: the score");
            assertEquals("B", pool.get(id('c')).layer());
            assertEquals(List.of(), r.samples().pool(DAY.plusDays(1), DAY.plusDays(2)));
        }
    }

    @Test
    void aSampleIsStoredWithItsItemsAndIsInsertOnly() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_review_store")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            String sampleId = UUID.randomUUID().toString();
            var stored = r.samples().create("actor-po", sample(sampleId, 3, 3), items());
            assertEquals(3, stored.itemCount());
            assertEquals("actor-po", stored.createdBy(), "the creator is the authenticated actor, not the row's own text");
            assertEquals(DAY, stored.periodTo());
            assertEquals(List.of("TOP_DECILE", "RANDOM", "BOTTOM_HALF"), r.samples().items(sampleId).stream().map(ItemRow::stratum).toList());
            assertEquals(sampleId, r.samples().list(10).get(0).sampleId());
            assertTrue(r.samples().find(sampleId).isPresent());
            try (var db = fixture.migrateConnection()) {
                assertGuard(db, "update log_review_sample set seed = 1 where sample_id = '" + sampleId + "'", "LOG_REVIEW_SAMPLE_IMMUTABLE");
                assertGuard(db, "delete from log_review_sample where sample_id = '" + sampleId + "'", "LOG_REVIEW_SAMPLE_IMMUTABLE");
                assertGuard(db, "update log_review_sample_item set stratum = 'RANDOM' where sample_id = '" + sampleId + "'", "LOG_REVIEW_SAMPLE_IMMUTABLE");
                assertGuard(db, "delete from log_review_sample_item where sample_id = '" + sampleId + "'", "LOG_REVIEW_SAMPLE_IMMUTABLE");
            }
            // the checks: more items than the pool, a stratum outside the three, a rank twice, a period that is not ordered
            assertThrows(RuntimeException.class, () -> r.samples().create("actor-po", sample(UUID.randomUUID().toString(), 2, 3), items()), "items above the pool");
            assertThrows(RuntimeException.class, () -> r.samples().create("actor-po", sample(UUID.randomUUID().toString(), 9, 1),
                    List.of(new ItemRow(id('a'), "MIDDLE", 1, 1.0))), "a stratum outside the three");
            assertThrows(RuntimeException.class, () -> r.samples().create("actor-po", sample(UUID.randomUUID().toString(), 9, 2),
                    List.of(new ItemRow(id('a'), "RANDOM", 1, 1.0), new ItemRow(id('b'), "RANDOM", 1, 2.0))), "the same rank twice");
            assertEquals(1, r.samples().list(10).size(), "a failed draw leaves nothing behind");
            // the application role has no DELETE grant
            try (Connection app = fixture.appDataSource().getConnection(); var st = app.createStatement()) {
                var e = assertThrows(SQLException.class, () -> st.execute("delete from log_review_label"));
                assertTrue(e.getMessage().contains("permission denied"), e.getMessage());
            }
        }
    }

    @Test
    void aLabelIsOneWordPerLabellerChangesOnlyUnderItsOwnLabellerAndAThirdLabellerIsRefused() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_review_label")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            String s = UUID.randomUUID().toString();
            r.samples().create("actor-po", sample(s, 3, 3), items());
            assertEquals(LabelOutcome.CREATED, r.samples().putLabel("actor-po", s, id('a'), "ACTIONABLE", Instant.now()));
            assertEquals(LabelOutcome.UNCHANGED, r.samples().putLabel("actor-po", s, id('a'), "ACTIONABLE", Instant.now()));
            assertEquals(LabelOutcome.CHANGED, r.samples().putLabel("actor-po", s, id('a'), "NOISE", Instant.now()));
            assertEquals(LabelOutcome.CREATED, r.samples().putLabel("actor-agent", s, id('a'), "ACTIONABLE", Instant.now()));
            assertEquals(LabelOutcome.NOT_IN_SAMPLE, r.samples().putLabel("actor-po", s, id('z'), "NOISE", Instant.now()));
            assertEquals(LabelOutcome.LABELLERS_FULL, r.samples().putLabel("actor-third", s, id('b'), "NOISE", Instant.now()));
            var labels = r.samples().labels(s);
            assertEquals(2, labels.size(), "one row per labeller on the item");
            assertEquals("NOISE", labels.stream().filter(l -> l.labeller().equals("actor-po")).findFirst().orElseThrow().label());
            assertEquals("ACTIONABLE", labels.stream().filter(l -> l.labeller().equals("actor-agent")).findFirst().orElseThrow().label());
            // an already labelling actor may keep labelling other items
            assertEquals(LabelOutcome.CREATED, r.samples().putLabel("actor-agent", s, id('b'), "INFORMATIVE", Instant.now()));

            try (Connection app = fixture.appDataSource().getConnection()) {
                // the database itself: one label row per (sample, finding, labeller), four words only, no note column
                try (var st = app.createStatement()) {
                    st.execute("select set_config('app.actor_fingerprint', 'actor-po', false), set_config('app.action_id', 'log_review_sample_label', false)");
                    var dup = assertThrows(SQLException.class, () -> st.execute("insert into log_review_label(label_id, sample_id, finding_id, labeller, label) "
                            + "values ('" + UUID.randomUUID() + "', '" + s + "', '" + id('a') + "', 'actor-po', 'NOISE')"));
                    assertTrue(dup.getMessage().contains("log_review_label_one_per_labeller"), dup.getMessage());
                    var word = assertThrows(SQLException.class, () -> st.execute("insert into log_review_label(label_id, sample_id, finding_id, labeller, label) "
                            + "values ('" + UUID.randomUUID() + "', '" + s + "', '" + id('c') + "', 'actor-po', 'MAYBE')"));
                    assertTrue(word.getMessage().contains("check"), word.getMessage());
                    var orphan = assertThrows(SQLException.class, () -> st.execute("insert into log_review_label(label_id, sample_id, finding_id, labeller, label) "
                            + "values ('" + UUID.randomUUID() + "', '" + s + "', '" + id('z') + "', 'actor-po', 'NOISE')"));
                    assertTrue(orphan.getMessage().contains("log_review_label_item"), orphan.getMessage());
                    try (ResultSet rs = st.executeQuery("select count(*) from information_schema.columns where table_name = 'log_review_label' "
                            + "and column_name in ('note', 'reason', 'comment', 'text')")) {
                        rs.next();
                        assertEquals(0, rs.getInt(1), "labels are words only: no free-text column");
                    }
                    // another actor changing the actor-po label: refused by the guard
                    st.execute("select set_config('app.actor_fingerprint', 'actor-agent', false)");
                    var theft = assertThrows(SQLException.class, () -> st.execute("update log_review_label set label = 'NOISE' "
                            + "where sample_id = '" + s + "' and finding_id = '" + id('a') + "' and labeller = 'actor-po'"));
                    assertTrue(theft.getMessage().contains("LOG_REVIEW_LABEL_NOT_YOURS"), theft.getMessage());
                    // nor may the labeller or the item be rewritten, even by its own labeller
                    st.execute("select set_config('app.actor_fingerprint', 'actor-po', false)");
                    var rewrite = assertThrows(SQLException.class, () -> st.execute("update log_review_label set labeller = 'actor-agent' "
                            + "where sample_id = '" + s + "' and finding_id = '" + id('a') + "' and labeller = 'actor-po'"));
                    assertTrue(rewrite.getMessage().contains("LOG_REVIEW_LABEL_IMMUTABLE"), rewrite.getMessage());
                    var delete = assertThrows(SQLException.class, () -> st.execute("delete from log_review_label"));
                    assertTrue(delete.getMessage().contains("permission denied"), delete.getMessage());
                }
            }
        }
    }

    @Test
    void theDrawAndTheLabelsAreAuditedWithTheActorsRedactedAndNoLogTextInTheAuditLog() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_review_audit")) {
            fixture.runFlyway();
            var r = Repos.of(fixture);
            String s = UUID.randomUUID().toString();
            r.samples().create("actor-po-secret-fp", sample(s, 3, 3), items());
            r.samples().putLabel("actor-po-secret-fp", s, id('a'), "ACTIONABLE", Instant.now());
            r.samples().putLabel("actor-po-secret-fp", s, id('a'), "NOISE", Instant.now());
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                int drawn = 0;
                int labelled = 0;
                int changed = 0;
                try (ResultSet rs = st.executeQuery("select table_name, operation, action_id, after_state::text from audit_log "
                        + "where table_name in ('log_review_sample', 'log_review_label') order by audit_id")) {
                    while (rs.next()) {
                        String after = rs.getString(4);
                        assertFalse(after.contains("actor-po-secret-fp"), "the actor never reaches the audit log in clear: " + rs.getString(1));
                        if (rs.getString(1).equals("log_review_sample")) {
                            drawn++;
                            assertEquals("log_review_sample_draw", rs.getString(3));
                        } else if (rs.getString(2).equals("INSERT")) {
                            labelled++;
                            assertEquals("log_review_sample_label", rs.getString(3));
                        } else if (rs.getString(2).equals("UPDATE")) {
                            changed++;
                            assertEquals("log_review_sample_label", rs.getString(3));
                        }
                    }
                }
                assertEquals(1, drawn, "the draw is audited");
                assertEquals(1, labelled, "a first label is audited");
                assertEquals(1, changed, "a changed label is audited");
            }
        }
    }

    private static void assertGuard(Connection db, String sql, String code) {
        try (var st = db.createStatement()) {
            var e = assertThrows(SQLException.class, () -> st.execute(sql), sql);
            assertTrue(e.getMessage().contains(code), e.getMessage());
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }
}
