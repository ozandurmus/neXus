package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.logdetect.JooqLogTemplateRepository;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.CatalogRow;
import com.securityexpert.nexus.ui2.persistence.logdetect.LogTemplateRepository.TemplateRow;

/**
 * V283 on PostgreSQL: reclassifying a template of a DRAFT catalog version writes the row, the append-only record and the
 * digest in one transaction; the V273 guard still refuses every edit of a FROZEN version; the record table is insert-only for
 * the application role and for everyone else (trigger); the record is audited with the reason and the actor redacted.
 * Synthetic values only.
 */
class LogTemplateReclassificationRepositoryTest {
    private static final String ACTOR = "actor-synthetic-security-admin";
    private static final String T1 = "t" + "0".repeat(30) + "1";
    private static final String T2 = "t" + "0".repeat(30) + "2";
    private static final String REASON = "routine on this platform";

    private static TemplateRow row(String id, String text, String marker, double s, String klass) {
        return new TemplateRow("cat-1", id, "cp_messages", text, text, 4, marker, s, klass, "MEASURED", 100, 3, 10, null);
    }

    private static CatalogRow draft(String digest) {
        return new CatalogRow("cat-1", "DRAFT", null, "{\"normaliser_version\":\"norm-v1\"}", digest, 2, "{}", null, null);
    }

    private static JooqLogTemplateRepository seed(Ui2PostgresFixture fixture) {
        var repository = new JooqLogTemplateRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        repository.saveDraft(ACTOR, draft("a".repeat(64)),
                List.of(row(T1, "kernel: <*> link is down", null, 0.30, "UNCLASSED"),
                        row(T2, "kernel: DIMM <*> uncorrectable error", "hw.dimm.uce", 1.0, "MARKER")),
                List.of(), List.of());
        return repository;
    }

    private static String digestOf(List<TemplateRow> rows) {
        StringBuilder sb = new StringBuilder();
        for (TemplateRow t : rows) sb.append(t.templateId()).append(t.templateClass()).append(t.severityWeight());
        return String.format("%064x", new java.math.BigInteger(1, sb.toString().getBytes(java.nio.charset.StandardCharsets.UTF_8))
                .mod(java.math.BigInteger.ONE.shiftLeft(256)));
    }

    @Test
    void theMigrationRunsTwiceInsideOneRolledBackTransaction() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_reclassify_dry_run")) {
            fixture.runFlyway();
            String sql = java.nio.file.Files.readString(
                    Ui2PostgresFixture.migrationDirectory().resolve("V283__log_template_reclassification.sql"));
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
    void reclassifyWritesTheRowTheRecordAndTheDigestAndIsAudited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_reclassify_write")) {
            fixture.runFlyway();
            var repository = seed(fixture);
            var out = repository.reclassify(ACTOR, "cat-1", T1, "VENDOR_SEVERITY", 0.8, REASON, LogTemplateReclassificationRepositoryTest::digestOf);
            assertTrue(out.ok(), out.status());
            assertEquals(0.3, out.before().severityWeight());
            assertEquals(0.8, out.after().severityWeight());
            assertEquals("VENDOR_SEVERITY", repository.templates("cat-1").stream().filter(t -> t.templateId().equals(T1)).findFirst()
                    .orElseThrow().templateClass());
            var records = repository.reclassifications("cat-1");
            assertEquals(1, records.size());
            assertEquals(T1, records.get(0).templateId());
            assertEquals("UNCLASSED", records.get(0).fromClass());
            assertEquals(REASON, records.get(0).reason());
            assertEquals(digestOf(repository.templates("cat-1")), repository.catalog("cat-1").orElseThrow().digest());
            assertEquals("TEMPLATE_NOT_FOUND", repository.reclassify(ACTOR, "cat-1", "t" + "f".repeat(31), "UNCLASSED", 0.5, REASON,
                    LogTemplateReclassificationRepositoryTest::digestOf).status());
            assertEquals("CATALOG_NOT_FOUND", repository.reclassify(ACTOR, "cat-9", T1, "UNCLASSED", 0.5, REASON,
                    LogTemplateReclassificationRepositoryTest::digestOf).status());
            assertEquals(1, repository.reclassifications("cat-1").size(), "a refusal writes no record");

            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select after_state::text from audit_log "
                            + "where table_name = 'log_template_reclassification' and operation = 'INSERT'")) {
                assertTrue(rs.next(), "the reclassification is audited");
                String after = rs.getString(1);
                assertFalse(after.contains(REASON), "the operator's reason never reaches the audit log in clear");
                assertFalse(after.contains(ACTOR), "the actor fingerprint is redacted in the audit log");
                assertTrue(after.contains(T1));
            }
            try (var db = fixture.migrateConnection(); var st = db.createStatement();
                    ResultSet rs = st.executeQuery("select count(*) from audit_log where table_name = 'log_template_catalog' "
                            + "and operation = 'UPDATE' and action_id = 'log_detection_settings_write'")) {
                assertTrue(rs.next());
                assertEquals(1, rs.getInt(1), "the digest change of the DRAFT row is audited");
            }
        }
    }

    @Test
    void aFrozenVersionCannotBeReclassifiedOrEdited() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_reclassify_frozen")) {
            fixture.runFlyway();
            var repository = seed(fixture);
            assertTrue(repository.freeze(ACTOR, "cat-1", null, "{}").isPresent());
            var out = repository.reclassify(ACTOR, "cat-1", T1, "VENDOR_SEVERITY", 0.8, REASON, LogTemplateReclassificationRepositoryTest::digestOf);
            assertEquals("CATALOG_NOT_DRAFT", out.status());
            assertTrue(repository.reclassifications("cat-1").isEmpty());
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                SQLException refused = assertThrows(SQLException.class,
                        () -> st.execute("update log_template set severity_weight = 0.9 where template_id = '" + T1 + "'"));
                assertTrue(refused.getMessage().contains("FROZEN"), refused.getMessage());
            }
            assertEquals(0.3, repository.templates("cat-1").stream().filter(t -> t.templateId().equals(T1)).findFirst().orElseThrow()
                    .severityWeight());
        }
    }

    @Test
    void theRecordTableIsInsertOnlyAndBoundsTheReason() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("log_reclassify_append_only")) {
            fixture.runFlyway();
            var repository = seed(fixture);
            assertTrue(repository.reclassify(ACTOR, "cat-1", T1, "UNCLASSED", 0.5, REASON,
                    LogTemplateReclassificationRepositoryTest::digestOf).ok());
            // the application role holds SELECT and INSERT only
            try (Connection app = fixture.appDataSource().getConnection(); var st = app.createStatement()) {
                assertThrows(SQLException.class, () -> st.execute("update log_template_reclassification set to_s = 0.9"));
                assertThrows(SQLException.class, () -> st.execute("delete from log_template_reclassification"));
            }
            // and the trigger refuses even the owner
            try (var db = fixture.migrateConnection(); var st = db.createStatement()) {
                SQLException update = assertThrows(SQLException.class, () -> st.execute("update log_template_reclassification set to_s = 0.9"));
                assertTrue(update.getMessage().contains("append-only"), update.getMessage());
                SQLException delete = assertThrows(SQLException.class, () -> st.execute("delete from log_template_reclassification"));
                assertTrue(delete.getMessage().contains("append-only"), delete.getMessage());
            }
            // the reason is bounded 8..500 by the database as well
            for (String reason : List.of("short", "x".repeat(501))) {
                var out = new Object() {
                    SQLException failure;
                };
                try (var db = fixture.migrateConnection()) {
                    db.setAutoCommit(false);
                    try (var st = db.createStatement()) {
                        Ui2Rows.setAuditContext(db, Ui2Rows.ACTOR, Ui2Rows.ACTION);
                        st.execute("insert into log_template_reclassification(reclassification_id, catalog_version, template_id, "
                                + "from_class, to_class, from_s, to_s, reason, actor) values ('" + java.util.UUID.randomUUID() + "', 'cat-1', '"
                                + T1 + "', 'UNCLASSED', 'UNCLASSED', 0.3, 0.4, '" + reason + "', 'a')");
                    } catch (SQLException e) {
                        out.failure = e;
                    } finally {
                        db.rollback();
                        db.setAutoCommit(true);
                    }
                }
                assertTrue(out.failure != null && out.failure.getMessage().contains("reason"), String.valueOf(out.failure));
            }
        }
    }
}
