package com.securityexpert.nexus.ui2.integration.policy;

import static org.junit.jupiter.api.Assertions.*;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.CutoverRepository;

/**
 * V313 over real rows (PO 2026-12-02 configurable-not-constant): the singleton {@code cutover_settings} row is seeded
 * with 90 days and "on", its CHECKs hold the 7 to 1825 range, a write is audited once and an equal value writes
 * nothing, and the retention delete honours a lowered value. Synthetic data only. Needs PostgreSQL.
 */
class CutoverSettingsDatabaseTest {
    static final String SEGMENT = "00000000-0000-4000-8000-0000000000b1";
    static final String ACTOR = "synthetic-actor";
    static final String ADMIN = "synthetic-security-admin";

    @Test
    void theRowIsSeededChecksTheRangeAndEveryChangeIsAuditedOnce() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("cutover_settings")) {
            fixture.runFlyway();
            var repository = new CutoverRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));

            var seeded = repository.settings().orElseThrow();
            assertEquals(90, seeded.flowRetentionDays());
            assertTrue(seeded.retentionEnabled());
            assertNotNull(seeded.updatedAt());
            try (Connection db = fixture.migrateConnection()) {
                assertEquals(1L, Ui2Rows.count(db, "SELECT count(*) FROM cutover_settings"));
                assertEquals(1L, Ui2Rows.count(db, "SELECT count(*) FROM audit_log WHERE table_name = 'cutover_settings' AND operation = 'INSERT'"),
                    "the seed is audited with where the default came from");
                // The CHECKs: the range edges are accepted, one outside either edge and a second row are refused.
                for (int days : new int[] {7, 1825}) exec(db, "UPDATE cutover_settings SET flow_retention_days = " + days, true);
                for (int days : new int[] {6, 1826, 0, -1}) assertThrows(SQLException.class,
                    () -> exec(db, "UPDATE cutover_settings SET flow_retention_days = " + days, true), "days " + days);
                assertThrows(SQLException.class, () -> exec(db, "INSERT INTO cutover_settings(settings_id) VALUES ('other')", true));
                assertThrows(SQLException.class, () -> exec(db, "UPDATE cutover_settings SET flow_retention_days = NULL", true));
                exec(db, "UPDATE cutover_settings SET flow_retention_days = 90", true);
            }
            long before = auditRows(fixture);

            // A change of the days only keeps the switch; a change of the switch only keeps the days; each writes one audit row.
            var lowered = repository.writeSettings(30, null, ADMIN);
            assertEquals(30, lowered.flowRetentionDays()); assertTrue(lowered.retentionEnabled()); assertEquals(ADMIN, lowered.updatedBy());
            assertEquals(before + 1, auditRows(fixture));
            var off = repository.writeSettings(null, false, ADMIN);
            assertEquals(30, off.flowRetentionDays()); assertFalse(off.retentionEnabled());
            assertEquals(before + 2, auditRows(fixture));
            var both = repository.writeSettings(120, true, ADMIN);
            assertEquals(120, both.flowRetentionDays()); assertTrue(both.retentionEnabled());
            assertEquals(before + 3, auditRows(fixture));

            // An equal value is a no-op: no audit row, and updated_at stays.
            var same = repository.writeSettings(120, true, "another-actor");
            assertEquals(both.updatedAt(), same.updatedAt()); assertEquals(ADMIN, same.updatedBy());
            assertEquals(before + 3, auditRows(fixture));
            try (Connection db = fixture.migrateConnection()) {
                assertEquals(3L, Ui2Rows.count(db, "SELECT count(*) FROM audit_log WHERE table_name = 'cutover_settings' AND operation = 'UPDATE' "
                    + "AND action_id = '" + CutoverRepository.SETTINGS_ACTION + "' AND actor_fingerprint = '" + ADMIN + "'"));
            }
            // The database range is the last word when a caller skips its own validation.
            assertThrows(RuntimeException.class, () -> repository.writeSettings(6, null, ADMIN));
            assertEquals(120, repository.settings().orElseThrow().flowRetentionDays());
        }
    }

    @Test
    void theRetentionDeleteHonoursALoweredValue() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("cutover_settings_retention")) {
            fixture.runFlyway();
            var repository = new CutoverRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
            assertTrue(repository.createSegment(SEGMENT, "SEG-ALPHA", "[\"192.0.2.0/24\"]", "[\"198.51.100.0/24\"]", ACTOR));
            try (Connection db = fixture.migrateConnection()) {
                db.setAutoCommit(false);
                Ui2Rows.setAuditContext(db, ACTOR, CutoverRepository.ACTION);
                insertAged(db, "age-31", 31, 2); insertAged(db, "age-29", 29, 3); insertAged(db, "age-100", 100, 1);
                db.commit();
                db.setAutoCommit(true);
            }
            String janitor = "system:cutover-flow-retention";

            // Stored 90: only the 100-day assessment is past retention.
            int stored = repository.settings().orElseThrow().flowRetentionDays();
            assertEquals(90, stored);
            assertEquals(java.util.List.of("age-100"), repository.expiredAssessmentsWithFlows(stored, 50));
            assertEquals(0, repository.deleteExpiredFlows("age-31", stored, janitor));

            // Lowered to 30: the 31-day assessment is past it, the 29-day one is not.
            repository.writeSettings(30, null, ADMIN);
            int lowered = repository.settings().orElseThrow().flowRetentionDays();
            assertEquals(30, lowered);
            assertEquals(java.util.List.of("age-100", "age-31"), repository.expiredAssessmentsWithFlows(lowered, 50));
            assertEquals(3, repository.deleteExpiredFlows("age-31", lowered, janitor), "two flows and the missing-rule group");
            assertEquals(0, repository.deleteExpiredFlows("age-29", lowered, janitor));
            assertEquals(3, repository.flowCount("age-29", "FLOW", null));
            assertTrue(repository.flowsExpired("age-31", lowered));
            assertFalse(repository.flowsExpired("age-29", lowered));
            // The verdict row of the cleared assessment stays.
            assertTrue(repository.findAssessment("age-31").orElseThrow().contains("\"readiness\": \"BLOCKERS_FOUND\""));
        }
    }

    private static long auditRows(Ui2PostgresFixture fixture) throws SQLException {
        try (Connection db = fixture.migrateConnection()) {
            return Ui2Rows.count(db, "SELECT count(*) FROM audit_log WHERE table_name = 'cutover_settings'");
        }
    }

    /** One statement inside its own audited transaction (the audit trigger needs the context), rolled back when it fails. */
    private static void exec(Connection db, String sql, boolean audited) throws SQLException {
        db.setAutoCommit(false);
        try (Statement statement = db.createStatement()) {
            if (audited) Ui2Rows.setAuditContext(db, ACTOR, "cutover_settings_write");
            statement.execute(sql);
            db.commit();
        } catch (SQLException failure) {
            db.rollback();
            throw failure;
        } finally {
            db.setAutoCommit(true);
        }
    }

    private static void insertAged(Connection db, String id, int days, int flows) throws SQLException {
        String summary = "{\"counts\":{\"tuples\":" + flows + ",\"missingRuleGroups\":1},\"coverage\":[{\"code\":\"LOG_PERIOD\"}],\"uploads\":[],\"headline\":\"h\"}";
        try (var statement = db.prepareStatement("INSERT INTO cutover_assessment(assessment_id, segment_id, segment_revision, created_at, actor, "
                + "target_source, topology_snapshot_id, engine_version, status, readiness, summary) VALUES (?, ?, 1, now() - make_interval(days => ?), ?, "
                + "'PATH', 'topology-synthetic-01', 'cutover-1', 'COMPLETE', 'BLOCKERS_FOUND', ?::jsonb)")) {
            statement.setString(1, id); statement.setString(2, SEGMENT); statement.setInt(3, days); statement.setString(4, ACTOR);
            statement.setString(5, summary);
            statement.executeUpdate();
        }
        try (var statement = db.prepareStatement("INSERT INTO cutover_assessment_flow(assessment_id, kind, ordinal, decision, flow) VALUES (?, ?, ?, ?, ?::jsonb)")) {
            for (int i = 0; i < flows; i++) {
                statement.setString(1, id); statement.setString(2, "FLOW"); statement.setInt(3, i); statement.setString(4, "WOULD_DROP");
                statement.setString(5, "{\"flowSource\":\"192.0.2." + (10 + i) + "\",\"decision\":\"WOULD_DROP\"}");
                statement.addBatch();
            }
            statement.setString(1, id); statement.setString(2, "MISSING_RULE"); statement.setInt(3, 0); statement.setString(4, "MISSING_RULE");
            statement.setString(5, "{\"flowDestination\":\"198.51.100.8\"}");
            statement.addBatch();
            statement.executeBatch();
        }
    }
}
