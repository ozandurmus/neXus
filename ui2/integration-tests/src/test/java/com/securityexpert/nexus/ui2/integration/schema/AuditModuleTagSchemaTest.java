package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.AuditRequestContext;
import com.securityexpert.nexus.ui2.persistence.AuditedTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.identity.JooqAuthzDecisionRepository;
import com.securityexpert.nexus.ui2.platform.AuthzOutcome;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService.AuditEvent;

/**
 * Module structure step 4 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 7.1) on a real PostgreSQL 16 server: {@code audit_log}
 * and {@code authz_decisions} carry a nullable {@code product_module} (closed six-value enum, CHECK) and {@code correlation_id}
 * (UUID); the request tag set on the thread reaches both tables; a writer without a tag, or with a malformed setting, still writes
 * (with NULL); {@code GET /audit-logs}' query filters by module and by correlation ID; the module roles' table-level grants cover
 * the new columns; and V361 is repeatable. Synthetic values only.
 */
class AuditModuleTagSchemaTest {

    private static final String MIGRATION = "V361__audit_module_tag_and_correlation_id.sql";

    @AfterEach
    void clearTag() {
        AuditRequestContext.clear();
    }

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    /** One audited write (an update of the seeded report_settings row) as the application role, returning its audit marker. */
    private static void auditedWrite(Ui2PostgresFixture fixture, String action, int days) {
        new AuditedTransactionBoundary(tx(fixture)).inTransaction("actor-synthetic", action,
                dsl -> dsl.execute("update report_settings set retention_days = " + days));
    }

    @Test
    void theColumnsAreNullableAndTyped() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_columns");
                Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            for (String table : List.of("audit_log", "authz_decisions")) {
                try (ResultSet rs = st.executeQuery("select column_name, data_type, is_nullable from information_schema.columns "
                        + "where table_schema = 'public' and table_name = '" + table
                        + "' and column_name in ('product_module', 'correlation_id') order by column_name")) {
                    assertTrue(rs.next(), table);
                    assertEquals("correlation_id", rs.getString(1));
                    assertEquals("uuid", rs.getString(2));
                    assertEquals("YES", rs.getString(3));
                    assertTrue(rs.next(), table);
                    assertEquals("product_module", rs.getString(1));
                    assertEquals("text", rs.getString(2));
                    assertEquals("YES", rs.getString(3));
                    assertFalse(rs.next(), table);
                }
            }
        }
    }

    @Test
    void theCheckAdmitsExactlyTheSixModulesAndNothingElse() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_check");
                Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            for (ProductModuleId module : ProductModuleId.values()) {
                st.execute("insert into audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, product_module) "
                        + "values ('t', 'k', 'INSERT', 'actor-synthetic', 'a', '" + module.wire() + "')");
            }
            assertEquals(6, ProductModuleId.values().length);
            SQLException refused = assertThrows(SQLException.class, () -> st.execute(
                    "insert into audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, product_module) "
                            + "values ('t', 'k', 'INSERT', 'actor-synthetic', 'a', 'billing')"));
            assertEquals("23514", refused.getSQLState());
        }
    }

    @Test
    void theRequestTagReachesTheAuditRowAndTheQueryFiltersByModuleAndCorrelation() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_flow")) {
            var service = new AuditLogQueryService(tx(fixture));
            UUID chain = UUID.randomUUID();
            UUID otherChain = UUID.randomUUID();

            AuditRequestContext.set(ProductModuleId.POLICY, chain);
            auditedWrite(fixture, "policy_step", 31);
            AuditRequestContext.set(ProductModuleId.RECOVERY, chain);
            auditedWrite(fixture, "recovery_step", 32);
            AuditRequestContext.set(ProductModuleId.SHELL, otherChain);
            auditedWrite(fixture, "shell_step", 33);
            AuditRequestContext.clear();
            auditedWrite(fixture, "untagged_step", 34);

            List<AuditEvent> chainRows = service.recent(null, chain);
            assertEquals(List.of("recovery_step", "policy_step"), chainRows.stream().map(AuditEvent::action).toList());
            assertEquals(List.of("recovery", "policy"), chainRows.stream().map(AuditEvent::productModule).toList());
            assertTrue(chainRows.stream().allMatch(e -> chain.toString().equals(e.correlationId())));

            List<AuditEvent> policyRows = service.recent(ProductModuleId.POLICY, null);
            assertEquals(List.of("policy_step"), policyRows.stream().map(AuditEvent::action).toList());
            assertEquals(List.of("policy_step"), service.recent(ProductModuleId.POLICY, chain).stream().map(AuditEvent::action).toList());
            assertEquals(List.of(), service.recent(ProductModuleId.INVENTORY, chain));
            assertEquals(List.of(), service.recent(ProductModuleId.POLICY, otherChain));
            assertEquals(List.of("shell_step"), service.recent(null, otherChain).stream().map(AuditEvent::action).toList());

            AuditEvent untagged = service.recent().stream().filter(e -> "untagged_step".equals(e.action())).findFirst().orElseThrow();
            assertNull(untagged.productModule());
            assertNull(untagged.correlationId());
            // The module-only tag (no hand-off) is tagged with the module and no correlation.
            AuditRequestContext.set(ProductModuleId.OPERATIONS, null);
            auditedWrite(fixture, "operations_step", 35);
            AuditEvent opsRow = service.recent(ProductModuleId.OPERATIONS, null).get(0);
            assertEquals("operations_step", opsRow.action());
            assertNull(opsRow.correlationId());
        }
    }

    @Test
    void aMalformedSettingIsIgnoredAndTheAuditWriteStillSucceeds() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_malformed");
                Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            db.setAutoCommit(false);
            st.execute("select set_config('app.actor_fingerprint', 'actor-synthetic', true), "
                    + "set_config('app.action_id', 'malformed_probe', true), "
                    + "set_config('app.product_module', 'billing', true), "
                    + "set_config('app.correlation_id', 'not-a-uuid', true)");
            st.execute("update report_settings set retention_days = 40");
            db.commit();
            try (ResultSet rs = st.executeQuery("select product_module, correlation_id from audit_log where action_id = 'malformed_probe'")) {
                assertTrue(rs.next());
                assertNull(rs.getString(1));
                assertNull(rs.getString(2));
            }
        }
    }

    @Test
    void anAuthzDecisionCarriesTheRequestTagAndNoneOffARequestThread() {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_authz")) {
            var repository = new JooqAuthzDecisionRepository(tx(fixture));
            String session = "sess-" + UUID.randomUUID();
            new AuditedTransactionBoundary(tx(fixture)).inTransaction("actor-synthetic", "session_login", dsl -> dsl.execute(
                    "insert into sessions(session_id, actor_fingerprint, csrf_secret, state, idle_deadline_at, absolute_expires_at) "
                            + "values ('" + session + "', 'actor-synthetic', 'csrf-synthetic', 'ACTIVE', "
                            + "now() + interval '1 hour', now() + interval '1 hour')"));
            UUID chain = UUID.randomUUID();
            AuditRequestContext.set(ProductModuleId.INVENTORY, chain);
            long tagged = repository.insert(session, "actor-synthetic", "device.read", Optional.empty(), AuthzOutcome.PERMITTED,
                    Optional.empty(), Optional.empty(), Optional.empty());
            AuditRequestContext.clear();
            long untagged = repository.insert(session, "actor-synthetic", "device.read", Optional.empty(), AuthzOutcome.PERMITTED,
                    Optional.empty(), Optional.empty(), Optional.empty());

            assertEquals(List.of("inventory", chain.toString()), tagOf(fixture, tagged));
            assertEquals(java.util.Arrays.asList(null, null), tagOf(fixture, untagged));
        }
    }

    private static List<String> tagOf(Ui2PostgresFixture fixture, long decisionId) {
        return tx(fixture).inTransaction(dsl -> {
            var row = dsl.fetch("select product_module, cast(correlation_id as text) as correlation_id from authz_decisions "
                    + "where decision_id = {0}", decisionId).get(0);
            return java.util.Arrays.asList(row.get("product_module", String.class), row.get("correlation_id", String.class));
        });
    }

    @Test
    void theModuleRolesGrantsCoverTheNewColumns() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_grants");
                Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            int checked = 0;
            for (String role : Ui2PostgresFixture.MODULE_ROLES) {
                try (ResultSet exists = st.executeQuery("select 1 from pg_roles where rolname = '" + role + "'")) {
                    if (!exists.next()) continue;
                }
                for (String column : List.of("product_module", "correlation_id")) {
                    boolean tableSelect = bool(st, "select has_table_privilege('" + role + "', 'audit_log', 'SELECT')");
                    boolean columnSelect = bool(st, "select has_column_privilege('" + role + "', 'audit_log', '" + column + "', 'SELECT')");
                    assertEquals(tableSelect, columnSelect, role + " audit_log." + column);
                    boolean tableInsert = bool(st, "select has_table_privilege('" + role + "', 'authz_decisions', 'INSERT')");
                    boolean columnInsert = bool(st, "select has_column_privilege('" + role + "', 'authz_decisions', '" + column + "', 'INSERT')");
                    assertEquals(tableInsert, columnInsert, role + " authz_decisions." + column);
                    assertFalse(bool(st, "select has_table_privilege('" + role + "', 'audit_log', 'INSERT')"), role + " must not write audit_log");
                    checked++;
                }
            }
            assertTrue(checked > 0, "no module role present in the fixture");
            assertFalse(bool(st, "select has_column_privilege('ui2_app', 'audit_log', 'product_module', 'INSERT')"));
            assertTrue(bool(st, "select has_column_privilege('ui2_app', 'audit_log', 'product_module', 'SELECT')"));
            assertTrue(bool(st, "select has_column_privilege('ui2_app', 'authz_decisions', 'product_module', 'INSERT')"));
        }
    }

    private static boolean bool(Statement st, String sql) throws SQLException {
        try (ResultSet rs = st.executeQuery(sql)) {
            rs.next();
            return rs.getBoolean(1);
        }
    }

    @Test
    void theMigrationIsRepeatable() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_module_tag_repeat");
                Connection db = fixture.migrateConnection()) {
            String sql = Files.readString(Path.of(Ui2PostgresFixture.migrationDirectory().toString(), MIGRATION));
            db.setAutoCommit(false);
            try (Statement st = db.createStatement()) {
                st.execute(sql);
                st.execute(sql);
            } finally {
                db.rollback();
            }
        }
    }
}
