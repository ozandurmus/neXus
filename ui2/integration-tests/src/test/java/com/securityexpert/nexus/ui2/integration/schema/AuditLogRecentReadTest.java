package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.accesspath.JooqTufinConnectionLog;
import com.securityexpert.nexus.ui2.persistence.splunk.JooqSplunkConnectionLog;
import com.securityexpert.nexus.ui2.platform.ProductModuleId;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.AuditLogQueryService.AuditEvent;

/**
 * The bounded audit-log read on PostgreSQL: its per-case statements give the same rows in the same order as the former single
 * "null or" statement, on synthetic rows whose times are out of order against their ids, and they do not read the whole table.
 */
class AuditLogRecentReadTest {

    private static final UUID CHAIN = UUID.fromString("00000000-0000-4000-8000-000000000001");
    private static final int ROWS = 20_000;

    /** The statement the service replaced. */
    private static final String FORMER = "select audit_id from audit_log "
            + "where (cast({0} as text) is null or product_module = cast({0} as text)) "
            + "and (cast({1} as text) is null or correlation_id = cast(cast({1} as text) as uuid)) "
            + "order by occurred_at desc limit 100";

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    /**
     * Distinct times that run up to about a second against the id order (rows 10 ms apart), as commits out of order do. Every
     * seventh row has no module; every hundredth row belongs to the chain.
     */
    private static void seed(Ui2PostgresFixture fixture) throws SQLException {
        String modules = java.util.Arrays.stream(ProductModuleId.values()).map(m -> "'" + m.wire() + "'")
                .collect(Collectors.joining(", "));
        try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
            st.execute("insert into audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, occurred_at, "
                    + "product_module, correlation_id) select 't', 'k' || i, 'INSERT', 'actor-synthetic', 'a', "
                    + "timestamptz '2030-01-01 00:00:00+00' + (i * 10000 + ((i * 7919) % 997) * 1000 + i) * interval '1 microsecond', "
                    + "(array[" + modules + "])[1 + i % 7], "
                    + "case when i % 100 = 0 then cast('" + CHAIN + "' as uuid) end from generate_series(1, " + ROWS + ") i");
            st.execute("analyze audit_log");
        }
    }

    private static List<Long> former(Ui2PostgresFixture fixture, String module, String correlation) {
        return tx(fixture).inTransaction(dsl -> dsl.fetch(FORMER, module, correlation).map(r -> r.get("audit_id", Long.class)));
    }

    @Test
    void everyFilterCaseAnswersAsTheFormerStatement() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_recent_same")) {
            seed(fixture);
            var service = new AuditLogQueryService(tx(fixture));
            for (ProductModuleId module : new ProductModuleId[] {null, ProductModuleId.POLICY}) {
                for (UUID correlation : new UUID[] {null, CHAIN}) {
                    List<Long> expected = former(fixture, module == null ? null : module.wire(),
                            correlation == null ? null : correlation.toString());
                    assertFalse(expected.isEmpty());
                    assertEquals(expected, service.recent(module, correlation).stream().map(AuditEvent::id).toList(),
                            module + " / " + correlation);
                }
            }
            List<Long> newest = service.recent().stream().map(AuditEvent::id).toList();
            assertEquals(100, newest.size());
            assertFalse(newest.equals(newest.stream().sorted(java.util.Comparator.reverseOrder()).toList()),
                    "the rows must be out of order against their ids, or this proves nothing");
        }
    }

    @Test
    void equalTimesAreOrderedByAuditId() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_recent_ties")) {
            try (Connection db = fixture.migrateConnection(); Statement st = db.createStatement()) {
                st.execute("insert into audit_log(table_name, row_pk, operation, actor_fingerprint, action_id, occurred_at, "
                        + "product_module, correlation_id) select 't', 'k', 'INSERT', 'actor-synthetic', 'a', "
                        + "timestamptz '2030-01-01 00:00:00+00', 'policy', cast('" + CHAIN + "' as uuid) from generate_series(1, 120)");
            }
            var service = new AuditLogQueryService(tx(fixture));
            for (ProductModuleId module : new ProductModuleId[] {null, ProductModuleId.POLICY}) {
                for (UUID correlation : new UUID[] {null, CHAIN}) {
                    List<Long> ids = service.recent(module, correlation).stream().map(AuditEvent::id).toList();
                    assertEquals(ids.stream().sorted(java.util.Comparator.reverseOrder()).toList(), ids);
                }
            }
        }
    }

    @Test
    void noReadWalksTheWholeTable() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("audit_recent_plan")) {
            seed(fixture);
            assertPlan(fixture, "audit_log_pkey", AuditLogQueryService.UNFILTERED_SQL, 5_000, 100);
            assertPlan(fixture, "idx_audit_log_correlation_id", AuditLogQueryService.CORRELATION_SQL, CHAIN.toString(), 100);
            assertPlan(fixture, "idx_audit_log_correlation_id", AuditLogQueryService.CORRELATION_AND_MODULE_SQL,
                    CHAIN.toString(), "policy", 100);
            assertPlan(fixture, "idx_audit_log_product_module", AuditLogQueryService.MODULE_SQL, "policy", 100);
            // The settings cards' "latest event": no row matches here, the case that walked the primary key.
            assertPlan(fixture, "idx_audit_log_table_row", JooqSplunkConnectionLog.LATEST, "splunk_event_%");
            assertPlan(fixture, "idx_audit_log_table_row", JooqTufinConnectionLog.LATEST, "access_path_event_%");
        }
    }

    private static void assertPlan(Ui2PostgresFixture fixture, String index, String statement, Object... bindings) {
        String plan = tx(fixture).inTransaction(dsl -> {
            dsl.execute("set local enable_seqscan = off");
            return dsl.fetch("explain " + statement, bindings).stream().map(r -> r.get(0, String.class))
                    .collect(Collectors.joining("\n"));
        });
        assertTrue(plan.contains(index), plan);
        assertFalse(plan.contains("Seq Scan"), plan);
    }
}
