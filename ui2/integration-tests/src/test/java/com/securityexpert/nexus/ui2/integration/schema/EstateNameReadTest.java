package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.JooqEstateNameRepository;

/**
 * The estate name read on PostgreSQL: its one-pass interface statement and its index probes over the policy history give the
 * same names as the former one {@code select distinct} per column, and they do not repeat whole-table reads.
 */
class EstateNameReadTest {

    /** The statements the repository replaced or keeps: category and column of each former {@code select distinct}. */
    private static final String[][] FORMER = {
        {"USER", "policy_rule_history", "changed_by"}, {"USER", "policy_rule_history", "before_changed_by"},
        {"USER", "local_credentials", "local_identity_name"}, {"USER", "failover_approval", "initiated_by"},
        {"USER", "failover_approval", "approved_by"}, {"USER", "failover_approval", "revoked_by"},
        {"USER", "failover_run", "requested_by"}, {"USER", "failover_resume", "initiated_by"},
        {"USER", "failover_resume", "approved_by"}, {"USER", "failover_sequence", "initiated_by"},
        {"USER", "pan_config_sync", "initiated_by"}, {"USER", "failover_quarantine", "acknowledged_by"},
        {"USER", "failover_quarantine", "second_approver_id"}, {"USER", "failover_schedules", "requester_id"},
        {"USER", "failover_schedules", "approver_id"}, {"USER", "failover_schedules", "cancelled_by"},
        {"VSYS", "device_interface", "context"}, {"VSYS", "device_interface", "routing_context"},
        {"ZONE", "device_interface", "zone"}, {"POLICY", "device_policy_install", "policy_name"},
        {"DOMAIN", "cp_domain_server_placement", "domain_name"}, {"HOST", "cp_domain_server_placement", "server_name"},
        {"HOST", "cp_domain_server_placement", "multi_domain_server"},
    };

    private static JooqTransactionBoundary tx(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    /**
     * Repeated values (ties), the same value in two columns, nulls, an empty string, and interface rows without a routing
     * context or a zone.
     */
    private static void seed(Ui2PostgresFixture fixture) throws SQLException {
        try (Connection db = fixture.adminDatabaseConnection(); Statement st = db.createStatement()) {
            st.execute("set session_replication_role = replica");
            st.execute("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) "
                    + "values ('pol-1', now(), '{}'::jsonb, '{}'::jsonb)");
            st.execute("insert into policy_rule_history(policy_id, rule_key, rule_id, identity_fallback, change_type, "
                    + "collected_at, changed_by, before_changed_by, changes) select 'pol-1', 'k' || i, 'r' || i, false, 'modified', "
                    + "now() - i * interval '1 minute', case when i % 5 = 0 then null when i % 1000 = 1 then '' "
                    + "else 'synthetic-admin-' || (i % 7) end, case when i % 3 = 0 then 'synthetic-admin-' || (i % 4) end, "
                    + "'[]'::jsonb from generate_series(1, 6000) i");
            st.execute("insert into device_interface(interface_id, run_id, context, name, kind, state, routing_context, zone) "
                    + "select 'if-' || i, 'run-' || (i % 40), 'vs-' || (i % 6), 'eth' || (i % 9), 'physical', 'up', "
                    + "case when i % 4 = 0 then 'vs-' || (i % 11) end, case when i % 2 = 0 then 'zone-' || (i % 5) end "
                    + "from generate_series(1, 4000) i");
            st.execute("insert into failover_run(run_id, cluster_ref, requested_by, scheduled_for, state, step, run_kind) "
                    + "select 'fr-' || i, 'cl', 'synthetic-requester-' || (i % 3), now(), 'DONE', 'DONE', 'READINESS' "
                    + "from generate_series(1, 9) i");
            st.execute("analyze policy_rule_history");
            st.execute("analyze device_interface");
        }
    }

    private static List<String> former(Ui2PostgresFixture fixture, boolean usersOnly) {
        List<String> out = new ArrayList<>();
        for (String[] q : FORMER) {
            if (usersOnly && !q[0].equals("USER")) continue;
            tx(fixture).inTransaction(dsl -> dsl.fetch("select distinct " + q[2] + " as v from " + q[1] + " where " + q[2]
                    + " is not null").map(r -> r.get("v", String.class))).forEach(v -> out.add(q[0] + "|" + v));
        }
        return out.stream().sorted().toList();
    }

    private static List<String> flat(Ui2PostgresFixture fixture) {
        return new JooqEstateNameRepository(tx(fixture)).flatNames().stream()
                .map(n -> n.category().name() + "|" + n.value()).sorted().toList();
    }

    private static List<String> users(Ui2PostgresFixture fixture) {
        return new JooqEstateNameRepository(tx(fixture)).userNames().stream().map(v -> "USER|" + v).sorted().toList();
    }

    @Test
    void emptyTablesGiveNoNames() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("estate_names_empty")) {
            assertEquals(former(fixture, false), flat(fixture));
            assertEquals(former(fixture, true), users(fixture));
        }
    }

    @Test
    void flatAndUserNamesAreTheFormerDistinctValues() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("estate_names_same")) {
            seed(fixture);
            assertEquals(former(fixture, false), flat(fixture));
            assertEquals(former(fixture, true), users(fixture));
            assertTrue(users(fixture).contains("USER|"), "the empty string is a stored value and stays listed");
            assertTrue(flat(fixture).stream().filter("VSYS|vs-0"::equals).count() == 2,
                    "a value held by two columns is listed once per column, as before");
        }
    }

    @Test
    void historyNamesAreReadThroughTheirIndexesAndInterfacesOnce() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("estate_names_plan")) {
            seed(fixture);
            assertIndexPlan(fixture, "idx_policy_rule_history_changed_by", JooqEstateNameRepository.CHANGED_BY_SQL);
            assertIndexPlan(fixture, "idx_policy_rule_history_before_changed_by", JooqEstateNameRepository.BEFORE_CHANGED_BY_SQL);
            String plan = tx(fixture).inTransaction(dsl -> dsl.fetch("explain (analyze, buffers) "
                    + JooqEstateNameRepository.INTERFACE_NAMES_SQL).stream().map(r -> r.get(0, String.class))
                    .collect(Collectors.joining("\n")));
            assertEquals(2, plan.split("Seq Scan on device_interface", -1).length, plan);
        }
    }

    private static void assertIndexPlan(Ui2PostgresFixture fixture, String index, String statement) {
        String plan = tx(fixture).inTransaction(dsl -> {
            dsl.execute("set local enable_seqscan = off");
            return dsl.fetch("explain (analyze, buffers) " + statement).stream().map(r -> r.get(0, String.class))
                    .collect(Collectors.joining("\n"));
        });
        assertTrue(plan.contains(index), plan);
        assertFalse(plan.contains("Seq Scan"), plan);
    }
}
