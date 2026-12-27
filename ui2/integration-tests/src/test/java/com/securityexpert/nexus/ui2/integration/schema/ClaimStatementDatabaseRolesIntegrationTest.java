package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;

import java.sql.Connection;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;

/**
 * The claim statement runs once as every database role whose program claims jobs, on a real PostgreSQL 16. PostgreSQL
 * checks the privilege of every relation in the plan, rows or no rows, so a table added to the statement without a grant
 * fails here for each role that lacks it.
 */
class ClaimStatementDatabaseRolesIntegrationTest {

    private record Claimer(String role, String capability) {
    }

    /** Module of {@code module_runtime_control} to its database role and one job type its program lists. */
    private static final Map<String, Claimer> CLAIMERS = Map.ofEntries(
            Map.entry("policy", new Claimer("ui2_policy", "cp_policy_collect")),
            Map.entry("backup", new Claimer("ui2_backup", "cp_gateway_backup")),
            Map.entry("inventory", new Claimer("ui2_inventory", "cp_inventory_collect")),
            Map.entry("diagnostics", new Claimer("ui2_diagnostics", "diagnostic_read")),
            Map.entry("failover", new Claimer("ui2_failover", "cp_cluster_failover")),
            Map.entry("configuration", new Claimer("ui2_configuration", "cp_configuration_collect")),
            // No job type maps to the scheduler module; its role still holds the claim grants and keeps them.
            Map.entry("scheduler", new Claimer("ui2_scheduler", "cp_inventory_collect")),
            Map.entry("general", new Claimer("ui2_worker_general", "cp_inventory_collect")),
            Map.entry("packet_analysis", new Claimer("ui2_packet_analysis", "packet_analysis_run")),
            Map.entry("script_runner", new Claimer("ui2_script_runner", "script_run")),
            Map.entry("change", new Claimer("ui2_change", "rule_change_pan")));

    /** Modules without a claiming program: no job type maps to them. */
    private static final List<String> NOT_CLAIMING = List.of("compliance");

    @Test
    void everyClaimingRoleRunsTheClaimStatement() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("claim_statement_roles")) {
            // These two programs have their own grant functions; their login scripts call them after the role exists.
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                for (String role : List.of("ui2_script_runner", "ui2_change")) {
                    st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + role + "') THEN "
                            + "CREATE ROLE " + role + " NOLOGIN; END IF; END $$");
                }
            }
            try (Connection migrate = fixture.migrateConnection(); Statement st = migrate.createStatement()) {
                st.execute("SELECT ui2_apply_script_runner_role_grants()");
                st.execute("SELECT ui2_apply_change_role_grants()");
            }

            var modules = new TreeSet<String>();
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement();
                    var rows = st.executeQuery("SELECT module FROM module_runtime_control")) {
                while (rows.next()) {
                    modules.add(rows.getString(1));
                }
            }
            var known = new TreeSet<>(CLAIMERS.keySet());
            known.addAll(NOT_CLAIMING);
            assertEquals(known, modules, "a new module needs its claiming role here");

            var failures = new ArrayList<String>();
            for (var entry : CLAIMERS.entrySet()) {
                Claimer claimer = entry.getValue();
                try (Connection connection = fixture.adminDatabaseConnection(); Statement st = connection.createStatement()) {
                    st.execute("SET ROLE " + claimer.role());
                    var leases = new JooqJobLeaseDao(
                            new JooqTransactionBoundary(DSL.using(connection, SQLDialect.POSTGRES)),
                            JobWindowTestPolicy.PERMISSIVE);
                    try {
                        assertDoesNotThrow(() -> leases.claimNext(entry.getKey() + "-" + UUID.randomUUID(),
                                List.of(claimer.capability()), Duration.ofSeconds(60)));
                    } catch (AssertionError e) {
                        failures.add(claimer.role() + ": " + e.getCause().getMessage());
                    }
                }
            }
            assertEquals(List.of(), failures);
        }
    }
}
