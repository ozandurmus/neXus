package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.service.audit.JobFamilies;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobQuery;

/**
 * Real-PostgreSQL proof of the shared Jobs routes' module-family scope (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.5
 * item 2, module structure step 2): the page, the counts, the facets and the per-job family lookup keep a caller to the
 * job families of its entitled modules; an unclassified job reaches only a caller entitled to every module, and the
 * V345 seed lists role:policy_engineer as a built-in role. Synthetic ids only.
 */
class JobFamilyScopePostgresTest {

    private static Ui2PostgresFixture fixture;
    private static JobLogQueryService jobs;
    private static final Map<String, String> FAMILY_BY_TYPE = Map.of(
            "cp_gateway_backup", "recovery",
            "data_sanitize_run", "operations",
            "discovery_subnet_scan", "inventory",
            "zone_matrix_evaluate", "policy",
            "harness.collect", JobFamilies.UNCLASSIFIED);

    @BeforeAll
    static void migrate() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("job_family_scope");
        jobs = new JobLogQueryService(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
        try (Connection admin = fixture.adminDatabaseConnection()) {
            String device = Ui2Rows.insertDevice(admin, Ui2Rows.insertCredentialReference(admin), "ENROLLED");
            admin.setAutoCommit(false);
            Ui2Rows.setAuditContext(admin, Ui2Rows.ACTOR, "job_family_scope_test");
            try (var insert = admin.prepareStatement("INSERT INTO jobs(job_id, job_type, target_kind, target_device_id, "
                    + "submitted_by_actor_fingerprint, state, action_class) VALUES (?, ?, 'device', ?, ?, 'COMPLETED', 'read')")) {
                for (String type : FAMILY_BY_TYPE.keySet()) {
                    insert.setString(1, "job-scope-" + type.replace('.', '-'));
                    insert.setString(2, type);
                    insert.setString(3, device);
                    insert.setString(4, Ui2Rows.ACTOR);
                    insert.executeUpdate();
                }
            }
            admin.commit();
            admin.setAutoCommit(true);
        }
    }

    @AfterAll
    static void drop() {
        if (fixture != null) fixture.close();
    }

    private static JobQuery all() {
        return new JobQuery(Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(), Optional.empty(),
                Optional.empty(), 1, 50, Optional.empty(), Optional.empty(), false, Optional.empty());
    }

    private static Set<String> types(JobPage page) {
        return page.items().stream().map(JobLogQueryService.JobEvent::jobType).collect(Collectors.toSet());
    }

    @Test
    void eachFamilyScopeListsCountsAndFacetsOnlyItsOwnJobs() {
        assertEquals(FAMILY_BY_TYPE.keySet(), types(jobs.query(all(), JobFamilies.filter(Set.of(), true))),
                "a caller entitled to every module sees every family, the unclassified one included");
        assertEquals(Set.of("cp_gateway_backup"), types(jobs.query(all(), JobFamilies.filter(Set.of("recovery"), false))));
        assertEquals(Set.of("data_sanitize_run", "discovery_subnet_scan"),
                types(jobs.query(all(), JobFamilies.filter(Set.of("operations", "inventory"), false))));
        assertEquals(Set.of("zone_matrix_evaluate"), types(jobs.query(all(), JobFamilies.filter(Set.of("policy"), false))));
        assertEquals(Set.of(), types(jobs.query(all(), JobFamilies.filter(Set.of(), false))), "no module, no job");

        var recovery = JobFamilies.filter(Set.of("recovery"), false);
        assertEquals(1L, jobs.stats(recovery).total());
        assertEquals(List.of("cp_gateway_backup"), jobs.facets(recovery).jobTypes());
        assertEquals(1L, jobs.latestPerDevice(all(), recovery).total());
        assertTrue(jobs.exportCsv(all(), recovery).contains("cp_gateway_backup"));
        assertTrue(!jobs.exportCsv(all(), recovery).contains("data_sanitize_run"));
    }

    @Test
    void theFamilyOfOneJobIsReadFromTheSameRule() {
        for (var entry : FAMILY_BY_TYPE.entrySet()) {
            assertEquals(Optional.of(entry.getValue()), jobs.familyOf("job-scope-" + entry.getKey().replace('.', '-')), entry.getKey());
        }
        assertEquals(Optional.empty(), jobs.familyOf("job-scope-unknown"));
    }

    @Test
    void theV345SeedListsThePolicyEngineerAsABuiltInRole() throws Exception {
        try (Connection admin = fixture.adminDatabaseConnection();
                var statement = admin.createStatement();
                var rows = statement.executeQuery("SELECT name, is_system FROM rbac_roles WHERE token_string = 'role:policy_engineer'")) {
            assertTrue(rows.next(), "role:policy_engineer is seeded");
            assertEquals("Policy Engineer", rows.getString(1));
            assertTrue(rows.getBoolean(2));
            assertTrue(!rows.next(), "exactly one row");
        }
        // rbac_roles is audited (V153): the seed carries its own actor and action, or Flyway fails with audit_context_missing.
        try (Connection admin = fixture.adminDatabaseConnection();
                var statement = admin.createStatement();
                var rows = statement.executeQuery("SELECT count(*) FROM audit_log WHERE table_name = 'rbac_roles' AND operation = 'INSERT'"
                        + " AND actor_fingerprint = 'migration:V345_policy_engineer_role' AND action_id = 'policy_engineer_role_by_migration'")) {
            assertTrue(rows.next());
            assertEquals(1, rows.getInt(1), "one audited seed row");
        }
    }
}
