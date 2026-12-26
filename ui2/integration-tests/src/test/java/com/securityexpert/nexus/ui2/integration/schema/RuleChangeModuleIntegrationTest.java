package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;
import org.postgresql.ds.PGSimpleDataSource;

import com.securityexpert.nexus.ui2.capability.CanonicalCommandKey;
import com.securityexpert.nexus.ui2.capability.SignOffState;
import com.securityexpert.nexus.ui2.integration.support.JobWindowTestPolicy;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.jobs.capability.PersistenceGateRegistryPort;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.gates.JooqGateRegistryDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobLeaseDao;
import com.securityexpert.nexus.ui2.persistence.jobrecords.JooqJobStepAttemptDao;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Acceptance;
import com.securityexpert.nexus.ui2.persistence.rulechange.RuleChangeSettingsRepository.Certificate;
import com.securityexpert.nexus.ui2.persistence.runtime.ModuleRuntimeRepository;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeRequestLine;
import com.securityexpert.nexus.ui2.platform.rulechange.RuleChangeVendor;

/**
 * V462 on a real PostgreSQL 16 ({@code RULE_CHANGE_JOBS_CONTRACT} sections 2, 3, 7, 8): logged in as {@code ui2_change},
 * the module's database path works for its two job types and no other, it cannot turn a switch or accept a certificate,
 * and without a gate row every request line is refused.
 */
class RuleChangeModuleIntegrationTest {

    private static final String ROLE = "ui2_change";
    private static final String MANAGER = "dev-rc-manager-1";

    private static String password() {
        byte[] b = new byte[18];
        new SecureRandom().nextBytes(b);
        return "t" + HexFormat.of().formatHex(b);
    }

    private static void execute(Connection connection, String sql) throws SQLException {
        connection.setAutoCommit(false);
        Ui2Rows.setAuditContext(connection, Ui2Rows.ACTOR, "fixture.rule_change");
        try (Statement st = connection.createStatement()) {
            st.executeUpdate(sql);
        }
        connection.commit();
    }

    private static void insertJob(Ui2PostgresFixture fixture, String jobId, String type, String targetKind)
            throws SQLException {
        try (Connection app = fixture.appConnection()) {
            execute(app, "insert into jobs(job_id, job_type, capability_id, target_kind, target_ref, "
                    + "submitted_by_actor_fingerprint, submitted_at, idempotency_key, action_class, state) values ('"
                    + jobId + "', '" + type + "', '" + type + "', '" + targetKind + "', 'ref-1', 'actor', now(), 'k-"
                    + jobId + "', 'configuration-write', 'REQUESTED')");
        }
    }

    private static TransactionBoundary boundary(Ui2PostgresFixture fixture, String user, String password) {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(fixture.databaseJdbcUrl());
        source.setUser(user);
        source.setPassword(password);
        return new JooqTransactionBoundary(DSL.using(source, SQLDialect.POSTGRES));
    }

    @Test
    void theChangeRoleRunsItsOwnJobsReadsTheSwitchesAndCanTurnNothingOn() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_change_role")) {
            String pw = password();
            try (Connection admin = fixture.adminDatabaseConnection(); Statement st = admin.createStatement()) {
                st.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + ROLE + "') THEN "
                        + "CREATE ROLE " + ROLE + " NOLOGIN; END IF; END $$");
                st.execute("ALTER ROLE " + ROLE + " LOGIN PASSWORD '" + pw + "'");
            }
            try (Connection migrate = fixture.migrateConnection(); Statement st = migrate.createStatement()) {
                st.execute("SELECT ui2_apply_change_role_grants()");
            }
            var change = boundary(fixture, ROLE, pw);
            var app = new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));

            jobsOfItsOwnTypesOnly(fixture, change, app);
            switchesAndCertificate(fixture, change, app);
            noLineWithoutAGateRow(fixture, change);
            foreignTablesAndSwitchWritesAreDenied(fixture, pw);
        }
    }

    private void jobsOfItsOwnTypesOnly(Ui2PostgresFixture fixture, TransactionBoundary change,
            TransactionBoundary app) throws Exception {
        insertJob(fixture, "job-rc-1", "rule_change_pan", "rule_change");
        insertJob(fixture, "job-rc-2", "rule_change_cp", "rule_change");
        insertJob(fixture, "job-rc-script", "script_run", "script");
        // The rule change target shape is for the two rule change types only.
        assertThrows(SQLException.class, () -> insertJob(fixture, "job-rc-bad", "script_run", "rule_change"));

        String general = "general-" + UUID.randomUUID();
        assertTrue(new ModuleRuntimeRepository(app).heartbeat("general", general));
        assertTrue(new JooqJobLeaseDao(app, JobWindowTestPolicy.PERMISSIVE).claimNext(general,
                List.of("rule_change_pan", "rule_change_cp"), Duration.ofSeconds(60)).isEmpty(),
                "no other module claims a rule change job");

        ModuleRuntimeRepository runtime = new ModuleRuntimeRepository(change);
        String worker = "change-" + UUID.randomUUID();
        assertTrue(runtime.heartbeat("change", worker), "the change module owns its row");
        var leases = new JooqJobLeaseDao(change, JobWindowTestPolicy.PERMISSIVE);
        assertTrue(leases.claimNext(worker, List.of("script_run"), Duration.ofSeconds(60)).isEmpty(),
                "the change module claims no foreign job type");

        List<String> claimed = new java.util.ArrayList<>();
        var first = leases.claimNext(worker, List.of("rule_change_pan", "rule_change_cp"), Duration.ofSeconds(60))
                .orElseThrow();
        claimed.add(first.jobId());
        assertTrue(leases.heartbeat(first.jobId(), first.leaseEpoch(), Duration.ofSeconds(60)));
        assertTrue(leases.transitionState(first.jobId(), first.leaseEpoch(), "CLAIMED", "REJECTED",
                "system:worker", "rule_change_run_refused", "RULE_CHANGE_RUN_NOT_BUILT"));

        var second = leases.claimNext(worker, List.of("rule_change_pan", "rule_change_cp"), Duration.ofSeconds(60))
                .orElseThrow();
        claimed.add(second.jobId());
        assertTrue(leases.transitionState(second.jobId(), second.leaseEpoch(), "CLAIMED", "EXECUTING",
                "system:worker", "rule_change_running"));
        var attempts = new JooqJobStepAttemptDao(change);
        String attempt = attempts.insertPreContact(second.jobId(), second.leaseEpoch(), 0, "RULE_CHANGE",
                "configuration-write", 1);
        assertTrue(attempts.writeOutcome(attempt, second.leaseEpoch(), "MATCHED", null, true, 10L, 0L, null));
        assertTrue(leases.transitionState(second.jobId(), second.leaseEpoch(), "EXECUTING", "COMPLETED",
                "system:worker", "rule_change_completed", "COMPLETED"));
        assertEquals(List.of("job-rc-1", "job-rc-2"), claimed.stream().sorted().toList());
        assertTrue(runtime.heartbeat("change", worker));
        runtime.releaseOwnership("change", worker);
    }

    private void switchesAndCertificate(Ui2PostgresFixture fixture, TransactionBoundary change,
            TransactionBoundary app) throws Exception {
        String credential;
        try (Connection db = fixture.appConnection()) {
            credential = Ui2Rows.insertCredentialReference(db);
            execute(db, "insert into devices(device_id, vendor_hint, registration_source, is_test_target, "
                    + "enrollment_state, disabled, credential_reference_id, role, identity_mismatch_state, "
                    + "peer_follow_outcome) values ('" + MANAGER + "', 'palo_alto', 'manual', true, 'ENROLLED', false, '"
                    + credential + "', 'management_server', 'NONE', 'NONE')");
        }
        var read = new RuleChangeSettingsRepository(change);
        var person = new RuleChangeSettingsRepository(app);
        assertEquals(List.of(MANAGER), read.managers().stream().map(m -> m.deviceId()).toList());
        for (RuleChangeVendor vendor : RuleChangeVendor.values()) {
            assertFalse(read.vendorEnabled(vendor), "switches start OFF");
        }
        assertFalse(read.targetAllowed(MANAGER, "DG-TANGO"));
        assertFalse(read.accountAllowed(credential, MANAGER));
        assertFalse(read.managerReadsPaused(MANAGER));
        assertEquals(List.of(), read.accounts().stream().filter(a -> a.displayName() == null).toList());

        var shown = new Certificate("a".repeat(64), "fw-tango-mgmt", "test-authority",
                Instant.parse("2030-01-01T00:00:00Z"));
        assertEquals(Acceptance.NOT_ACCEPTED, read.observe(MANAGER, shown, "system:worker"));
        assertEquals(Optional.empty(), read.pinnedFingerprint(MANAGER), "an observation pins nothing");
        var pending = person.certificates().get(0);
        assertEquals("PENDING", pending.status());
        assertFalse(person.accept(MANAGER, pending.entryId(), "b".repeat(64), "person"),
                "only the fingerprint that was shown");
        assertTrue(person.accept(MANAGER, pending.entryId(), "a".repeat(64), "person"));
        assertEquals(Acceptance.ACCEPTED, read.observe(MANAGER, shown, "system:worker"));
        var other = new Certificate("c".repeat(64), "fw-tango-mgmt", "test-authority", shown.notAfter());
        assertEquals(Acceptance.CHANGED, read.observe(MANAGER, other, "system:worker"));
        assertEquals(Optional.of("a".repeat(64)), read.pinnedFingerprint(MANAGER));

        person.setVendorSwitch(RuleChangeVendor.PALO_ALTO, true, "maintenance window", "person");
        person.setTargetPermission(MANAGER, "DG-TANGO", true, null, "person");
        person.setAccountPermission(credential, MANAGER, true, null, "person");
        assertTrue(read.vendorEnabled(RuleChangeVendor.PALO_ALTO));
        assertFalse(read.vendorEnabled(RuleChangeVendor.CHECK_POINT));
        assertTrue(read.targetAllowed(MANAGER, "DG-TANGO"));
        assertFalse(read.targetAllowed(MANAGER, "dg-tango"), "a target name is an identifier, never normalised");
        assertTrue(read.accountAllowed(credential, MANAGER));
        try (Connection db = fixture.migrateConnection()) {
            assertTrue(Ui2Rows.countAuditRows(db, "rule_change_vendor_switch", "palo_alto") >= 1);
            assertTrue(Ui2Rows.count(db, "select count(*) from audit_log where table_name = "
                    + "'rule_change_target_permission'") >= 1);
            assertEquals(0L, Ui2Rows.count(db, "select count(*) from audit_log where table_name = "
                    + "'rule_change_target_permission' and (row_pk like '%TANGO%' or after_state::text like '%TANGO%')"),
                    "the target name never reaches the audit log");
        }
    }

    /**
     * What the module's request gate reads, under its own role. The refusal itself is {@code RuleChangeRequestGateTest} in
     * {@code worker-change}; this module may not depend on a worker unit.
     */
    private void noLineWithoutAGateRow(Ui2PostgresFixture fixture, TransactionBoundary change) throws Exception {
        var gates = new PersistenceGateRegistryPort(new JooqGateRegistryDao(change));
        try (Connection db = fixture.migrateConnection()) {
            assertEquals(0L, Ui2Rows.count(db, "select count(*) from gate_registry where gate_id like 'rule_change%'"),
                    "the repository ships no gate row for a rule change line");
        }
        for (RuleChangeRequestLine line : RuleChangeRequestLine.values()) {
            assertEquals(List.of(), gates.findByCanonicalKey(key(line)), line.name());
        }
        // A row that exists in this test only.
        String line = "rule_change_p5";
        try (Connection db = fixture.migrateConnection()) {
            execute(db, "insert into gate_registry(gate_id, vendor, platform_role_scope, shell_context, "
                    + "transport_kind, canonical_command_key, action_class, sign_off_state, timeout_s, retry_rule, "
                    + "max_frequency, session_reuse_rule, unsupported_behavior_ref, secret_output_risk, "
                    + "source_document_pointer) values ('" + line + "', 'palo_alto', 'panorama', 'not_applicable', "
                    + "'PAN_XML_API', '" + line + "', 'configuration-write', 'SIGNED_OFF', 60, 'none', 'test', "
                    + "'test', 'test', 'test', 'test')");
        }
        var rows = gates.findByCanonicalKey(key(RuleChangeRequestLine.P5));
        assertEquals(1, rows.size());
        assertEquals(SignOffState.SIGNED_OFF, rows.get(0).signOffState());
        assertEquals(RuleChangeRequestLine.P5.actionClass(), rows.get(0).actionClass());
    }

    private static CanonicalCommandKey key(RuleChangeRequestLine line) {
        return new CanonicalCommandKey(line.vendor().value(), line.platformRoleScope(),
                RuleChangeRequestLine.SHELL_CONTEXT, line.transportKind(), line.gateId());
    }

    private void foreignTablesAndSwitchWritesAreDenied(Ui2PostgresFixture fixture, String pw) throws Exception {
        PGSimpleDataSource source = new PGSimpleDataSource();
        source.setUrl(fixture.databaseJdbcUrl());
        source.setUser(ROLE);
        source.setPassword(pw);
        try (Connection broker = source.getConnection(); Statement st = broker.createStatement()) {
            for (String table : List.of("script", "script_run", "sessions", "audit_log", "backup_artefact",
                    "local_credentials")) {
                SQLException denied = assertThrows(SQLException.class,
                        () -> st.executeQuery("select 1 from " + table + " limit 1"), table);
                assertEquals("42501", denied.getSQLState(), table);
            }
            for (String write : List.of("update rule_change_vendor_switch set enabled = true",
                    "insert into rule_change_target_permission(manager_device_id, target_name, allowed, changed_by) "
                            + "values ('x', 'y', true, 'z')",
                    "update rule_change_account_permission set allowed = true",
                    "update rule_change_manager_certificate set status = 'ACTIVE'",
                    "insert into rule_change_manager_certificate(entry_id, manager_device_id, fingerprint_sha256, "
                            + "subject_cn, issuer_cn, not_after, status) values ('e', 'm', '" + "d".repeat(64)
                            + "', 's', 'i', now(), 'ACTIVE')",
                    "update devices set disabled = true")) {
                SQLException denied = assertThrows(SQLException.class, () -> st.executeUpdate(write), write);
                assertEquals("42501", denied.getSQLState(), write);
            }
        }
    }
}
