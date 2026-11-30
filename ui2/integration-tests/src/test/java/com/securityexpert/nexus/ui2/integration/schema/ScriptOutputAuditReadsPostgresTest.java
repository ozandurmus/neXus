package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.List;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository.OutputAuditReads;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Real-PostgreSQL proof of {@link JooqScriptRepository#outputAuditReads}: the per-run count of
 * {@code script_output_download} audit rows and the time of the newest, the read surface the real-environment check
 * R09 needs. A run with no row counts 0 with no time; each {@code auditOutputDownload} adds one row to its own run
 * only; the run's other audit rows (the state changes of the run itself) are not counted.
 */
class ScriptOutputAuditReadsPostgresTest {

    private static final String SHA = "e".repeat(64);
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final String READER = "fp-reader-synthetic";

    private static Ui2PostgresFixture fixture;
    private static JooqScriptRepository repo;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("script_output_audit_reads");
        repo = new JooqScriptRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static String createScript(String suffix) {
        String id = "script-oar-" + suffix;
        ScriptRecord script = new ScriptRecord(
                id, "audit-reads-" + suffix, "sh", 1, false, Optional.empty(), 300,
                List.of(), List.of(), List.of(), "none", "role:operator", Ui2Rows.ACTOR, NOW, NOW);
        ScriptVersionRecord version = new ScriptVersionRecord(
                id, 1, SHA, 42L, "script_body/" + id + "/" + SHA + ".enc", "key-1", new byte[32],
                List.of(), List.of(), List.of(), Ui2Rows.ACTOR, NOW);
        repo.create(script, version, Ui2Rows.ACTOR, ActionRegistry.SCRIPT_WRITE);
        return id;
    }

    private static void admit(String jobId, String scriptId) {
        assertTrue(repo.admitRun(jobId, scriptId, 1, "MANUAL", Optional.empty(), "role:operator", List.of(), List.of(),
                List.of(), NOW, Ui2Rows.ACTOR, "script_run").isPresent(), jobId);
    }

    @Test
    void aRunWithoutReadsCountsZeroWithNoTime() {
        String scriptId = createScript("zero");
        admit("job-oar-zero", scriptId);
        OutputAuditReads reads = repo.outputAuditReads("job-oar-zero");
        assertEquals(0L, reads.count());
        assertTrue(reads.lastAt().isEmpty());
        assertEquals(0L, repo.outputAuditReads("job-oar-never-existed").count());
    }

    @Test
    void eachReadAddsOneRowToItsOwnRunOnly() throws Exception {
        String scriptId = createScript("two");
        admit("job-oar-a", scriptId);
        admit("job-oar-b", scriptId);

        repo.auditOutputDownload("job-oar-a", READER);
        OutputAuditReads afterOne = repo.outputAuditReads("job-oar-a");
        assertEquals(1L, afterOne.count());
        assertTrue(afterOne.lastAt().isPresent());
        repo.auditOutputDownload("job-oar-a", READER);
        repo.auditOutputDownload("job-oar-b", READER);

        OutputAuditReads a = repo.outputAuditReads("job-oar-a");
        OutputAuditReads b = repo.outputAuditReads("job-oar-b");
        assertEquals(2L, a.count());
        assertEquals(1L, b.count());
        assertTrue(!a.lastAt().orElseThrow().isBefore(afterOne.lastAt().orElseThrow()), "the newest time never goes back");

        // The newest time is the newest row of that run, and the count equals the rows a direct count finds.
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery("select count(*) as n from audit_log where table_name = 'script_run' "
                    + "and action_id = 'script_output_download' and row_pk = 'job-oar-a'");
            assertTrue(rs.next());
            assertEquals(2L, rs.getLong("n"));
            ResultSet all = st.executeQuery("select count(*) as n from audit_log where table_name = 'script_run' "
                    + "and row_pk = 'job-oar-a'");
            assertTrue(all.next());
            assertTrue(all.getLong("n") > 2L, "the run's own state-change rows exist and are not counted");
        }
    }
}
