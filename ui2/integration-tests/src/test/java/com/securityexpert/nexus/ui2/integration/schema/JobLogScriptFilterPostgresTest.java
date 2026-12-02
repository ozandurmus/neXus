package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.time.Instant;
import java.util.List;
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
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRunRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobPage;
import com.securityexpert.nexus.ui2.service.audit.JobLogQueryService.JobQuery;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Real-PostgreSQL proof of the Jobs screen's {@code script_id} filter (SCRIPT_EXECUTION_CONTRACT 3.6): only the runs
 * of the named script are listed, the count equals that script's run history, another script's runs and a device job
 * are not listed, an unknown script is an empty page and the filter composes with the state and the start of the
 * window. Synthetic ids only.
 */
class JobLogScriptFilterPostgresTest {

    private static final String RUNNER_ACTOR = "system:script_runner";
    private static final String SHA = "e".repeat(64);
    private static final Instant BASE = Instant.parse("2026-11-20T10:00:00Z");

    private static Ui2PostgresFixture fixture;
    private static JooqScriptRepository repo;
    private static JobLogQueryService jobs;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("job_log_script_filter");
        var dsl = DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES);
        repo = new JooqScriptRepository(new JooqTransactionBoundary(dsl));
        jobs = new JobLogQueryService(new JooqTransactionBoundary(dsl));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    private static String createScript(String suffix) {
        String id = "script-jobs-" + suffix;
        ScriptRecord script = new ScriptRecord(id, "audit-" + suffix, "sh", 1, true, Optional.empty(), 300,
                List.of("192.0.2.10:443"), List.of("dev-1"), List.of("cred-ref-1"), "syslog", "role:operator",
                Ui2Rows.ACTOR, BASE, BASE);
        ScriptVersionRecord version = new ScriptVersionRecord(id, 1, SHA, 42L,
                "script_body/" + id + "/" + SHA + ".enc", "key-1", new byte[32], List.of(), List.of("cred-ref-1"),
                List.of("dev-1"), Ui2Rows.ACTOR, BASE);
        repo.create(script, version, Ui2Rows.ACTOR, ActionRegistry.SCRIPT_WRITE);
        return id;
    }

    private static void admit(String jobId, String scriptId, Instant at) {
        repo.admitRun(jobId, scriptId, 1, "MANUAL", Optional.empty(), "role:operator", List.of("192.0.2.10:443"),
                List.of("dev-1"), List.of("cred-ref-1"), at, Ui2Rows.ACTOR, "script_run").orElseThrow();
    }

    private static void finish(String jobId, Instant at) {
        assertTrue(repo.beginDispatch(jobId, 1L, "sess-1", List.of("cred-ref-1"), at, RUNNER_ACTOR));
        assertTrue(repo.completeRun(jobId, "COMPLETED", "SUCCESS", at.plusSeconds(5), 3000L, 0, 12, 3, false, true,
                Optional.empty(), Optional.empty(), null, Optional.empty(), Optional.empty(), Optional.of("ok"),
                List.of("dev-1"), List.of("cred-ref-1"), Optional.empty(), RUNNER_ACTOR));
    }

    private static JobQuery query(Optional<String> state, Optional<Instant> since, Optional<String> scriptId) {
        return new JobQuery(state, Optional.empty(), Optional.empty(), since, Optional.empty(), Optional.empty(), 1, 50,
                Optional.empty(), Optional.empty(), false, scriptId);
    }

    private static Set<String> ids(JobPage page) {
        return page.items().stream().map(JobLogQueryService.JobEvent::jobId).collect(Collectors.toSet());
    }

    @Test
    void onlyTheRunsOfTheNamedScriptAreListedAndTheyEqualTheRunHistory() throws Exception {
        String scriptA = createScript("alpha");
        String scriptB = createScript("bravo");
        admit("job-a-1", scriptA, BASE.plusSeconds(10));
        admit("job-a-2", scriptA, BASE.plusSeconds(20));
        admit("job-a-3", scriptA, BASE.plusSeconds(30));
        admit("job-b-1", scriptB, BASE.plusSeconds(15));
        finish("job-a-1", BASE.plusSeconds(11));
        try (Connection admin = fixture.adminDatabaseConnection()) {
            // The job engine (not the script repository) moves jobs.state; the test stands in for it.
            admin.setAutoCommit(false);
            Ui2Rows.setAuditContext(admin, Ui2Rows.ACTOR, "script_run");
            try (var statement = admin.createStatement()) {
                statement.execute("update jobs set state = 'COMPLETED' where job_id = 'job-a-1'");
            }
            admin.commit();
            admin.setAutoCommit(true);
            String device = Ui2Rows.insertDevice(admin, Ui2Rows.insertCredentialReference(admin), "ENROLLED");
            Ui2Rows.insertJob(admin, device);
        }

        JobPage forA = jobs.query(query(Optional.empty(), Optional.empty(), Optional.of(scriptA)));
        assertEquals(Set.of("job-a-1", "job-a-2", "job-a-3"), ids(forA));
        assertEquals(3L, forA.total());
        // The numbers equal the script's run history.
        assertEquals(repo.findRunsByScriptId(scriptA, 100).stream().map(ScriptRunRecord::jobId)
                .collect(Collectors.toSet()), ids(forA));
        assertEquals(Set.of("job-b-1"), ids(jobs.query(query(Optional.empty(), Optional.empty(), Optional.of(scriptB)))));

        // Without the filter the page also lists the other script and the device job (the filter is what narrows it).
        assertTrue(jobs.query(query(Optional.empty(), Optional.empty(), Optional.empty())).total() >= 5L);

        // job_type is forced to script_run: another job_type beside the filter does not widen or empty the page.
        JobQuery withType = new JobQuery(Optional.empty(), Optional.of("cp_gateway_backup"), Optional.empty(),
                Optional.empty(), Optional.empty(), Optional.empty(), 1, 50, Optional.empty(), Optional.empty(), false,
                Optional.of(scriptA));
        assertEquals(3L, jobs.query(withType).total());

        // Composes with state and since.
        assertEquals(Set.of("job-a-1"), ids(jobs.query(query(Optional.of("COMPLETED"), Optional.empty(), Optional.of(scriptA)))));
        assertEquals(Set.of("job-a-2", "job-a-3"),
                ids(jobs.query(query(Optional.empty(), Optional.of(BASE.plusSeconds(20)), Optional.of(scriptA)))));
    }

    @Test
    void anUnknownScriptIsAnEmptyPageAndAnIdIsMatchedExactly() {
        String scriptId = createScript("charlie");
        admit("job-c-1", scriptId, BASE.plusSeconds(40));

        assertEquals(0L, jobs.query(query(Optional.empty(), Optional.empty(), Optional.of("script-jobs-unknown"))).total());
        // Exact equality: a prefix or a different case of a real id is a different id.
        assertEquals(0L, jobs.query(query(Optional.empty(), Optional.empty(), Optional.of("script-jobs-char"))).total());
        assertEquals(0L, jobs.query(query(Optional.empty(), Optional.empty(), Optional.of(scriptId.toUpperCase()))).total());
        assertEquals(1L, jobs.query(query(Optional.empty(), Optional.empty(), Optional.of(scriptId))).total());
    }

    @Test
    void anInvalidIdIsRefusedBeforeAnyQuery() {
        for (String bad : List.of("a b", "x'; drop table jobs;--", "a@1", "a/b", "x".repeat(129))) {
            assertThrows(IllegalArgumentException.class,
                    () -> query(Optional.empty(), Optional.empty(), Optional.of(bad)), bad);
        }
    }
}
