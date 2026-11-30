package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.Optional;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.integration.support.Ui2Rows;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactClass;
import com.securityexpert.nexus.ui2.persistence.artefact.ArtefactStore;
import com.securityexpert.nexus.ui2.persistence.artefact.FileArtefactStore;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRecord;
import com.securityexpert.nexus.ui2.persistence.device.CredentialReferenceRepository;
import com.securityexpert.nexus.ui2.persistence.script.JooqScriptRepository;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRecord;
import com.securityexpert.nexus.ui2.persistence.script.ScriptRepository.ExpiredRunOutput;
import com.securityexpert.nexus.ui2.persistence.script.ScriptVersionRecord;
import com.securityexpert.nexus.ui2.platform.ArtefactStoreCipher;
import com.securityexpert.nexus.ui2.service.script.ScriptExecutionService;
import com.securityexpert.nexus.ui2.service.security.ActionRegistry;

/**
 * Real-PostgreSQL proof of the 30-day output retention query and clear of {@link JooqScriptRepository}
 * ({@code SCRIPT_EXECUTION_CONTRACT.md} section 2 raw-evidence law, decision 3 one month, section 4.3 pruning), the
 * repository side of {@code ScriptOutputRetentionDownloadSequenceOracleTest}: {@code findRunsWithOutputOlderThan}
 * offers only terminal runs, strictly older than the cutoff by {@code coalesce(finished_at, requested_at)}, that still
 * hold a ref, a wrapped key or a tail, oldest first with the job id as tie-break, limit honoured and capped at 500;
 * {@code clearExpiredRunOutput} empties the four output columns once under the retention actor; and the service's
 * prune, at microsecond precision, keeps a run exactly at the cutoff and clears one a microsecond older.
 *
 * <p>The retention read is not scoped to a script, so every test first empties the output columns of every earlier
 * row of this class's own database; the tests are order-independent.</p>
 */
class ScriptOutputRetentionQueryPostgresTest {

    private static final String RUNNER_ACTOR = "system:script_runner";
    private static final String RETENTION_ACTOR = ScriptExecutionService.RETENTION_ACTOR;
    private static final String SHA = "e".repeat(64);
    private static final Instant NOW = Instant.parse("2026-06-01T12:00:00Z");
    private static final Instant CUTOFF = NOW.minus(Duration.ofDays(30));
    private static final Duration MICRO = Duration.ofNanos(1000);

    private static Ui2PostgresFixture fixture;
    private static JooqScriptRepository repo;

    @TempDir
    Path temp;

    @BeforeAll
    static void migrate() {
        fixture = Ui2PostgresFixture.createAndMigrate("script_output_retention");
        repo = new JooqScriptRepository(
                new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @AfterAll
    static void drop() {
        if (fixture != null) {
            fixture.close();
        }
    }

    @BeforeEach
    void forgetEarlierOutput() throws SQLException {
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_key_id = NULL, output_wrapped_data_key = NULL, "
                + "output_tail = NULL WHERE output_artefact_ref IS NOT NULL OR output_key_id IS NOT NULL "
                + "OR output_wrapped_data_key IS NOT NULL OR output_tail IS NOT NULL");
    }

    // ------------------------------------------------------------------ helpers

    private static String createScript(String suffix) {
        String id = "script-ret-" + suffix;
        ScriptRecord script = new ScriptRecord(
                id, "retention-" + suffix, "sh", 1, false, Optional.empty(), 300,
                List.of(), List.of(), List.of(), "none", "role:operator", Ui2Rows.ACTOR, NOW, NOW);
        ScriptVersionRecord version = new ScriptVersionRecord(
                id, 1, SHA, 42L, "script_body/" + id + "/" + SHA + ".enc", "key-1", new byte[32],
                List.of(), List.of(), List.of(), Ui2Rows.ACTOR, NOW);
        repo.create(script, version, Ui2Rows.ACTOR, ActionRegistry.SCRIPT_WRITE);
        return id;
    }

    private static void admit(String jobId, String scriptId, Instant requestedAt) {
        assertTrue(repo.admitRun(jobId, scriptId, 1, "MANUAL", Optional.empty(), "role:operator", List.of(), List.of(),
                List.of(), requestedAt, Ui2Rows.ACTOR, "script_run").isPresent(), jobId);
    }

    /** Admits and closes a run in {@code state} at {@code finishedAt} with an artefact ref, wrapped key and tail. */
    private static void finished(String jobId, String scriptId, String state, Instant finishedAt) {
        admit(jobId, scriptId, finishedAt.minusSeconds(60));
        String outcome = switch (state) {
            case "COMPLETED" -> "SUCCESS";
            case "FAILED" -> "FAILURE";
            default -> state;
        };
        assertTrue(repo.completeRun(jobId, state, outcome, finishedAt, 1000L, 0, 10, 0, false, false,
                Optional.of("script_output/" + scriptId + "/" + jobId + ".enc"), Optional.of("key-1"), wrappedKey(),
                Optional.of(SHA), Optional.of(10L), Optional.of("synthetic tail"), List.of(), List.of(),
                Optional.empty(), RUNNER_ACTOR), jobId);
    }

    private static byte[] wrappedKey() {
        byte[] wrapped = new byte[32];
        wrapped[3] = 7;
        return wrapped;
    }

    private static void jdbc(String sql, Object... params) throws SQLException {
        try (Connection c = fixture.migrateConnection()) {
            c.setAutoCommit(false);
            Ui2Rows.setAuditContext(c, Ui2Rows.ACTOR, "harness.seed");
            try (PreparedStatement ps = c.prepareStatement(sql)) {
                for (int i = 0; i < params.length; i++) {
                    ps.setObject(i + 1, params[i] instanceof Instant t ? Timestamp.from(t) : params[i]);
                }
                ps.executeUpdate();
            }
            c.commit();
        }
    }

    private static List<String> listed(Instant cutoff, int limit) {
        return repo.findRunsWithOutputOlderThan(cutoff, limit).stream().map(ExpiredRunOutput::jobId).toList();
    }

    private static String lit(String s) {
        return "'" + s.replace("'", "''") + "'";
    }

    // ------------------------------------------------------------------ the query

    @Test
    void onlyTerminalRunsAreOfferedAndNeverAQueuedOrExecutingOne() throws SQLException {
        String scriptId = createScript("states");
        Instant old = NOW.minus(Duration.ofDays(40));
        // Queued and executing runs holding planted output, older than every terminal one.
        admit("job-st-requested", scriptId, old.minus(Duration.ofDays(5)));
        admit("job-st-running", scriptId, old.minus(Duration.ofDays(5)));
        assertTrue(repo.beginDispatch("job-st-running", 1L, "sess-1", List.of(), old.minus(Duration.ofDays(5)),
                RUNNER_ACTOR));
        jdbc("UPDATE script_run SET output_tail = 'synthetic tail', output_wrapped_data_key = ? "
                + "WHERE job_id IN ('job-st-requested', 'job-st-running')", (Object) wrappedKey());
        finished("job-st-completed", scriptId, "COMPLETED", old.plusSeconds(1));
        finished("job-st-failed", scriptId, "FAILED", old.plusSeconds(2));
        finished("job-st-timed-out", scriptId, "TIMED_OUT", old.plusSeconds(3));
        finished("job-st-cancelled", scriptId, "CANCELLED", old.plusSeconds(4));
        // A run cancelled before it started never finished: it ages by its request time.
        admit("job-st-cancelled-unstarted", scriptId, old.plusSeconds(5));
        jdbc("UPDATE script_run SET state = 'CANCELLED', outcome = 'CANCELLED', output_tail = 'synthetic tail' "
                + "WHERE job_id = 'job-st-cancelled-unstarted'");

        assertEquals(List.of("job-st-completed", "job-st-failed", "job-st-timed-out", "job-st-cancelled",
                "job-st-cancelled-unstarted"), listed(CUTOFF, 100));
    }

    @Test
    void aRunExactlyAtTheCutoffIsKeptAndTheAgeIsTheFinishTimeElseTheRequestTime() throws SQLException {
        String scriptId = createScript("cutoff");
        finished("job-cu-at", scriptId, "COMPLETED", CUTOFF);
        finished("job-cu-a-older", scriptId, "COMPLETED", CUTOFF.minus(MICRO));
        // Requested long before the cutoff but finished after it: the finish time decides, kept.
        admit("job-cu-late-finish", scriptId, CUTOFF.minus(Duration.ofDays(10)));
        assertTrue(repo.completeRun("job-cu-late-finish", "FAILED", "FAILURE", CUTOFF.plusSeconds(1), 1000L, 2, 1, 0,
                false, false, Optional.empty(), Optional.empty(), null, Optional.empty(), Optional.empty(),
                Optional.of("synthetic tail"), List.of(), List.of(), Optional.empty(), RUNNER_ACTOR));
        // Never finished: the request time decides; one microsecond older is offered, exactly at the cutoff is kept.
        admit("job-cu-b-unstarted-older", scriptId, CUTOFF.minus(MICRO));
        admit("job-cu-unstarted-at", scriptId, CUTOFF);
        jdbc("UPDATE script_run SET state = 'CANCELLED', outcome = 'CANCELLED', output_tail = 'synthetic tail' "
                + "WHERE job_id IN ('job-cu-b-unstarted-older', 'job-cu-unstarted-at')");

        // Same age, so the job id breaks the tie.
        assertEquals(List.of("job-cu-a-older", "job-cu-b-unstarted-older"), listed(CUTOFF, 100));
        assertEquals(List.of("job-cu-a-older", "job-cu-b-unstarted-older", "job-cu-at", "job-cu-unstarted-at"),
                listed(CUTOFF.plus(MICRO), 100));
    }

    @Test
    void onlyRowsThatStillHoldARefAWrappedKeyOrATailAreOffered() throws SQLException {
        String scriptId = createScript("holds");
        Instant old = NOW.minus(Duration.ofDays(45));
        for (String v : List.of("all", "ref", "key", "tail", "none")) {
            finished("job-ho-" + v, scriptId, "COMPLETED", old);
        }
        jdbc("UPDATE script_run SET output_key_id = NULL, output_wrapped_data_key = NULL, output_tail = NULL "
                + "WHERE job_id = 'job-ho-ref'");
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_key_id = NULL, output_tail = NULL "
                + "WHERE job_id = 'job-ho-key'");
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_key_id = NULL, output_wrapped_data_key = NULL "
                + "WHERE job_id = 'job-ho-tail'");
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_key_id = NULL, output_wrapped_data_key = NULL, "
                + "output_tail = NULL WHERE job_id = 'job-ho-none'");

        assertEquals(List.of("job-ho-all", "job-ho-key", "job-ho-ref", "job-ho-tail"), listed(CUTOFF, 100));
        List<ExpiredRunOutput> rows = repo.findRunsWithOutputOlderThan(CUTOFF, 100);
        assertEquals(Optional.of("script_output/" + scriptId + "/job-ho-all.enc"), rows.get(0).outputArtefactRef());
        assertTrue(rows.get(1).outputArtefactRef().isEmpty(), "key only: no ref to delete");
        assertEquals(Optional.of("script_output/" + scriptId + "/job-ho-ref.enc"), rows.get(2).outputArtefactRef());
        assertTrue(rows.get(3).outputArtefactRef().isEmpty(), "tail only: no ref to delete");
    }

    @Test
    void oldestFirstWithTheJobIdAsTieBreakAndTheLimitHonoured() {
        String scriptId = createScript("order");
        Instant tie = NOW.minus(Duration.ofDays(50));
        // Created out of order on purpose.
        finished("job-or-b", scriptId, "COMPLETED", tie);
        finished("job-or-z-oldest", scriptId, "FAILED", tie.minus(MICRO));
        finished("job-or-c", scriptId, "TIMED_OUT", tie);
        finished("job-or-a", scriptId, "COMPLETED", tie);
        finished("job-or-0-newest", scriptId, "COMPLETED", tie.plusSeconds(1));

        assertEquals(List.of("job-or-z-oldest", "job-or-a", "job-or-b", "job-or-c", "job-or-0-newest"),
                listed(CUTOFF, 100));
        assertEquals(List.of("job-or-z-oldest", "job-or-a"), listed(CUTOFF, 2));
        assertEquals(List.of("job-or-z-oldest"), listed(CUTOFF, 1));
        assertTrue(listed(CUTOFF, 0).isEmpty());
        assertTrue(listed(CUTOFF, -1).isEmpty());
        assertTrue(repo.findRunsWithOutputOlderThan(null, 10).isEmpty());
    }

    @Test
    void theLimitIsCappedAt500() throws SQLException {
        String scriptId = createScript("cap");
        Instant base = NOW.minus(Duration.ofDays(200));
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 520; i++) {
            String id = String.format("job-cap-%04d", i);
            admit(id, scriptId, base.plusSeconds(i));
            ids.add(id);
        }
        jdbc("UPDATE script_run SET state = 'COMPLETED', outcome = 'SUCCESS', "
                + "finished_at = requested_at + interval '1 second', output_tail = 'synthetic tail' "
                + "WHERE job_id LIKE 'job-cap-%'");

        assertEquals(ids.subList(0, 500), listed(CUTOFF, 1000));
        assertEquals(500, listed(CUTOFF, 501).size());
        assertEquals(500, listed(CUTOFF, Integer.MAX_VALUE).size());
        assertEquals(ids.subList(0, 500), listed(CUTOFF, 500));
        assertEquals(ids.subList(0, 499), listed(CUTOFF, 499));
    }

    @Test
    void theExclusionVariantSkipsExcludedJobIdsKeepsTheOrderAndTheClampAndAnEmptySetIsTheOldQuery() throws SQLException {
        String scriptId = createScript("exclude");
        Instant tie = NOW.minus(Duration.ofDays(50));
        finished("job-ex-b", scriptId, "COMPLETED", tie);
        finished("job-ex-z-oldest", scriptId, "FAILED", tie.minus(MICRO));
        finished("job-ex-c", scriptId, "TIMED_OUT", tie);
        finished("job-ex-a", scriptId, "COMPLETED", tie);
        finished("job-ex-0-newest", scriptId, "COMPLETED", tie.plusSeconds(1));

        // An empty (or null) set is the two-argument query.
        assertEquals(listed(CUTOFF, 100), excluding(Set.of(), 100));
        assertEquals(listed(CUTOFF, 100), repo.findRunsWithOutputOlderThan(CUTOFF, null, 100).stream()
                .map(ExpiredRunOutput::jobId).toList());
        // Excluded ids are absent, the order (age, then job id) and the limit apply to what is left.
        assertEquals(List.of("job-ex-a", "job-ex-b", "job-ex-c", "job-ex-0-newest"),
                excluding(Set.of("job-ex-z-oldest"), 100));
        assertEquals(List.of("job-ex-b", "job-ex-0-newest"), excluding(Set.of("job-ex-z-oldest", "job-ex-a", "job-ex-c"), 100));
        assertEquals(List.of("job-ex-a", "job-ex-b"), excluding(Set.of("job-ex-z-oldest"), 2));
        // An id that matches nothing, and a value that only looks like SQL, are plain bound values.
        assertEquals(listed(CUTOFF, 100), excluding(Set.of("job-none", "x') or ('1'='1"), 100));
        assertTrue(excluding(Set.of("job-ex-a"), 0).isEmpty());
        assertTrue(repo.findRunsWithOutputOlderThan(null, Set.of("job-ex-a"), 10).isEmpty());
        // Excluding every offered run leaves nothing.
        assertTrue(excluding(Set.copyOf(listed(CUTOFF, 100)), 100).isEmpty());

        // The 500-row clamp still applies to the variant, and excluded rows do not count against it.
        Instant base = NOW.minus(Duration.ofDays(200));
        List<String> ids = new ArrayList<>();
        for (int i = 0; i < 520; i++) {
            String id = String.format("job-exc-%04d", i);
            admit(id, scriptId, base.plusSeconds(i));
            ids.add(id);
        }
        jdbc("UPDATE script_run SET state = 'COMPLETED', outcome = 'SUCCESS', "
                + "finished_at = requested_at + interval '1 second', output_tail = 'synthetic tail' "
                + "WHERE job_id LIKE 'job-exc-%'");
        assertEquals(ids.subList(0, 500), excluding(Set.of("job-ex-a"), 1000));
        assertEquals(ids.subList(10, 510), excluding(Set.copyOf(ids.subList(0, 10)), Integer.MAX_VALUE));
        assertEquals(ids.subList(0, 499), excluding(Set.of("job-ex-b"), 499));
    }

    private static List<String> excluding(Set<String> excluded, int limit) {
        return repo.findRunsWithOutputOlderThan(CUTOFF, excluded, limit).stream().map(ExpiredRunOutput::jobId).toList();
    }

    // ------------------------------------------------------------------ the clear

    @Test
    void clearEmptiesTheFourColumnsOnceUnderTheRetentionActor() throws SQLException {
        String scriptId = createScript("clear");
        String jobId = "job-cl-1";
        finished(jobId, scriptId, "COMPLETED", NOW.minus(Duration.ofDays(31)));
        long auditBefore;
        try (Connection c = fixture.migrateConnection()) {
            auditBefore = Ui2Rows.countAuditRows(c, "script_run", jobId);
        }

        assertTrue(repo.clearExpiredRunOutput(jobId, RETENTION_ACTOR));
        try (Connection c = fixture.migrateConnection(); Statement st = c.createStatement()) {
            ResultSet rs = st.executeQuery("SELECT output_artefact_ref, output_key_id, output_wrapped_data_key, "
                    + "output_tail, output_sha256, output_size_bytes, state, outcome FROM script_run WHERE job_id = "
                    + lit(jobId));
            assertTrue(rs.next());
            assertNull(rs.getString("output_artefact_ref"));
            assertNull(rs.getString("output_key_id"));
            assertNull(rs.getBytes("output_wrapped_data_key"));
            assertNull(rs.getString("output_tail"));
            // The ledger keeps what ran and how it ended.
            assertEquals(SHA, rs.getString("output_sha256"));
            assertEquals(10L, rs.getLong("output_size_bytes"));
            assertEquals("COMPLETED", rs.getString("state"));
            assertEquals("SUCCESS", rs.getString("outcome"));

            assertEquals(auditBefore + 1, Ui2Rows.countAuditRows(c, "script_run", jobId));
            ResultSet audit = st.executeQuery("SELECT operation, actor_fingerprint, action_id FROM audit_log "
                    + "WHERE table_name = 'script_run' AND row_pk = " + lit(jobId) + " ORDER BY audit_id DESC LIMIT 1");
            assertTrue(audit.next());
            assertEquals("UPDATE", audit.getString("operation"));
            assertEquals(RETENTION_ACTOR, audit.getString("actor_fingerprint"));
            assertEquals("script_output_retention_prune", audit.getString("action_id"));
        }

        // Once: the second clear changes nothing and writes no audit row.
        assertFalse(repo.clearExpiredRunOutput(jobId, RETENTION_ACTOR));
        try (Connection c = fixture.migrateConnection()) {
            assertEquals(auditBefore + 1, Ui2Rows.countAuditRows(c, "script_run", jobId));
        }
        assertTrue(listed(CUTOFF, 100).isEmpty());
    }

    // ------------------------------------------------------------------ the service prune on PostgreSQL

    /**
     * The service hands PostgreSQL the cutoff {@code now - 30 days}; at microsecond precision a run exactly at the
     * cutoff is kept and a run one microsecond older is cleared with its artefact deleted; a second prune counts
     * nothing.
     */
    @Test
    void servicePruneKeepsTheRunAtTheCutoffAndClearsTheOneAMicrosecondOlder() throws Exception {
        String scriptId = createScript("service");
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) {
            key[i] = (byte) (i * 3 + 1);
        }
        ArtefactStore store = new FileArtefactStore(temp.resolve("store"),
                ArtefactStoreCipher.fromBase64Key(Base64.getEncoder().encodeToString(key)));
        ScriptExecutionService service = new ScriptExecutionService(repo, new CredentialReferenceRepository() {
            @Override
            public boolean exists(String credentialReferenceId) {
                return false;
            }

            @Override
            public Optional<CredentialReferenceRecord> find(String credentialReferenceId) {
                return Optional.empty();
            }
        }, null, store, Clock.fixed(NOW, ZoneOffset.UTC), ScriptExecutionService.MAX_SCRIPT_BYTES);

        List<String> refs = new ArrayList<>();
        for (var spec : List.of(new Object[] {"job-sv-at", CUTOFF}, new Object[] {"job-sv-older", CUTOFF.minus(MICRO)})) {
            String jobId = (String) spec[0];
            Instant at = (Instant) spec[1];
            admit(jobId, scriptId, at.minusSeconds(60));
            ArtefactStore.ArtefactMetadata meta;
            try (ArtefactStore.ArtefactHandle h = store.open(scriptId, jobId, ArtefactClass.SCRIPT_OUTPUT, false)) {
                h.sink().write(("synthetic output " + jobId + "\n").getBytes(java.nio.charset.StandardCharsets.UTF_8));
                meta = h.finish();
            }
            assertTrue(repo.completeRun(jobId, "COMPLETED", "SUCCESS", at, 1000L, 0, 20, 0, false, false,
                    Optional.of(meta.ref().value()), Optional.of(meta.keyId()), meta.wrappedDataKey(),
                    Optional.of(meta.plaintextSha256()), Optional.of(meta.plaintextBytes()),
                    Optional.of("synthetic tail"), List.of(), List.of(), Optional.empty(), RUNNER_ACTOR));
            refs.add(meta.ref().value());
        }

        assertEquals(1, service.pruneExpiredOutputs(null));
        assertTrue(Files.exists(temp.resolve("store").resolve(refs.get(0))), "the run at the cutoff keeps its artefact");
        assertFalse(Files.exists(temp.resolve("store").resolve(refs.get(1))), "the older run's artefact is deleted");
        assertTrue(repo.findRunByJobId("job-sv-at").orElseThrow().outputArtefactRef().isPresent());
        var cleared = repo.findRunByJobId("job-sv-older").orElseThrow();
        assertTrue(cleared.outputArtefactRef().isEmpty());
        assertTrue(cleared.outputKeyId().isEmpty());
        assertNull(cleared.outputWrappedDataKey());
        assertTrue(cleared.outputTail().isEmpty());
        assertEquals(0, service.pruneExpiredOutputs(null));
        // A microsecond later the run at the old cutoff is past it too.
        assertEquals(1, service.pruneExpiredOutputs(NOW.plus(MICRO)));
        assertFalse(Files.exists(temp.resolve("store").resolve(refs.get(0))));
    }

    // ------------------------------------------------------------------ observations

    /**
     * OBSERVED (PO question 5): the retention read and the clear ignore {@code output_key_id}; a row whose only output
     * column left is the key id label is neither offered nor cleared. The key id names the master key, it is not key
     * material, and no product path writes a key id without a ref.
     */
    @Test
    void OBSERVED_aRowHoldingOnlyAKeyIdIsNeitherOfferedNorCleared() throws SQLException {
        String scriptId = createScript("keyid");
        finished("job-ki-1", scriptId, "COMPLETED", NOW.minus(Duration.ofDays(60)));
        jdbc("UPDATE script_run SET output_artefact_ref = NULL, output_wrapped_data_key = NULL, output_tail = NULL "
                + "WHERE job_id = 'job-ki-1'");
        assertTrue(listed(CUTOFF, 100).isEmpty());
        assertFalse(repo.clearExpiredRunOutput("job-ki-1", RETENTION_ACTOR));
        assertEquals(Optional.of("key-1"), repo.findRunByJobId("job-ki-1").orElseThrow().outputKeyId());
    }

    /**
     * OBSERVED (PO question 6): {@code clearExpiredRunOutput} checks neither the run state nor the age; it clears an
     * executing run's output when asked. Only the retention read guards them, and the service clears only what that
     * read offered.
     */
    @Test
    void OBSERVED_clearDoesNotCheckTheRunStateOrAge() throws SQLException {
        String scriptId = createScript("guard");
        admit("job-gu-running", scriptId, NOW.minusSeconds(60));
        assertTrue(repo.beginDispatch("job-gu-running", 1L, "sess-1", List.of(), NOW.minusSeconds(50), RUNNER_ACTOR));
        jdbc("UPDATE script_run SET output_tail = 'synthetic tail' WHERE job_id = 'job-gu-running'");
        assertTrue(repo.clearExpiredRunOutput("job-gu-running", RETENTION_ACTOR), "observed: cleared");
        assertTrue(repo.findRunByJobId("job-gu-running").orElseThrow().outputTail().isEmpty());
    }
}
