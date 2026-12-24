package com.securityexpert.nexus.ui2.persistence.jobrecords;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import org.junit.jupiter.api.Test;

/**
 * Contract §8 test 1 / AC-3: "fails if any code path issues a SELECT then
 * a separate UPDATE on jobs.state." Proved two ways, neither requiring a
 * database:
 *
 * <ol>
 *   <li>{@link JooqJobLeaseDao}'s claim SQL text is exactly one {@code
 *       UPDATE} statement whose only {@code SELECT} is a correlated
 *       subquery inside the same statement's {@code WHERE} clause (never a
 *       second, separate statement) -- and it is byte-for-byte identical
 *       to {@code job-engine}'s {@code ClaimStatementText#SQL}, since
 *       {@code persistence} cannot depend on {@code job-engine} to share
 *       the constant directly (DIR-3).</li>
 *   <li>No other method on {@link JooqJobLeaseDao} issues a {@code SELECT
 *       job_id FROM jobs WHERE state = 'REQUESTED'} followed anywhere by a
 *       separate {@code UPDATE jobs SET state} -- i.e. this class contains
 *       exactly one occurrence of an {@code UPDATE jobs SET state} literal,
 *       inside {@code CLAIM_SQL}.</li>
 * </ol>
 */
class ClaimIsAtomicNoReadThenWriteTest {

    private static final Pattern TEXT_BLOCK = Pattern.compile("\"\"\"(.*?)\"\"\"", Pattern.DOTALL);

    @Test
    void claimSqlIsOneAtomicUpdateWithReturning() {
        String sql = JooqJobLeaseDao.CLAIM_SQL;
        // "UPDATE" alone would double-count "FOR UPDATE SKIP LOCKED" --
        // the statement-starting form is "UPDATE jobs", counted separately
        // from the row-locking clause below.
        long updateStatementCount = countOccurrences(sql, "UPDATE jobs");
        long forUpdateCount = countOccurrences(sql, "FOR UPDATE SKIP LOCKED");
        long returningCount = countOccurrences(sql, "RETURNING");
        long selectCount = countOccurrences(sql, "SELECT");

        assertEquals(1, updateStatementCount, "the claim statement must be exactly one UPDATE jobs statement");
        assertEquals(1, forUpdateCount, "exactly one FOR UPDATE SKIP LOCKED row-locking clause");
        assertEquals(1, returningCount, "the claim statement must carry exactly one RETURNING clause");
        // Exact on purpose (never >=): 9 before V291; +3 since V291 for the three kill-switch reads of an event-triggered
        // job (event_trigger_settings GLOBAL, VENDOR, EVENT_SOURCE; PO record 2026-11-26 Q6 safeguard 4). Any other new
        // SELECT in the claim must change this number and say why.
        assertEquals(12, selectCount,
                "the claim must include its lock, owner fence, candidate, device exclusion, global capacity and the three kill-switch reads of an event-triggered job in one statement");
        assertTrue(sql.contains("FOR UPDATE SKIP LOCKED"), "must use FOR UPDATE SKIP LOCKED (C2 §4.1)");
        assertTrue(sql.contains("pg_advisory_xact_lock(294611)"),
                "the global inventory limit must serialize concurrent claims");
        assertTrue(sql.contains("state IN ('CLAIMED', 'EXECUTING')") && sql.contains(") < 10)"),
                "at most ten active inventory jobs may be claimed globally");
    }

    @Test
    void diagnosticPriorityPrecedesEveryExistingQueueClassWithDeterministicTies() {
        String sql = JooqJobLeaseDao.CLAIM_SQL;
        assertTrue(sql.contains("WHEN capability_id = 'diagnostic_read' THEN 0"));
        assertTrue(sql.indexOf("WHEN capability_id = 'diagnostic_read' THEN 0")
                < sql.indexOf("THEN 1"));
        assertTrue(sql.contains("END, submitted_at, job_id"));
    }

    /** HOST-A 2026-12-24: the 02:30 MDS export sorted behind every 02:00 backup and was never claimed. */
    @Test
    void scheduledMdsExportSortsBehindDiscoveryAndAheadOfTheRestOnly() {
        String sql = JooqJobLeaseDao.CLAIM_SQL;
        assertTrue(sql.matches("(?s).*" + java.util.regex.Pattern.quote(
                "'pan_discovery_enumerate']) THEN 3") + "\\s+" + java.util.regex.Pattern.quote(
                "WHEN submitted_by_actor_fingerprint = {8} AND capability_id = {9} THEN 4") + "\\s+ELSE 5\\s+"
                + "END, submitted_at, job_id.*"), "scheduler actor and export type, one step before the fleet backups");
    }

    /**
     * Live 2026-12-12: a failover job queued behind a collection wave expired in the queue. Failover execution jobs sort
     * first and one global slot is theirs: every other job needs fewer than nine active, a failover job fewer than ten.
     */
    @Test
    void failoverExecutionJobsSortFirstAndKeepOneGlobalSlot() {
        String sql = JooqJobLeaseDao.CLAIM_SQL;
        String family = "ARRAY['cp_cluster_failover', 'pan_cluster_failover', 'fgt_cluster_failover']";
        String first = "WHEN capability_id = ANY(" + family + ") THEN -1";
        assertTrue(sql.matches("(?s).*ORDER BY CASE\\s+" + java.util.regex.Pattern.quote(first) + ".*"),
                "failover execution sorts before every queue class");
        assertTrue(sql.indexOf(first) < sql.indexOf("WHEN capability_id = 'diagnostic_read' THEN 0"));
        assertTrue(sql.matches("(?s).*owner_role='service'\\)\\)\\s+" + java.util.regex.Pattern.quote(
                "< CASE WHEN capability_id <> ALL(" + family + ") THEN 9 ELSE 10 END") + ".*"),
                "one of the ten global slots is kept for a failover execution job");
        // The family stays the three execution job types that run on a worker; readiness jobs are routine work.
        assertFalse(sql.contains("'cp_failover_readiness'"));
        assertFalse(sql.contains("'asa_cluster_failover'"));
        assertEquals(1, countOccurrences(sql, "THEN 9 ELSE 10 END"));
    }

    @Test
    void claimSqlMatchesJobEnginesSharedConstantByteForByte() throws IOException {
        String persistenceSql = extractTextBlock(readSource("persistence/src/main/java/com/securityexpert/"
                + "nexus/ui2/persistence/jobrecords/JooqJobLeaseDao.java"));
        String jobEngineSql = extractTextBlock(readSource("job-engine/src/main/java/com/securityexpert/"
                + "nexus/ui2/jobs/lease/ClaimStatementText.java"));

        assertFalse(persistenceSql.isBlank());
        assertEquals(jobEngineSql, persistenceSql,
                "JooqJobLeaseDao.CLAIM_SQL must stay byte-for-byte identical to job-engine's "
                        + "ClaimStatementText.SQL -- persistence cannot depend on job-engine to share the "
                        + "constant directly (DIR-3), so this test is what keeps them from drifting apart");
    }

    @Test
    void noOtherMethodOnTheDaoIssuesASecondClaimPath() throws IOException {
        String source = readSource("persistence/src/main/java/com/securityexpert/nexus/ui2/persistence/jobrecords/"
                + "JooqJobLeaseDao.java");
        long updateJobsStateOccurrences = countOccurrences(source, "UPDATE jobs\n");
        assertEquals(1, updateJobsStateOccurrences,
                "exactly one UPDATE jobs statement literal (CLAIM_SQL) may claim a job; every other mutation "
                        + "in this DAO (heartbeat, transitionState) updates a specific, already-known job_id "
                        + "and never selects a candidate row first");
    }

    private static long countOccurrences(String haystack, String needle) {
        long count = 0;
        int index = 0;
        while ((index = haystack.indexOf(needle, index)) != -1) {
            count++;
            index += needle.length();
        }
        return count;
    }

    private static String extractTextBlock(String source) {
        Matcher matcher = TEXT_BLOCK.matcher(source);
        assertTrue(matcher.find(), "expected a \"\"\" text block in the source file");
        return matcher.group(1).strip();
    }

    private static String readSource(String relativePath) throws IOException {
        Path ui2Root = Paths.get(System.getProperty("user.dir")).getParent();
        return Files.readString(ui2Root.resolve(relativePath));
    }
}
