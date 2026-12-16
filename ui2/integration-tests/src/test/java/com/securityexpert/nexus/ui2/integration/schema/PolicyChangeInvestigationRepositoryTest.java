package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.*;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.ChainRevision;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository.InvestigationRow;
import java.sql.Connection;
import java.time.Instant;
import java.util.List;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * The Policy Change Investigation reads (contract sections 6.2, 6.3, 7.1 and 11, FROZEN 2026-12-16) on a real PostgreSQL 16,
 * synthetic rows only: the half-open candidate window with the first batch after the end and the 24 h horizon, the previous batch
 * and previous stamp of the same rule key, initial captures counted but left out, the rule chain, the baseline fields computed
 * as the history trigger diffs them, and the coverage facts.
 */
class PolicyChangeInvestigationRepositoryTest {
    private static Ui2PostgresFixture fixture;
    private static final Instant START = Instant.parse("2026-06-01T07:00:00Z"), END = Instant.parse("2026-06-02T00:00:00Z");
    private static final Instant HORIZON = END.plusSeconds(24 * 3600);

    @BeforeAll static void seed() throws Exception {
        fixture = Ui2PostgresFixture.createAndMigrate("policy_change_investigation_reads");
        try (Connection db = fixture.appConnection(); var sql = db.createStatement()) {
            sql.execute("insert into policy_snapshot values ('p1', '2026-06-01T00:00:00Z', "
                + "'{\"vendor\":\"CP\",\"name\":\"POLICY-A\",\"sourceId\":\"src-1\",\"containerId\":\"dom-1\",\"targets\":[]}', "
                + "'{\"sections\":[],\"objects\":{},\"failures\":[]}')");
            history(db, 1, "uuid:r1", "added", "2026-06-01T06:00:00Z", null, null, true);
            history(db, 2, "uuid:r1", "modified", "2026-06-01T12:00:00Z", "2026-06-01T10:00:00+02:00", "ADMIN-X", false);
            history(db, 3, "uuid:r2", "removed", "2026-06-01T12:00:00Z", null, null, false);
            history(db, 4, "uuid:r9", "added", "2026-06-01T12:00:00Z", null, null, true);
            history(db, 5, "uuid:r3", "modified", "2026-06-02T03:00:00Z", null, null, false);
            history(db, 6, "uuid:r3", "modified", "2026-06-04T00:00:00Z", null, null, false);
            history(db, 7, "uuid:r1", "modified", "2026-06-02T03:00:00Z", "2026-06-01T09:00:00Z", "ADMIN-X", false);
            // p2: one published rule, so the trigger writes its baseline and its initial capture
            sql.execute("insert into policy_snapshot values ('p2', '2026-06-01T00:00:00Z', '{\"vendor\":\"PAN\",\"name\":\"POLICY-B\",\"targets\":[]}', "
                + "'{\"sections\":[{\"source\":\"Shared\",\"name\":\"Pre rules\",\"rules\":[{\"id\":\"u-1\",\"uuid\":\"u-1\",\"name\":\"RULE-SYN-1\",\"number\":1,"
                + "\"enabled\":true,\"source\":{\"refs\":[\"o-1\"],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},"
                + "\"service\":{\"refs\":[],\"negated\":false},\"application\":{\"refs\":[],\"negated\":false},\"action\":\"allow\",\"log\":\"\","
                + "\"comment\":\"\",\"extras\":{}}]}],\"objects\":{\"o-1\":{\"id\":\"o-1\",\"name\":\"NET-SYN-10\",\"type\":\"host\",\"members\":[],"
                + "\"values\":[]}},\"failures\":[]}')");
            // p3: a NAT UNKNOWN part (advisory, not a rule gap) blocks history capture today
            sql.execute("insert into policy_snapshot values ('p3', '2026-06-01T00:00:00Z', '{\"vendor\":\"CP\",\"name\":\"POLICY-C\",\"targets\":[]}', "
                + "'{\"sections\":[],\"objects\":{},\"failures\":[{\"layerRef\":\"l-1\",\"reason\":\"VENDOR_NAME_NOT_UNIQUE\",\"layerName\":\"NAT\",\"offset\":0}]}')");
        }
        try (Connection admin = fixture.migrateConnection(); var sql = admin.createStatement()) {
            sql.execute("insert into policy_revision (source_id, vendor, container_kind, container_ref, job_id, observed_at, revision_no, change_state, complete) "
                + "values ('src-1', 'check_point', 'domain', 'dom-1', 'job-synthetic-1', '2026-06-01T09:00:00Z', 1, 'UNCHANGED', false), "
                + "('src-1', 'check_point', 'domain', 'dom-1', 'job-synthetic-2', '2026-06-01T10:00:00Z', 1, 'UNCHANGED', true), "
                + "('src-1', 'check_point', 'domain', 'dom-1', 'job-synthetic-3', '2026-06-05T10:00:00Z', 1, 'UNCHANGED', false)");
        }
    }

    @AfterAll static void drop() { if (fixture != null) fixture.close(); }

    private static void history(Connection db, int n, String key, String type, String collected, String changedOn, String changedBy, boolean initial) throws Exception {
        try (var insert = db.prepareStatement("insert into policy_rule_history (policy_id, rule_key, rule_id, identity_fallback, change_type, collected_at, "
                + "changed_on, changed_by, changes, initial_capture) values ('p1', ?, ?, false, ?, ?::timestamptz, ?, ?, "
                + "'[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]'::jsonb, ?)")) {
            insert.setString(1, key); insert.setString(2, "rule-" + n); insert.setString(3, type); insert.setString(4, collected);
            insert.setString(5, changedOn); insert.setString(6, changedBy); insert.setBoolean(7, initial);
            insert.executeUpdate();
        }
    }

    private static PolicyChangeRepository repository(Connection db) {
        return new PolicyChangeRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));
    }

    @Test void theCandidateWindowIsHalfOpenWithTheFirstBatchAfterTheEnd() throws Exception {
        try (Connection db = fixture.appConnection()) {
            var read = repository(db).investigationRows("p1", START, END, HORIZON, false, 100);
            assertEquals(List.of("rule-2", "rule-3", "rule-5", "rule-7"), read.rows().stream().map(InvestigationRow::ruleId).toList(),
                "vendor stamp in range (2, 7), collected in range (3), first batch after the end (5); not the later batch (6), not the earlier initial capture (1)");
            assertEquals(4, read.total());
            assertEquals(1, read.initialCaptures(), "the in-range initial capture is counted, not listed");
            InvestigationRow two = read.rows().get(0);
            assertEquals("2026-06-01T08:00:00Z", Instant.parse(two.vendorTime()).toString(), "a zoned stamp is an instant");
            assertEquals("2026-06-01T10:00:00+02:00", two.changedOn(), "the stored text is returned as stored");
            assertEquals("2026-06-01T06:00:00Z", Instant.parse(two.previousBatchAt()).toString());
            assertNull(two.previousVendorTime());
            InvestigationRow seven = read.rows().get(3);
            assertEquals("2026-06-01T08:00:00Z", Instant.parse(seven.previousVendorTime()).toString(), "the previous stamp of the same rule key");
            assertEquals("2026-06-01T12:00:00Z", Instant.parse(seven.previousBatchAt()).toString());

            var all = repository(db).investigationRows("p1", START, END, HORIZON, true, 100);
            assertEquals(5, all.rows().size());
            assertTrue(all.rows().stream().anyMatch(InvestigationRow::initialCapture));
            var capped = repository(db).investigationRows("p1", START, END, HORIZON, false, 2);
            assertEquals(2, capped.rows().size());
            assertEquals(4, capped.total(), "rows beyond the limit are counted, never dropped silently");
            // a range between two batches: the rows collected after its end are candidates (their window may overlap it),
            // bounded by the 24 h horizon; the batch after that horizon is not read
            Instant gapStart = Instant.parse("2026-06-02T00:00:00Z"), gapEnd = Instant.parse("2026-06-02T02:00:00Z");
            var between = repository(db).investigationRows("p1", gapStart, gapEnd, gapEnd.plusSeconds(24 * 3600), false, 100);
            assertEquals(List.of("rule-5", "rule-7"), between.rows().stream().map(InvestigationRow::ruleId).toList());
        }
    }

    @Test void chainsAndBaselineFieldsAreReadByExactRuleKey() throws Exception {
        try (Connection db = fixture.appConnection()) {
            var chains = repository(db).ruleChains("p1", List.of("uuid:r1", "uuid:R1", "uuid:missing"));
            assertEquals(1, chains.size(), "exact equality: no case folding, a missing key is absent");
            assertEquals(List.of("added", "modified", "modified"), chains.get("uuid:r1").stream().map(ChainRevision::changeType).toList());
            assertTrue(chains.get("uuid:r1").get(0).initialCapture());

            var baseline = repository(db).baselineFields("p2", List.of("uuid:u-1", "uuid:absent"));
            assertEquals(1, baseline.size());
            String fields = baseline.get("uuid:u-1");
            assertNotNull(fields);
            assertTrue(fields.contains("\"name\": \"NET-SYN-10\"") || fields.contains("\"name\":\"NET-SYN-10\""), "refs resolved as the trigger diffs them: " + fields);
            assertTrue(fields.contains("Pre rules"), "the section context travels with the fields");
            assertFalse(fields.contains("\"uuid\""), "fn_policy_history_fields drops the identity keys");
            assertTrue(repository(db).ruleChains("p2", List.of("uuid:u-1")).get("uuid:u-1").get(0).initialCapture());
        }
    }

    @Test void coverageFactsComeFromTheSnapshotHistoryAndRevisions() throws Exception {
        try (Connection db = fixture.appConnection()) {
            var coverage = repository(db).coverage(List.of("p1", "p3", "p-missing"), START, END);
            assertEquals(2, coverage.size(), "a policy without a stored snapshot has no coverage row");
            var p1 = coverage.get("p1");
            assertFalse(p1.gapped());
            assertEquals(List.of(), p1.failureReasons());
            assertEquals("2026-06-01T06:00:00Z", Instant.parse(p1.historyStart()).toString());
            assertEquals("2026-06-04T00:00:00Z", Instant.parse(p1.lastBatchAt()).toString());
            assertEquals(1, p1.incompleteRuns(), "one incomplete run of the container inside [start, end)");
            assertTrue(p1.metadata().contains("POLICY-A"));
            var p3 = coverage.get("p3");
            assertEquals(List.of("VENDOR_NAME_NOT_UNIQUE"), p3.failureReasons());
            assertFalse(p3.gapped(), "the NAT UNKNOWN part is not a rule gap");
            assertNull(p3.historyStart(), "the trigger skipped history for a snapshot with failures");
        }
    }
}
