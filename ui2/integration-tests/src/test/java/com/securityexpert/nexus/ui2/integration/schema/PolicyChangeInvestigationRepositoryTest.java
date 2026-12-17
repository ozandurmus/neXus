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
            // p3: a NAT UNKNOWN part (not a rule gap); since V403 it no longer blocks capture, and p3 has no rules to record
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

    @Test void theObjectRowsOfRevisionsAreReadInOrderInBatchesAndARevisionWithoutRowsIsAbsent() throws Exception {
        long first, second;
        try (Connection admin = fixture.migrateConnection(); var sql = admin.createStatement()) {
            try (var ids = sql.executeQuery("select revision_id from policy_rule_history where policy_id = 'p1' order by revision_id limit 2")) {
                ids.next(); first = ids.getLong(1); ids.next(); second = ids.getLong(1);
            }
            sql.execute("insert into policy_rule_history_object(revision_id, side, object_id, object_type, definition, resolution) values "
                + "(" + first + ", 'before', 'obj-2', 'address', '{\"values\":[\"ip-netmask: 192.0.2.0/24\"]}', 'RESOLVED'), "
                + "(" + first + ", 'after', 'obj-1', null, '{}', 'UNRESOLVED'), "
                + "(" + first + ", 'after', 'obj-0', null, '{}', 'CAP_REACHED')");
        }
        List<Long> asked = new java.util.ArrayList<>(List.of(first, second));
        for (long extra = 900_000_000L; extra < 900_000_000L + 1200; extra++) asked.add(extra);   // more than one read batch of revisions with no row
        try (Connection db = fixture.appConnection()) {
            var read = repository(db).objects(asked);
            assertEquals(java.util.Set.of(first), read.keySet(), "a revision without object rows is absent");
            var rows = read.get(first);
            assertEquals(List.of("after|obj-0|CAP_REACHED", "after|obj-1|UNRESOLVED", "before|obj-2|RESOLVED"),
                rows.stream().map(r -> r.side() + "|" + r.objectId() + "|" + r.resolution()).toList(), "ordered by side and object id");
            assertNull(rows.get(0).objectType());
            assertEquals("{}", rows.get(1).definition());
            assertEquals("address", rows.get(2).objectType());
            assertTrue(rows.get(2).definition().contains("ip-netmask: 192.0.2.0/24"));
            assertEquals(first, rows.get(2).revision());
            assertTrue(repository(db).objects(List.of()).isEmpty());
        }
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
            assertNull(p3.historyStart(), "no rule, no history row");
            assertEquals("FIRST_CAPTURE", p3.snapshotCaptureOutcome(), "V403: the NAT UNKNOWN part is captured, not skipped");
        }
    }

    // ---------------------------------------------------------------- slice 2 part 1: the capture ledger (V403, section 10.1)

    private static String rule(String uuid, String service, boolean enabled) {
        return "{\"id\":\"" + uuid + "\",\"uuid\":\"" + uuid + "\",\"name\":\"RULE-SYN-1\",\"number\":1,\"enabled\":" + enabled
            + ",\"source\":{\"refs\":[],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},\"service\":{\"refs\":[\"" + service
            + "\"],\"negated\":false},\"application\":{\"refs\":[],\"negated\":false},\"action\":\"Accept\",\"log\":\"\",\"comment\":\"\",\"extras\":{}}";
    }

    private static void publish(Connection db, String policy, String collected, String rules, String failures) throws Exception {
        try (var upsert = db.prepareStatement("insert into policy_snapshot values (?, ?::timestamptz, "
                + "'{\"vendor\":\"CP\",\"name\":\"POLICY-D\",\"targets\":[]}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at = excluded.collected_at, snapshot = excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            upsert.setString(1, policy); upsert.setString(2, collected);
            upsert.setString(3, "{\"sections\":[{\"source\":\"CP access layer\",\"name\":\"Network\",\"rules\":[" + rules + "]}],"
                + "\"objects\":{},\"failures\":[" + failures + "]}");
            upsert.executeUpdate();
        }
    }

    @Test void theExactLowerBoundAndTheLedgerAreReadFromTheCaptureLedger() throws Exception {
        try (Connection db = fixture.appConnection()) {
            String gap = "{\"layerRef\":\"l-1\",\"reason\":\"COLLECTION_PENDING\",\"layerName\":\"Network\"}";
            publish(db, "p4", "2026-06-01T01:00:00Z", rule("u-4", "s1", true), "");                // FIRST_CAPTURE
            publish(db, "p4", "2026-06-01T08:00:00Z", rule("u-4", "s1", false), "");               // DIFFED against 01:00, one row
            publish(db, "p4", "2026-06-01T10:00:00Z", rule("u-4", "s1", false), "");               // DIFFED against 08:00, no row
            publish(db, "p4", "2026-06-01T11:00:00Z", rule("u-4", "s2", true), gap);               // SKIPPED_FAILURES
            publish(db, "p4", "2026-06-01T14:00:00Z", rule("u-4", "s2", false), "");               // DIFFED against 10:00, one row
            publish(db, "p4", "2026-06-02T06:00:00Z", rule("u-4", "s2", false), "");               // first capture at or after the end
            publish(db, "p4", "2026-06-03T06:00:00Z", rule("u-4", "s2", false), "");               // beyond it
            var repository = repository(db);
            var read = repository.investigationRows("p4", START, END, HORIZON, false, 100);
            assertEquals(2, read.rows().size());
            InvestigationRow eight = read.rows().get(0), fourteen = read.rows().get(1);
            assertEquals("2026-06-01T01:00:00Z", Instant.parse(eight.exactLowerBound()).toString());
            assertEquals("2026-06-01T08:00:00Z", Instant.parse(fourteen.previousBatchAt()).toString(), "slice 1: the previous history batch");
            assertEquals("2026-06-01T10:00:00Z", Instant.parse(fourteen.exactLowerBound()).toString(),
                "slice 2: the baseline written by the capture without a history row is the exact lower bound");
            // rows written before the ledger (p1, inserted directly) have no exact bound
            assertTrue(repository.investigationRows("p1", START, END, HORIZON, false, 100).rows().stream().allMatch(r -> r.exactLowerBound() == null));

            var ledger = repository.ledger(List.of("p4", "p-none"), START, END);
            var p4 = ledger.get("p4");
            assertEquals("2026-06-01T01:00:00Z", Instant.parse(p4.ledgerStart()).toString());
            assertEquals("FIRST_CAPTURE", p4.ledgerStartOutcome());
            assertFalse(p4.truncated());
            assertEquals(List.of("DIFFED", "DIFFED", "SKIPPED_FAILURES", "DIFFED", "DIFFED"),
                p4.entries().stream().map(PolicyChangeRepository.LedgerEntry::outcome).toList(),
                "collected after the start, up to and including the first capture at or after the end");
            assertEquals(List.of("COLLECTION_PENDING"), p4.entries().get(2).failureReasons());
            assertNull(p4.entries().get(2).previousBaselineAt());
            assertEquals("2026-06-01T10:00:00Z", Instant.parse(p4.entries().get(3).previousBaselineAt()).toString());
            assertNull(ledger.get("p-none").ledgerStart(), "no ledger row: nothing to prove completeness with");
            assertEquals("DIFFED", repository.coverage(List.of("p4"), START, END).get("p4").snapshotCaptureOutcome());
        }
    }

    // ---------------------------------------------------------------- slice 2 part 2: last modifier and context (V405, sections 10.2 and 10.4)

    private static String stamped(String uuid, String service, String modified, String modifier) {
        return rule(uuid, service, true).replace("\"extras\":{}", "\"extras\":{\"layer-name\":[\"LAYER-SYN-1\"],\"last-modified\":[\"" + modified
            + "\"],\"last-modifier\":[\"" + modifier + "\"]}");
    }

    @Test void theRecordedBeforeStampAndTheRuleContextAreReadWithTheRow() throws Exception {
        try (Connection db = fixture.appConnection()) {
            String section = "{\"id\":\"sec-ref-9\",\"source\":\"CP access layer\",\"name\":\"Network\",\"parentRuleId\":\"parent-syn-9\",\"rules\":[";
            try (var upsert = db.prepareStatement("insert into policy_snapshot values ('p5', ?::timestamptz, "
                    + "'{\"vendor\":\"CP\",\"name\":\"POLICY-E\",\"targets\":[]}'::jsonb, ?::jsonb) "
                    + "on conflict (policy_id) do update set collected_at = excluded.collected_at, snapshot = excluded.snapshot "
                    + "where policy_snapshot.collected_at < excluded.collected_at")) {
                upsert.setString(1, "2026-06-01T08:00:00Z");
                upsert.setString(2, "{\"sections\":[" + section + stamped("u-w", "s1", "2026-06-01T07:30:00+02:00", "ADMIN-W") + ","
                    + stamped("u-v", "s1", "2026-05-30", "ADMIN-V") + "]}],\"objects\":{},\"failures\":[]}");
                upsert.executeUpdate();
                upsert.setString(1, "2026-06-01T10:00:00Z");
                upsert.setString(2, "{\"sections\":[" + section + stamped("u-w", "s2", "2026-06-01T09:30:00Z", "ADMIN-Z") + "]}],\"objects\":{},\"failures\":[]}");
                upsert.executeUpdate();
            }
            var read = repository(db).investigationRows("p5", START, END, HORIZON, false, 100);
            assertEquals(2, read.rows().size());
            InvestigationRow modified = read.rows().stream().filter(r -> "modified".equals(r.changeType())).findFirst().orElseThrow();
            InvestigationRow removed = read.rows().stream().filter(r -> "removed".equals(r.changeType())).findFirst().orElseThrow();
            var m = modified.recorded();
            assertEquals("2026-06-01T07:30:00+02:00", m.beforeChangedOn(), "the stamp as the vendor gave it");
            assertEquals("2026-06-01T05:30:00Z", Instant.parse(m.beforeVendorTime()).toString(), "parsed as a zoned instant for the exact stale test");
            assertEquals("ADMIN-W", m.beforeChangedBy());
            assertEquals("ADMIN-Z", modified.changedBy(), "the after-side modifier is still the row's changed_by");
            assertEquals("sec-ref-9", m.layerRef());
            assertEquals("CP access layer", m.container());
            assertEquals("Network", m.sectionName());
            assertEquals("parent-syn-9", m.parentRuleId());
            assertEquals("LAYER-SYN-1", m.layerName());
            assertTrue(m.hasContext());
            var r = removed.recorded();
            assertEquals("2026-05-30", r.beforeChangedOn());
            assertNull(r.beforeVendorTime(), "a zone-less date is text, never an instant");
            assertEquals("ADMIN-V", r.beforeChangedBy());
            assertNull(removed.changedBy(), "a removed row has no after side");
            assertEquals("sec-ref-9", r.layerRef(), "the context of a removed rule comes from its before side");
            // rows written before V405 (p1, inserted directly) carry nothing: not recorded, never guessed
            assertTrue(repository(db).investigationRows("p1", START, END, HORIZON, false, 100).rows().stream()
                .allMatch(row -> row.recorded().equals(PolicyChangeRepository.Recorded.NONE) && !row.recorded().hasContext()));
        }
    }
}
