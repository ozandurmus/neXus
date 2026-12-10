package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Instant;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyChangeRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;

/**
 * API latency work 2026-11-14: rule counts (policy catalog) and current-snapshot rule labels (policy changes, change
 * feed) are kept per (policy, snapshot version) instead of expanding every snapshot on every read. A replaced
 * snapshot must be recounted and relabelled on the next read; a removed policy must leave the catalog.
 */
class PolicySnapshotVersionCacheSchemaTest {

    private static String rule(String uuid, String name, int number) {
        return "{\"id\":\"" + uuid + "\",\"uuid\":\"" + uuid + "\",\"name\":\"" + name + "\",\"number\":" + number + "}";
    }

    private static String snapshot(String... rules) {
        return "{\"sections\":[{\"source\":\"Shared\",\"name\":\"SEC-ALPHA\",\"rules\":[" + String.join(",", rules)
                + "]}],\"objects\":{},\"failures\":[]}";
    }

    @Test
    void ruleCountsFollowTheSnapshotVersion() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_rule_count_cache")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection(); var sql = db.createStatement()) {
                sql.execute("insert into policy_snapshot values ('p1', '2026-10-09T00:00:00Z', '{\"name\":\"POL-ALPHA-01\"}', '"
                        + snapshot(rule("a", "RULE-A", 1), rule("b", "RULE-B", 2)) + "')");
                sql.execute("insert into policy_snapshot values ('p2', '2026-10-09T00:00:00Z', '{\"name\":\"POL-BRAVO-02\"}', '"
                        + snapshot(rule("c", "RULE-C", 1)) + "')");
                var repository = new PolicySnapshotRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));
                assertEquals(java.util.List.of(2, 1), repository.catalogEntries().stream().map(PolicySnapshotRepository.CatalogEntry::ruleCount).toList());
                // the same answer from the kept counts
                assertEquals(java.util.List.of(2, 1), repository.catalogEntries().stream().map(PolicySnapshotRepository.CatalogEntry::ruleCount).toList());
                sql.execute("update policy_snapshot set collected_at = '2026-10-10T00:00:00Z', snapshot = '"
                        + snapshot(rule("a", "RULE-A", 1), rule("b", "RULE-B", 2), rule("d", "RULE-D", 3)) + "' where policy_id = 'p1'");
                assertEquals(java.util.List.of(3, 1), repository.catalogEntries().stream().map(PolicySnapshotRepository.CatalogEntry::ruleCount).toList());
                sql.execute("delete from policy_snapshot where policy_id = 'p2'");
                var entries = repository.catalogEntries();
                assertEquals(1, entries.size());
                assertTrue(entries.get(0).metadataJson().contains("POL-ALPHA-01"));
            }
        }
    }

    private static String sections(String source, String name, String... rules) {
        return "{\"source\":\"" + source + "\",\"name\":\"" + name + "\",\"parentRuleId\":null,\"rules\":[" + String.join(",", rules) + "]}";
    }

    private static String document(String... sections) {
        return "{\"sections\":[" + String.join(",", sections) + "],\"objects\":{},\"failures\":[]}";
    }

    @Test
    void distinctRulesAreCountedOffTheRequestPathAndFollowTheSnapshotVersions() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_distinct_rule_count")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection(); var sql = db.createStatement()) {
                String cp = "\"vendor\":\"CP\"";
                String layer = sections("CP access layer", "SHARED-LAYER", rule("u1", "R1", 1), rule("u2", "R2", 2), rule("u3", "R3", 3));
                String nat = sections("CP NAT rulebase", "NAT", rule("n1", "N1", 1));
                // one synthetic Check Point server: three packages share one layer, one rule has no stored id, one more has an empty id
                for (String pkg : java.util.List.of("p1", "p2", "p3"))
                    sql.execute("insert into policy_snapshot values ('" + pkg + "', '2026-12-09T00:00:00Z', '{\"name\":\"POL-" + pkg + "\",\"sourceId\":\"src-1\"," + cp + "}', '"
                            + document(layer, sections("CP access layer", "OWN-" + pkg, rule("own-" + pkg, "RO", 1), rule("", "RE", 2)), nat) + "')");
                // a second server uses the same rule ids: never merged with the first
                sql.execute("insert into policy_snapshot values ('p4', '2026-12-09T00:00:00Z', '{\"name\":\"POL-p4\",\"sourceId\":\"src-2\"," + cp + "}', '"
                        + document(layer) + "')");
                // a local firewall snapshot is not summarised
                sql.execute("insert into policy_snapshot values ('p5', '2026-12-09T00:00:00Z', '{\"name\":\"POL-p5\",\"sourceId\":\"src-3\",\"vendor\":\"ASA\"}', '"
                        + document(layer) + "')");
                // the passes are queued here and run by the test, so the one connection is never used by two threads
                var passes = new java.util.ArrayDeque<Runnable>();
                var repository = new PolicySnapshotRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)), passes::add, java.time.Clock.systemUTC());
                assertEquals(com.securityexpert.nexus.ui2.policy.PolicyDistinctRules.State.NOT_COUNTED_YET, repository.distinctRules().state(), "the request is answered before any count");
                assertEquals(1, passes.size());
                passes.remove().run();
                var counted = repository.distinctRules();
                assertEquals(com.securityexpert.nexus.ui2.policy.PolicyDistinctRules.State.COUNTED, counted.state());
                var byKey = new java.util.HashMap<String, com.securityexpert.nexus.ui2.policy.PolicyDistinctRules.Entry>();
                counted.summary().entries().forEach(entry -> byKey.put(entry.sourceId() + ":" + entry.rulebase(), entry));
                assertEquals(3, byKey.size(), "an ASA snapshot is not counted");
                var access = byKey.get("src-1:ACCESS");
                assertEquals(6, access.distinct(), "three shared rules once and one own rule per package");
                assertEquals(15, access.stored(), "five rules per package (three shared, two own, one of them without an id), in three packages");
                assertEquals(3, access.withoutRuleId(), "a rule without a stored id is never merged");
                assertEquals(1, byKey.get("src-1:NAT").distinct());
                assertEquals(3, byKey.get("src-1:NAT").stored());
                assertEquals(3, byKey.get("src-2:ACCESS").distinct());
                assertFalse(counted.stale());
                // the same versions: no new count, the same answer
                assertEquals(counted.summary().countedAt(), repository.distinctRules().summary().countedAt());
                assertTrue(passes.isEmpty());
                // a replaced snapshot has a new version, so the next catalog read starts a recount
                sql.execute("update policy_snapshot set collected_at = '2026-12-10T00:00:00Z', snapshot = '"
                        + document(layer, sections("CP access layer", "OWN-p1", rule("own-p1", "RO", 1), rule("extra", "RX", 2)), nat) + "' where policy_id = 'p1'");
                var meanwhile = repository.distinctRules();
                assertTrue(meanwhile.stale(), "the old count is answered, marked not current, while the new one is counted");
                assertEquals(1, passes.size());
                passes.remove().run();
                var recounted = repository.distinctRules();
                assertFalse(recounted.stale());
                assertEquals(7, recounted.summary().entries().stream().filter(e -> e.sourceId().equals("src-1")
                        && e.rulebase() == com.securityexpert.nexus.ui2.policy.PolicySnapshot.RulebaseKind.ACCESS).findFirst().orElseThrow().distinct());
            }
        }
    }

    @Test
    void ruleCountsAreKeptPerRulebase() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_rule_count_kinds")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection(); var sql = db.createStatement()) {
                String sections = "{\"sections\":["
                        + "{\"source\":\"CP access layer\",\"name\":\"SEC-ALPHA\",\"parentRuleId\":null,\"rules\":[" + rule("a", "RULE-A", 1) + "," + rule("b", "RULE-B", 2) + "]},"
                        + "{\"source\":\"CP access layer\",\"name\":\"SEC-INLINE\",\"parentRuleId\":\"a\",\"rules\":[" + rule("c", "RULE-C", 1) + "]},"
                        + "{\"source\":\"CP NAT rulebase\",\"name\":\"NAT\",\"parentRuleId\":null,\"rules\":[" + rule("d", "RULE-D", 1) + "]}"
                        + "],\"objects\":{},\"failures\":[]}";
                sql.execute("insert into policy_snapshot values ('p1', '2026-10-09T00:00:00Z', '{\"name\":\"POL-ALPHA-01\",\"vendor\":\"CP\",\"containerName\":\"DOM-ALPHA-01\"}', '" + sections + "')");
                // a Palo Alto device group: Shared rules are inherited, the device group's own are not; an empty snapshot counts zero
                String pan = "{\"sections\":["
                        + "{\"source\":\"Shared\",\"name\":\"Pre rules\",\"parentRuleId\":null,\"rules\":[" + rule("e", "RULE-E", 1) + "]},"
                        + "{\"source\":\"DG-ALPHA-01\",\"name\":\"Pre rules\",\"parentRuleId\":null,\"rules\":[" + rule("f", "RULE-F", 1) + "," + rule("g", "RULE-G", 2) + "]},"
                        + "{\"source\":\"DG-ALPHA-01\",\"name\":\"Post NAT rules\",\"parentRuleId\":null,\"rules\":[" + rule("h", "RULE-H", 1) + "]}"
                        + "],\"objects\":{},\"failures\":[]}";
                sql.execute("insert into policy_snapshot values ('p2', '2026-10-09T00:00:00Z', '{\"name\":\"DG-ALPHA-01\",\"vendor\":\"PAN\",\"containerName\":\"DG-ALPHA-01\"}', '" + pan + "')");
                sql.execute("insert into policy_snapshot values ('p3', '2026-10-09T00:00:00Z', '{\"name\":\"POL-EMPTY-01\",\"vendor\":\"CP\"}', '{\"sections\":[],\"objects\":{},\"failures\":[]}')");
                var repository = new PolicySnapshotRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));
                var counts = repository.catalogEntries().stream().map(PolicySnapshotRepository.CatalogEntry::counts).toList();
                assertEquals(new com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts(3, 1, 1, 0, 0, 0), counts.get(0));
                assertEquals(new com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts(3, 0, 1, 0, 1, 0), counts.get(1));
                assertEquals(com.securityexpert.nexus.ui2.policy.PolicySnapshot.RuleCounts.ZERO, counts.get(2));
                assertEquals(java.util.List.of(4, 4, 0), repository.catalogEntries().stream().map(PolicySnapshotRepository.CatalogEntry::ruleCount).toList(),
                        "the one number for code is the sum of the rulebases, and the kept counts answer the same");
            }
        }
    }

    @Test
    void currentSnapshotLabelsFollowTheSnapshotVersion() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_current_label_cache")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection(); var sql = db.createStatement()) {
                // the policy exists without rules first (no history rows from its trigger), then two revisions whose own
                // history carries no name or number, then the snapshot gains the rule: the rows its trigger writes for that
                // have higher revision ids and a later time, so they are not these revisions' own labels
                sql.execute("insert into policy_snapshot values ('p1', '2026-10-08T00:00:00Z', '{\"name\":\"POL-ALPHA-01\",\"targets\":[]}', '"
                        + snapshot() + "')");
                sql.execute("insert into policy_rule_history(policy_id,rule_key,rule_id,identity_fallback,change_type,collected_at,changes) "
                        + "values ('p1','uuid:r1','r1',false,'modified','2026-10-08T06:00:00Z','[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]'),"
                        + "('p1','uuid:ghost','ghost',false,'modified','2026-10-08T07:00:00Z','[{\"field\":\"action\",\"before\":\"Accept\",\"after\":\"Drop\"}]')");
                sql.execute("update policy_snapshot set collected_at = '2026-10-09T00:00:00Z', snapshot = '"
                        + snapshot(rule("r1", "RULE-OLD", 4)) + "' where policy_id = 'p1'");
                var repository = new PolicyChangeRepository(new JooqTransactionBoundary(DSL.using(db, SQLDialect.POSTGRES)));
                var filter = new PolicyChangeRepository.Filter(Instant.parse("2026-10-08T00:00:00Z"), Instant.parse("2026-10-09T00:00:00Z"),
                        "", "", "", "", false);
                var rows = repository.rows(filter, repository.ceiling(), null);
                var r1 = rows.stream().filter(r -> r.ruleKey().equals("uuid:r1")).findFirst().orElseThrow();
                assertEquals("RULE-OLD", r1.name());
                assertEquals(4, r1.number());
                assertTrue(r1.currentLabel());
                var ghost = rows.stream().filter(r -> r.ruleKey().equals("uuid:ghost")).findFirst().orElseThrow();
                assertEquals(null, ghost.name());
                assertTrue(!ghost.currentLabel());
                // the snapshot is replaced (newer collected_at): the next read labels from the new snapshot (the history
                // trigger's own rows for this replacement fall outside the filter window)
                sql.execute("update policy_snapshot set collected_at = '2026-10-10T00:00:00Z', snapshot = '"
                        + snapshot(rule("r1", "RULE-NEW", 9)) + "' where policy_id = 'p1'");
                var after = repository.rows(filter, repository.ceiling(), null).stream()
                        .filter(r -> r.ruleKey().equals("uuid:r1")).findFirst().orElseThrow();
                assertEquals("RULE-NEW", after.name());
                assertEquals(9, after.number());
                assertTrue(after.currentLabel());
            }
        }
    }
}
