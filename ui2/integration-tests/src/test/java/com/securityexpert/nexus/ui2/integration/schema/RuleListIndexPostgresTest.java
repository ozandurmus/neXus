package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.sql.Connection;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.TransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyRuleIndexRepository;
import com.securityexpert.nexus.ui2.persistence.policy.PolicySnapshotRepository;
import com.securityexpert.nexus.ui2.service.change.RuleListService;
import com.securityexpert.nexus.ui2.service.privacy.TopologyNamePseudonymizer;
import com.securityexpert.nexus.ui2.testsupport.TestTimeouts;

/** V460: the rule list index follows the stored snapshots, and a list of 2,000 lines is answered in seconds. */
class RuleListIndexPostgresTest {

    private static final int POLICIES = 110, RULES_PER_POLICY = 1182;
    private static final int LARGE_SECTION_RULES = 2000, SMALL_SNAPSHOTS = 300;
    private static final Duration LIMIT = Duration.ofSeconds(3);

    @Test
    void presentSnapshotsAreIndexedOnceAndEveryLaterSaveReplacesTheirRows() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("rule_list_index")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("458").load().migrate();
            try (var db = fixture.migrateConnection()) {
                store(db, "cp-1", "CP", 6, section("Network", "CP access layer",
                        rule("uid-web", 1, "allow-web") + "," + rule("uid-mail", 2, " allow-mail ")), "");
                store(db, "asa-1", "ASA", 6, section("outside_in", "ASA", rule("uid-asa", 1, "allow-web")), "");
            }
            fixture.runFlyway();
            var tx = transactions(fixture);
            var index = new PolicyRuleIndexRepository(tx);

            var found = index.search(List.of("uid-web", "allow-mail", "allow-web"), null, List.of());
            assertEquals(List.of("cp-1"), found.policies().stream().map(PolicyRuleIndexRepository.Policy::policyId).toList());
            assertEquals(List.of("uid-web", "uid-mail"), found.rules().stream().map(PolicyRuleIndexRepository.Rule::uid).toList(),
                    "one row per rule, a stored name's surrounding space is representation only");
            var cp = found.policies().get(0);
            assertEquals(2, cp.ruleCount());
            assertTrue(cp.complete());
            assertEquals("2026-12-26T06:00:00Z", cp.collectedAt());
            assertEquals(List.of("uid-mail"), index.search(List.of(), "cp-1", List.of(2)).rules().stream()
                    .map(PolicyRuleIndexRepository.Rule::uid).toList());

            try (var db = fixture.migrateConnection(); var statement = db.prepareStatement(
                    "update policy_snapshot set collected_at = '2026-12-26T07:00:00Z', snapshot = ?::jsonb where policy_id = 'cp-1'")) {
                statement.setString(1, "{\"sections\":" + section("Network", "CP access layer", rule("uid-dns", 1, "allow-dns"))
                        + ",\"objects\":{},\"failures\":[{\"reason\":\"LAYER_READ_FAILED\"}]}");
                statement.executeUpdate();
            }
            var after = index.search(List.of("uid-web", "allow-dns"), null, List.of());
            assertEquals(List.of("uid-dns"), after.rules().stream().map(PolicyRuleIndexRepository.Rule::uid).toList());
            var changed = after.policies().get(0);
            assertEquals(1, changed.ruleCount());
            assertTrue(!changed.complete(), "a failed layer: not found is not proof of absence");
        }
    }

    @Test
    void twoThousandLinesAreAnsweredWithinThreeSecondsOn130000Rules() throws Exception {
        try (var fixture = Ui2PostgresFixture.createAndMigrate("rule_list_speed")) {
            generate(fixture);
            var tx = transactions(fixture);
            var snapshots = new PolicySnapshotRepository(tx);
            var service = new RuleListService(new PolicyRuleIndexRepository(tx),
                    () -> snapshots.delivery().entrySet().stream()
                            .collect(Collectors.toMap(Map.Entry::getKey, e -> e.getValue().status())),
                    new TopologyNamePseudonymizer(new byte[32]));
            var json = new ObjectMapper();
            List<String> lines = new ArrayList<>();
            for (int i = 0; i < 1000; i++) lines.add("uid-" + (i % POLICIES + 1) + "-" + (101 + i));
            for (int i = 0; i < 990; i++) lines.add("rule-" + (i * 26));
            for (int i = 1; i <= 10; i++) lines.add("#" + i);
            service.resolve(List.of("rule-1"), null, true); // class loading and the first connection are not the measure

            // p61 is a Check Point package: #n counts the rules a policy holds itself, never the inherited ones.
            for (String chosen : new String[] {null, "p61"}) {
                for (boolean masked : new boolean[] {false, true}) {
                    long started = System.nanoTime();
                    Map<String, Object> answer = service.resolve(lines, chosen, masked);
                    byte[] sent = json.writeValueAsBytes(answer);
                    Duration took = Duration.ofNanos(System.nanoTime() - started);

                    Map<?, ?> counts = (Map<?, ?>) answer.get("counts");
                    assertEquals(2000, counts.get("lines"));
                    assertEquals(0, ((Number) counts.get("DUPLICATE_LINE")).intValue());
                    assertEquals(chosen == null ? 10 : 0, ((Number) counts.get("NUMBER_NEEDS_POLICY")).intValue(), counts.toString());
                    assertEquals(0, ((Number) counts.get("NOT_FOUND")).intValue(), counts.toString());
                    assertEquals(POLICIES * (long) RULES_PER_POLICY, ((Map<?, ?>) answer.get("searched")).get("rules"));
                    assertTrue(took.compareTo(TestTimeouts.scaled(LIMIT)) < 0, "chosen=" + chosen + " masked=" + masked + " took " + took.toMillis()
                            + " ms for " + sent.length + " bytes");
                }
            }
        }
    }

    /**
     * The index is filled inside the service pod's start-up, so the fill must stay linear. A sort that carries the whole
     * section document with each of its rules writes (rules x section size) to temporary files: the pod of the preview of
     * 2026-12-26 did not become ready.
     */
    @Test
    void theFillOfPresentSnapshotsWithALargeSectionSpillsNothingWorthNaming() throws Exception {
        try (var fixture = Ui2PostgresFixture.createForMigration("rule_list_fill")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                    .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("458").load().migrate();
            var large = new StringBuilder();
            for (int i = 1; i <= LARGE_SECTION_RULES; i++) {
                if (i > 1) large.append(',');
                large.append(rule("uid-" + i, i, "rule-" + i));
            }
            try (var db = fixture.migrateConnection()) {
                store(db, "large", "CP", 6, section("Network", "CP access layer", large.toString()), "");
                for (int i = 1; i <= SMALL_SNAPSHOTS; i++) {
                    store(db, "small-" + i, "CP", 6, section("Network", "CP access layer", rule("s-" + i, 1, "one")), "");
                }
            }
            long before = temporaryBytes(fixture);
            fixture.runFlyway();
            Thread.sleep(2000); // a backend reports its counters when it ends
            long spilled = temporaryBytes(fixture) - before;

            var found = new PolicyRuleIndexRepository(transactions(fixture))
                    .search(List.of("uid-" + LARGE_SECTION_RULES, "s-" + SMALL_SNAPSHOTS), null, List.of());
            assertEquals(2, found.rules().size());
            assertTrue(spilled < 50L * 1024 * 1024, "temporary files of the fill: " + spilled + " bytes");
        }
    }

    private static long temporaryBytes(Ui2PostgresFixture fixture) throws SQLException {
        try (var db = fixture.migrateConnection(); Statement statement = db.createStatement();
                var row = statement.executeQuery(
                        "select temp_bytes from pg_stat_database where datname = current_database()")) {
            row.next();
            return row.getLong(1);
        }
    }

    /**
     * 60 Palo Alto device groups that each show the same 100 inherited rules, and 50 Check Point packages; every name of
     * the other rules stands in about five policies. The index rows are written as the trigger writes them.
     */
    private static void generate(Ui2PostgresFixture fixture) throws SQLException {
        try (var db = fixture.migrateConnection(); Statement statement = db.createStatement()) {
            statement.execute("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) select 'p' || g, "
                    + "'2026-12-26T06:00:00Z'::timestamptz, jsonb_build_object('id', 'p' || g, "
                    + "'sourceId', case when g <= 60 then 'mgr-pan' else 'mgr-cp' end, "
                    + "'sourceName', case when g <= 60 then 'manager-pan' else 'manager-cp' end, "
                    + "'vendor', case when g <= 60 then 'PAN' else 'CP' end, 'containerId', 'group-' || g, "
                    + "'containerName', 'group-' || g, 'name', 'group-' || g), "
                    + "'{\"sections\":[],\"objects\":{},\"failures\":[]}'::jsonb from generate_series(1, " + POLICIES + ") g");
            statement.execute("insert into policy_rule_index(policy_id, ordinal, uid, name, number, enabled, action, section_name, "
                    + "section_source) select 'p' || g, n, "
                    + "case when g <= 60 and n <= 100 then 'parent-uid-' || n else 'uid-' || g || '-' || n end, "
                    + "case when g <= 60 and n <= 100 then 'parent-rule-' || n else 'rule-' || (((g - 1) * " + RULES_PER_POLICY
                    + " + n) % 26000) end, n, true, 'allow', case when g <= 60 then 'Pre rules' else 'Network' end, "
                    + "case when g > 60 then 'CP access layer' when n <= 100 then 'group-parent' else 'group-' || g end "
                    + "from generate_series(1, " + POLICIES + ") g, generate_series(1, " + RULES_PER_POLICY + ") n");
            statement.execute("update policy_rule_index_policy set rule_count = " + RULES_PER_POLICY);
            statement.execute("analyze policy_rule_index");
        }
    }

    private static TransactionBoundary transactions(Ui2PostgresFixture fixture) {
        return new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES));
    }

    private static String rule(String uid, int number, String name) {
        String cell = "{\"refs\":[],\"negated\":false}";
        return "{\"id\":\"" + uid + "\",\"uuid\":\"" + uid + "\",\"number\":" + number + ",\"name\":\"" + name
                + "\",\"enabled\":true,\"source\":" + cell + ",\"destination\":" + cell + ",\"service\":" + cell
                + ",\"application\":" + cell + ",\"action\":\"Accept\",\"log\":\"Log\",\"comment\":\"\",\"extras\":{}}";
    }

    private static String section(String name, String source, String rules) {
        return "[{\"name\":\"" + name + "\",\"source\":\"" + source + "\",\"rules\":[" + rules + "]}]";
    }

    private static void store(Connection db, String id, String vendor, int hour, String sections, String failures)
            throws SQLException {
        try (var statement = db.prepareStatement("insert into policy_snapshot(policy_id, collected_at, metadata, snapshot) "
                + "values (?, ?::timestamptz, ?::jsonb, ?::jsonb)")) {
            statement.setString(1, id);
            statement.setString(2, "2026-12-26T0" + hour + ":00:00Z");
            statement.setString(3, "{\"id\":\"" + id + "\",\"vendor\":\"" + vendor + "\",\"sourceId\":\"mgr\",\"containerId\":\"d1\","
                    + "\"containerName\":\"domain-one\",\"name\":\"" + id + "\"}");
            statement.setString(4, "{\"sections\":" + sections + ",\"objects\":{},\"failures\":[" + failures + "]}");
            statement.executeUpdate();
        }
    }
}
