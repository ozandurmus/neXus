package com.securityexpert.nexus.ui2.integration.schema;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.securityexpert.nexus.ui2.integration.support.Ui2PostgresFixture;
import com.securityexpert.nexus.ui2.persistence.JooqTransactionBoundary;
import com.securityexpert.nexus.ui2.persistence.policy.PolicyScheduleSettingsRepository;
import java.nio.file.Files;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import org.jooq.SQLDialect;
import org.jooq.impl.DSL;
import org.junit.jupiter.api.Test;

/**
 * V407 (contract 2026-12-16 section 10.3): the definitions, at the change, of the objects the changed cells referenced. Changed cells
 * only, both sides, one level of group members ({@code NOT_EXPANDED} beyond), the cap as a setting (default 200, lowered, unreadable),
 * the closed definition keys (a foreign key is refused by the CHECK and a comment or name never reaches a row), UNRESOLVED for an
 * object the snapshot does not carry, the cascade with the history row, the zero-row first capture after the migration of an
 * unchanged policy, and the V403 ledger and V405 columns unchanged. Synthetic ids and 192.0.2.0/24 values only; every time is fixed.
 */
class PolicyRuleHistoryObjectSchemaTest {
    private static final String MIGRATION = "V407__policy_history_object_definitions.sql";

    private static String at(int hour) { return "2026-10-02T" + String.format("%02d", hour) + ":00:00Z"; }

    private static String refs(String... ids) {
        List<String> quoted = new ArrayList<>();
        for (String id : ids) quoted.add("\"" + id + "\"");
        return String.join(",", quoted);
    }

    /** A snapshot object as the collectors write it (PolicySnapshot.PolicyObject). */
    private static String obj(String id, String name, String type, String status, String valuesJson, String membersJson) {
        return "\"" + id + "\":{\"id\":\"" + id + "\",\"name\":\"" + name + "\",\"type\":\"" + type + "\",\"members\":" + membersJson
            + ",\"values\":" + valuesJson + ",\"status\":\"" + status + "\"}";
    }

    private static String address(String id, String value) {
        return obj(id, "NET-" + id, "address", "RESOLVED", "[\"ip-netmask: " + value + "\"]", "[]");
    }

    private static String rule(String id, String sourceRefs, String serviceRefs) {
        return "{\"id\":\"" + id + "\",\"uuid\":\"" + id + "\",\"name\":\"RULE-" + id + "\",\"number\":1,\"enabled\":true,"
            + "\"source\":{\"refs\":[" + sourceRefs + "],\"negated\":false},\"destination\":{\"refs\":[],\"negated\":false},"
            + "\"service\":{\"refs\":[" + serviceRefs + "],\"negated\":false},\"application\":{\"refs\":[],\"negated\":false},"
            + "\"action\":\"Accept\",\"log\":\"Log\",\"comment\":\"\",\"extras\":{}}";
    }

    private static void save(Connection db, int hour, String rules, String objects) throws Exception {
        String snapshot = "{\"sections\":[{\"id\":\"sec-ref-1\",\"source\":\"Shared\",\"name\":\"Pre rules\",\"rules\":[" + rules + "]}],\"objects\":{" + objects
            + "},\"failures\":[]}";
        try (var statement = db.prepareStatement("insert into policy_snapshot values ('policy-1', ?::timestamptz, '{}'::jsonb, ?::jsonb) "
                + "on conflict (policy_id) do update set collected_at=excluded.collected_at, snapshot=excluded.snapshot "
                + "where policy_snapshot.collected_at < excluded.collected_at")) {
            statement.setString(1, at(hour)); statement.setString(2, snapshot); statement.executeUpdate();
        }
    }

    private static String scalar(Connection db, String sql) throws Exception {
        try (var statement = db.createStatement(); var rows = statement.executeQuery(sql)) { return rows.next() ? rows.getString(1) : null; }
    }

    private static long count(Connection db, String table, String where) throws Exception {
        return Long.parseLong(scalar(db, "select count(*) from " + table + " where " + where));
    }

    private static long objects(Connection db, String where) throws Exception { return count(db, "policy_rule_history_object", where); }

    /** side|object_id|resolution|type of the object rows of the revision written at an hour, ordered. */
    private static List<String> objectRows(Connection db, int hour) throws Exception {
        List<String> out = new ArrayList<>();
        try (var statement = db.prepareStatement("select o.side || '|' || o.object_id || '|' || o.resolution || '|' || coalesce(o.object_type, '-') "
                + "from policy_rule_history_object o join policy_rule_history h using (revision_id) where h.collected_at = ?::timestamptz "
                + "order by o.side, o.object_id")) {
            statement.setString(1, at(hour));
            try (var rows = statement.executeQuery()) { while (rows.next()) out.add(rows.getString(1)); }
        }
        return out;
    }

    private static String migration(String name) throws Exception {
        return Files.readString(Ui2PostgresFixture.migrationDirectory().resolve(name));
    }

    private static PolicyScheduleSettingsRepository settings(Ui2PostgresFixture fixture) {
        return new PolicyScheduleSettingsRepository(new JooqTransactionBoundary(DSL.using(fixture.appDataSource(), SQLDialect.POSTGRES)));
    }

    @Test
    void onlyTheObjectsOfChangedCellsAreStoredOnBothSidesWithGroupMembersOneLevelDeep() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_changed_cells")) {
            fixture.runFlyway();
            String objects = String.join(",", address("a1", "192.0.2.1"), address("a2", "192.0.2.0/24"),
                obj("g1", "GRP-g1", "address-group", "RESOLVED", "[]", "[\"a1\",\"g2\"]"),
                obj("g2", "GRP-g2", "address-group", "RESOLVED", "[]", "[\"a2\"]"),
                obj("s1", "SVC-s1", "service", "RESOLVED", "[\"protocol/tcp/port: 443\"]", "[]"));
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs("s1")), objects);
                assertEquals(1, count(db, "policy_rule_history", "true"));
                assertEquals(0, objects(db, "true"), "the rows of a policy's first capture are given no object rows: nothing changed there");

                // source a1 -> g1; the service cell is unchanged and its object s1 is not stored
                save(db, 2, rule("r1", refs("g1"), refs("s1")), objects);
                assertEquals(List.of("after|a1|RESOLVED|address", "after|g1|RESOLVED|address-group", "after|g2|NOT_EXPANDED|address-group", "before|a1|RESOLVED|address"),
                    objectRows(db, 2), "both sides; the group's members one level: a1 resolved, the nested group g2 NOT_EXPANDED");
                assertEquals(0, objects(db, "object_id = 's1'"), "an unchanged cell's objects are not stored");
                assertEquals(0, objects(db, "object_id = 'a2'"), "the members of the nested group are not expanded");
                assertEquals(1, objects(db, "side = 'after' and object_id = 'g1' and definition = '{\"members\":[\"a1\",\"g2\"]}'::jsonb"),
                    "a group's definition is its member ids, one level");
                assertEquals(1, objects(db, "side = 'after' and object_id = 'a1' and definition = '{\"values\":[\"ip-netmask: 192.0.2.1\"]}'::jsonb"));
                assertEquals(1, objects(db, "side = 'after' and object_id = 'g2' and definition = '{}'::jsonb"), "NOT_EXPANDED carries no definition");

                // an added rule has the after side only, a removed rule the before side only
                save(db, 3, rule("r1", refs("g1"), refs("s1")) + "," + rule("r2", refs("a2"), refs("s1")), objects);
                assertEquals(List.of("after|a2|RESOLVED|address", "after|s1|RESOLVED|service"), objectRows(db, 3));
                save(db, 4, rule("r1", refs("g1"), refs("s1")), objects);
                assertEquals(List.of("before|a2|RESOLVED|address", "before|s1|RESOLVED|service"), objectRows(db, 4));

                // service s1 -> a service change only: the source cell's objects are not stored
                save(db, 5, rule("r1", refs("g1"), refs("s1", "s9")), objects);
                assertEquals(List.of("after|s1|RESOLVED|service", "after|s9|UNRESOLVED|-", "before|s1|RESOLVED|service"), objectRows(db, 5),
                    "only the changed cell; an id the objects map does not carry is UNRESOLVED");

                // V403's ledger and V405's columns are unchanged: rows_written counts history rows only, the context is recorded
                assertEquals("FIRST_CAPTURE|1,DIFFED|1,DIFFED|1,DIFFED|1,DIFFED|1", scalar(db, "select string_agg(outcome || '|' || rows_written, ',' order by capture_id) "
                    + "from policy_capture_ledger where policy_id = 'policy-1'"));
                assertEquals(5, count(db, "policy_rule_history", "layer_ref = 'sec-ref-1' and container = 'Shared' and section_name = 'Pre rules'"));
            }
        }
    }

    @Test
    void aDefinitionKeepsOnlyParsedFieldsNeverACommentANameOrForeignText() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_closed_keys")) {
            fixture.runFlyway();
            String rich = "\"c1\":{\"id\":\"c1\",\"name\":\"NAME-NEVER-STORED\",\"type\":\"address\",\"description\":\"comment-never-stored\",\"comment\":\"comment-never-stored\","
                + "\"members\":[],\"status\":\"RESOLVED\",\"values\":[\"color: color1\",\"ip-netmask: 192.0.2.5\",\"comment: comment-never-stored\",\"fqdn: host-syn.example.test\","
                + "\"protocol: tcp\",\"protocol/tcp/port: 80,443\",\"protocol/udp/port: 53\",\"url: https://list-syn.example.test/feed\",\"dynamic/filter: 'tag-a' and 'tag-b'\","
                + "\"ip-range: 192.0.2.10-192.0.2.20\"]}";
            String objects = rich + "," + address("a1", "192.0.2.1");
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs()), objects);
                save(db, 2, rule("r1", refs("c1"), refs()), objects);
                assertEquals(1, objects(db, "side = 'after' and object_id = 'c1' and object_type = 'address' and definition = "
                    + "'{\"ports\":[\"protocol/tcp/port: 80,443\",\"protocol/udp/port: 53\"],\"values\":[\"ip-netmask: 192.0.2.5\",\"fqdn: host-syn.example.test\","
                    + "\"url: https://list-syn.example.test/feed\",\"ip-range: 192.0.2.10-192.0.2.20\"],\"protocol\":[\"tcp\",\"udp\"]}'::jsonb"));
                assertEquals(0, objects(db, "definition::text like '%never-stored%' or coalesce(object_type, '') like '%never-stored%' or object_id like '%never-stored%'"),
                    "a comment, a description or a name never reaches an object row");
                assertEquals(0, objects(db, "definition::text like '%color%' or definition::text like '%tag-a%'"));
                assertEquals(0, objects(db, "not (definition - array['values','members','protocol','ports','negated'] = '{}'::jsonb)"));
            }
            try (var db = fixture.migrateConnection()) {
                long revision = Long.parseLong(scalar(db, "select max(revision_id) from policy_rule_history"));
                for (String bad : new String[] {
                        "'{\"comment\":\"x\"}'::jsonb, 'RESOLVED'",
                        "'{\"name\":\"x\"}'::jsonb, 'RESOLVED'",
                        "'[]'::jsonb, 'RESOLVED'",
                        "'\"text\"'::jsonb, 'RESOLVED'",
                        "'{}'::jsonb, 'GONE_NOW'"}) {
                    assertThrows(SQLException.class, () -> {
                        try (var statement = db.createStatement()) {
                            statement.execute("insert into policy_rule_history_object(revision_id, side, object_id, definition, resolution) values (" + revision + ", 'after', 'z', " + bad + ")");
                        }
                    }, bad);
                }
                assertThrows(SQLException.class, () -> {
                    try (var statement = db.createStatement()) {
                        statement.execute("insert into policy_rule_history_object(revision_id, side, object_id, definition, resolution) values (" + revision + ", 'middle', 'z', '{}', 'RESOLVED')");
                    }
                }, "side is before or after");
                try (var statement = db.createStatement()) {
                    statement.execute("insert into policy_rule_history_object(revision_id, side, object_id, definition, resolution) values (" + revision
                        + ", 'after', 'z', '{\"values\":[\"x\"],\"members\":[],\"protocol\":[],\"ports\":[],\"negated\":true}', 'RESOLVED')");
                }
            }
        }
    }

    @Test
    void anObjectTheSnapshotDoesNotCarryIsUnresolvedWithAnEmptyDefinition() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_unresolved")) {
            fixture.runFlyway();
            String objects = String.join(",", address("a1", "192.0.2.1"),
                "\"n1\":{\"name\":\"NAME-ONLY\"}",
                obj("u1", "UNRES", "unresolved", "UNRESOLVED", "[]", "[]"),
                obj("k1", "UNK", "address", "UNKNOWN", "[\"ip-netmask: 192.0.2.9\"]", "[]"),
                obj("any", "ANY", "any", "RESOLVED", "[]", "[]"));
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs()), objects);
                save(db, 2, rule("r1", refs("a1", "n1", "u1", "k1", "any", "ghost"), refs()), objects);
                assertEquals(List.of("after|a1|RESOLVED|address", "after|any|RESOLVED|any", "after|ghost|UNRESOLVED|-", "after|k1|UNRESOLVED|address",
                    "after|n1|UNRESOLVED|-", "after|u1|UNRESOLVED|-", "before|a1|RESOLVED|address"), objectRows(db, 2));
                assertEquals(4, objects(db, "side = 'after' and resolution = 'UNRESOLVED' and definition = '{}'::jsonb"),
                    "UNRESOLVED carries an empty definition, even for an object whose status says it is not known");
            }
        }
    }

    @Test
    void theCapIsASettingNotAConstantAndTheRestAreCapReachedMarkers() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_cap")) {
            fixture.runFlyway();
            var repository = settings(fixture);
            assertEquals(200, repository.read().historyObjectCap(), "the default is 200 (PCI-Q5)");
            List<String> defs = new ArrayList<>(), ids = new ArrayList<>();
            defs.add(address("x0", "192.0.2.250"));
            for (int i = 0; i < 205; i++) { defs.add(address("o" + i, "192.0.2." + (i % 250))); ids.add("o" + i); }
            for (int i = 0; i < 3; i++) defs.add(address("p" + i, "198.51.100." + i));
            String objects = String.join(",", defs);
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("x0"), refs()), objects);
                // 1 before + 205 after = 206 referenced objects: 200 stored, the other 6 are markers, nothing else is written
                save(db, 2, rule("r1", refs(ids.toArray(new String[0])), refs()), objects);
                assertEquals(206, objects(db, "true"));
                assertEquals(200, objects(db, "resolution <> 'CAP_REACHED'"));
                assertEquals(6, objects(db, "resolution = 'CAP_REACHED' and definition = '{}'::jsonb and object_type is null and side = 'after'"));
                assertEquals(1, objects(db, "side = 'before' and object_id = 'x0' and resolution = 'RESOLVED'"), "the before side is read first");

                // a lowered setting applies to the captures made after it; stored rows are never rewritten
                repository.write("actor-synthetic", null, null, null, null, 2);
                assertEquals(200, objects(db, "resolution <> 'CAP_REACHED'"), "the earlier revision keeps what it stored");
                save(db, 3, rule("r1", refs("p0", "p1", "p2"), refs()), objects);
                assertEquals(2, objects(db, "resolution <> 'CAP_REACHED' and revision_id = (select max(revision_id) from policy_rule_history)"));
                assertEquals(205 + 3 - 2, objects(db, "resolution = 'CAP_REACHED' and revision_id = (select max(revision_id) from policy_rule_history)"),
                    "the rest are markers and nothing further is written");
                assertEquals(200, objects(db, "resolution <> 'CAP_REACHED' and revision_id < (select max(revision_id) from policy_rule_history)"));

                // raised again: all of a small change is stored
                repository.write("actor-synthetic", null, null, null, null, 2000);
                save(db, 4, rule("r1", refs("o1", "o2", "o3"), refs()), objects);
                assertEquals(6, objects(db, "resolution <> 'CAP_REACHED' and revision_id = (select max(revision_id) from policy_rule_history)"));
                assertEquals(0, objects(db, "resolution = 'CAP_REACHED' and revision_id = (select max(revision_id) from policy_rule_history)"));
            }
        }
    }

    @Test
    void anUnreadableCapSettingFallsBackToTwoHundredAndNeverFailsTheCapture() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_cap_unreadable")) {
            fixture.runFlyway();
            List<String> defs = new ArrayList<>(), ids = new ArrayList<>();
            defs.add(address("x0", "192.0.2.250"));
            for (int i = 0; i < 201; i++) { defs.add(address("o" + i, "192.0.2." + (i % 250))); ids.add("o" + i); }
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                statement.execute("select set_config('app.actor_fingerprint', 'test-setup-synthetic', false), set_config('app.action_id', 'test_setup_synthetic', false)");
                statement.execute("delete from policy_schedule_settings");
            }
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("x0"), refs()), String.join(",", defs));
                save(db, 2, rule("r1", refs(ids.toArray(new String[0])), refs()), String.join(",", defs));
                assertEquals(1, count(db, "policy_rule_history", "change_type = 'modified'"), "the capture was not failed by the missing row");
                assertEquals(200, objects(db, "resolution <> 'CAP_REACHED'"), "no settings row: the shipped 200");
                assertEquals(2, objects(db, "resolution = 'CAP_REACHED'"));
            }
        }
    }

    @Test
    void theObjectRowsGoWithTheirHistoryRow() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_cascade")) {
            fixture.runFlyway();
            String objects = String.join(",", address("a1", "192.0.2.1"), address("a2", "192.0.2.2"));
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs()), objects);
                save(db, 2, rule("r1", refs("a2"), refs()), objects);
                save(db, 3, rule("r1", refs("a1"), refs()), objects);
                assertEquals(4, objects(db, "true"));
                String first = scalar(db, "select min(revision_id) from policy_rule_history where change_type = 'modified'");
                try (var statement = db.createStatement()) { statement.executeUpdate("delete from policy_rule_history where revision_id = " + first); }
                assertEquals(2, objects(db, "true"), "the deleted revision's rows went with it");
                try (var statement = db.createStatement()) { statement.executeUpdate("delete from policy_snapshot"); }
                assertEquals(0, objects(db, "true"), "retention follows policy_rule_history: deleted with the snapshot");
            }
        }
    }

    @Test
    void theFirstCaptureAfterTheMigrationOfAnUnchangedPolicyWritesNoHistoryRowAndNoObjectRowAndTheMigrationIsRepeatable() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_upgrade")) {
            org.flywaydb.core.Flyway.configure().dataSource(fixture.migrateDataSource())
                .locations("filesystem:" + Ui2PostgresFixture.migrationDirectory()).target("405").load().migrate();
            String objects = String.join(",", address("a1", "192.0.2.1"), address("a2", "192.0.2.2"));
            try (var db = fixture.migrateConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs()), objects);
                save(db, 2, rule("r1", refs("a2"), refs()), objects);
                assertEquals(2, count(db, "policy_rule_history", "true"));
            }
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                assertEquals(0, objects(db, "true"), "rows written before V407 have no object rows (slice 1 behaviour)");
                save(db, 3, rule("r1", refs("a2"), refs()), objects);
                assertEquals(2, count(db, "policy_rule_history", "true"), "the diffed rule document is unchanged: no spurious row");
                assertEquals(0, objects(db, "true"), "and no object row");
                assertEquals("FIRST_CAPTURE|1,DIFFED|1,DIFFED|0", scalar(db, "select string_agg(outcome || '|' || rows_written, ',' order by capture_id) from policy_capture_ledger"),
                    "V403's ledger behaviour is unchanged");
                save(db, 4, rule("r1", refs("a1"), refs()), objects);
                assertEquals(List.of("after|a1|RESOLVED|address", "before|a2|RESOLVED|address"), objectRows(db, 4), "the next real change is recorded in full");
            }
            // repeatable: the file twice inside one rolled-back transaction, then once for good, keeps the setting and the trigger's setup
            settings(fixture).write("actor-synthetic", null, null, null, null, 321);
            String script = migration(MIGRATION);
            try (var db = fixture.migrateConnection(); var statement = db.createStatement()) {
                db.setAutoCommit(false);
                statement.execute(script);
                statement.execute(script);
                db.rollback();
                statement.execute(script);
                db.commit();
                db.setAutoCommit(true);
                assertEquals("yes", scalar(db, "select case when prosecdef then 'yes' else 'no' end from pg_proc where proname = 'fn_capture_policy_rule_history'"));
                String config = scalar(db, "select array_to_string(proconfig, ';') from pg_proc where proname = 'fn_capture_policy_rule_history'");
                assertTrue(config.contains("search_path=pg_catalog, public") && config.contains("work_mem=4MB") && config.contains("hash_mem_multiplier=1"),
                    "the V261 SECURITY DEFINER setup and the V132 work_mem bounds are kept: " + config);
                assertEquals("no", scalar(db, "select case when prosecdef then 'yes' else 'no' end from pg_proc where proname = 'fn_policy_history_write_objects'"));
            }
            assertEquals(321, settings(fixture).read().historyObjectCap(), "the file keeps the operator's cap");
        }
    }

    @Test
    void theTableIsReadableByTheApplicationAndTheServiceRoleButNotWritableByTheApplication() throws Exception {
        try (var fixture = Ui2PostgresFixture.create("policy_history_objects_grants")) {
            fixture.runFlyway();
            try (var db = fixture.appConnection()) {
                save(db, 1, rule("r1", refs("a1"), refs()), address("a1", "192.0.2.1"));
                assertEquals(0, objects(db, "true"));
                assertThrows(SQLException.class, () -> {
                    try (var statement = db.createStatement()) {
                        statement.execute("insert into policy_rule_history_object(revision_id, side, object_id, definition, resolution) "
                            + "select revision_id, 'after', 'z', '{}', 'RESOLVED' from policy_rule_history limit 1");
                    }
                }, "only the SECURITY DEFINER trigger writes it");
            }
        }
    }
}
